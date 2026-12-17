package claudecode

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	pathpkg "path"
	"path/filepath"
	"strings"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/sandbox/broker"
)

const (
	// SpecProviderBaseURLEnv carries the spec's execution.provider_base_url through
	// Policy.Env to the local jail launcher. It is stripped from the jail env.
	SpecProviderBaseURLEnv = "YOKE_PROVIDER_BASE_URL"

	defaultAnthropicUpstream = "https://api.anthropic.com"
)

// jailedCredentialEnvVars are the model credential variables that must never reach
// a jailed claude process from the daemon environment or Policy.Env. The jail gets
// only ANTHROPIC_API_KEY=<placeholder>, set after filtering.
var jailedCredentialEnvVars = []string{
	"ANTHROPIC_API_KEY",
	"ANTHROPIC_AUTH_TOKEN",
	"CLAUDE_CODE_OAUTH_TOKEN",
}

type preparedJail struct {
	absBin       string
	spec         sandbox.LaunchSpec
	egressBroker *broker.EgressBroker
	jailTmpDir   string
}

func (p *preparedJail) cleanup() {
	if p == nil {
		return
	}
	if p.egressBroker != nil {
		_ = p.egressBroker.Close()
		p.egressBroker = nil
	}
	if p.jailTmpDir != "" {
		_ = os.RemoveAll(p.jailTmpDir)
		p.jailTmpDir = ""
	}
}

func (a *Adapter) hasJailedSandbox() bool {
	if a.cfg.Sandbox == nil {
		return false
	}
	rank, ok := sandbox.IsolationRank(a.cfg.Sandbox.IsolationLevel())
	return ok && rank >= 2
}

func (a *Adapter) prepareJailedLaunch(
	workDir string,
	settingsJSON string,
	policyEnv map[string]string,
	blockedEnv []string,
	agentID string,
	agentToken string,
) (*preparedJail, error) {
	absBin, toolchainRO, extraPathDirs, err := resolveBinaryAndToolchain(a.cfg.Binary)
	if err != nil {
		return nil, fmt.Errorf("resolve claude binary %q: %w", a.cfg.Binary, err)
	}

	jailTmpDir, err := os.MkdirTemp("", "yoke-cc-jail-*")
	if err != nil {
		return nil, fmt.Errorf("create claude jail temp dir: %w", err)
	}
	_ = os.Chmod(jailTmpDir, 0o700)

	pj := &preparedJail{
		absBin:     absBin,
		jailTmpDir: jailTmpDir,
	}
	ok := false
	defer func() {
		if !ok {
			pj.cleanup()
		}
	}()

	isoHome := strings.TrimSpace(policyEnv["HOME"])
	if isoHome != "" {
		isoHome = cleanAbsPath(isoHome)
	} else {
		isoHome = filepath.Join(jailTmpDir, "home")
	}
	for _, d := range []string{
		isoHome,
		filepath.Join(isoHome, ".config"),
		filepath.Join(isoHome, ".local", "share"),
		filepath.Join(isoHome, ".claude"),
	} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, fmt.Errorf("create claude isolated home dir %q: %w", d, err)
		}
	}

	absWorkDir := cleanAbsPath(workDir)
	if absWorkDir == "" {
		absWorkDir = isoHome
	}
	roRaw, deniedRaw := extractWorkspacePolicyPaths(settingsJSON)
	roPaths := anchorSandboxPaths(absWorkDir, roRaw)
	deniedPaths := anchorSandboxPaths(absWorkDir, deniedRaw)

	// Resolve the model upstream. Precedence: spec execution.provider_base_url
	// (carried as SpecProviderBaseURLEnv), then Policy.Env ANTHROPIC_BASE_URL, then the
	// daemon ANTHROPIC_BASE_URL, then the default Anthropic API.
	upstreamRaw := strings.TrimSpace(policyEnv[SpecProviderBaseURLEnv])
	if upstreamRaw == "" {
		upstreamRaw = strings.TrimSpace(policyEnv["ANTHROPIC_BASE_URL"])
	}
	if upstreamRaw == "" {
		upstreamRaw = strings.TrimSpace(os.Getenv("ANTHROPIC_BASE_URL"))
	}
	if upstreamRaw == "" {
		upstreamRaw = defaultAnthropicUpstream
	}
	upstream, err := parseGatewayUpstream(upstreamRaw)
	if err != nil {
		return nil, err
	}
	loopbackUpstream := isLocalUpstreamURL(upstream)

	// Zone 1 credential: held only by the broker, never placed in the jail env.
	realCred := strings.TrimSpace(a.gatewayCredential(upstream.String()))
	if realCred == "" && !loopbackUpstream {
		return nil, fmt.Errorf("claude jail refused: no Zone 1 credential configured for broker gateway injection (configure a [[providers]] entry with kind = \"anthropic\" and a base_url matching the model upstream, with api_key or api_key_env, or set top-level anthropic_api_key / ANTHROPIC_API_KEY)")
	}
	if realCred == adapter.RemotePlaceholderAPIKey {
		return nil, fmt.Errorf("claude jail refused: Zone 1 credential must not equal the in-jail placeholder")
	}

	brokerOrigin, err := broker.ProxyURL(broker.DefaultVirtualHost, broker.DefaultBridgePort)
	if err != nil {
		return nil, fmt.Errorf("build broker proxy URL: %w", err)
	}
	proxyEnv, err := broker.ProxyEnv(broker.DefaultVirtualHost, broker.DefaultBridgePort)
	if err != nil {
		return nil, fmt.Errorf("build broker proxy env: %w", err)
	}

	// The gateway upstream host is deliberately NOT on the CONNECT allowlist (the
	// broker also strips any matching operator-supplied rule), so model traffic can
	// only take the credential-injecting gateway route.
	var allowDomains []string
	seenDomain := make(map[string]bool)
	for _, d := range a.cfg.AllowDomains {
		s := strings.TrimSpace(d)
		if s == "" || seenDomain[strings.ToLower(s)] {
			continue
		}
		seenDomain[strings.ToLower(s)] = true
		allowDomains = append(allowDomains, s)
	}
	pathSuffix := strings.TrimSuffix(upstream.EscapedPath(), "/")
	rewrittenBaseURL := brokerOrigin + pathSuffix

	// Never send the real key to a loopback upstream (another local user could bind
	// the port) unless explicitly opted in; it then receives only the placeholder.
	brokerCred := realCred
	insecureOK := loopbackUpstream && a.cfg.GatewayAllowInsecureCredential
	if loopbackUpstream && !insecureOK {
		brokerCred = ""
	}

	brokerSock := filepath.Join(jailTmpDir, "broker.sock")
	eb, err := broker.StartEgressBroker(broker.Config{
		SocketPath:   brokerSock,
		AllowDomains: allowDomains,
		Gateway: &broker.GatewayConfig{
			Upstream:                &url.URL{Scheme: upstream.Scheme, Host: upstream.Host},
			Placeholder:             adapter.RemotePlaceholderAPIKey,
			Credential:              brokerCred,
			AllowLoopbackUpstream:   loopbackUpstream,
			AllowInsecureCredential: insecureOK,
			PathPrefix:              pathSuffix,
			ProtectedHosts:          []string{"api.anthropic.com"},
			RootCAs:                 a.cfg.GatewayRootCAs,
		},
		OnAudit: logGatewayDenial,
	})
	if err != nil {
		return nil, fmt.Errorf("start claude egress broker: %w", err)
	}
	pj.egressBroker = eb

	// The jail env is built from a strict host allowlist, never from the daemon
	// environment wholesale (see agentproc.JailHarnessEnv).
	blocked := append(append(append([]string(nil), blockedEnv...), jailedCredentialEnvVars...), foreignCredentialEnvVars...)
	sanitizedSlice := agentproc.JailHarnessEnv(agentproc.JailEnvSpec{
		HostEnv:      os.Environ(),
		PolicyEnv:    policyEnv,
		ExtraBlocked: blocked,
		AgentID:      agentID,
		AgentToken:   agentToken,
	})
	envMap := make(map[string]string, len(sanitizedSlice)+16)
	for _, kv := range sanitizedSlice {
		if k, v, cutOK := strings.Cut(kv, "="); cutOK {
			envMap[k] = v
		}
	}
	// Strip host runtime/session variables that should never cross into the OS jail.
	for _, hostLeak := range []string{
		"XDG_RUNTIME_DIR",
		"DBUS_SESSION_BUS_ADDRESS",
		"SSH_AUTH_SOCK",
		"SSH_AGENT_PID",
		"GPG_AGENT_INFO",
		"DISPLAY",
		"WAYLAND_DISPLAY",
		SpecProviderBaseURLEnv,
	} {
		delete(envMap, hostLeak)
	}

	envMap["HOME"] = isoHome
	envMap["TMPDIR"] = "/tmp"
	envMap["LANG"] = "C.UTF-8"
	if v := cleanAbsPath(envMap["XDG_CONFIG_HOME"]); v == "" || !pathWithin(v, isoHome) {
		envMap["XDG_CONFIG_HOME"] = filepath.Join(isoHome, ".config")
	}
	if v := cleanAbsPath(envMap["XDG_DATA_HOME"]); v == "" || !pathWithin(v, isoHome) {
		envMap["XDG_DATA_HOME"] = filepath.Join(isoHome, ".local", "share")
	}
	if v := cleanAbsPath(envMap["CLAUDE_CONFIG_DIR"]); v == "" || !pathWithin(v, isoHome) {
		envMap["CLAUDE_CONFIG_DIR"] = filepath.Join(isoHome, ".claude")
	}
	for _, d := range []string{envMap["XDG_CONFIG_HOME"], envMap["XDG_DATA_HOME"], envMap["CLAUDE_CONFIG_DIR"]} {
		_ = os.MkdirAll(d, 0o700)
	}

	envMap["PATH"] = buildJailedPath(extraPathDirs)
	if envMap["DISABLE_AUTOUPDATER"] == "" {
		envMap["DISABLE_AUTOUPDATER"] = "1"
	}
	if envMap["DISABLE_TELEMETRY"] == "" {
		envMap["DISABLE_TELEMETRY"] = "1"
	}
	if envMap["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] == "" {
		envMap["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
	}
	for k, v := range proxyEnv {
		envMap[k] = v
	}
	envMap["ANTHROPIC_BASE_URL"] = rewrittenBaseURL
	envMap["ANTHROPIC_API_KEY"] = adapter.RemotePlaceholderAPIKey

	// Fail closed BEFORE spawning if any real credential would still reach the jail.
	// Claude gets ZERO real keys: no exemptions, every resolved daemon secret and the
	// gateway credential are forbidden in every variable.
	secrets := append(append([]string(nil), agentproc.CurrentDaemonSecrets().Values...), realCred)
	if err := verifyZeroSecretJailEnv(envMap, secrets); err != nil {
		return nil, err
	}

	pj.spec = sandbox.LaunchSpec{
		WorkDir:     absWorkDir,
		HomeDir:     isoHome,
		ROPaths:     roPaths,
		DeniedPaths: deniedPaths,
		ToolchainRO: toolchainRO,
		PrivateTmp:  true,
		Limits: sandbox.ResourceLimits{
			MaxMemoryBytes: 2 << 30,
		},
		Env: envMap,
		Network: sandbox.NetworkSpec{
			BlockDirectEgress: true,
			BlockHostLoopback: true,
			BrokerSocket:      brokerSock,
			BrokerHost:        broker.DefaultVirtualHost,
			BrokerPort:        broker.DefaultBridgePort,
		},
		Seccomp: sandbox.SeccompSpec{
			Enabled:             true,
			ExpectedFilterCount: 1,
		},
		MinIsolation: a.cfg.Sandbox.IsolationLevel(),
	}
	ok = true
	return pj, nil
}

func isLocalUpstreamURL(u *url.URL) bool {
	if u == nil {
		return false
	}
	// IP literals only: hostnames (including "localhost" and "*.localhost") are resolved
	// by the system resolver and are not trusted as loopback.
	addr, err := netip.ParseAddr(strings.TrimSpace(u.Hostname()))
	return err == nil && addr.Unmap().IsLoopback()
}

func extractWorkspacePolicyPaths(settingsJSON string) (roPaths, deniedPaths []string) {
	trimmed := strings.TrimSpace(settingsJSON)
	if trimmed == "" {
		return nil, nil
	}
	var doc struct {
		WorkspacePolicy *struct {
			ROPaths     []string `json:"ro_paths"`
			DeniedPaths []string `json:"denied_paths"`
		} `json:"workspace_policy"`
	}
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil || doc.WorkspacePolicy == nil {
		return nil, nil
	}
	return doc.WorkspacePolicy.ROPaths, doc.WorkspacePolicy.DeniedPaths
}

func anchorSandboxPaths(baseDir string, rawPaths []string) []string {
	if len(rawPaths) == 0 {
		return nil
	}
	absBase := cleanAbsPath(baseDir)
	seen := make(map[string]bool, len(rawPaths))
	out := make([]string, 0, len(rawPaths))
	add := func(p string) {
		c := filepath.Clean(strings.TrimSpace(p))
		if c == "" || c == "." || c == "/" || seen[c] {
			return
		}
		seen[c] = true
		out = append(out, c)
	}
	for _, raw := range rawPaths {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		p = strings.ReplaceAll(p, "\\", "/")
		p = strings.TrimPrefix(p, "./")
		for strings.HasSuffix(p, "/**") || strings.HasSuffix(p, "/*") || strings.HasSuffix(p, "/") {
			p = strings.TrimSuffix(p, "/**")
			p = strings.TrimSuffix(p, "/*")
			p = strings.TrimSuffix(p, "/")
		}
		if p == "" || p == "." || p == "*" || p == "**" {
			continue
		}
		if strings.ContainsAny(p, "*?[") {
			pat := p
			if !filepath.IsAbs(pat) && absBase != "" {
				pat = filepath.Join(absBase, filepath.FromSlash(pat))
			}
			if matches, err := filepath.Glob(pat); err == nil {
				for _, m := range matches {
					add(cleanAbsPath(m))
				}
			}
			continue
		}
		full := filepath.FromSlash(p)
		if !filepath.IsAbs(full) && absBase != "" {
			full = filepath.Join(absBase, full)
		}
		add(cleanAbsPath(full))
	}
	return out
}

func resolveBinaryAndToolchain(binary string) (absBin string, toolchainRO []string, extraPathDirs []string, err error) {
	bin := strings.TrimSpace(binary)
	if bin == "" {
		return "", nil, nil, fmt.Errorf("empty binary path")
	}
	if !strings.Contains(bin, "/") {
		lp, lerr := exec.LookPath(bin)
		if lerr != nil {
			return "", nil, nil, lerr
		}
		bin = lp
	}
	absBin = cleanAbsPath(bin)
	if _, serr := os.Stat(absBin); serr != nil {
		return "", nil, nil, serr
	}

	hostHome, _ := os.UserHomeDir()
	hostHome = cleanAbsPath(hostHome)

	seenRO := make(map[string]bool)
	seenDir := make(map[string]bool)
	addRO := func(p string) {
		c := cleanAbsPath(p)
		if c == "" || c == "/" || (hostHome != "" && c == hostHome) || seenRO[c] {
			return
		}
		if _, serr := os.Stat(c); serr != nil {
			return
		}
		seenRO[c] = true
		toolchainRO = append(toolchainRO, c)
	}
	addDir := func(d string) {
		c := cleanAbsPath(d)
		if c == "" || seenDir[c] {
			return
		}
		seenDir[c] = true
		extraPathDirs = append(extraPathDirs, c)
	}

	addRO(absBin)
	addDir(filepath.Dir(absBin))

	realBin := absBin
	if eval, rerr := filepath.EvalSymlinks(absBin); rerr == nil && eval != "" {
		realBin = cleanAbsPath(eval)
		addRO(realBin)
		addDir(filepath.Dir(realBin))
	}

	// If target is a shebang script, also mount the interpreter (+ symlink target) and script dir.
	if f, ferr := os.Open(realBin); ferr == nil {
		var hdr [256]byte
		n, _ := f.Read(hdr[:])
		_ = f.Close()
		if n >= 2 && hdr[0] == '#' && hdr[1] == '!' {
			line := string(hdr[2:n])
			if nl := strings.IndexByte(line, '\n'); nl >= 0 {
				line = line[:nl]
			}
			fields := strings.Fields(strings.TrimSpace(line))
			if len(fields) > 0 {
				interp := fields[0]
				addRO(interp)
				if eval, rerr := filepath.EvalSymlinks(interp); rerr == nil && eval != "" {
					addRO(eval)
				}
				if filepath.Base(interp) == "env" {
					for _, tok := range fields[1:] {
						if strings.HasPrefix(tok, "-") {
							continue
						}
						if lp, lerr := exec.LookPath(tok); lerr == nil {
							lpAbs := cleanAbsPath(lp)
							addRO(lpAbs)
							addDir(filepath.Dir(lpAbs))
							if eval, rerr := filepath.EvalSymlinks(lpAbs); rerr == nil && eval != "" {
								addRO(eval)
							}
						}
						break
					}
				}
			}
			// Mount script parent directory read-only so sibling modules resolve cleanly.
			scriptDir := filepath.Dir(realBin)
			if scriptDir != "/" && scriptDir != "/tmp" && (hostHome == "" || scriptDir != hostHome) {
				addRO(scriptDir)
			}
		}
	}

	return absBin, toolchainRO, extraPathDirs, nil
}

func buildJailedPath(extraDirs []string) string {
	base := []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}
	seen := make(map[string]bool, len(base)+len(extraDirs))
	out := make([]string, 0, len(base)+len(extraDirs))
	for _, d := range base {
		seen[d] = true
		out = append(out, d)
	}
	for _, d := range extraDirs {
		c := cleanAbsPath(d)
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	return strings.Join(out, ":")
}

func cleanAbsPath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if abs, err := filepath.Abs(s); err == nil {
		return filepath.Clean(abs)
	}
	return filepath.Clean(s)
}

func pathWithin(p, dir string) bool {
	if dir == "" || p == "" {
		return false
	}
	if p == dir {
		return true
	}
	return strings.HasPrefix(p, dir+string(filepath.Separator))
}

// gatewayCredential returns the Zone 1 model API key for broker injection.
func (a *Adapter) gatewayCredential(upstream string) string {
	if a.cfg.GatewayCredential != nil {
		return a.cfg.GatewayCredential(upstream)
	}
	return os.Getenv("ANTHROPIC_API_KEY")
}

// parseGatewayUpstream validates the model upstream the broker gateway will talk to.
func parseGatewayUpstream(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("claude jail refused: invalid model upstream base URL")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("claude jail refused: model upstream base URL must be http(s)")
	}
	if u.User != nil {
		return nil, fmt.Errorf("claude jail refused: model upstream base URL must not contain userinfo")
	}
	if p := strings.TrimSuffix(u.EscapedPath(), "/"); p != "" {
		if strings.ContainsAny(p, "%\\;") || pathpkg.Clean(p) != p || p[0] != '/' {
			return nil, fmt.Errorf("claude jail refused: model upstream base URL path must be a clean absolute path")
		}
	}
	if u.Scheme == "http" && !isLocalUpstreamURL(u) {
		return nil, fmt.Errorf("claude jail refused: non-loopback model upstream must use https")
	}
	return u, nil
}

// verifyZeroSecretJailEnv fails closed if the jail env could carry a real model
// credential: ANTHROPIC_API_KEY must be the placeholder, no other Anthropic auth
// variable may be set, and (shared value check) no env value may contain any daemon
// secret. It never includes any value in the returned error.
func verifyZeroSecretJailEnv(env map[string]string, secrets []string) error {
	if subtle.ConstantTimeCompare([]byte(env["ANTHROPIC_API_KEY"]), []byte(adapter.RemotePlaceholderAPIKey)) != 1 {
		return fmt.Errorf("claude jail refused: ANTHROPIC_API_KEY in jail env is not the placeholder")
	}
	for _, k := range []string{"ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"} {
		if v, ok := env[k]; ok && v != "" {
			return fmt.Errorf("claude jail refused: %s must not be set in jail env", k)
		}
	}
	return agentproc.VerifyZeroSecretEnv("claude", env, secrets, nil)
}

// logGatewayDenial surfaces gateway denials to the daemon log. It never prints
// credential values (broker audit entries do not contain them).
func logGatewayDenial(e broker.AuditEntry) {
	if e.Route != "gateway" || e.Allowed {
		return
	}
	fmt.Fprintf(os.Stderr, "yoke: claude broker gateway audit: denied %s %s: %s\n", e.Method, e.Target, e.Reason)
}
