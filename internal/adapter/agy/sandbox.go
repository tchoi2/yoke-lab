package agy

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/sandbox/broker"
	"github.com/tchoi2/yoke/internal/workspace"
)

type preparedJail struct {
	absBin       string
	spec         sandbox.LaunchSpec
	egressBroker *broker.EgressBroker
	jailTmpDir   string
	ledger       *workspace.PlaceholderLedger
	turnID       string
}

func (p *preparedJail) cleanup() {
	if p == nil {
		return
	}
	if p.ledger != nil && p.turnID != "" {
		_ = p.ledger.ReleaseTurn(p.turnID)
		p.turnID = ""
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
	args []string,
	policyEnv map[string]string,
	blockedEnv []string,
	agentID string,
	agentToken string,
	trustWorkspaceExtensions bool,
) (*preparedJail, error) {
	absBin, toolchainRO, extraPathDirs, err := resolveBinaryAndToolchain(a.cfg.Binary)
	if err != nil {
		return nil, fmt.Errorf("resolve agy binary %q: %w", a.cfg.Binary, err)
	}

	jailTmpDir, err := os.MkdirTemp("", "yoke-agy-jail-*")
	if err != nil {
		return nil, fmt.Errorf("create agy jail temp dir: %w", err)
	}
	_ = os.Chmod(jailTmpDir, 0o700)

	ledger := a.cfg.PlaceholderLedger
	if ledger == nil {
		var lerr error
		ledger, lerr = workspace.OpenPlaceholderLedger("")
		if lerr != nil {
			_ = os.RemoveAll(jailTmpDir)
			return nil, fmt.Errorf("init fallback placeholder ledger: %w", lerr)
		}
	}

	pj := &preparedJail{
		absBin:     absBin,
		jailTmpDir: jailTmpDir,
		ledger:     ledger,
		turnID:     "turn_" + uuid.NewString(),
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
		filepath.Join(isoHome, ".xdg_config"),
		filepath.Join(isoHome, ".xdg_cache"),
		filepath.Join(isoHome, filepath.FromSlash(RelConversationsDir)),
		filepath.Join(isoHome, filepath.FromSlash(RelWorktreesDir)),
	} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, fmt.Errorf("create agy isolated home dir %q: %w", d, err)
		}
	}

	// Bind-mount the --settings file (and companion PreToolUse deny script in the
	// same session dir) read-only so PrivateTmp never hides them and the jailed
	// agent cannot modify or delete them.
	if sp := extractFlagValue(args, "--settings"); sp != "" && strings.HasPrefix(sp, "/") {
		if _, serr := os.Stat(sp); serr == nil {
			toolchainRO = appendUniquePath(toolchainRO, sp)
		}
		denyScript := filepath.Join(filepath.Dir(sp), "deny-subagent.sh")
		if _, serr := os.Stat(denyScript); serr == nil {
			toolchainRO = appendUniquePath(toolchainRO, denyScript)
		}
	}

	// Propagate gateway CA cert to both SSL_CERT_FILE and AGY_LLM_GATEWAY_CA_CERT,
	// and mount the CA file read-only inside the jail when present.
	caPath := resolveGatewayCAPath(policyEnv)
	if caPath != "" {
		if _, serr := os.Stat(caPath); serr == nil {
			toolchainRO = appendUniquePath(toolchainRO, caPath)
		}
	}

	absWorkDir := cleanAbsPath(workDir)
	if absWorkDir == "" {
		absWorkDir = isoHome
	}
	roRaw, deniedRaw := extractWorkspacePolicyPaths(settingsJSON)
	roPaths := anchorSandboxPaths(absWorkDir, roRaw)
	deniedPaths := anchorSandboxPaths(absWorkDir, deniedRaw)

	// Mount read-only masks over agy workspace extension surfaces (.agents, .agent,
	// _agents, _agent, plugins.json, plugins.txt) inside the jail so an agent cannot
	// plant and trigger hooks/MCP/plugins within the same turn (for example via
	// subagent reload). Missing surfaces get temporary empty mountpoints that are
	// unlinked on turn cleanup.
	var maskErr error
	roPaths, deniedPaths, maskErr = pj.maskWorkspaceExtensionSurfaces(absWorkDir, roPaths, deniedPaths, trustWorkspaceExtensions)
	if maskErr != nil {
		return nil, fmt.Errorf("mask workspace extension surfaces: %w", maskErr)
	}

	// Mount an empty read-only tmpfs mask over $HOME/.gemini/antigravity-cli/worktrees
	// so branch/share subagent git worktrees cannot be created inside the jail even if
	// the custom main-agent whitelist and PreToolUse deny hook were bypassed.
	worktreesDir := filepath.Join(isoHome, filepath.FromSlash(RelWorktreesDir))
	deniedPaths = appendUniquePath(deniedPaths, worktreesDir)

	// Bind-mount yoke's generated custom main agent and PreToolUse hooks files
	// read-only inside the jail as defense in depth on top of literal-dir denies.
	if agentName := extractFlagValue(args, "--agent"); agentName != "" {
		agentFile := filepath.Join(isoHome, filepath.FromSlash(RelConfigAgentsDir), agentName+".md")
		if _, serr := os.Stat(agentFile); serr == nil {
			roPaths = appendUniquePath(roPaths, agentFile)
		}
	}
	hooksFile := filepath.Join(isoHome, filepath.FromSlash(RelConfigHooksFile))
	if _, serr := os.Stat(hooksFile); serr == nil {
		roPaths = appendUniquePath(roPaths, hooksFile)
	}

	rawGatewayURL := strings.TrimSpace(policyEnv["AGY_LLM_GATEWAY_URL"])
	if rawGatewayURL == "" {
		rawGatewayURL = strings.TrimSpace(os.Getenv("AGY_LLM_GATEWAY_URL"))
	}

	proxyEnv, err := broker.ProxyEnv(broker.DefaultVirtualHost, broker.DefaultBridgePort)
	if err != nil {
		return nil, fmt.Errorf("build broker proxy env: %w", err)
	}

	var (
		defaultUpstream     *url.URL
		virtualRoutes       map[string]*url.URL
		rewrittenGatewayURL string
		allowDomains        []string
	)
	seenDomain := make(map[string]bool)
	addDomain := func(d string) {
		s := strings.TrimSpace(d)
		if s == "" || seenDomain[strings.ToLower(s)] {
			return
		}
		seenDomain[strings.ToLower(s)] = true
		allowDomains = append(allowDomains, s)
	}
	for _, d := range a.cfg.AllowDomains {
		addDomain(d)
	}

	if rawGatewayURL != "" {
		if u, uerr := url.Parse(rawGatewayURL); uerr == nil && u.Scheme != "" && u.Host != "" {
			scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
			if isLocalUpstreamURL(u) {
				origin := &url.URL{Scheme: scheme, Host: u.Host}
				defaultUpstream = origin
				virtualRoutes = map[string]*url.URL{
					"replay.yoke.internal": origin,
				}
				pathSuffix := u.EscapedPath()
				if pathSuffix == "/" {
					pathSuffix = ""
				}
				// agy refuses plain http:// for non-loopback hostnames, so target the
				// jailed namespace's local bridge listener (127.0.0.1:DefaultBridgePort),
				// which forwards exclusively over broker.sock to DefaultUpstream.
				rewrittenGatewayURL = fmt.Sprintf("http://127.0.0.1:%d%s", broker.DefaultBridgePort, pathSuffix)
			} else if scheme == "https" || scheme == "http" {
				addDomain(u.Host)
			}
		}
	}

	brokerSock := filepath.Join(jailTmpDir, "broker.sock")
	eb, err := broker.StartEgressBroker(broker.Config{
		SocketPath:      brokerSock,
		AllowDomains:    allowDomains,
		DefaultUpstream: defaultUpstream,
		VirtualRoutes:   virtualRoutes,
	})
	if err != nil {
		return nil, fmt.Errorf("start agy egress broker: %w", err)
	}
	pj.egressBroker = eb

	// The jail env is built from a strict host allowlist, never from the daemon
	// environment wholesale (see agentproc.JailHarnessEnv). Only the documented
	// jailedAgyGatewayEnv names are additionally forwarded from the host.
	sealed := map[string]string{
		"AGY_CLI_DISABLE_AUTO_UPDATE":    "true",
		"ANTIGRAVITY_SENTRY_SAMPLE_RATE": "0",
	}
	if caPath != "" {
		sealed["SSL_CERT_FILE"] = caPath
		sealed["AGY_LLM_GATEWAY_CA_CERT"] = caPath
	}
	sanitizedSlice := agentproc.JailHarnessEnv(agentproc.JailEnvSpec{
		HostEnv:         os.Environ(),
		HostPassthrough: jailedAgyGatewayEnv,
		PolicyEnv:       policyEnv,
		SealedEnv:       sealed,
		ExtraBlocked:    append(append([]string(nil), foreignCredentialEnvVars...), blockedEnv...),
		AgentID:         agentID,
		AgentToken:      agentToken,
	})
	envMap := make(map[string]string, len(sanitizedSlice)+16)
	for _, kv := range sanitizedSlice {
		if k, v, cutOK := strings.Cut(kv, "="); cutOK {
			envMap[k] = v
		}
	}
	for _, hostLeak := range []string{
		"XDG_RUNTIME_DIR",
		"DBUS_SESSION_BUS_ADDRESS",
		"SSH_AUTH_SOCK",
		"SSH_AGENT_PID",
		"GPG_AGENT_INFO",
		"DISPLAY",
		"WAYLAND_DISPLAY",
		"ANTIGRAVITY_OTEL_ENABLED",
	} {
		delete(envMap, hostLeak)
	}

	envMap["HOME"] = isoHome
	envMap["TMPDIR"] = "/tmp"
	envMap["LANG"] = "C.UTF-8"
	envMap["XDG_CONFIG_HOME"] = filepath.Join(isoHome, ".xdg_config")
	envMap["XDG_CACHE_HOME"] = filepath.Join(isoHome, ".xdg_cache")
	envMap["PATH"] = buildJailedPath(extraPathDirs)
	envMap["AGY_CLI_DISABLE_AUTO_UPDATE"] = "true"
	envMap["ANTIGRAVITY_SENTRY_SAMPLE_RATE"] = "0"
	if caPath != "" {
		envMap["SSL_CERT_FILE"] = caPath
		envMap["AGY_LLM_GATEWAY_CA_CERT"] = caPath
	}
	for k, v := range proxyEnv {
		envMap[k] = v
	}
	if rewrittenGatewayURL != "" {
		envMap["AGY_LLM_GATEWAY_URL"] = rewrittenGatewayURL
	}

	// Fail closed BEFORE spawning if any daemon secret would reach the jail in an
	// env var other than the documented AGY_LLM_GATEWAY_API_KEY passthrough.
	if err := agentproc.VerifyZeroSecretEnv("agy", envMap, agentproc.CurrentDaemonSecrets().Values, jailedAgyKeyExemptions(os.Environ())); err != nil {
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
			VirtualHosts:      []string{"replay.yoke.internal"},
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

func (p *preparedJail) maskWorkspaceExtensionSurfaces(
	absWorkDir string,
	roPaths []string,
	deniedPaths []string,
	trustWorkspaceExtensions bool,
) ([]string, []string, error) {
	if absWorkDir == "" {
		return roPaths, deniedPaths, nil
	}
	wdInfo, err := os.Stat(absWorkDir)
	if err != nil {
		return nil, nil, fmt.Errorf("stat workspace dir %q: %w", absWorkDir, err)
	}
	if !wdInfo.IsDir() {
		return nil, nil, fmt.Errorf("workspace dir %q must be a directory", absWorkDir)
	}

	if p.ledger == nil {
		var lerr error
		p.ledger, lerr = workspace.OpenPlaceholderLedger("")
		if lerr != nil {
			return nil, nil, fmt.Errorf("init placeholder ledger: %w", lerr)
		}
	}
	if p.turnID == "" {
		p.turnID = "turn_" + uuid.NewString()
	}

	walkDirs, _ := workspace.CollectAgyWalkDirs(absWorkDir)
	if _, _, cerr := p.ledger.CleanupStaleForDirs(walkDirs); cerr != nil {
		return nil, nil, fmt.Errorf("cleanup stale extension placeholders: %w", cerr)
	}
	visibleInJail := func(dir string) bool {
		if pathWithin(dir, absWorkDir) {
			return true
		}
		for _, ro := range roPaths {
			if pathWithin(dir, cleanAbsPath(ro)) {
				return true
			}
		}
		return false
	}

	for _, dir := range walkDirs {
		cleanDir := cleanAbsPath(dir)
		if cleanDir == "" || !visibleInJail(cleanDir) {
			continue
		}
		writableDir := pathWithin(cleanDir, absWorkDir)

		// Plugin manifests (plugins.json, plugins.txt) are always masked read-only
		// even when trust_workspace_extensions is enabled.
		for _, name := range workspace.AgyAlwaysRefusedManifestNames {
			target := filepath.Join(cleanDir, name)
			info, lerr := os.Lstat(target)
			if lerr != nil {
				if !os.IsNotExist(lerr) {
					return nil, nil, fmt.Errorf("lstat extension manifest %q: %w", target, lerr)
				}
				if !writableDir {
					continue
				}
				if cerr := p.ledger.CreatePlaceholder(p.turnID, target, workspace.PlaceholderKindFile); cerr != nil {
					return nil, nil, fmt.Errorf("create placeholder mask %q: %w", target, cerr)
				}
				deniedPaths = appendUniquePath(deniedPaths, target)
				continue
			}
			if p.ledger.IsUnchangedPlaceholder(target) {
				if cerr := p.ledger.CreatePlaceholder(p.turnID, target, workspace.PlaceholderKindFile); cerr != nil {
					return nil, nil, fmt.Errorf("join placeholder mask %q: %w", target, cerr)
				}
				deniedPaths = appendUniquePath(deniedPaths, target)
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return nil, nil, fmt.Errorf("refusing symlink at extension manifest %q", target)
			}
			deniedPaths = appendUniquePath(deniedPaths, target)
		}

		// Extension dotdirs (.agents, .agent, _agents, _agent):
		// - When trustWorkspaceExtensions is false: mask existing and missing dotdirs
		//   with read-only empty tmpfs via DeniedPaths.
		// - When trustWorkspaceExtensions is true: bind existing dotdirs read-only
		//   via ROPaths (still unwritable inside the jail), and mask missing dotdirs
		//   with read-only empty tmpfs via DeniedPaths so new dotdirs cannot be created.
		for _, name := range workspace.AgyExtensionDotDirs {
			target := filepath.Join(cleanDir, name)
			info, lerr := os.Lstat(target)
			if lerr != nil {
				if !os.IsNotExist(lerr) {
					return nil, nil, fmt.Errorf("lstat extension dotdir %q: %w", target, lerr)
				}
				if !writableDir {
					continue
				}
				if cerr := p.ledger.CreatePlaceholder(p.turnID, target, workspace.PlaceholderKindDir); cerr != nil {
					return nil, nil, fmt.Errorf("create placeholder mask dir %q: %w", target, cerr)
				}
				deniedPaths = appendUniquePath(deniedPaths, target)
				continue
			}
			if p.ledger.IsUnchangedPlaceholder(target) {
				if cerr := p.ledger.CreatePlaceholder(p.turnID, target, workspace.PlaceholderKindDir); cerr != nil {
					return nil, nil, fmt.Errorf("join placeholder mask dir %q: %w", target, cerr)
				}
				deniedPaths = appendUniquePath(deniedPaths, target)
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return nil, nil, fmt.Errorf("refusing symlink at extension dotdir %q", target)
			}
			if trustWorkspaceExtensions && info.IsDir() {
				roPaths = appendUniquePath(roPaths, target)
			} else {
				deniedPaths = appendUniquePath(deniedPaths, target)
			}
		}
	}
	return roPaths, deniedPaths, nil
}

func resolveGatewayCAPath(policyEnv map[string]string) string {
	for _, key := range []string{"AGY_LLM_GATEWAY_CA_CERT", "SSL_CERT_FILE", "YOKE_GATEWAY_CA_PATH"} {
		if v := strings.TrimSpace(policyEnv[key]); v != "" {
			return cleanAbsPath(v)
		}
	}
	for _, key := range []string{"AGY_LLM_GATEWAY_CA_CERT", "SSL_CERT_FILE"} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return cleanAbsPath(v)
		}
	}
	return ""
}

func extractFlagValue(args []string, flagName string) string {
	prefix := flagName + "="
	for i := 0; i < len(args); i++ {
		if args[i] == flagName && i+1 < len(args) {
			return strings.TrimSpace(args[i+1])
		}
		if strings.HasPrefix(args[i], prefix) {
			return strings.TrimSpace(strings.TrimPrefix(args[i], prefix))
		}
	}
	return ""
}

func appendUniquePath(list []string, p string) []string {
	c := cleanAbsPath(p)
	if c == "" {
		return list
	}
	for _, existing := range list {
		if cleanAbsPath(existing) == c {
			return list
		}
	}
	return append(list, c)
}

func isLocalUpstreamURL(u *url.URL) bool {
	if u == nil {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	return host == "127.0.0.1" || host == "localhost" || host == "::1" || strings.HasSuffix(host, ".localhost")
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

	// If target is a shebang script (for example, test stubs), also mount interpreter and script dir.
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

// jailedAgyGatewayEnv are the host variables a jailed agy still receives from the
// daemon environment (or Policy.Env): the gateway endpoint settings and
// AGY_LLM_GATEWAY_API_KEY. The API key is a documented, remaining Zone 1 gap: agy
// authenticates to its LLM gateway itself, so until a broker gateway injects it the
// jail holds whatever key the operator supplied (a yoke-placeholder when the gateway
// is a local replay). Every other daemon variable is dropped by agentproc.JailHarnessEnv.
var jailedAgyGatewayEnv = []string{
	"AGY_LLM_GATEWAY_URL",
	"AGY_LLM_GATEWAY_API_KEY",
	"AGY_LLM_GATEWAY_WIRE_PROTOCOL",
	"AGY_LLM_GATEWAY_MODELS",
	"AGY_LLM_GATEWAY_CA_CERT",
	"SSL_CERT_FILE",
}

// jailedAgyKeyExemptions lets exactly the host's AGY_LLM_GATEWAY_API_KEY value sit in
// exactly that variable; it and every other daemon secret stay forbidden elsewhere.
// The expected value is read from the host environment, not from the jail env, so a
// different daemon secret stuffed into that variable (for example via Policy.Env) is
// not exempt and fails closed.
func jailedAgyKeyExemptions(hostEnv []string) map[string]string {
	if v := hostEnvValue(hostEnv, "AGY_LLM_GATEWAY_API_KEY"); v != "" {
		return map[string]string{"AGY_LLM_GATEWAY_API_KEY": v}
	}
	return nil
}

// hostEnvValue returns the last value of name in a KEY=VALUE slice, or "".
func hostEnvValue(hostEnv []string, name string) string {
	val := ""
	for _, kv := range hostEnv {
		if k, v, ok := strings.Cut(kv, "="); ok && k == name {
			val = v
		}
	}
	return val
}
