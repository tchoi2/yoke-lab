package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

const (
	defaultAnthropicBaseURL    = "https://api.anthropic.com"
	remoteClaudeNPMRegistry    = "https://registry.npmjs.org/"
	remoteClaudePackageName    = "@anthropic-ai/claude-code"
	remoteClaudeInstallTimeout = 5 * time.Minute
)

var (
	// ErrRemoteModeBEgressProfileRequired is returned fail-closed when spawning or waking
	// a remote Mode B agent without an egress profile that grants model access.
	// Never falls back to passing a real API key in sandbox env.
	ErrRemoteModeBEgressProfileRequired = errors.New("remote Mode B needs an egress profile that grants model access")

	// ErrRemoteModeBGatewayCARequired is returned fail-closed when launching a remote
	// Mode B harness with an egress profile and the sandbox driver did not report
	// effective_egress.gateway_ca_path (Node ignores the OS CA store and requires
	// NODE_EXTRA_CA_CERTS to trust the egress gateway's MITM CA).
	ErrRemoteModeBGatewayCARequired = errors.New("remote Mode B with an egress profile requires a driver-reported gateway CA path")

	// ErrUnpinnedHarnessInstall is returned fail-closed when a remote sandbox image lacks
	// the harness binary and no exact pinned semver version is configured.
	ErrUnpinnedHarnessInstall = errors.New("refusing unpinned remote harness install")

	// ErrHarnessVersionMismatch is returned fail-closed when a preinstalled remote harness
	// binary's reported version does not match the pinned spec version.
	ErrHarnessVersionMismatch = errors.New("remote harness version mismatch")
)

var claudeSemverExtractRE = regexp.MustCompile(`\b([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z][0-9A-Za-z.-]*)?)\b`)

func parseClaudeVersionOutput(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "PATH=") {
			continue
		}
		if m := claudeSemverExtractRE.FindStringSubmatch(line); len(m) == 2 {
			return m[1]
		}
	}
	return ""
}

func isStrictLoopbackHTTPURL(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || strings.ToLower(u.Scheme) != "http" || u.User != nil {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	return host == "127.0.0.1" || host == "::1" || host == "localhost"
}

func harnessHomeFilterForHarness(harness string) workspace.HarnessHomeFilter {
	if canonicalHarnessName(harness) == "claude-code" {
		return workspace.HarnessHomeFilterClaudeCode
	}
	return workspace.HarnessHomeFilterDefault
}

func harnessHomeOptionsForHarness(harness string) []workspace.HarnessHomeOption {
	if f := harnessHomeFilterForHarness(harness); f != workspace.HarnessHomeFilterDefault {
		return []workspace.HarnessHomeOption{workspace.WithHarnessHomeFilter(f)}
	}
	return nil
}

func (o *Orchestrator) isRemoteModeBHarness(harness string) bool {
	if o == nil || o.cfg.Descriptors == nil {
		return false
	}
	desc, ok := o.cfg.Descriptors.Get(canonicalHarnessName(harness))
	if !ok {
		return false
	}
	return desc.Capabilities.RemoteProcTransport && !desc.Capabilities.RemoteExecutor
}

func (o *Orchestrator) resolveAgentPinnedSpec(agent store.Agent) *spec.IndexedSpec {
	pin := strings.TrimSpace(agent.SpecPin)
	if pin == "" || o.cfg.SpecIndex == nil {
		return nil
	}
	resolved, err := o.resolvePinnedSpec(pin)
	if err != nil {
		return nil
	}
	return &resolved
}

// resolveRemoteModeBBaseURL returns ONLY the spec's execution.provider_base_url or
// the public Anthropic default. It NEVER forwards the host daemon's anthropic_base
// setting into a remote sandbox (S5).
func (o *Orchestrator) resolveRemoteModeBBaseURL(resolved *spec.IndexedSpec) string {
	if resolved != nil {
		if bu := strings.TrimSpace(resolved.Spec.Execution.ProviderBaseURL); bu != "" {
			return bu
		}
	}
	return defaultAnthropicBaseURL
}

func resolveRemoteModeBPinnedVersion(entry *remoteDriverEntry, resolved *spec.IndexedSpec) string {
	if resolved != nil {
		if hv := strings.TrimSpace(resolved.Spec.Execution.HarnessVersion); hv != "" {
			return hv
		}
	}
	if entry != nil {
		if cv := strings.TrimSpace(entry.cfg.DefaultClaudeVersion); cv != "" {
			return cv
		}
	}
	return ""
}

func driverSupportsProcSpawn(entry *remoteDriverEntry, hs sandboxdriver.HandshakeResp) bool {
	if hs.Capabilities.ProcSpawn {
		return true
	}
	if entry != nil && entry.cfg.Provider != nil && entry.cfg.Provider.SupportsProcSpawn() {
		return true
	}
	return entry != nil && entry.cfg.ProcOpener != nil
}

func (o *Orchestrator) remoteProcOpener(entry *remoteDriverEntry) (adapter.RemoteProcOpener, error) {
	if entry == nil {
		return nil, fmt.Errorf("remote driver entry is nil: %w", ErrRemoteDriverNotFound)
	}
	if entry.cfg.ProcOpener != nil {
		return entry.cfg.ProcOpener, nil
	}
	if entry.cfg.Provider == nil {
		return nil, fmt.Errorf("remote driver %q has nil provider: %w", entry.name, ErrRemoteDriverNotFound)
	}
	if !entry.cfg.Provider.SupportsProcSpawn() {
		return nil, fmt.Errorf("remote driver %q does not advertise proc_spawn capability: %w", entry.name, sandboxdriver.ErrNotSupported)
	}
	prov := entry.cfg.Provider
	var opener adapter.RemoteProcOpener = adapter.RemoteProcOpenerFunc(func(ctx context.Context, req adapter.RemoteProcSpawnSpec) (adapter.RemoteProcStream, error) {
		return prov.OpenProc(ctx, req.SandboxID, sandboxdriver.ProcSpawnReq{
			SandboxID:      req.SandboxID,
			Argv:           req.Argv,
			Env:            req.Env,
			WorkDir:        req.WorkDir,
			InitialCredits: req.InitialCredits,
		})
	})
	o.mu.Lock()
	wrap := o.testMutantBypassSanitizerWrapOpener
	o.mu.Unlock()
	if wrap != nil {
		opener = wrap(opener)
	}
	return opener, nil
}

// validateRemoteHarnessForDriver validates that harness can execute on the remote
// driver entry with the given handshake and egress profile:
//   - Mode A harnesses (Capabilities.RemoteExecutor): allowed on any remote driver.
//   - Mode B harnesses (Capabilities.RemoteProcTransport): require driver Capabilities.ProcSpawn
//     AND a non-empty egress_profile (except explicit allow_loopback_replay with a strict
//     in-sandbox loopback HTTP provider_base_url). Never falls back to real host keys.
//   - All other harnesses: refused with spec.ErrUnsupportedRemoteHarness.
func (o *Orchestrator) validateRemoteHarnessForDriver(
	entry *remoteDriverEntry,
	hs sandboxdriver.HandshakeResp,
	harness string,
	egressProfile string,
	resolved *spec.IndexedSpec,
) error {
	h := canonicalHarnessName(harness)
	desc, ok := o.cfg.Descriptors.Get(h)
	if !ok {
		return fmt.Errorf("harness %q: %w", h, spec.ErrUnknownHarness)
	}
	if desc.Capabilities.RemoteExecutor {
		if adp, aerr := o.cfg.Driver.AdapterFor(h); aerr == nil && !adp.Descriptor().Capabilities.RemoteExecutor {
			return fmt.Errorf("adapter for harness %q does not honor WorkspaceExecutor: %w",
				h, spec.ErrUnsupportedRemoteHarness)
		}
		return nil
	}
	if !desc.Capabilities.RemoteProcTransport {
		return fmt.Errorf("harness %q does not support remote placement: %w",
			desc.HarnessID, spec.ErrUnsupportedRemoteHarness)
	}
	if adp, aerr := o.cfg.Driver.AdapterFor(h); aerr == nil && !adp.Descriptor().Capabilities.RemoteProcTransport {
		return fmt.Errorf("adapter for harness %q does not support remote HarnessTransport: %w",
			h, spec.ErrUnsupportedRemoteHarness)
	}
	if !driverSupportsProcSpawn(entry, hs) {
		drvName := ""
		if entry != nil {
			drvName = entry.name
		}
		return fmt.Errorf("remote driver %q does not advertise proc_spawn capability required for remote Mode B harness %q: %w",
			drvName, desc.HarnessID, spec.ErrUnsupportedRemoteHarness)
	}
	if strings.TrimSpace(egressProfile) == "" {
		baseURL := o.resolveRemoteModeBBaseURL(resolved)
		allowLoopback := entry != nil && entry.cfg.AllowLoopbackReplay && isStrictLoopbackHTTPURL(baseURL)
		if !allowLoopback {
			return ErrRemoteModeBEgressProfileRequired
		}
	}
	if pinned := resolveRemoteModeBPinnedVersion(entry, resolved); pinned != "" {
		if err := spec.ValidatePinnedHarnessVersion(pinned); err != nil {
			return fmt.Errorf("%v: %w", err, ErrUnpinnedHarnessInstall)
		}
	}
	return nil
}

func remoteClaudeNPMDirs(harnessHomeDir string) (npmPrefix, npmCache, npmHome, npmBin string) {
	base := path.Dir(strings.TrimSpace(harnessHomeDir))
	if base == "" || base == "." || base == "/" {
		base = "/tmp/.yoke"
	}
	npmPrefix = path.Join(base, "npm-global")
	npmCache = path.Join(base, "npm-cache")
	npmHome = path.Join(base, "npm-install-home")
	npmBin = path.Join(npmPrefix, "bin", "claude")
	return npmPrefix, npmCache, npmHome, npmBin
}

// ensureRemoteClaudeHarness enforces the image-first + hardened pinned npm fallback policy:
//  1. Checks if the configured claude binary (or previously installed <base>/npm-global/bin/claude)
//     exists inside the sandbox and runs --version with an isolated temp HOME.
//  2. If present and a pinned version is configured, verifies the installed version matches exactly.
//  3. If missing, refuses unpinned installs; otherwise installs @anthropic-ai/claude-code@<pinned>
//     with a fresh temp HOME (never agent-controlled harness home), distinct empty temporary
//     NPM_CONFIG_USERCONFIG and NPM_CONFIG_GLOBALCONFIG files, explicit --registry and
//     --ignore-scripts, and verifies both installed package.json metadata and --version.
func validateGatewayCAPath(agentID, driverName, egressProfile, caPath string) error {
	p := strings.TrimSpace(caPath)
	if p == "" {
		return fmt.Errorf(
			"remote Mode B agent %q uses egress profile %q, but driver %q did not report effective_egress.gateway_ca_path "+
				"(Node ignores the OS CA store and requires NODE_EXTRA_CA_CERTS for egress gateway TLS; configure the driver's gateway CA path): %w",
			agentID, egressProfile, driverName, ErrRemoteModeBGatewayCARequired,
		)
	}
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\x00\r\n") {
		return fmt.Errorf(
			"remote Mode B agent %q driver %q reported invalid effective_egress.gateway_ca_path %q (must be an absolute path): %w",
			agentID, driverName, caPath, ErrRemoteModeBGatewayCARequired,
		)
	}
	return nil
}

func (o *Orchestrator) ensureRemoteClaudeHarness(
	ctx context.Context,
	remoteExec executor.WorkspaceExecutor,
	entry *remoteDriverEntry,
	agent store.Agent,
	harnessHomeDir string,
	gatewayCAPath string,
) (string, error) {
	resolvedSpec := o.resolveAgentPinnedSpec(agent)
	pinnedVer := resolveRemoteModeBPinnedVersion(entry, resolvedSpec)

	claudeBin := "claude"
	if entry != nil && strings.TrimSpace(entry.cfg.RemoteClaudeBinary) != "" {
		claudeBin = strings.TrimSpace(entry.cfg.RemoteClaudeBinary)
	}

	npmPrefix, npmCache, npmHome, npmInstallBin := remoteClaudeNPMDirs(harnessHomeDir)

	probeEnv := map[string]string{
		"HOME":                    npmHome,
		"CLAUDE_CONFIG_DIR":       path.Join(npmHome, ".claude"),
		"DISABLE_AUTOUPDATER":     "1",
		"DISABLE_TELEMETRY":       "1",
		"DISABLE_ERROR_REPORTING": "1",
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
	}

	probeScript := `
bin="$1"
fallback="$2"
home="$3"
mkdir -p -m 0700 -- "$home"
trap 'rm -rf -- "$home"' EXIT
if [ -x "$bin" ]; then
  printf 'PATH=%s\n' "$bin"
  "$bin" --version
elif p=$(command -v "$bin" 2>/dev/null); then
  printf 'PATH=%s\n' "$p"
  "$p" --version
elif [ -x "$fallback" ]; then
  printf 'PATH=%s\n' "$fallback"
  "$fallback" --version
else
  exit 127
fi
`
	probeRes, err := remoteExec.Exec(ctx, executor.ExecReq{
		Argv:    []string{"sh", "-c", probeScript, "yoke-probe-claude", claudeBin, npmInstallBin, npmHome},
		Env:     probeEnv,
		Timeout: 30 * time.Second,
	})
	if err != nil {
		return "", fmt.Errorf("probe remote claude binary: %w", err)
	}

	if probeRes.ExitCode == 0 {
		foundPath := claudeBin
		for _, line := range strings.Split(probeRes.Stdout, "\n") {
			if strings.HasPrefix(line, "PATH=") {
				if p := strings.TrimSpace(strings.TrimPrefix(line, "PATH=")); p != "" {
					foundPath = p
				}
				break
			}
		}
		gotVer := parseClaudeVersionOutput(probeRes.Stdout)
		if pinnedVer != "" && gotVer != pinnedVer {
			return "", fmt.Errorf("remote claude binary %q version %q does not match pinned version %q: %w",
				foundPath, gotVer, pinnedVer, ErrHarnessVersionMismatch)
		}
		return foundPath, nil
	}

	// Image lacks claude: fallback to hardened pinned npm install (strictly refuse unpinned!).
	if err := spec.ValidatePinnedHarnessVersion(pinnedVer); err != nil {
		return "", fmt.Errorf("claude binary %q not found in sandbox image (%v): %w", claudeBin, err, ErrUnpinnedHarnessInstall)
	}

	pkgSpec := remoteClaudePackageName + "@" + pinnedVer
	emptyUserRC := path.Join(npmHome, "empty-user.npmrc")
	emptyGlobalRC := path.Join(npmHome, "empty-global.npmrc")
	installEnv := map[string]string{
		"HOME":                      npmHome,
		"NPM_CONFIG_USERCONFIG":     emptyUserRC,
		"NPM_CONFIG_GLOBALCONFIG":   emptyGlobalRC,
		"NPM_CONFIG_REGISTRY":       remoteClaudeNPMRegistry,
		"NPM_CONFIG_IGNORE_SCRIPTS": "true",
		"NPM_CONFIG_AUDIT":          "false",
		"NPM_CONFIG_FUND":           "false",
		"NPM_CONFIG_PREFIX":         npmPrefix,
		"NPM_CONFIG_CACHE":          npmCache,
	}
	if ca := strings.TrimSpace(gatewayCAPath); ca != "" {
		installEnv["NODE_EXTRA_CA_CERTS"] = ca
		installEnv["SSL_CERT_FILE"] = ca
		installEnv["GIT_SSL_CAINFO"] = ca
	}
	installScript := `
home="$1"
prefix="$2"
registry="$3"
pkg="$4"
user_rc="$5"
global_rc="$6"
rm -rf -- "$home" && mkdir -p -m 0700 -- "$home"
trap 'rm -rf -- "$home"' EXIT
: > "$user_rc"
: > "$global_rc"
npm install -g --prefix "$prefix" --registry "$registry" --ignore-scripts --no-audit --no-fund "$pkg"
`
	instRes, err := remoteExec.Exec(ctx, executor.ExecReq{
		Argv: []string{
			"sh", "-c", installScript, "yoke-install-claude",
			npmHome, npmPrefix, remoteClaudeNPMRegistry, pkgSpec, emptyUserRC, emptyGlobalRC,
		},
		Env:     installEnv,
		Timeout: remoteClaudeInstallTimeout,
	})
	if err != nil {
		return "", fmt.Errorf("install pinned %s inside remote sandbox: %w", pkgSpec, err)
	}
	if instRes.ExitCode != 0 {
		return "", fmt.Errorf("install pinned %s inside remote sandbox exited %d: %s",
			pkgSpec, instRes.ExitCode, strings.TrimSpace(firstNonEmpty(instRes.Stderr, instRes.Stdout)))
	}

	verifyScript := `
bin="$1"
prefix="$2"
want_pkg="$3"
want_ver="$4"
home="$5"
mkdir -p -m 0700 -- "$home"
trap 'rm -rf -- "$home"' EXIT
pkg_json="$prefix/lib/node_modules/$want_pkg/package.json"
if [ -f "$pkg_json" ] && command -v node >/dev/null 2>&1; then
  node -e '
const fs = require("fs");
const doc = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
if (doc.name !== process.argv[2] || doc.version !== process.argv[3]) {
  process.stderr.write("package.json mismatch: " + doc.name + "@" + doc.version + "\n");
  process.exit(2);
}
' "$pkg_json" "$want_pkg" "$want_ver"
fi
"$bin" --version
`
	verRes, err := remoteExec.Exec(ctx, executor.ExecReq{
		Argv:    []string{"sh", "-c", verifyScript, "yoke-verify-claude", npmInstallBin, npmPrefix, remoteClaudePackageName, pinnedVer, npmHome},
		Env:     probeEnv,
		Timeout: 30 * time.Second,
	})
	if err != nil {
		return "", fmt.Errorf("verify installed claude binary: %w", err)
	}
	if verRes.ExitCode != 0 {
		return "", fmt.Errorf("verify installed claude binary exited %d: %s", verRes.ExitCode, strings.TrimSpace(verRes.Stderr))
	}
	gotVer := parseClaudeVersionOutput(verRes.Stdout)
	if gotVer != pinnedVer {
		return "", fmt.Errorf("installed claude version %q does not match pinned version %q: %w",
			gotVer, pinnedVer, ErrHarnessVersionMismatch)
	}
	return npmInstallBin, nil
}

// buildRemoteClaudeTransport constructs the RemoteProcTransport for a remote Mode B
// Claude Code turn, setting isolated HOME=/tmp/.yoke/home (or sandbox TMPDIR/.yoke/home),
// ANTHROPIC_BASE_URL, ANTHROPIC_API_KEY=yoke-placeholder, and documented telemetry/update
// disable env vars. NEVER passes any real API key or host ~/.claude path.
func (o *Orchestrator) buildRemoteClaudeTransport(
	entry *remoteDriverEntry,
	live *liveRemoteSandbox,
	agent store.Agent,
) (*adapter.RemoteProcTransport, error) {
	opener, err := o.remoteProcOpener(entry)
	if err != nil {
		return nil, err
	}
	resolvedSpec := o.resolveAgentPinnedSpec(agent)
	baseURL := o.resolveRemoteModeBBaseURL(resolvedSpec)

	homeDir := strings.TrimSpace(live.harnessHomeDir)
	if homeDir == "" {
		homeDir = adapter.RemoteHarnessHomeDir
	}
	bin := strings.TrimSpace(live.remoteClaudeBin)
	if bin == "" {
		bin = "claude"
	}

	baseEnv := map[string]string{
		"HOME":               homeDir,
		"XDG_CONFIG_HOME":    path.Join(homeDir, ".config"),
		"XDG_DATA_HOME":      path.Join(homeDir, ".local", "share"),
		"CLAUDE_CONFIG_DIR":  path.Join(homeDir, ".claude"),
		"ANTHROPIC_BASE_URL": baseURL,
		"ANTHROPIC_API_KEY":  adapter.RemotePlaceholderAPIKey,
		"IS_SANDBOX":         "1",
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
		"DISABLE_AUTOUPDATER":                      "1",
		"DISABLE_TELEMETRY":                        "1",
		"DISABLE_ERROR_REPORTING":                  "1",
		"LANG":                                     "C.UTF-8",
		"LC_ALL":                                   "C.UTF-8",
		"GIT_TERMINAL_PROMPT":                      "0",
	}

	// Node ignores the OS CA store and git requires GIT_SSL_CAINFO for a custom CA bundle:
	// when running with a real egress profile (not the plain-HTTP loopback replay override),
	// require a driver-reported gateway CA path; whenever gateway_ca_path is known, pass
	// NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, and GIT_SSL_CAINFO into the harness env.
	if strings.TrimSpace(live.egressProfile) != "" {
		drvName := live.driverName
		if drvName == "" && entry != nil {
			drvName = entry.name
		}
		if err := validateGatewayCAPath(agent.ID, drvName, live.egressProfile, live.gatewayCAPath); err != nil {
			return nil, err
		}
	}
	if caPath := strings.TrimSpace(live.gatewayCAPath); caPath != "" {
		baseEnv["NODE_EXTRA_CA_CERTS"] = caPath
		baseEnv["SSL_CERT_FILE"] = caPath
		baseEnv["GIT_SSL_CAINFO"] = caPath
	}

	o.mu.Lock()
	preSanitizeKey := o.testMutantPreSanitizeRealKey
	o.mu.Unlock()
	if preSanitizeKey != "" {
		baseEnv["ANTHROPIC_API_KEY"] = preSanitizeKey
	}

	var beforeStart func(context.Context) error
	if live.exec != nil && canonicalHarnessName(agent.Harness) == "claude-code" {
		execClient := live.exec
		targetHome := homeDir
		beforeStart = func(ctx context.Context) error {
			return workspace.ScrubClaudeHarnessHome(ctx, execClient, targetHome)
		}
	}

	tr := &adapter.RemoteProcTransport{
		SandboxID:   live.sandboxID,
		Opener:      opener,
		Binary:      bin,
		WorkDir:     ".",
		BaseEnv:     baseEnv,
		BeforeStart: beforeStart,
	}
	return tr, nil
}

// quiesceAdapterBeforeSnapshot calls adp.Sleep before a post-quiesce snapshot,
// never silently discarding non-ErrNotAwake errors. Any sleep error is logged to
// stderr and returned so the caller can record it in the post-quiesce snapshot
// event while still safely attempting the verified Zone 1 snapshot (N3: detached
// child processes or a slow/failing Sleep must never bypass the verified snapshot
// requirement before destroy).
func (o *Orchestrator) quiesceAdapterBeforeSnapshot(
	ctx context.Context,
	adp adapter.HarnessAdapter,
	agentID, trigger, sandboxID string,
) error {
	if adp == nil {
		return nil
	}
	serr := adp.Sleep(ctx, agentID)
	if serr == nil || errors.Is(serr, adapter.ErrNotAwake) {
		return nil
	}
	fmt.Fprintf(os.Stderr, "yoke: WARNING: %s quiesce (adp.Sleep) failed for agent %s (sandbox=%s): %v\n",
		trigger, agentID, sandboxID, serr)
	return serr
}

// snapshotModeBPostQuiesce captures a fresh verified Zone 1 workspace snapshot
// AND harness-home snapshot after a remote Mode B harness has been quiesced
// (via adp.Sleep / Terminate). In Mode B the harness process keeps running
// between turns, so background Bash jobs or hooks can mutate the workspace
// after the turn-boundary snapshot cleared snapshot_pending (#52).
// Any non-nil sleepErr from the preceding adp.Sleep call is recorded in the
// emitted C6 remote.post_quiesce_snapshot event (matching documented N3) while
// still capturing and verifying the snapshot before allowing destroy.
func (o *Orchestrator) snapshotModeBPostQuiesce(
	ctx context.Context,
	fence store.LeaderFence,
	agentID string,
	env store.Environment,
	trigger string,
	sleepErr error,
) (workspace.Snapshot, error) {
	now := o.now()
	sandboxID := o.LiveRemoteSandboxID(agentID)
	if sandboxID == "" {
		sandboxID = firstNonEmpty(strings.TrimSpace(env.SandboxID), strings.TrimSpace(env.RemoteRef))
	}
	emitPostQuiesceEvent := func(snap workspace.Snapshot, snapErr error) {
		if o.cfg.EventSink == nil {
			return
		}
		payload := map[string]any{
			"agent_id":     agentID,
			"workspace_id": env.WorkspaceID,
			"sandbox_id":   sandboxID,
			"trigger":      trigger,
			"ok":           snapErr == nil,
		}
		if snapErr == nil && strings.TrimSpace(snap.SnapshotID) != "" {
			payload["snapshot_id"] = snap.SnapshotID
		}
		if snapErr != nil {
			payload["error"] = snapErr.Error()
		}
		if sleepErr != nil {
			payload["sleep_err"] = sleepErr.Error()
		}
		o.cfg.EventSink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     now,
			Layer:         adapter.LayerWorkspace,
			Type:          "remote.post_quiesce_snapshot",
			AgentID:       agentID,
			Trusted:       true,
			Payload:       payload,
		})
	}

	if o.cfg.BundleStore == nil {
		err := errors.New("BundleStore is required for Mode B post-quiesce snapshot")
		emitPostQuiesceEvent(workspace.Snapshot{}, err)
		return workspace.Snapshot{}, err
	}
	o.mu.Lock()
	skipWorkspace := o.testMutantSkipModeBPostQuiesceSnapshot
	o.mu.Unlock()

	var snap workspace.Snapshot
	if !skipWorkspace {
		var serr error
		// snapshotRemoteTurnBoundary captures and verifies both the workspace snapshot
		// AND (for remote Mode B agents) the harness-home snapshot in a single pass (N1).
		snap, serr = o.snapshotRemoteTurnBoundary(ctx, fence, agentID, env)
		if serr != nil {
			err := fmt.Errorf("post-quiesce workspace snapshot failed: %w", serr)
			emitPostQuiesceEvent(workspace.Snapshot{}, err)
			return workspace.Snapshot{}, err
		}
		if verr := o.cfg.BundleStore.VerifySnapshot(ctx, env.WorkspaceID, snap.SnapshotID); verr != nil {
			err := fmt.Errorf("post-quiesce workspace snapshot verification failed for %q: %w", snap.SnapshotID, verr)
			emitPostQuiesceEvent(workspace.Snapshot{}, err)
			return workspace.Snapshot{}, err
		}
		emitPostQuiesceEvent(snap, nil)
		return snap, nil
	}
	if hhErr := o.snapshotAndVerifyRemoteHarnessHome(ctx, agentID, env); hhErr != nil {
		err := fmt.Errorf("post-quiesce harness home snapshot failed: %w", hhErr)
		emitPostQuiesceEvent(workspace.Snapshot{}, err)
		return workspace.Snapshot{}, err
	}
	emitPostQuiesceEvent(snap, nil)
	return snap, nil
}

// checkTurnBudget enforces per-agent and daily USD budgets between turns before
// starting or waking the harness.
func (o *Orchestrator) checkTurnBudget(agent store.Agent) error {
	if agent.BudgetUSD > 0 && agent.TotalCostUSD >= agent.BudgetUSD {
		return fmt.Errorf("agent %q spend $%.4f reached budget $%.4f: %w",
			agent.ID, agent.TotalCostUSD, agent.BudgetUSD, store.ErrBudgetExceeded)
	}
	if o.cfg.DailyBudgetUSD > 0 && o.cfg.Store != nil {
		spent := o.cfg.Store.SpendUSDForDay(o.now(), true)
		if spent >= o.cfg.DailyBudgetUSD {
			return fmt.Errorf("daily spend $%.4f reached daily_budget_usd $%.4f: %w",
				spent, o.cfg.DailyBudgetUSD, store.ErrBudgetExceeded)
		}
	}
	return nil
}

func (o *Orchestrator) isAgentRemoteModeB(agentID string) bool {
	o.mu.Lock()
	if live := o.remoteSandboxes[agentID]; live != nil && live.isRemoteModeB {
		o.mu.Unlock()
		return true
	}
	o.mu.Unlock()
	if o.cfg.Store == nil {
		return false
	}
	agt, err := o.cfg.Store.GetAgent(agentID)
	if err != nil {
		return false
	}
	return o.isRemoteModeBHarness(agt.Harness)
}

func (o *Orchestrator) verifyRemoteAgentSnapshots(ctx context.Context, agentID string, env store.Environment) bool {
	if o.cfg.BundleStore == nil || strings.TrimSpace(env.LastSnapshotID) == "" {
		return false
	}
	if o.cfg.BundleStore.VerifySnapshot(ctx, env.WorkspaceID, env.LastSnapshotID) != nil {
		return false
	}
	if o.isAgentRemoteModeB(agentID) {
		hasHH, err := o.cfg.BundleStore.VerifyLatestHarnessHome(agentID)
		if err != nil || !hasHH {
			return false
		}
	}
	return true
}

func (o *Orchestrator) snapshotAndVerifyRemoteHarnessHome(ctx context.Context, agentID string, env store.Environment) error {
	if o.cfg.BundleStore == nil {
		return errors.New("BundleStore is not configured")
	}
	var (
		remoteExec executor.WorkspaceExecutor
		homeDir    string
		harness    string
	)
	o.mu.Lock()
	if live := o.remoteSandboxes[agentID]; live != nil {
		remoteExec = live.exec
		homeDir = live.harnessHomeDir
		harness = live.harness
	}
	o.mu.Unlock()
	if harness == "" && o.cfg.Store != nil {
		if agt, aerr := o.cfg.Store.GetAgent(agentID); aerr == nil {
			harness = agt.Harness
		}
	}
	if remoteExec == nil {
		sbID := firstNonEmpty(strings.TrimSpace(env.SandboxID), strings.TrimSpace(env.RemoteRef))
		if sbID != "" {
			if ex, err := o.resolveBundleExecutor(ctx, env.WorkspaceID, sbID); err == nil {
				remoteExec = ex
			}
		}
	}
	if remoteExec == nil {
		return fmt.Errorf("no live remote executor available for harness home snapshot (agent=%s)", agentID)
	}
	if strings.TrimSpace(homeDir) == "" {
		hd, err := o.cfg.BundleStore.ResolveRemoteHarnessHomeDir(ctx, remoteExec)
		if err != nil {
			return err
		}
		homeDir = hd
	}
	hhOpts := harnessHomeOptionsForHarness(harness)
	hhSnap, err := o.cfg.BundleStore.SnapshotHarnessHome(ctx, agentID, remoteExec, homeDir, hhOpts...)
	if err != nil {
		return err
	}
	if err := o.cfg.BundleStore.VerifyHarnessHomeSnapshot(agentID, hhSnap.SnapshotID); err != nil {
		return fmt.Errorf("verify harness home snapshot %q: %w", hhSnap.SnapshotID, err)
	}
	return nil
}
