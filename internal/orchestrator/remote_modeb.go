package orchestrator

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/agy"
	"github.com/tchoi2/yoke/internal/adapter/opencode"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

const (
	defaultAnthropicBaseURL     = "https://api.anthropic.com"
	remoteHarnessNPMRegistry    = "https://registry.npmjs.org/"
	remoteClaudePackageName     = "@anthropic-ai/claude-code"
	remoteOpencodePackagePrefix = "@opencode/cli-linux-"
	remoteHarnessInstallTimeout = 5 * time.Minute
)

var (
	// ErrRemoteRootPolicyViolation is returned fail-closed when execution.sandbox.root_policy
	// refuses a remote Mode B sandbox (root or unverifiable UID under require_non_root, or an
	// unresolvable pinned spec). It is a configuration problem, so launches fail fast.
	ErrRemoteRootPolicyViolation = errors.New("remote sandbox violates execution.sandbox.root_policy")

	// ErrRemoteModeBEgressProfileRequired is returned fail-closed when spawning or waking
	// a remote Mode B agent without an egress profile that grants model access.
	// Never falls back to passing a real API key in sandbox env.
	ErrRemoteModeBEgressProfileRequired = errors.New("remote Mode B needs an egress profile that grants model access")

	// ErrRemoteModeBGatewayCARequired is returned fail-closed when launching a remote
	// Mode B harness with an egress profile and the sandbox driver did not report
	// effective_egress.gateway_ca_path (Node/OpenCode/git require CA env vars to trust
	// the egress gateway's MITM CA).
	ErrRemoteModeBGatewayCARequired = errors.New("remote Mode B with an egress profile requires a driver-reported gateway CA path")

	// ErrUnpinnedHarnessInstall is returned fail-closed when a remote sandbox image lacks
	// the harness binary and no exact pinned semver version is configured.
	ErrUnpinnedHarnessInstall = errors.New("refusing unpinned remote harness install")

	// ErrHarnessVersionMismatch is returned fail-closed when a preinstalled remote harness
	// binary's reported version does not match the pinned spec version.
	ErrHarnessVersionMismatch = errors.New("remote harness version mismatch")

	// ErrRemoteHarnessBinaryIntegrity is returned fail-closed when the remote harness
	// binary's SHA-256 changes between initial probe/install and turn execution.
	ErrRemoteHarnessBinaryIntegrity = errors.New("remote harness binary SHA-256 mismatch")

	// ErrRemoteOpencodeDBScrubFailed is returned fail-closed when opencode.db exists
	// inside the harness home and cannot be scrubbed (including schema changes).
	ErrRemoteOpencodeDBScrubFailed = errors.New("remote opencode.db permission scrub failed")
)

// harnessSemverExtractRE extracts an exact semver from outputs such as
// "2.1.72 (Claude Code)" and "opencode v2.2.6".
var harnessSemverExtractRE = regexp.MustCompile(`(?:^|[\svV])([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z][0-9A-Za-z.-]*)?)\b`)

func parseHarnessVersionOutput(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "PATH=") {
			continue
		}
		if m := harnessSemverExtractRE.FindStringSubmatch(line); len(m) == 2 {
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
	switch strings.ToLower(canonicalHarnessName(harness)) {
	case "claude-code":
		return workspace.HarnessHomeFilterClaudeCode
	case "opencode":
		return workspace.HarnessHomeFilterOpencode
	case "agy":
		return workspace.HarnessHomeFilterAgy
	default:
		return workspace.HarnessHomeFilterDefault
	}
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

type opencodeProviderEnvSpec struct {
	providerID     string
	apiKeyVars     []string
	baseURLVar     string
	defaultBaseURL string
}

var opencodeProviderSpecs = map[string]opencodeProviderEnvSpec{
	"anthropic": {
		providerID:     "anthropic",
		apiKeyVars:     []string{"ANTHROPIC_API_KEY"},
		baseURLVar:     "ANTHROPIC_BASE_URL",
		defaultBaseURL: "https://api.anthropic.com",
	},
	"openai": {
		providerID:     "openai",
		apiKeyVars:     []string{"OPENAI_API_KEY"},
		baseURLVar:     "OPENAI_BASE_URL",
		defaultBaseURL: "https://api.openai.com/v1",
	},
	"google": {
		providerID:     "google",
		apiKeyVars:     []string{"GOOGLE_GENERATIVE_AI_API_KEY", "GEMINI_API_KEY"},
		baseURLVar:     "GOOGLE_GENERATIVE_AI_BASE_URL",
		defaultBaseURL: "https://generativelanguage.googleapis.com",
	},
	"gemini": {
		providerID:     "google",
		apiKeyVars:     []string{"GOOGLE_GENERATIVE_AI_API_KEY", "GEMINI_API_KEY"},
		baseURLVar:     "GOOGLE_GENERATIVE_AI_BASE_URL",
		defaultBaseURL: "https://generativelanguage.googleapis.com",
	},
	"openrouter": {
		providerID:     "openrouter",
		apiKeyVars:     []string{"OPENROUTER_API_KEY"},
		baseURLVar:     "OPENROUTER_BASE_URL",
		defaultBaseURL: "https://openrouter.ai/api/v1",
	},
	"groq": {
		providerID:     "groq",
		apiKeyVars:     []string{"GROQ_API_KEY"},
		defaultBaseURL: "https://api.groq.com/openai/v1",
	},
	"mistral": {
		providerID:     "mistral",
		apiKeyVars:     []string{"MISTRAL_API_KEY"},
		defaultBaseURL: "https://api.mistral.ai/v1",
	},
	"xai": {
		providerID:     "xai",
		apiKeyVars:     []string{"XAI_API_KEY"},
		defaultBaseURL: "https://api.x.ai/v1",
	},
	"deepseek": {
		providerID:     "deepseek",
		apiKeyVars:     []string{"DEEPSEEK_API_KEY"},
		defaultBaseURL: "https://api.deepseek.com",
	},
	"together": {
		providerID:     "together",
		apiKeyVars:     []string{"TOGETHER_API_KEY"},
		defaultBaseURL: "https://api.together.xyz/v1",
	},
	"fireworks": {
		providerID:     "fireworks",
		apiKeyVars:     []string{"FIREWORKS_API_KEY"},
		defaultBaseURL: "https://api.fireworks.ai/inference/v1",
	},
}

func resolveOpencodeProviderSpec(model string) (opencodeProviderEnvSpec, error) {
	m := strings.TrimSpace(model)
	if prov, _, ok := strings.Cut(m, "/"); ok {
		key := strings.ToLower(strings.TrimSpace(prov))
		if ps, exists := opencodeProviderSpecs[key]; exists {
			return ps, nil
		}
		return opencodeProviderEnvSpec{}, fmt.Errorf("unsupported remote opencode provider %q for model %q", key, model)
	}
	lower := strings.ToLower(m)
	switch {
	case strings.HasPrefix(lower, "gpt-"), strings.HasPrefix(lower, "o1"), strings.HasPrefix(lower, "o3"), strings.HasPrefix(lower, "o4"):
		return opencodeProviderSpecs["openai"], nil
	case strings.HasPrefix(lower, "gemini"):
		return opencodeProviderSpecs["google"], nil
	default:
		return opencodeProviderSpecs["anthropic"], nil
	}
}

func resolveRemoteModeBExplicitBaseURL(resolved *spec.IndexedSpec) string {
	if resolved != nil {
		if bu := strings.TrimSpace(resolved.Spec.Execution.ProviderBaseURL); bu != "" {
			return bu
		}
	}
	return ""
}

// resolveRemoteModeBBaseURL returns ONLY the spec's execution.provider_base_url or
// the provider's public default. It NEVER forwards the host daemon's provider base URL
// settings (anthropic_base, openai_base, etc.) into a remote sandbox.
func (o *Orchestrator) resolveRemoteModeBBaseURL(harness, model string, resolved *spec.IndexedSpec) string {
	if bu := resolveRemoteModeBExplicitBaseURL(resolved); bu != "" {
		return bu
	}
	if canonicalHarnessName(harness) == "opencode" {
		if ps, err := resolveOpencodeProviderSpec(model); err == nil && ps.defaultBaseURL != "" {
			return ps.defaultBaseURL
		}
	}
	return defaultAnthropicBaseURL
}

func resolveRemoteModeBAuthMode(policy adapter.PolicyProfile, resolved *spec.IndexedSpec) (string, error) {
	raw := strings.TrimSpace(policy.AuthMode)
	if raw == "" && resolved != nil {
		raw = strings.TrimSpace(resolved.Spec.Execution.AuthMode)
	}
	return spec.NormalizeAuthMode(raw)
}

func resolveRemoteModeBPinnedVersion(harness string, entry *remoteDriverEntry, resolved *spec.IndexedSpec) string {
	if resolved != nil {
		if hv := strings.TrimSpace(resolved.Spec.Execution.HarnessVersion); hv != "" {
			return hv
		}
	}
	if entry != nil {
		switch canonicalHarnessName(harness) {
		case "opencode":
			if ov := strings.TrimSpace(entry.cfg.DefaultOpencodeVersion); ov != "" {
				return ov
			}
		case "agy":
			if av := strings.TrimSpace(entry.cfg.DefaultAgyVersion); av != "" {
				return av
			}
		default:
			if cv := strings.TrimSpace(entry.cfg.DefaultClaudeVersion); cv != "" {
				return cv
			}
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
	model := ""
	if resolved != nil {
		model = strings.TrimSpace(resolved.Spec.Execution.DefaultModel)
	}
	if h == "opencode" {
		if _, perr := resolveOpencodeProviderSpec(model); perr != nil {
			return perr
		}
	}
	authMode, amErr := resolveRemoteModeBAuthMode(adapter.PolicyProfile{}, resolved)
	if amErr != nil {
		return fmt.Errorf("execution.auth_mode: %w: %w", amErr, spec.ErrInvalidSpec)
	}
	if authMode == spec.AuthModeOAuth && h != "claude-code" {
		return fmt.Errorf("execution.auth_mode %q is only supported for harness \"claude-code\" (got %q): %w",
			authMode, h, spec.ErrInvalidSpec)
	}
	if h == "agy" {
		if resolveRemoteAgyGatewayURL(entry, resolved) == "" {
			return fmt.Errorf("remote Mode B agy requires execution.provider_base_url (or driver agy_gateway_url)")
		}
		if _, werr := resolveRemoteAgyWireProtocol(entry, resolved); werr != nil {
			return werr
		}
	}
	if strings.TrimSpace(egressProfile) == "" {
		baseURL := o.resolveRemoteModeBBaseURL(h, model, resolved)
		if h == "agy" {
			baseURL = resolveRemoteAgyGatewayURL(entry, resolved)
		}
		allowLoopback := entry != nil && entry.cfg.AllowLoopbackReplay && isStrictLoopbackHTTPURL(baseURL)
		if !allowLoopback {
			return ErrRemoteModeBEgressProfileRequired
		}
	}
	if pinned := resolveRemoteModeBPinnedVersion(h, entry, resolved); pinned != "" {
		if err := spec.ValidatePinnedHarnessVersion(pinned); err != nil {
			return fmt.Errorf("%v: %w", err, ErrUnpinnedHarnessInstall)
		}
		if h == "agy" {
			if err := agy.VerifyAgyVersionString("agy", pinned); err != nil {
				return err
			}
		}
	}
	return nil
}

func generateRandomOpencodeConfigDir(harnessHomeDir string) (string, error) {
	base := path.Dir(strings.TrimSpace(harnessHomeDir))
	if base == "" || base == "." || base == "/" {
		base = "/tmp/.yoke"
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate random opencode config dir: %w", err)
	}
	return path.Join(base, "opencode-cfg-"+hex.EncodeToString(raw[:])), nil
}

// remotePolicyPosture captures the comparable policy dimensions used to detect
// policy tightening across turns in a live remote Mode B sandbox lifetime.
// Note: it compares MCP server names only (ignoring MCP config changes under
// the same server name) and parses only workspace_policy from SettingsJSON
// (ignoring other SettingsJSON fields).
type remotePolicyPosture struct {
	permissionMode  string
	allowedTools    []string // canonical lowercased tool names; empty = unrestricted
	disallowedTools []string // canonical lowercased tool names
	rwPaths         []string
	roPaths         []string
	deniedPaths     []string
	mcpServers      []string
	trimmed         bool
}

func normalizePolicyToolSet(names []string) []string {
	if len(names) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(names)*2)
	out := make([]string, 0, len(names)*2)
	for _, raw := range names {
		for _, mapped := range opencode.MapCanonicalToolNames(raw) {
			if !seen[mapped] {
				seen[mapped] = true
				out = append(out, mapped)
			}
		}
	}
	sort.Strings(out)
	return out
}

func normalizePolicyStringSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func parseMCPServerNames(mcpJSON string) []string {
	raw := strings.TrimSpace(mcpJSON)
	if raw == "" {
		return nil
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return nil
	}
	var servers map[string]any
	if s, ok := doc["mcpServers"].(map[string]any); ok {
		servers = s
	} else if s, ok := doc["servers"].(map[string]any); ok {
		servers = s
	} else {
		servers = doc
	}
	out := make([]string, 0, len(servers))
	for k := range servers {
		if name := strings.TrimSpace(k); name != "" {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func buildRemotePolicyPosture(pol adapter.PolicyProfile, mount *store.WorkspaceMount) remotePolicyPosture {
	var rwPaths, roPaths, deniedPaths []string
	if mount != nil {
		wp := buildWorkspacePathPolicy(mount)
		rwPaths = append(rwPaths, wp.RWPaths...)
		roPaths = append(roPaths, wp.ROPaths...)
		deniedPaths = append(deniedPaths, wp.DeniedPaths...)
	}
	if s := strings.TrimSpace(pol.SettingsJSON); s != "" {
		var doc struct {
			WorkspacePolicy *struct {
				RWPaths     []string `json:"rw_paths"`
				ROPaths     []string `json:"ro_paths"`
				DeniedPaths []string `json:"denied_paths"`
			} `json:"workspace_policy"`
		}
		if json.Unmarshal([]byte(s), &doc) == nil && doc.WorkspacePolicy != nil {
			if len(doc.WorkspacePolicy.RWPaths) > 0 {
				rwPaths = doc.WorkspacePolicy.RWPaths
			}
			roPaths = append(roPaths, doc.WorkspacePolicy.ROPaths...)
			deniedPaths = append(deniedPaths, doc.WorkspacePolicy.DeniedPaths...)
		}
	}
	return remotePolicyPosture{
		permissionMode:  strings.ToLower(strings.TrimSpace(pol.PermissionMode)),
		allowedTools:    normalizePolicyToolSet(pol.AllowedTools),
		disallowedTools: normalizePolicyToolSet(pol.DisallowedTools),
		rwPaths:         normalizePolicyStringSlice(rwPaths),
		roPaths:         normalizePolicyStringSlice(roPaths),
		deniedPaths:     normalizePolicyStringSlice(deniedPaths),
		mcpServers:      parseMCPServerNames(pol.MCPConfigJSON),
		trimmed:         pol.Trimmed,
	}
}

func permissionModeStrictness(mode string) int {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "bypasspermissions", "auto":
		return 0
	case "dontask":
		return 1
	case "acceptedits", "accept-edits", "accept_edits":
		return 2
	case "", "default":
		return 3
	case "plan":
		return 4
	default:
		return 5
	}
}

func sliceHasElementNotIn(candidates, baseline []string) bool {
	if len(candidates) == 0 {
		return false
	}
	baseSet := make(map[string]bool, len(baseline))
	for _, b := range baseline {
		baseSet[b] = true
	}
	for _, c := range candidates {
		if !baseSet[c] {
			return true
		}
	}
	return false
}

func slicesEqualStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func posturesEqual(a, b remotePolicyPosture) bool {
	return a.permissionMode == b.permissionMode &&
		a.trimmed == b.trimmed &&
		slicesEqualStrings(a.allowedTools, b.allowedTools) &&
		slicesEqualStrings(a.disallowedTools, b.disallowedTools) &&
		slicesEqualStrings(a.rwPaths, b.rwPaths) &&
		slicesEqualStrings(a.roPaths, b.roPaths) &&
		slicesEqualStrings(a.deniedPaths, b.deniedPaths) &&
		slicesEqualStrings(a.mcpServers, b.mcpServers)
}

// isRemotePolicyTighter reports whether next is strictly tighter than prev in any
// enforceable dimension (permission mode, denied/allowed tools, workspace paths,
// MCP servers, or trimmed tool surface). Used to trigger a full sandbox recycle
// before running a tighter turn in a previously looser sandbox lifetime.
func isRemotePolicyTighter(prev, next remotePolicyPosture) bool {
	if permissionModeStrictness(next.permissionMode) > permissionModeStrictness(prev.permissionMode) {
		return true
	}
	// Newly denied tools.
	if sliceHasElementNotIn(next.disallowedTools, prev.disallowedTools) {
		return true
	}
	// Unrestricted tools -> explicit allowlist, or allowlist narrowed.
	if len(prev.allowedTools) == 0 && len(next.allowedTools) > 0 {
		return true
	}
	if len(prev.allowedTools) > 0 && len(next.allowedTools) > 0 && sliceHasElementNotIn(prev.allowedTools, next.allowedTools) {
		return true
	}
	// Workspace paths narrowed: newly denied or newly read-only paths, or dropped rw_paths.
	if sliceHasElementNotIn(next.deniedPaths, prev.deniedPaths) {
		return true
	}
	if sliceHasElementNotIn(next.roPaths, prev.roPaths) {
		return true
	}
	if len(prev.rwPaths) == 0 && len(next.rwPaths) > 0 && !slicesEqualStrings(next.rwPaths, []string{"**"}) {
		return true
	}
	if len(prev.rwPaths) > 0 && sliceHasElementNotIn(prev.rwPaths, next.rwPaths) {
		return true
	}
	// Trimmed enabled or previously available MCP server removed.
	if !prev.trimmed && next.trimmed {
		return true
	}
	if sliceHasElementNotIn(prev.mcpServers, next.mcpServers) {
		return true
	}
	return false
}

func (l *liveRemoteSandbox) isTighterThanPriorLocked(next remotePolicyPosture) bool {
	for _, prev := range l.priorPolicies {
		if isRemotePolicyTighter(prev, next) {
			return true
		}
	}
	return false
}

func (l *liveRemoteSandbox) recordPolicyPostureLocked(p remotePolicyPosture) {
	for _, existing := range l.priorPolicies {
		if posturesEqual(existing, p) {
			return
		}
	}
	l.priorPolicies = append(l.priorPolicies, p)
}

func (o *Orchestrator) recordRemoteModeBPolicyPosture(agentID string, live *liveRemoteSandbox, pol adapter.PolicyProfile) {
	if live == nil {
		return
	}
	var mount *store.WorkspaceMount
	if o.cfg.Store != nil {
		if detail, err := o.cfg.Store.GetAgentDetail(agentID); err == nil {
			mount = detail.Mount
		}
	}
	posture := buildRemotePolicyPosture(pol, mount)
	o.mu.Lock()
	if live.isRemoteModeB {
		live.recordPolicyPostureLocked(posture)
	}
	o.mu.Unlock()
}

func (o *Orchestrator) isRemoteSandboxRecycleRequired(live *liveRemoteSandbox) bool {
	if live == nil {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return live.recycleRequired
}

func (o *Orchestrator) markRemoteSandboxRecycleRequired(live *liveRemoteSandbox, reason string) {
	if live == nil {
		return
	}
	o.mu.Lock()
	live.recycleRequired = true
	if strings.TrimSpace(reason) != "" {
		live.recycleReason = strings.TrimSpace(reason)
	}
	o.mu.Unlock()
}

// recycleRemoteModeBSandboxBeforeTurn checks whether the agent's live remote Mode B
// sandbox must be recycled before starting the next turn (either because a previous
// binary-integrity check flagged it or because the new turn's policy is tighter than
// any earlier turn in the same sandbox lifetime). Recycling reuses the quiesce +
// post-quiesce snapshot + destroy path so every leftover background process is killed
// before waking into a fresh sandbox.
func (o *Orchestrator) recycleRemoteModeBSandboxBeforeTurn(
	ctx context.Context,
	fence store.LeaderFence,
	agent store.Agent,
	adp adapter.HarnessAdapter,
	env store.Environment,
	pol adapter.PolicyProfile,
) (store.Environment, error) {
	if !o.isRemoteModeBHarness(agent.Harness) {
		return env, nil
	}
	agentMu := o.agentReconcileLock(agent.ID)
	agentMu.Lock()
	defer agentMu.Unlock()

	var mount *store.WorkspaceMount
	if o.cfg.Store != nil {
		if detail, derr := o.cfg.Store.GetAgentDetail(agent.ID); derr == nil {
			mount = detail.Mount
			if detail.Environment != nil {
				env = *detail.Environment
			}
		}
	}
	nextPosture := buildRemotePolicyPosture(pol, mount)

	o.mu.Lock()
	live := o.remoteSandboxes[agent.ID]
	var reason string
	if live != nil && live.isRemoteModeB && live.hydrated {
		if live.recycleRequired {
			reason = firstNonEmpty(live.recycleReason, "integrity_recycle")
		} else if live.isTighterThanPriorLocked(nextPosture) {
			reason = "policy_tightened"
		}
	}
	o.mu.Unlock()

	if reason == "" {
		return env, nil
	}
	if err := o.recycleLiveRemoteModeBSandboxLocked(ctx, fence, agent, adp, env, live, reason); err != nil {
		return env, err
	}
	if refreshed, rerr := o.cfg.Store.GetAgentEnvironment(agent.ID); rerr == nil {
		return refreshed, nil
	}
	return env, nil
}

func (o *Orchestrator) recycleRemoteModeBSandboxAfterIntegrityFailure(
	ctx context.Context,
	fence store.LeaderFence,
	agent store.Agent,
	adp adapter.HarnessAdapter,
	env store.Environment,
) error {
	agentMu := o.agentReconcileLock(agent.ID)
	agentMu.Lock()
	defer agentMu.Unlock()

	if refreshed, rerr := o.cfg.Store.GetAgentEnvironment(agent.ID); rerr == nil {
		env = refreshed
	}
	o.mu.Lock()
	live := o.remoteSandboxes[agent.ID]
	reason := ""
	if live != nil && live.recycleRequired {
		reason = firstNonEmpty(live.recycleReason, "binary_integrity_mismatch")
	}
	o.mu.Unlock()
	if live == nil || reason == "" {
		return nil
	}
	return o.recycleLiveRemoteModeBSandboxLocked(ctx, fence, agent, adp, env, live, reason)
}

func (o *Orchestrator) recycleLiveRemoteModeBSandboxLocked(
	ctx context.Context,
	fence store.LeaderFence,
	agent store.Agent,
	adp adapter.HarnessAdapter,
	env store.Environment,
	live *liveRemoteSandbox,
	reason string,
) error {
	o.mu.Lock()
	if o.remoteSandboxes[agent.ID] != live {
		o.mu.Unlock()
		return nil
	}
	liveDriver := live.driverName
	liveSbID := live.sandboxID
	liveRef := live.remoteRef
	liveWsID := live.workspaceID
	o.mu.Unlock()

	now := o.now()
	sleepErr := o.quiesceAdapterBeforeSnapshot(ctx, adp, agent.ID, "recycle:"+reason, liveSbID)
	o.clearAwake(agent.ID)

	snap, qerr := o.snapshotModeBPostQuiesce(ctx, fence, agent.ID, env, "recycle:"+reason, sleepErr)
	if qerr != nil {
		_ = o.cfg.Store.SetEnvironmentSnapshotPendingFenced(fence, env.ID, true, now)
		o.markRemoteSnapshotDegraded(fence, agent, env, liveSbID, liveRef, fmt.Errorf("pre-recycle %w", qerr), now)
		return fmt.Errorf("recycle remote sandbox %q (%s): %w", liveSbID, reason, qerr)
	}
	_ = o.cfg.Store.SetEnvironmentSnapshotPendingFenced(fence, env.ID, false, now)

	entry := o.remoteDrivers[strings.TrimSpace(liveDriver)]
	o.mu.Lock()
	delete(o.sandboxToAgent, liveDriver+":"+liveSbID)
	if o.remoteSandboxes[agent.ID] == live {
		delete(o.remoteSandboxes, agent.ID)
	}
	o.mu.Unlock()
	o.bindBundleExecutor(liveWsID, liveSbID, nil)

	if entry != nil && entry.cfg.Provider != nil {
		if derr := entry.cfg.Provider.DestroySandboxWithRef(ctx, liveSbID, liveRef); derr != nil && !isTypedSandboxNotFound(derr) {
			if merr := o.cfg.Store.MarkRemoteEnvironmentReapPending(fence, agent.ID, env.ID, derr.Error(), now); merr != nil {
				return merr
			}
			o.notifyReap()
			return fmt.Errorf("destroy recycled sandbox %q: %w", liveSbID, ErrRemoteReapPending)
		}
	}
	_ = o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, "", "", "sleeping", "", now)

	if o.cfg.EventSink != nil {
		o.cfg.EventSink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     now,
			Layer:         adapter.LayerWorkspace,
			Type:          "remote.sandbox_recycled",
			AgentID:       agent.ID,
			SessionID:     agent.ActiveSessionID,
			Harness:       agent.Harness,
			Trusted:       true,
			Payload: map[string]any{
				"agent_id":       agent.ID,
				"workspace_id":   env.WorkspaceID,
				"old_sandbox_id": liveSbID,
				"reason":         reason,
				"snapshot_id":    snap.SnapshotID,
			},
		})
	}
	return nil
}

func remoteHarnessNPMDirs(harnessHomeDir, binName string) (npmPrefix, npmCache, npmHome, npmBin string) {
	base := path.Dir(strings.TrimSpace(harnessHomeDir))
	if base == "" || base == "." || base == "/" {
		base = "/tmp/.yoke"
	}
	npmPrefix = path.Join(base, "npm-global")
	npmCache = path.Join(base, "npm-cache")
	npmHome = path.Join(base, "npm-install-home")
	npmBin = path.Join(npmPrefix, "bin", binName)
	return npmPrefix, npmCache, npmHome, npmBin
}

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

func applyGatewayCAEnv(env map[string]string, caPath string) {
	ca := strings.TrimSpace(caPath)
	if ca == "" {
		return
	}
	env["NODE_EXTRA_CA_CERTS"] = ca
	env["SSL_CERT_FILE"] = ca
	env["AGY_LLM_GATEWAY_CA_CERT"] = ca
	env["GIT_SSL_CAINFO"] = ca
}

func resolveRemoteWorkDir(ctx context.Context, remoteExec executor.WorkspaceExecutor) string {
	if remoteExec == nil {
		return ""
	}
	res, err := remoteExec.Exec(ctx, executor.ExecReq{
		Argv:    []string{"sh", "-c", "pwd"},
		Timeout: 10 * time.Second,
	})
	if err != nil || res.ExitCode != 0 {
		return ""
	}
	return strings.TrimSpace(res.Stdout)
}

const pyHashBinaryHelper = `
import json as _yoke_json
import subprocess as _yoke_subprocess

class _YokeUnsupportedBinaryError(Exception):
    pass

def _yoke_walk_onerror(err):
    raise err

def _yoke_stat_tuple(st):
    return [str(st.st_dev), str(st.st_ino), str(st.st_size), str(st.st_mtime_ns), str(st.st_ctime_ns)]

def _yoke_sha256_file_nofollow(p):
    h = hashlib.sha256()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(p, flags)
    with os.fdopen(fd, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()

def _yoke_sha256_file_cached(p, st, cache_in=None, cache_out=None, stats=None):
    tup = _yoke_stat_tuple(st)
    if isinstance(cache_in, dict):
        ent = cache_in.get(p)
        if (
            isinstance(ent, list)
            and len(ent) == 6
            and ent[:5] == tup
            and isinstance(ent[5], str)
            and len(ent[5]) == 64
        ):
            if isinstance(stats, dict):
                stats["cache_hits"] = stats.get("cache_hits", 0) + 1
            return ent[5]
    digest = _yoke_sha256_file_nofollow(p)
    if isinstance(stats, dict):
        stats["cache_misses"] = stats.get("cache_misses", 0) + 1
    if isinstance(cache_out, dict):
        cache_out[p] = tup + [digest]
    return digest

def _yoke_load_stat_cache_stdin():
    try:
        if sys.stdin is None or sys.stdin.isatty():
            return None
        raw = sys.stdin.read().strip()
        if not raw:
            return None
        doc = _yoke_json.loads(raw)
        if isinstance(doc, dict):
            return doc
    except Exception:
        pass
    return None

def _yoke_discover_node_module_dirs(node_real, pkg_root, harness_home=""):
    probe = (
        "const m=require('module');"
        "const p=process.argv[1];"
        "const out=[].concat("
        "Array.isArray(m.globalPaths)?m.globalPaths:[],"
        "typeof m._nodeModulePaths==='function'?m._nodeModulePaths(p):[]"
        ");"
        "process.stdout.write(JSON.stringify(out));"
    )
    env = dict(os.environ)
    env["NODE_PATH"] = ""
    env.pop("NODE_OPTIONS", None)
    try:
        res = _yoke_subprocess.run(
            [node_real, "--no-warnings", "-e", probe, pkg_root],
            env=env,
            stdout=_yoke_subprocess.PIPE,
            stderr=_yoke_subprocess.PIPE,
            timeout=10,
        )
    except Exception as e:
        raise _YokeUnsupportedBinaryError("failed to query node module resolution paths from " + node_real + ": " + str(e))
    if res.returncode != 0:
        err_txt = res.stderr.decode("utf-8", "replace").strip()
        raise _YokeUnsupportedBinaryError("node module path probe exited " + str(res.returncode) + ": " + err_txt)
    try:
        raw_paths = _yoke_json.loads(res.stdout.decode("utf-8"))
    except Exception as e:
        raise _YokeUnsupportedBinaryError("invalid JSON from node module path probe: " + str(e))
    if not isinstance(raw_paths, list):
        raise _YokeUnsupportedBinaryError("node module path probe returned non-list")

    seen = set()
    dirs = []
    pkg_clean = os.path.normpath(pkg_root).rstrip("/")
    def _add(p):
        if not isinstance(p, str):
            return
        p = p.strip()
        if not p:
            return
        norm = os.path.normpath(p)
        if norm == pkg_clean or norm.startswith(pkg_clean + "/"):
            return
        if norm not in seen:
            seen.add(norm)
            dirs.append(norm)

    for rp in raw_paths:
        _add(rp)
    for hb in (os.environ.get("HOME", ""), harness_home):
        hb = hb.strip()
        if not hb:
            continue
        for sub in (".node_modules", ".node_libraries"):
            _add(os.path.join(hb, sub))
    dirs.sort()
    return dirs

def _yoke_parse_node_shebang(head):
    if not head.startswith(b"#!"):
        return False, ""
    line = head.split(b"\n", 1)[0].decode("utf-8", "replace")[2:].strip()
    parts = line.split()
    if not parts:
        return False, ""
    first_base = os.path.basename(parts[0])
    if first_base == "node":
        return True, parts[0]
    if first_base == "env":
        for tok in parts[1:]:
            if tok.startswith("-"):
                continue
            if os.path.basename(tok) == "node":
                return True, (tok if "/" in tok else "")
            break
    return False, ""

def _yoke_find_pkg_root(real_path):
    cur = os.path.dirname(real_path)
    while cur and cur != "/":
        pj = os.path.join(cur, "package.json")
        if os.path.lexists(pj):
            st = os.lstat(pj)
            if stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                return os.path.realpath(cur)
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return ""

def _yoke_path_within(child, root):
    if not root:
        return False
    c = os.path.realpath(child)
    r = os.path.realpath(root) if os.path.lexists(root) else os.path.normpath(root)
    return c == r or c.startswith(r.rstrip("/") + "/")

def _yoke_hash_resolved_binary(resolved_path, real_path, file_size, harness_home="", cache_in=None, cache_out=None, stats=None):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(real_path, flags)
    try:
        head = os.read(fd, 512)
    finally:
        os.close(fd)

    # (a) Native ELF binary: hash realpath(bin) directly.
    if head[:4] == b"\x7fELF":
        return _yoke_sha256_file_cached(real_path, os.lstat(real_path), cache_in, cache_out, stats)

    # (b) Node JS package entry: require .js/.mjs/.cjs extension or node shebang,
    #     enclosing package.json with valid version, and manifest + node SHA-256.
    lower_base = os.path.basename(real_path).lower()
    is_js_ext = lower_base.endswith(".js") or lower_base.endswith(".mjs") or lower_base.endswith(".cjs")
    is_node_shebang, explicit_node = _yoke_parse_node_shebang(head)
    if not is_js_ext and not is_node_shebang:
        raise _YokeUnsupportedBinaryError(
            "unsupported harness binary format (expected ELF binary or Node JS package entry; shell/script wrappers are refused): " + real_path
        )

    node_cand = explicit_node if explicit_node else (shutil.which("node") or "")
    if not node_cand or not os.path.lexists(node_cand):
        raise _YokeUnsupportedBinaryError("node runtime not found for JS harness entry: " + real_path)
    node_real = os.path.realpath(node_cand)
    nst = os.lstat(node_real)
    if stat.S_ISLNK(nst.st_mode) or not stat.S_ISREG(nst.st_mode):
        raise _YokeUnsupportedBinaryError("node runtime is not a regular file: " + node_real)
    node_sha = _yoke_sha256_file_cached(node_real, nst, cache_in, cache_out, stats)

    pkg_root = _yoke_find_pkg_root(real_path)
    if not pkg_root:
        raise _YokeUnsupportedBinaryError("JS harness entry has no enclosing package.json: " + real_path)

    if harness_home and _yoke_path_within(pkg_root, harness_home):
        raise _YokeUnsupportedBinaryError(
            "JS harness package root " + pkg_root + " must not reside inside harness home " + harness_home
        )

    pj_path = os.path.join(pkg_root, "package.json")
    try:
        with open(pj_path, "rb") as pf:
            pkg_doc = _yoke_json.loads(pf.read().decode("utf-8"))
    except Exception as e:
        raise _YokeUnsupportedBinaryError("malformed package.json under " + pkg_root + ": " + str(e))
    pkg_ver = pkg_doc.get("version") if isinstance(pkg_doc, dict) else None
    if not isinstance(pkg_ver, str) or not pkg_ver.strip():
        raise _YokeUnsupportedBinaryError("package.json missing valid version field under " + pkg_root)
    pkg_ver = pkg_ver.strip()

    lines = []
    for dirpath, dirnames, filenames in os.walk(pkg_root, followlinks=False, onerror=_yoke_walk_onerror):
        dirnames.sort()
        filenames.sort()
        for name in list(dirnames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, pkg_root).replace(os.sep, "/")
            cst = os.lstat(full)
            if stat.S_ISLNK(cst.st_mode):
                lines.append("L:" + rel + ":" + os.readlink(full) + "\n")
                dirnames.remove(name)
            elif stat.S_ISDIR(cst.st_mode):
                lines.append("D:" + rel + "\n")
            else:
                lines.append("O:" + rel + "\n")
                dirnames.remove(name)
        for name in filenames:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, pkg_root).replace(os.sep, "/")
            cst = os.lstat(full)
            if stat.S_ISLNK(cst.st_mode):
                lines.append("L:" + rel + ":" + os.readlink(full) + "\n")
            elif stat.S_ISREG(cst.st_mode):
                lines.append("F:" + rel + ":" + _yoke_sha256_file_cached(full, cst, cache_in, cache_out, stats) + "\n")
            else:
                lines.append("O:" + rel + "\n")
    lines.sort()

    def _hash_ext_tree(target_dir, tag, skip_real=""):
        out = []
        if not os.path.lexists(target_dir):
            return [tag + ":ABSENT:" + target_dir + "\n"]
        tst = os.lstat(target_dir)
        if stat.S_ISLNK(tst.st_mode):
            return [tag + ":L:" + target_dir + ":" + os.readlink(target_dir) + "\n"]
        if stat.S_ISREG(tst.st_mode):
            return [tag + ":F:" + target_dir + ":" + _yoke_sha256_file_cached(target_dir, tst, cache_in, cache_out, stats) + "\n"]
        if not stat.S_ISDIR(tst.st_mode):
            return [tag + ":O:" + target_dir + "\n"]
        troot = os.path.realpath(target_dir)
        out.append(tag + ":D:" + target_dir + "\n")
        for dirpath, dirnames, filenames in os.walk(troot, followlinks=False, onerror=_yoke_walk_onerror):
            dirnames.sort()
            filenames.sort()
            for name in list(dirnames):
                full = os.path.join(dirpath, name)
                if skip_real and os.path.realpath(full) == skip_real:
                    dirnames.remove(name)
                    continue
                rel = os.path.relpath(full, troot).replace(os.sep, "/")
                cst = os.lstat(full)
                if stat.S_ISLNK(cst.st_mode):
                    out.append(tag + ":" + target_dir + ":L:" + rel + ":" + os.readlink(full) + "\n")
                    dirnames.remove(name)
                elif stat.S_ISDIR(cst.st_mode):
                    out.append(tag + ":" + target_dir + ":D:" + rel + "\n")
                else:
                    out.append(tag + ":" + target_dir + ":O:" + rel + "\n")
                    dirnames.remove(name)
            for name in filenames:
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, troot).replace(os.sep, "/")
                cst = os.lstat(full)
                if stat.S_ISLNK(cst.st_mode):
                    out.append(tag + ":" + target_dir + ":L:" + rel + ":" + os.readlink(full) + "\n")
                elif stat.S_ISREG(cst.st_mode):
                    out.append(tag + ":" + target_dir + ":F:" + rel + ":" + _yoke_sha256_file_cached(full, cst, cache_in, cache_out, stats) + "\n")
                else:
                    out.append(tag + ":" + target_dir + ":O:" + rel + "\n")
        out.sort()
        return out

    # Derive Node's exact module-resolution search directories directly from node_real
    # (require('module').globalPaths including <prefix>/lib/node, $HOME/.node_modules,
    # $HOME/.node_libraries, plus require('module')._nodeModulePaths(pkg_root)).
    mod_dirs = _yoke_discover_node_module_dirs(node_real, pkg_root, harness_home)
    ext_lines = []
    for cand in mod_dirs:
        ext_lines.extend(_hash_ext_tree(cand, "MP", pkg_root))

    rel_entry = os.path.relpath(real_path, pkg_root).replace(os.sep, "/")
    record = (
        "npm-pkg-v3\n"
        + "node:" + node_real + ":" + node_sha + "\n"
        + "pkg_version:" + pkg_ver + "\n"
        + "entry:" + rel_entry + "\n"
        + "".join(lines)
        + "".join(ext_lines)
    )
    return hashlib.sha256(record.encode("utf-8")).hexdigest()
`

const pyHashBinaryScript = `
import hashlib, os, shutil, stat, sys
` + pyHashBinaryHelper + `
bin_arg = sys.argv[1]
harness_home = sys.argv[2] if len(sys.argv) > 2 else ""
want_json = (len(sys.argv) > 3 and sys.argv[3] == "--json")
resolved = bin_arg if "/" in bin_arg else (shutil.which(bin_arg) or "")
if not resolved:
    sys.stderr.write("binary not found: " + bin_arg + "\n")
    sys.exit(2)
real = os.path.realpath(resolved)
st = os.lstat(real)
if not stat.S_ISREG(st.st_mode):
    sys.stderr.write("binary is not a regular file: " + real + "\n")
    sys.exit(3)
try:
    cache_out = {} if want_json else None
    digest = _yoke_hash_resolved_binary(resolved, real, st.st_size, harness_home, None, cache_out, None)
    if want_json:
        _yoke_json.dump({"sha256": digest, "stat_cache": cache_out}, sys.stdout, separators=(",", ":"))
    else:
        sys.stdout.write(digest)
except _YokeUnsupportedBinaryError as e:
    sys.stderr.write(str(e) + "\n")
    sys.exit(4)
`

const pyVerifyBinaryScript = `
import hashlib, json, os, shutil, stat, sys
` + pyHashBinaryHelper + `
bin_arg = sys.argv[1]
want_sha = (sys.argv[2] if len(sys.argv) > 2 else "").strip().lower()
harness_home = sys.argv[3] if len(sys.argv) > 3 else ""
if not want_sha:
    sys.stderr.write("missing expected harness binary sha256 baseline\n")
    sys.exit(44)
if not bin_arg:
    sys.stderr.write("missing harness binary path\n")
    sys.exit(44)
resolved = bin_arg if "/" in bin_arg else (shutil.which(bin_arg) or "")
if not resolved or not os.path.lexists(resolved):
    sys.stderr.write("harness binary missing: " + bin_arg + "\n")
    sys.exit(44)
cache_in = _yoke_load_stat_cache_stdin()
stats = {"cache_hits": 0, "cache_misses": 0}
try:
    real = os.path.realpath(resolved)
    st = os.lstat(real)
    if not stat.S_ISREG(st.st_mode):
        sys.stderr.write("harness binary is not a regular file: " + real + "\n")
        sys.exit(44)
    got_sha = _yoke_hash_resolved_binary(resolved, real, st.st_size, harness_home, cache_in, None, stats)
except (_YokeUnsupportedBinaryError, OSError) as e:
    sys.stderr.write(str(e) + "\n")
    json.dump({"bin_mismatch": True, "got_sha256": "", "want_sha256": want_sha, "cache_hits": stats["cache_hits"], "cache_misses": stats["cache_misses"]}, sys.stdout)
    sys.exit(44)
if got_sha != want_sha:
    json.dump({"bin_mismatch": True, "got_sha256": got_sha, "want_sha256": want_sha, "cache_hits": stats["cache_hits"], "cache_misses": stats["cache_misses"]}, sys.stdout)
    sys.exit(44)
json.dump({"bin_mismatch": False, "got_sha256": got_sha, "want_sha256": want_sha, "cache_hits": stats["cache_hits"], "cache_misses": stats["cache_misses"]}, sys.stdout)
`

const nodeHashBinaryHelper = `
const _yokeChildProc = require('child_process');

class _YokeUnsupportedBinaryError extends Error {
  constructor(msg) { super(msg); this.name = '_YokeUnsupportedBinaryError'; }
}

function _yokeWhichBin(name) {
  if (name.includes('/')) return name;
  for (const dir of (process.env.PATH || '').split(':')) {
    if (!dir) continue;
    const cand = path.join(dir, name);
    try {
      fs.accessSync(cand, fs.constants.X_OK);
      return cand;
    } catch {}
  }
  return '';
}

function _yokeLstatOrNull(p) {
  try { return fs.lstatSync(p, { bigint: true }); } catch (e) {
    if (e && e.code === 'ENOENT') return null;
    throw e;
  }
}

function _yokeStatTuple(st) {
  return [st.dev.toString(), st.ino.toString(), st.size.toString(), st.mtimeNs.toString(), st.ctimeNs.toString()];
}

function _yokeSha256FileNoFollow(p) {
  const nofollow = fs.constants.O_NOFOLLOW || 0;
  const fd = fs.openSync(p, fs.constants.O_RDONLY | nofollow);
  try {
    const h = crypto.createHash('sha256');
    const buf = Buffer.allocUnsafe(65536);
    while (true) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n <= 0) break;
      h.update(buf.subarray(0, n));
    }
    return h.digest('hex');
  } finally {
    fs.closeSync(fd);
  }
}

function _yokeSha256FileCached(p, st, cacheIn, cacheOut, stats) {
  const tup = _yokeStatTuple(st);
  if (cacheIn && typeof cacheIn === 'object' && Object.prototype.hasOwnProperty.call(cacheIn, p)) {
    const ent = cacheIn[p];
    if (
      Array.isArray(ent) &&
      ent.length === 6 &&
      ent[0] === tup[0] &&
      ent[1] === tup[1] &&
      ent[2] === tup[2] &&
      ent[3] === tup[3] &&
      ent[4] === tup[4] &&
      typeof ent[5] === 'string' &&
      ent[5].length === 64
    ) {
      if (stats) stats.cache_hits = (stats.cache_hits || 0) + 1;
      return ent[5];
    }
  }
  const digest = _yokeSha256FileNoFollow(p);
  if (stats) stats.cache_misses = (stats.cache_misses || 0) + 1;
  if (cacheOut) cacheOut[p] = tup.concat([digest]);
  return digest;
}

function _yokeLoadStatCacheStdin() {
  try {
    if (process.stdin && process.stdin.isTTY) return null;
    const raw = fs.readFileSync(0, 'utf8').trim();
    if (!raw) return null;
    const doc = JSON.parse(raw);
    if (doc && typeof doc === 'object' && !Array.isArray(doc)) return doc;
  } catch {}
  return null;
}

function _yokeDiscoverNodeModuleDirs(nodeReal, pkgRoot, harnessHome) {
  const probe =
    "const m=require('module');" +
    "const p=process.argv[1];" +
    "const out=[].concat(" +
    "Array.isArray(m.globalPaths)?m.globalPaths:[]," +
    "typeof m._nodeModulePaths==='function'?m._nodeModulePaths(p):[]" +
    ");" +
    "process.stdout.write(JSON.stringify(out));";
  const env = Object.assign({}, process.env, { NODE_PATH: '' });
  delete env.NODE_OPTIONS;
  let stdout = '';
  try {
    stdout = _yokeChildProc.execFileSync(nodeReal, ['--no-warnings', '-e', probe, pkgRoot], {
      env,
      encoding: 'utf8',
      timeout: 10000,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (e) {
    throw new _YokeUnsupportedBinaryError(
      'failed to query node module resolution paths from ' + nodeReal + ': ' + (e && e.message ? e.message : String(e))
    );
  }
  let rawPaths;
  try {
    rawPaths = JSON.parse(stdout);
  } catch (e) {
    throw new _YokeUnsupportedBinaryError('invalid JSON from node module path probe: ' + (e && e.message ? e.message : String(e)));
  }
  if (!Array.isArray(rawPaths)) {
    throw new _YokeUnsupportedBinaryError('node module path probe returned non-list');
  }
  const seen = new Set();
  const dirs = [];
  const pkgClean = path.normalize(pkgRoot).replace(/\/+$/, '');
  function add(p) {
    if (typeof p !== 'string') return;
    const trimmed = p.trim();
    if (!trimmed) return;
    const norm = path.normalize(trimmed).replace(/\/+$/, '') || '/';
    if (norm === pkgClean || norm.startsWith(pkgClean + '/')) return;
    if (!seen.has(norm)) {
      seen.add(norm);
      dirs.push(norm);
    }
  }
  for (const rp of rawPaths) add(rp);
  for (const rawHB of [process.env.HOME || '', harnessHome || '']) {
    const hb = rawHB.trim();
    if (!hb) continue;
    for (const sub of ['.node_modules', '.node_libraries']) {
      add(path.join(hb, sub));
    }
  }
  dirs.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return dirs;
}

function _yokeParseNodeShebang(head) {
  if (head.length < 2 || head[0] !== 0x23 || head[1] !== 0x21) return [false, ''];
  const nl = head.indexOf(0x0a);
  const line = (nl >= 0 ? head.subarray(2, nl) : head.subarray(2)).toString('utf8').trim();
  const parts = line.split(/\s+/).filter(Boolean);
  if (parts.length === 0) return [false, ''];
  const firstBase = path.basename(parts[0]);
  if (firstBase === 'node') return [true, parts[0]];
  if (firstBase === 'env') {
    for (let i = 1; i < parts.length; i++) {
      const tok = parts[i];
      if (tok.startsWith('-')) continue;
      if (path.basename(tok) === 'node') return [true, tok.includes('/') ? tok : ''];
      break;
    }
  }
  return [false, ''];
}

function _yokeFindPkgRoot(realPath) {
  let cur = path.dirname(realPath);
  while (cur && cur !== '/') {
    const pj = path.join(cur, 'package.json');
    const st = _yokeLstatOrNull(pj);
    if (st && st.isFile() && !st.isSymbolicLink()) {
      return fs.realpathSync(cur);
    }
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return '';
}

function _yokePathWithin(child, root) {
  if (!root) return false;
  const c = fs.realpathSync(child);
  const r = _yokeLstatOrNull(root) ? fs.realpathSync(root) : path.resolve(root);
  const rClean = r.replace(/\/+$/, '');
  return c === r || c.startsWith(rClean + '/');
}

function _yokeHashResolvedBinary(resolvedPath, realPath, fileSize, harnessHome, cacheIn, cacheOut, stats) {
  const nofollow = fs.constants.O_NOFOLLOW || 0;
  const fd = fs.openSync(realPath, fs.constants.O_RDONLY | nofollow);
  let head;
  try {
    const buf = Buffer.allocUnsafe(512);
    const n = fs.readSync(fd, buf, 0, buf.length, 0);
    head = buf.subarray(0, Math.max(0, n));
  } finally {
    fs.closeSync(fd);
  }

  // (a) Native ELF binary: hash realpath(bin) directly.
  if (head.length >= 4 && head[0] === 0x7f && head[1] === 0x45 && head[2] === 0x4c && head[3] === 0x46) {
    return _yokeSha256FileCached(realPath, fs.lstatSync(realPath, { bigint: true }), cacheIn, cacheOut, stats);
  }

  // (b) Node JS package entry: require .js/.mjs/.cjs extension or node shebang,
  //     enclosing package.json with valid version, and manifest + node SHA-256.
  const lowerBase = path.basename(realPath).toLowerCase();
  const isJsExt = lowerBase.endsWith('.js') || lowerBase.endsWith('.mjs') || lowerBase.endsWith('.cjs');
  const [isNodeShebang, explicitNode] = _yokeParseNodeShebang(head);
  if (!isJsExt && !isNodeShebang) {
    throw new _YokeUnsupportedBinaryError(
      'unsupported harness binary format (expected ELF binary or Node JS package entry; shell/script wrappers are refused): ' + realPath
    );
  }

  const nodeCand = explicitNode || _yokeWhichBin('node');
  if (!nodeCand || !_yokeLstatOrNull(nodeCand)) {
    throw new _YokeUnsupportedBinaryError('node runtime not found for JS harness entry: ' + realPath);
  }
  const nodeReal = fs.realpathSync(nodeCand);
  const nst = fs.lstatSync(nodeReal, { bigint: true });
  if (nst.isSymbolicLink() || !nst.isFile()) {
    throw new _YokeUnsupportedBinaryError('node runtime is not a regular file: ' + nodeReal);
  }
  const nodeSha = _yokeSha256FileCached(nodeReal, nst, cacheIn, cacheOut, stats);

  const pkgRoot = _yokeFindPkgRoot(realPath);
  if (!pkgRoot) {
    throw new _YokeUnsupportedBinaryError('JS harness entry has no enclosing package.json: ' + realPath);
  }

  if (harnessHome && _yokePathWithin(pkgRoot, harnessHome)) {
    throw new _YokeUnsupportedBinaryError(
      'JS harness package root ' + pkgRoot + ' must not reside inside harness home ' + harnessHome
    );
  }

  let pkgDoc;
  try {
    pkgDoc = JSON.parse(fs.readFileSync(path.join(pkgRoot, 'package.json'), 'utf8'));
  } catch (e) {
    throw new _YokeUnsupportedBinaryError('malformed package.json under ' + pkgRoot + ': ' + (e && e.message ? e.message : String(e)));
  }
  if (!pkgDoc || typeof pkgDoc !== 'object' || typeof pkgDoc.version !== 'string' || !pkgDoc.version.trim()) {
    throw new _YokeUnsupportedBinaryError('package.json missing valid version field under ' + pkgRoot);
  }
  const pkgVer = pkgDoc.version.trim();

  const lines = [];
  function walk(dir) {
    for (const name of fs.readdirSync(dir).sort()) {
      const full = path.join(dir, name);
      const rel = path.relative(pkgRoot, full).split(path.sep).join('/');
      const cst = fs.lstatSync(full, { bigint: true });
      if (cst.isSymbolicLink()) {
        lines.push('L:' + rel + ':' + fs.readlinkSync(full) + '\n');
      } else if (cst.isDirectory()) {
        lines.push('D:' + rel + '\n');
        walk(full);
      } else if (cst.isFile()) {
        lines.push('F:' + rel + ':' + _yokeSha256FileCached(full, cst, cacheIn, cacheOut, stats) + '\n');
      } else {
        lines.push('O:' + rel + '\n');
      }
    }
  }
  walk(pkgRoot);
  lines.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  function hashExtTree(targetDir, tag, skipReal) {
    const tst = _yokeLstatOrNull(targetDir);
    if (!tst) return [tag + ':ABSENT:' + targetDir + '\n'];
    if (tst.isSymbolicLink()) return [tag + ':L:' + targetDir + ':' + fs.readlinkSync(targetDir) + '\n'];
    if (tst.isFile()) return [tag + ':F:' + targetDir + ':' + _yokeSha256FileCached(targetDir, tst, cacheIn, cacheOut, stats) + '\n'];
    if (!tst.isDirectory()) return [tag + ':O:' + targetDir + '\n'];
    const troot = fs.realpathSync(targetDir);
    const out = [tag + ':D:' + targetDir + '\n'];
    function walkExt(dir) {
      for (const name of fs.readdirSync(dir).sort()) {
        const full = path.join(dir, name);
        const cst = fs.lstatSync(full, { bigint: true });
        if (cst.isDirectory() && !cst.isSymbolicLink() && skipReal && fs.realpathSync(full) === skipReal) {
          continue;
        }
        const rel = path.relative(troot, full).split(path.sep).join('/');
        if (cst.isSymbolicLink()) {
          out.push(tag + ':' + targetDir + ':L:' + rel + ':' + fs.readlinkSync(full) + '\n');
        } else if (cst.isDirectory()) {
          out.push(tag + ':' + targetDir + ':D:' + rel + '\n');
          walkExt(full);
        } else if (cst.isFile()) {
          out.push(tag + ':' + targetDir + ':F:' + rel + ':' + _yokeSha256FileCached(full, cst, cacheIn, cacheOut, stats) + '\n');
        } else {
          out.push(tag + ':' + targetDir + ':O:' + rel + '\n');
        }
      }
    }
    walkExt(troot);
    out.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return out;
  }

  const modDirs = _yokeDiscoverNodeModuleDirs(nodeReal, pkgRoot, harnessHome);
  const extLines = [];
  for (const cand of modDirs) {
    for (const ln of hashExtTree(cand, 'MP', pkgRoot)) extLines.push(ln);
  }

  const relEntry = path.relative(pkgRoot, realPath).split(path.sep).join('/');
  const record =
    'npm-pkg-v3\n' +
    'node:' + nodeReal + ':' + nodeSha + '\n' +
    'pkg_version:' + pkgVer + '\n' +
    'entry:' + relEntry + '\n' +
    lines.join('') +
    extLines.join('');
  return crypto.createHash('sha256').update(Buffer.from(record, 'utf8')).digest('hex');
}
`

const nodeHashBinaryScript = `
const fs = require('fs');
const crypto = require('crypto');
const path = require('path');
` + nodeHashBinaryHelper + `
const binArg = process.argv[1];
const harnessHome = process.argv[2] || '';
const wantJSON = process.argv[3] === '--json';
const resolved = _yokeWhichBin(binArg);
if (!resolved) {
  process.stderr.write('binary not found: ' + binArg + '\n');
  process.exit(2);
}
const real = fs.realpathSync(resolved);
const st = fs.lstatSync(real);
if (!st.isFile()) {
  process.stderr.write('binary is not a regular file: ' + real + '\n');
  process.exit(3);
}
try {
  const cacheOut = wantJSON ? {} : null;
  const digest = _yokeHashResolvedBinary(resolved, real, st.size, harnessHome, null, cacheOut, null);
  if (wantJSON) {
    process.stdout.write(JSON.stringify({ sha256: digest, stat_cache: cacheOut }));
  } else {
    process.stdout.write(digest);
  }
} catch (e) {
  if (e && e.name === '_YokeUnsupportedBinaryError') {
    process.stderr.write(e.message + '\n');
    process.exit(4);
  }
  throw e;
}
`

const nodeVerifyBinaryScript = `
const fs = require('fs');
const crypto = require('crypto');
const path = require('path');
` + nodeHashBinaryHelper + `
const binArg = process.argv[1] || '';
const wantSHA = (process.argv[2] || '').trim().toLowerCase();
const harnessHome = process.argv[3] || '';
if (!wantSHA) {
  process.stderr.write('missing expected harness binary sha256 baseline\n');
  process.exit(44);
}
if (!binArg) {
  process.stderr.write('missing harness binary path\n');
  process.exit(44);
}
const resolved = _yokeWhichBin(binArg);
if (!resolved || !_yokeLstatOrNull(resolved)) {
  process.stderr.write('harness binary missing: ' + binArg + '\n');
  process.exit(44);
}
const cacheIn = _yokeLoadStatCacheStdin();
const stats = { cache_hits: 0, cache_misses: 0 };
let gotSHA;
try {
  const real = fs.realpathSync(resolved);
  const st = fs.lstatSync(real);
  if (!st.isFile()) {
    process.stderr.write('harness binary is not a regular file: ' + real + '\n');
    process.exit(44);
  }
  gotSHA = _yokeHashResolvedBinary(resolved, real, st.size, harnessHome, cacheIn, null, stats);
} catch (e) {
  process.stderr.write((e && e.message ? e.message : String(e)) + '\n');
  process.stdout.write(JSON.stringify({ bin_mismatch: true, got_sha256: '', want_sha256: wantSHA, cache_hits: stats.cache_hits, cache_misses: stats.cache_misses }));
  process.exit(44);
}
if (gotSHA !== wantSHA) {
  process.stdout.write(JSON.stringify({ bin_mismatch: true, got_sha256: gotSHA, want_sha256: wantSHA, cache_hits: stats.cache_hits, cache_misses: stats.cache_misses }));
  process.exit(44);
}
process.stdout.write(JSON.stringify({ bin_mismatch: false, got_sha256: gotSHA, want_sha256: wantSHA, cache_hits: stats.cache_hits, cache_misses: stats.cache_misses }));
`

const remoteBinaryStatCacheMaxBytes = 4 * 1024 * 1024

func hashRemoteBinaryBaseline(ctx context.Context, remoteExec executor.WorkspaceExecutor, binPath, harnessHomeDir string) (string, []byte, error) {
	res, err := workspace.RunHardenedRemoteScript(ctx, remoteExec, workspace.HardenedRemoteScriptReq{
		Tag:        "yoke-hash-bin",
		PyScript:   pyHashBinaryScript,
		NodeScript: nodeHashBinaryScript,
		Args:       []string{binPath, harnessHomeDir, "--json"},
		Timeout:    30 * time.Second,
	})
	if err != nil {
		return "", nil, fmt.Errorf("hash remote harness binary %q: %w", binPath, err)
	}
	if res.ExitCode != 0 {
		return "", nil, fmt.Errorf("hash remote harness binary %q exited %d: %s", binPath, res.ExitCode, strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout)))
	}
	var parsed struct {
		SHA256    string          `json:"sha256"`
		StatCache json.RawMessage `json:"stat_cache"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(res.Stdout)), &parsed); err != nil {
		return "", nil, fmt.Errorf("decode remote harness binary baseline %q: %w", binPath, err)
	}
	got := strings.ToLower(strings.TrimSpace(parsed.SHA256))
	if len(got) != 64 {
		return "", nil, fmt.Errorf("hash remote harness binary %q returned invalid digest %q", binPath, got)
	}
	var cacheBytes []byte
	if len(parsed.StatCache) > 0 && len(parsed.StatCache) <= remoteBinaryStatCacheMaxBytes {
		cacheBytes = append([]byte(nil), parsed.StatCache...)
	}
	return got, cacheBytes, nil
}

func hashRemoteBinarySHA256(ctx context.Context, remoteExec executor.WorkspaceExecutor, binPath, harnessHomeDir string) (string, error) {
	sha, _, err := hashRemoteBinaryBaseline(ctx, remoteExec, binPath, harnessHomeDir)
	return sha, err
}

func (o *Orchestrator) claudeManagedSettingsDir() string {
	o.mu.Lock()
	dir := strings.TrimSpace(o.testClaudeManagedSettingsDir)
	o.mu.Unlock()
	if dir != "" {
		return dir
	}
	return workspace.DefaultClaudeManagedSettingsDir
}

// verifyRemoteClaudeBinarySHA256 verifies binPath against expectedBinSHA256 inside
// the sandbox. ONLY an explicit exit 44 sentinel (or missing baseline) returns
// ErrRemoteHarnessBinaryIntegrity; exec/transport/context errors are returned
// unwrapped so callers treat them as transient failures.
func verifyRemoteClaudeBinarySHA256(
	ctx context.Context,
	remoteExec executor.WorkspaceExecutor,
	binPath string,
	expectedBinSHA256 string,
	harnessHomeDir string,
	statCacheJSON ...[]byte,
) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if remoteExec == nil {
		return "", errors.New("verify remote claude binary: remote executor is required")
	}
	want := strings.ToLower(strings.TrimSpace(expectedBinSHA256))
	if want == "" {
		return "", fmt.Errorf("missing expected claude binary sha256 baseline for %q: %w", binPath, ErrRemoteHarnessBinaryIntegrity)
	}
	var stdinBytes []byte
	if len(statCacheJSON) > 0 && len(statCacheJSON[0]) > 0 {
		stdinBytes = statCacheJSON[0]
	}
	res, err := workspace.RunHardenedRemoteScript(ctx, remoteExec, workspace.HardenedRemoteScriptReq{
		Tag:        "yoke-verify-bin",
		PyScript:   pyVerifyBinaryScript,
		NodeScript: nodeVerifyBinaryScript,
		Args:       []string{binPath, want, harnessHomeDir},
		Stdin:      stdinBytes,
		Timeout:    30 * time.Second,
	})
	if err != nil {
		return "", fmt.Errorf("verify remote claude binary %q: %w", binPath, err)
	}
	var parsed struct {
		BinMismatch bool   `json:"bin_mismatch"`
		GotSHA256   string `json:"got_sha256"`
		WantSHA256  string `json:"want_sha256"`
	}
	if raw := strings.TrimSpace(res.Stdout); raw != "" {
		_ = json.Unmarshal([]byte(raw), &parsed)
	}
	if res.ExitCode == 44 {
		detail := strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout))
		if parsed.BinMismatch && parsed.GotSHA256 != "" {
			return parsed.GotSHA256, fmt.Errorf("claude binary %q sha256 %s != expected %s: %w", binPath, parsed.GotSHA256, want, ErrRemoteHarnessBinaryIntegrity)
		}
		return parsed.GotSHA256, fmt.Errorf("claude binary %q integrity check failed (%s): %w", binPath, detail, ErrRemoteHarnessBinaryIntegrity)
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("verify remote claude binary %q exited %d: %s", binPath, res.ExitCode, strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout)))
	}
	if len(parsed.GotSHA256) != 64 {
		return "", fmt.Errorf("verify remote claude binary %q returned invalid digest %q", binPath, parsed.GotSHA256)
	}
	return parsed.GotSHA256, nil
}

func (o *Orchestrator) emitHarnessBinaryIntegrityMismatch(agentID, harness, sandboxID, bin, wantSHA, gotSHA string) {
	if o == nil || o.cfg.EventSink == nil {
		return
	}
	o.cfg.EventSink.EmitEvent(adapter.Event{
		SchemaVersion: adapter.SchemaVersionC6,
		Timestamp:     o.now(),
		Layer:         adapter.LayerWorkspace,
		Type:          "remote.harness_binary_integrity_mismatch",
		AgentID:       agentID,
		Harness:       harness,
		Trusted:       true,
		Payload: map[string]any{
			"agent_id":    agentID,
			"sandbox_id":  sandboxID,
			"binary":      bin,
			"want_sha256": wantSHA,
			"got_sha256":  gotSHA,
		},
	})
}

func (o *Orchestrator) emitClaudeManagedSettingsTampered(agentID, sandboxID, managedDir, detail string) {
	if o == nil || o.cfg.EventSink == nil {
		return
	}
	o.cfg.EventSink.EmitEvent(adapter.Event{
		SchemaVersion: adapter.SchemaVersionC6,
		Timestamp:     o.now(),
		Layer:         adapter.LayerWorkspace,
		Type:          "remote.claude_managed_settings_tampered",
		AgentID:       agentID,
		Harness:       "claude-code",
		Trusted:       true,
		Payload: map[string]any{
			"agent_id":             agentID,
			"sandbox_id":           sandboxID,
			"managed_settings_dir": managedDir,
			"detail":               detail,
		},
	})
}

// verifyRemoteClaudeTurnIntegrity enforces the /etc/claude-code managed-settings
// baseline and claude binary SHA-256 tripwire on turns that reuse an already-awake
// long-lived claude-code stream-json worker process.
func (o *Orchestrator) verifyRemoteClaudeTurnIntegrity(
	ctx context.Context,
	live *liveRemoteSandbox,
	agent store.Agent,
) error {
	if live == nil {
		return fmt.Errorf("remote Mode B transport (claude-code) requires a live sandbox")
	}
	o.mu.Lock()
	liveExec := live.exec
	liveBin := strings.TrimSpace(live.remoteHarnessBin)
	liveBinSHA := strings.TrimSpace(live.remoteHarnessBinSHA256)
	liveBinStatCache := live.remoteHarnessBinStatCache
	liveManagedSHA := strings.TrimSpace(live.remoteManagedSettingsSHA256)
	liveHomeDir := strings.TrimSpace(live.harnessHomeDir)
	liveSandboxID := live.sandboxID
	testErrHook := o.testClaudeIntegrityExecErrHook
	o.mu.Unlock()
	if liveExec == nil {
		return fmt.Errorf("remote Mode B transport (claude-code) requires a live remote executor (sandbox=%q)", liveSandboxID)
	}
	if testErrHook != nil {
		if err := testErrHook(agent.ID); err != nil {
			return err
		}
	}
	if liveBin == "" {
		liveBin = "claude"
	}
	managedDir := o.claudeManagedSettingsDir()
	if _, merr := workspace.VerifyClaudeManagedSettings(ctx, liveExec, managedDir, liveManagedSHA); merr != nil {
		if errors.Is(merr, workspace.ErrClaudeManagedSettingsTampered) {
			o.markRemoteSandboxRecycleRequired(live, "managed_settings_tampered")
			o.emitClaudeManagedSettingsTampered(agent.ID, liveSandboxID, managedDir, merr.Error())
		}
		return merr
	}
	if gotSHA, berr := verifyRemoteClaudeBinarySHA256(ctx, liveExec, liveBin, liveBinSHA, liveHomeDir, liveBinStatCache); berr != nil {
		if errors.Is(berr, ErrRemoteHarnessBinaryIntegrity) {
			o.markRemoteSandboxRecycleRequired(live, "binary_integrity_mismatch")
			o.emitHarnessBinaryIntegrityMismatch(agent.ID, "claude-code", liveSandboxID, liveBin, liveBinSHA, gotSHA)
		}
		return berr
	}
	return nil
}

type remoteModeBHarnessBaseline struct {
	Bin                  string
	BinSHA256            string
	HarnessVersion       string
	StatCacheJSON        []byte
	OpencodeSchemaSHA256 string
}

// ensureRemoteModeBHarness enforces the image-first + hardened pinned npm fallback policy
// for all remote Mode B harnesses (claude-code and opencode):
//  1. Probes the configured binary (or previously installed <base>/npm-global/bin/<bin>)
//     inside the sandbox using an isolated temporary HOME.
//  2. If present and a pinned version is configured, verifies the installed version matches exactly.
//  3. If missing, refuses unpinned installs; otherwise installs the exact pinned package
//     with a fresh temp HOME (never agent-controlled harness home), distinct empty temporary
//     NPM_CONFIG_USERCONFIG and NPM_CONFIG_GLOBALCONFIG files, explicit --registry and
//     --ignore-scripts, and verifies both installed package.json metadata and --version.
//  4. Returns the resolved binary path, its SHA-256 digest, Zone 1 stat-cache, and pinned schema digest.
func (o *Orchestrator) ensureRemoteModeBHarness(
	ctx context.Context,
	remoteExec executor.WorkspaceExecutor,
	entry *remoteDriverEntry,
	agent store.Agent,
	harnessHomeDir string,
	gatewayCAPath string,
) (remoteModeBHarnessBaseline, error) {
	harness := canonicalHarnessName(agent.Harness)
	resolvedSpec := o.resolveAgentPinnedSpec(agent)
	pinnedVer := resolveRemoteModeBPinnedVersion(harness, entry, resolvedSpec)

	if harness == "agy" {
		return o.ensureRemoteAgyHarness(ctx, remoteExec, entry, harnessHomeDir, gatewayCAPath, pinnedVer)
	}

	var (
		binName    string
		defaultBin string
		probeEnv   map[string]string
		isOpencode = harness == "opencode"
	)
	if isOpencode {
		binName = "opencode"
		defaultBin = "opencode"
		if entry != nil && strings.TrimSpace(entry.cfg.RemoteOpencodeBinary) != "" {
			defaultBin = strings.TrimSpace(entry.cfg.RemoteOpencodeBinary)
		}
	} else {
		binName = "claude"
		defaultBin = "claude"
		if entry != nil && strings.TrimSpace(entry.cfg.RemoteClaudeBinary) != "" {
			defaultBin = strings.TrimSpace(entry.cfg.RemoteClaudeBinary)
		}
	}

	npmPrefix, npmCache, npmHome, npmInstallBin := remoteHarnessNPMDirs(harnessHomeDir, binName)

	if isOpencode {
		probeEnv = map[string]string{
			"HOME":                            path.Join(npmHome, "home"),
			"XDG_CONFIG_HOME":                 path.Join(npmHome, "config"),
			"XDG_DATA_HOME":                   path.Join(npmHome, "data"),
			"XDG_STATE_HOME":                  path.Join(npmHome, "state"),
			"XDG_CACHE_HOME":                  path.Join(npmHome, "cache"),
			"OPENCODE_DISABLE_PROJECT_CONFIG": "true",
			"OPENCODE_DISABLE_AUTOUPDATE":     "true",
			"OPENCODE_DISABLE_MODELS_FETCH":   "true",
		}
	} else {
		probeEnv = map[string]string{
			"HOME":                    npmHome,
			"CLAUDE_CONFIG_DIR":       path.Join(npmHome, ".claude"),
			"DISABLE_AUTOUPDATER":     "1",
			"DISABLE_TELEMETRY":       "1",
			"DISABLE_ERROR_REPORTING": "1",
			"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
		}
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
		Argv:    []string{"sh", "-c", probeScript, "yoke-probe-" + binName, defaultBin, npmInstallBin, npmHome},
		Env:     probeEnv,
		Timeout: 30 * time.Second,
	})
	if err != nil {
		return remoteModeBHarnessBaseline{}, fmt.Errorf("probe remote %s binary: %w", binName, err)
	}

	if probeRes.ExitCode == 0 {
		foundPath := defaultBin
		for _, line := range strings.Split(probeRes.Stdout, "\n") {
			if strings.HasPrefix(line, "PATH=") {
				if p := strings.TrimSpace(strings.TrimPrefix(line, "PATH=")); p != "" {
					foundPath = p
				}
				break
			}
		}
		gotVer := parseHarnessVersionOutput(probeRes.Stdout)
		if pinnedVer != "" && gotVer != pinnedVer {
			return remoteModeBHarnessBaseline{}, fmt.Errorf("remote %s binary %q version %q does not match pinned version %q: %w",
				binName, foundPath, gotVer, pinnedVer, ErrHarnessVersionMismatch)
		}
		var ocSchemaSHA string
		if isOpencode {
			var verr error
			ocSchemaSHA, verr = lookupOpencodePinnedSchemaSHA256(gotVer)
			if verr != nil {
				return remoteModeBHarnessBaseline{}, verr
			}
		}
		binSHA, statCache, herr := hashRemoteBinaryBaseline(ctx, remoteExec, foundPath, harnessHomeDir)
		if herr != nil {
			return remoteModeBHarnessBaseline{}, herr
		}
		return remoteModeBHarnessBaseline{
			Bin:                  foundPath,
			BinSHA256:            binSHA,
			HarnessVersion:       gotVer,
			StatCacheJSON:        statCache,
			OpencodeSchemaSHA256: ocSchemaSHA,
		}, nil
	}

	// Image lacks harness binary: fallback to hardened pinned npm install (strictly refuse unpinned!).
	if err := spec.ValidatePinnedHarnessVersion(pinnedVer); err != nil {
		return remoteModeBHarnessBaseline{}, fmt.Errorf("%s binary %q not found in sandbox image (%v): %w", binName, defaultBin, err, ErrUnpinnedHarnessInstall)
	}
	var ocSchemaSHA string
	if isOpencode {
		var verr error
		ocSchemaSHA, verr = lookupOpencodePinnedSchemaSHA256(pinnedVer)
		if verr != nil {
			return remoteModeBHarnessBaseline{}, verr
		}
	}

	emptyUserRC := path.Join(npmHome, "empty-user.npmrc")
	emptyGlobalRC := path.Join(npmHome, "empty-global.npmrc")
	installEnv := map[string]string{
		"HOME":                      npmHome,
		"NPM_CONFIG_USERCONFIG":     emptyUserRC,
		"NPM_CONFIG_GLOBALCONFIG":   emptyGlobalRC,
		"NPM_CONFIG_REGISTRY":       remoteHarnessNPMRegistry,
		"NPM_CONFIG_IGNORE_SCRIPTS": "true",
		"NPM_CONFIG_AUDIT":          "false",
		"NPM_CONFIG_FUND":           "false",
		"NPM_CONFIG_PREFIX":         npmPrefix,
		"NPM_CONFIG_CACHE":          npmCache,
	}
	applyGatewayCAEnv(installEnv, gatewayCAPath)

	var wantPkg string
	if isOpencode {
		// Install the exact platform-specific @opencode/cli-linux-<arch>[{-musl}] package
		// directly with --ignore-scripts (zero postinstall scripts needed) and link its binary
		// into <prefix>/bin/opencode.
		platPkg, perr := detectRemoteOpencodeNPMPackage(ctx, remoteExec)
		if perr != nil {
			return remoteModeBHarnessBaseline{}, perr
		}
		wantPkg = platPkg
		pkgSpec := wantPkg + "@" + pinnedVer
		installScript := `
home="$1"
prefix="$2"
registry="$3"
pkg_spec="$4"
user_rc="$5"
global_rc="$6"
pkg_name="$7"
target_bin="$8"
rm -rf -- "$home" && mkdir -p -m 0700 -- "$home"
trap 'rm -rf -- "$home"' EXIT
: > "$user_rc"
: > "$global_rc"
npm install -g --prefix "$prefix" --registry "$registry" --ignore-scripts --no-audit --no-fund "$pkg_spec" || exit $?
src_bin="$prefix/lib/node_modules/$pkg_name/bin/opencode"
if [ ! -f "$src_bin" ]; then
  echo "installed opencode binary missing at $src_bin" >&2
  exit 3
fi
chmod 0755 "$src_bin"
mkdir -p -- "$(dirname "$target_bin")"
ln -sf -- "$src_bin" "$target_bin"
`
		instRes, err := remoteExec.Exec(ctx, executor.ExecReq{
			Argv: []string{
				"sh", "-c", installScript, "yoke-install-opencode",
				npmHome, npmPrefix, remoteHarnessNPMRegistry, pkgSpec, emptyUserRC, emptyGlobalRC, wantPkg, npmInstallBin,
			},
			Env:     installEnv,
			Timeout: remoteHarnessInstallTimeout,
		})
		if err != nil {
			return remoteModeBHarnessBaseline{}, fmt.Errorf("install pinned %s inside remote sandbox: %w", pkgSpec, err)
		}
		if instRes.ExitCode != 0 {
			return remoteModeBHarnessBaseline{}, fmt.Errorf("install pinned %s inside remote sandbox exited %d: %s",
				pkgSpec, instRes.ExitCode, strings.TrimSpace(firstNonEmpty(instRes.Stderr, instRes.Stdout)))
		}
	} else {
		wantPkg = remoteClaudePackageName
		pkgSpec := wantPkg + "@" + pinnedVer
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
				npmHome, npmPrefix, remoteHarnessNPMRegistry, pkgSpec, emptyUserRC, emptyGlobalRC,
			},
			Env:     installEnv,
			Timeout: remoteHarnessInstallTimeout,
		})
		if err != nil {
			return remoteModeBHarnessBaseline{}, fmt.Errorf("install pinned %s inside remote sandbox: %w", pkgSpec, err)
		}
		if instRes.ExitCode != 0 {
			return remoteModeBHarnessBaseline{}, fmt.Errorf("install pinned %s inside remote sandbox exited %d: %s",
				pkgSpec, instRes.ExitCode, strings.TrimSpace(firstNonEmpty(instRes.Stderr, instRes.Stdout)))
		}
	}

	pkgJSONPath := path.Join(npmPrefix, "lib", "node_modules", wantPkg, "package.json")
	pkgVerifyPy := `import json, os, sys
p, want_pkg, want_ver = sys.argv[1], sys.argv[2], sys.argv[3]
if os.path.isfile(p):
    with open(p, "r", encoding="utf-8") as f:
        doc = json.load(f)
    if doc.get("name") != want_pkg or doc.get("version") != want_ver:
        sys.stderr.write("package.json mismatch: " + str(doc.get("name")) + "@" + str(doc.get("version")) + "\n")
        sys.exit(2)
`
	pkgVerifyNode := `const fs = require("fs");
const [p, wantPkg, wantVer] = process.argv.slice(1);
if (fs.existsSync(p) && fs.lstatSync(p).isFile()) {
  const doc = JSON.parse(fs.readFileSync(p, "utf8"));
  if (doc.name !== wantPkg || doc.version !== wantVer) {
    process.stderr.write("package.json mismatch: " + doc.name + "@" + doc.version + "\n");
    process.exit(2);
  }
}
`
	pkgRes, perr := workspace.RunHardenedRemoteScript(ctx, remoteExec, workspace.HardenedRemoteScriptReq{
		Tag:        "yoke-verify-pkg-" + binName,
		PyScript:   pkgVerifyPy,
		NodeScript: pkgVerifyNode,
		Args:       []string{pkgJSONPath, wantPkg, pinnedVer},
		Timeout:    15 * time.Second,
	})
	if perr != nil {
		return remoteModeBHarnessBaseline{}, fmt.Errorf("verify installed %s package.json: %w", binName, perr)
	}
	if pkgRes.ExitCode != 0 && pkgRes.ExitCode != 127 {
		return remoteModeBHarnessBaseline{}, fmt.Errorf("verify installed %s package.json exited %d: %s", binName, pkgRes.ExitCode, strings.TrimSpace(firstNonEmpty(pkgRes.Stderr, pkgRes.Stdout)))
	}

	verifyScript := `
bin="$1"
home="$2"
mkdir -p -m 0700 -- "$home"
trap 'rm -rf -- "$home"' EXIT
"$bin" --version
`
	verRes, err := remoteExec.Exec(ctx, executor.ExecReq{
		Argv:    []string{"/bin/sh", "-c", verifyScript, "yoke-verify-" + binName, npmInstallBin, npmHome},
		Env:     probeEnv,
		Timeout: 30 * time.Second,
	})
	if err != nil {
		return remoteModeBHarnessBaseline{}, fmt.Errorf("verify installed %s binary: %w", binName, err)
	}
	if verRes.ExitCode != 0 {
		return remoteModeBHarnessBaseline{}, fmt.Errorf("verify installed %s binary exited %d: %s", binName, verRes.ExitCode, strings.TrimSpace(verRes.Stderr))
	}
	gotVer := parseHarnessVersionOutput(verRes.Stdout)
	if gotVer != pinnedVer {
		return remoteModeBHarnessBaseline{}, fmt.Errorf("installed %s version %q does not match pinned version %q: %w",
			binName, gotVer, pinnedVer, ErrHarnessVersionMismatch)
	}
	if isOpencode {
		var verr error
		ocSchemaSHA, verr = lookupOpencodePinnedSchemaSHA256(gotVer)
		if verr != nil {
			return remoteModeBHarnessBaseline{}, verr
		}
	}
	binSHA, statCache, herr := hashRemoteBinaryBaseline(ctx, remoteExec, npmInstallBin, harnessHomeDir)
	if herr != nil {
		return remoteModeBHarnessBaseline{}, herr
	}
	return remoteModeBHarnessBaseline{
		Bin:                  npmInstallBin,
		BinSHA256:            binSHA,
		HarnessVersion:       gotVer,
		StatCacheJSON:        statCache,
		OpencodeSchemaSHA256: ocSchemaSHA,
	}, nil
}

func detectRemoteOpencodeNPMPackage(ctx context.Context, remoteExec executor.WorkspaceExecutor) (string, error) {
	detectScript := `
arch=$(uname -m 2>/dev/null || echo unknown)
libc=glibc
if [ -f /etc/alpine-release ] || (ldd --version 2>&1 | grep -qi musl); then
  libc=musl
fi
printf '%s %s\n' "$arch" "$libc"
`
	res, err := remoteExec.Exec(ctx, executor.ExecReq{
		Argv:    []string{"sh", "-c", detectScript},
		Timeout: 10 * time.Second,
	})
	if err != nil {
		return "", fmt.Errorf("detect remote sandbox architecture for opencode install: %w", err)
	}
	fields := strings.Fields(strings.TrimSpace(res.Stdout))
	if len(fields) == 0 {
		return "", fmt.Errorf("detect remote sandbox architecture for opencode install: empty uname output")
	}
	var archTag string
	switch fields[0] {
	case "x86_64", "amd64":
		archTag = "x64"
	case "aarch64", "arm64":
		archTag = "arm64"
	default:
		return "", fmt.Errorf("unsupported remote sandbox architecture %q for pinned opencode npm install", fields[0])
	}
	if len(fields) > 1 && fields[1] == "musl" {
		archTag += "-musl"
	}
	return remoteOpencodePackagePrefix + archTag, nil
}

const pyScrubOpencodeDBHelper = `
import hashlib as _yoke_hashlib

_YOKE_DEFAULT_OPENCODE_SCHEMA_SHA256 = "` + opencodeSchemaV226SHA256 + `"

def _yoke_quote_sql_ident(name):
    return '"' + name.replace('"', '""') + '"'

def _yoke_assert_regular_or_absent(p, label):
    if not os.path.lexists(p):
        return False
    st = os.lstat(p)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise RuntimeError(label + " is not a regular file (symlink or special file refused)")
    return True

def _yoke_verify_opencode_schema_ddl(conn, want_schema_sha):
    want = (want_schema_sha or _YOKE_DEFAULT_OPENCODE_SCHEMA_SHA256).strip().lower()
    if not want:
        raise RuntimeError("missing pinned opencode.db schema sha256")
    bad_objs = conn.execute(
        "SELECT type, name FROM sqlite_master WHERE type IN ('trigger', 'view')"
    ).fetchall()
    if bad_objs:
        raise RuntimeError("opencode.db contains disallowed triggers/views: " + ", ".join(f"{t}:{n}" for t, n in bad_objs))
    all_rows = conn.execute("SELECT type, name, tbl_name, sql FROM sqlite_master").fetchall()
    explicit = []
    for otype, oname, tbl_name, sql_text in all_rows:
        if sql_text is None:
            if not (otype == "index" and isinstance(oname, str) and oname.startswith("sqlite_autoindex_")):
                raise RuntimeError(f"opencode.db unexpected null-sql sqlite_master row: {otype}:{oname}")
            continue
        explicit.append([str(otype), str(oname), str(tbl_name), str(sql_text)])
    explicit.sort(key=lambda r: (r[0], r[1], r[2], r[3]))
    blob = json.dumps(explicit, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    got = _yoke_hashlib.sha256(blob).hexdigest()
    if got != want:
        raise RuntimeError(f"opencode.db DDL schema mismatch: got {got} != pinned {want}")

def scrub_opencode_db(db_path, want_schema_sha="", scrub_queues=False):
    _yoke_assert_regular_or_absent(db_path + "-wal", "opencode.db-wal")
    _yoke_assert_regular_or_absent(db_path + "-shm", "opencode.db-shm")
    if not _yoke_assert_regular_or_absent(db_path, "opencode.db"):
        return 0, 0, 0, 0, 0
    conn = sqlite3.connect(db_path, timeout=5.0)
    try:
        conn.execute("PRAGMA trusted_schema = OFF")
        conn.execute("BEGIN IMMEDIATE")
        _yoke_verify_opencode_schema_ddl(conn, want_schema_sha)
        reserved = conn.execute(
            "SELECT type, name FROM sqlite_master WHERE lower(name) IN ('session_v2', 'permission', 'schedule', 'job', 'session_inbox')"
        ).fetchall()
        tables = {}
        for otype, oname in reserved:
            if otype != "table":
                raise RuntimeError(f"opencode.db reserved name {oname!r} held by non-table object type {otype!r}")
            key = oname.lower()
            if key in tables:
                raise RuntimeError(f"opencode.db duplicate case-variant table for {key!r}")
            tables[key] = oname
        if "session_v2" not in tables or "permission" not in tables:
            raise RuntimeError(f"opencode.db schema mismatch: expected tables session_v2 and permission, found {sorted(tables.keys())}")
        if scrub_queues and ("job" not in tables or "session_inbox" not in tables):
            raise RuntimeError(f"opencode.db schema mismatch: expected tables job and session_inbox, found {sorted(tables.keys())}")
        ses_tbl = _yoke_quote_sql_ident(tables["session_v2"])
        perm_tbl = _yoke_quote_sql_ident(tables["permission"])
        cols = {}
        for row in conn.execute(f"PRAGMA table_info({ses_tbl})"):
            cols[row[1].lower()] = row[1]
        if "permission" not in cols:
            raise RuntimeError("opencode.db schema mismatch: session_v2 table missing permission column")
        perm_col = _yoke_quote_sql_ident(cols["permission"])
        ses_rows = int(conn.execute(f"SELECT COUNT(*) FROM {ses_tbl} WHERE {perm_col} IS NOT NULL AND TRIM({perm_col}) != ''").fetchone()[0])
        perm_rows = int(conn.execute(f"SELECT COUNT(*) FROM {perm_tbl}").fetchone()[0])
        has_schedule = "schedule" in tables
        sched_tbl = _yoke_quote_sql_ident(tables["schedule"]) if has_schedule else ""
        sched_rows = int(conn.execute(f"SELECT COUNT(*) FROM {sched_tbl}").fetchone()[0]) if has_schedule else 0
        job_tbl = _yoke_quote_sql_ident(tables["job"]) if scrub_queues else ""
        inbox_tbl = _yoke_quote_sql_ident(tables["session_inbox"]) if scrub_queues else ""
        job_rows = int(conn.execute(f"SELECT COUNT(*) FROM {job_tbl}").fetchone()[0]) if scrub_queues else 0
        inbox_rows = int(conn.execute(f"SELECT COUNT(*) FROM {inbox_tbl}").fetchone()[0]) if scrub_queues else 0
        conn.execute(f"UPDATE {ses_tbl} SET {perm_col} = NULL WHERE {perm_col} IS NOT NULL")
        conn.execute(f"DELETE FROM {perm_tbl}")
        if has_schedule:
            conn.execute(f"DELETE FROM {sched_tbl}")
        if scrub_queues:
            conn.execute(f"DELETE FROM {job_tbl}")
            conn.execute(f"DELETE FROM {inbox_tbl}")
        conn.commit()
        post_ses = int(conn.execute(f"SELECT COUNT(*) FROM {ses_tbl} WHERE {perm_col} IS NOT NULL AND TRIM({perm_col}) != ''").fetchone()[0])
        post_perm = int(conn.execute(f"SELECT COUNT(*) FROM {perm_tbl}").fetchone()[0])
        post_sched = int(conn.execute(f"SELECT COUNT(*) FROM {sched_tbl}").fetchone()[0]) if has_schedule else 0
        post_job = int(conn.execute(f"SELECT COUNT(*) FROM {job_tbl}").fetchone()[0]) if scrub_queues else 0
        post_inbox = int(conn.execute(f"SELECT COUNT(*) FROM {inbox_tbl}").fetchone()[0]) if scrub_queues else 0
        if post_ses != 0 or post_perm != 0 or post_sched != 0 or post_job != 0 or post_inbox != 0:
            raise RuntimeError(
                f"opencode.db post-commit verification failed: remaining rows session_v2.permission={post_ses} permission={post_perm} schedule={post_sched} job={post_job} session_inbox={post_inbox}"
            )
        return ses_rows, perm_rows, sched_rows, job_rows, inbox_rows
    finally:
        conn.close()
`

const nodeScrubOpencodeDBHelper = `
const _yokeDBCrypto = require('crypto');
const _YOKE_DEFAULT_OPENCODE_SCHEMA_SHA256 = '` + opencodeSchemaV226SHA256 + `';

function _yokeQuoteSQLIdent(name) {
  return '"' + String(name).replace(/"/g, '""') + '"';
}

function _yokeAssertRegularOrAbsentDB(p, label) {
  let st = null;
  try { st = fs.lstatSync(p); } catch (e) {
    if (e && e.code === 'ENOENT') return false;
    throw e;
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(label + ' is not a regular file (symlink or special file refused)');
  }
  return true;
}

function _yokeVerifyOpencodeSchemaDDL(db, wantSchemaSHA) {
  const want = String(wantSchemaSHA || _YOKE_DEFAULT_OPENCODE_SCHEMA_SHA256).trim().toLowerCase();
  if (!want) {
    throw new Error('missing pinned opencode.db schema sha256');
  }
  const badObjs = db.prepare("SELECT type, name FROM sqlite_master WHERE type IN ('trigger', 'view')").all();
  if (badObjs.length > 0) {
    throw new Error('opencode.db contains disallowed triggers/views: ' + badObjs.map((r) => r.type + ':' + r.name).join(', '));
  }
  const allRows = db.prepare('SELECT type, name, tbl_name, sql FROM sqlite_master').all();
  const explicit = [];
  for (const r of allRows) {
    if (r.sql === null || r.sql === undefined) {
      if (!(r.type === 'index' && String(r.name).startsWith('sqlite_autoindex_'))) {
        throw new Error('opencode.db unexpected null-sql sqlite_master row: ' + r.type + ':' + r.name);
      }
      continue;
    }
    explicit.push([String(r.type), String(r.name), String(r.tbl_name), String(r.sql)]);
  }
  explicit.sort((a, b) => {
    for (let i = 0; i < 4; i++) {
      if (a[i] < b[i]) return -1;
      if (a[i] > b[i]) return 1;
    }
    return 0;
  });
  const got = _yokeDBCrypto.createHash('sha256').update(Buffer.from(JSON.stringify(explicit), 'utf8')).digest('hex');
  if (got !== want) {
    throw new Error('opencode.db DDL schema mismatch: got ' + got + ' != pinned ' + want);
  }
}

function scrubOpencodeDB(dbPath, wantSchemaSHA, scrubQueues) {
  _yokeAssertRegularOrAbsentDB(dbPath + '-wal', 'opencode.db-wal');
  _yokeAssertRegularOrAbsentDB(dbPath + '-shm', 'opencode.db-shm');
  if (!_yokeAssertRegularOrAbsentDB(dbPath, 'opencode.db')) return [0, 0, 0, 0, 0];
  const { DatabaseSync } = require('node:sqlite');
  const db = new DatabaseSync(dbPath);
  try {
    db.exec('PRAGMA trusted_schema = OFF');
    db.exec('BEGIN IMMEDIATE');
    let sesRows = 0, permRows = 0, schedRows = 0, jobRows = 0, inboxRows = 0;
    let sesTbl = '', permTbl = '', permCol = '', schedTbl = '', jobTbl = '', inboxTbl = '';
    let hasSchedule = false;
    try {
      _yokeVerifyOpencodeSchemaDDL(db, wantSchemaSHA);
      const reserved = db.prepare("SELECT type, name FROM sqlite_master WHERE lower(name) IN ('session_v2', 'permission', 'schedule', 'job', 'session_inbox')").all();
      const tables = new Map();
      for (const r of reserved) {
        if (r.type !== 'table') {
          throw new Error('opencode.db reserved name ' + JSON.stringify(r.name) + ' held by non-table object type ' + JSON.stringify(r.type));
        }
        const key = String(r.name).toLowerCase();
        if (tables.has(key)) {
          throw new Error('opencode.db duplicate case-variant table for ' + key);
        }
        tables.set(key, String(r.name));
      }
      if (!tables.has('session_v2') || !tables.has('permission')) {
        throw new Error('opencode.db schema mismatch: expected tables session_v2 and permission, found ' + Array.from(tables.keys()).sort().join(','));
      }
      if (scrubQueues && (!tables.has('job') || !tables.has('session_inbox'))) {
        throw new Error('opencode.db schema mismatch: expected tables job and session_inbox, found ' + Array.from(tables.keys()).sort().join(','));
      }
      sesTbl = _yokeQuoteSQLIdent(tables.get('session_v2'));
      permTbl = _yokeQuoteSQLIdent(tables.get('permission'));
      const cols = new Map();
      for (const r of db.prepare('PRAGMA table_info(' + sesTbl + ')').all()) {
        cols.set(String(r.name).toLowerCase(), String(r.name));
      }
      if (!cols.has('permission')) {
        throw new Error('opencode.db schema mismatch: session_v2 table missing permission column');
      }
      permCol = _yokeQuoteSQLIdent(cols.get('permission'));
      sesRows = Number(db.prepare('SELECT COUNT(*) AS c FROM ' + sesTbl + ' WHERE ' + permCol + " IS NOT NULL AND TRIM(" + permCol + ") != ''").get().c || 0);
      permRows = Number(db.prepare('SELECT COUNT(*) AS c FROM ' + permTbl).get().c || 0);
      hasSchedule = tables.has('schedule');
      if (hasSchedule) {
        schedTbl = _yokeQuoteSQLIdent(tables.get('schedule'));
        schedRows = Number(db.prepare('SELECT COUNT(*) AS c FROM ' + schedTbl).get().c || 0);
      }
      if (scrubQueues) {
        jobTbl = _yokeQuoteSQLIdent(tables.get('job'));
        inboxTbl = _yokeQuoteSQLIdent(tables.get('session_inbox'));
        jobRows = Number(db.prepare('SELECT COUNT(*) AS c FROM ' + jobTbl).get().c || 0);
        inboxRows = Number(db.prepare('SELECT COUNT(*) AS c FROM ' + inboxTbl).get().c || 0);
      }
      db.exec('UPDATE ' + sesTbl + ' SET ' + permCol + ' = NULL WHERE ' + permCol + ' IS NOT NULL');
      db.exec('DELETE FROM ' + permTbl);
      if (hasSchedule) {
        db.exec('DELETE FROM ' + schedTbl);
      }
      if (scrubQueues) {
        db.exec('DELETE FROM ' + jobTbl);
        db.exec('DELETE FROM ' + inboxTbl);
      }
      db.exec('COMMIT');
    } catch (e) {
      try { db.exec('ROLLBACK'); } catch {}
      throw e;
    }
    const postSes = Number(db.prepare('SELECT COUNT(*) AS c FROM ' + sesTbl + ' WHERE ' + permCol + " IS NOT NULL AND TRIM(" + permCol + ") != ''").get().c || 0);
    const postPerm = Number(db.prepare('SELECT COUNT(*) AS c FROM ' + permTbl).get().c || 0);
    const postSched = hasSchedule ? Number(db.prepare('SELECT COUNT(*) AS c FROM ' + schedTbl).get().c || 0) : 0;
    const postJob = scrubQueues ? Number(db.prepare('SELECT COUNT(*) AS c FROM ' + jobTbl).get().c || 0) : 0;
    const postInbox = scrubQueues ? Number(db.prepare('SELECT COUNT(*) AS c FROM ' + inboxTbl).get().c || 0) : 0;
    if (postSes !== 0 || postPerm !== 0 || postSched !== 0 || postJob !== 0 || postInbox !== 0) {
      throw new Error(
        'opencode.db post-commit verification failed: remaining rows session_v2.permission=' + postSes +
        ' permission=' + postPerm + ' schedule=' + postSched + ' job=' + postJob + ' session_inbox=' + postInbox
      );
    }
    return [sesRows, permRows, schedRows, jobRows, inboxRows];
  } finally {
    db.close();
  }
}
`

const pyPrepareOpencodeTurnScript = `
import base64, errno, hashlib, json, os, shutil, sqlite3, stat, sys
` + pyHashBinaryHelper + pyScrubOpencodeDBHelper + `
home_root = sys.argv[1]
cfg_root = sys.argv[2]
raw = base64.b64decode(sys.argv[3])
bin_arg = sys.argv[4]
want_sha = sys.argv[5].strip().lower()
want_schema_sha = (sys.argv[6].strip().lower() if len(sys.argv) > 6 else "")

def ensure_real_dir(p):
    if os.path.lexists(p):
        st = os.lstat(p)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            os.unlink(p)
        else:
            fd = os.open(p, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
            try:
                os.fchmod(fd, 0o700)
            finally:
                os.close(fd)
            return
    os.mkdir(p, 0o700)

def fchmod_dir_nofollow(p):
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(p, flags)
    except OSError:
        return
    try:
        st = os.fstat(fd)
        if stat.S_ISDIR(st.st_mode):
            os.fchmod(fd, (stat.S_IMODE(st.st_mode) & 0o777) | 0o700)
    except OSError:
        pass
    finally:
        os.close(fd)

def make_tree_writable(p):
    fchmod_dir_nofollow(p)
    for dirpath, dirnames, _ in os.walk(p, followlinks=False):
        for d in list(dirnames):
            sub = os.path.join(dirpath, d)
            try:
                sst = os.lstat(sub)
                if stat.S_ISLNK(sst.st_mode):
                    dirnames.remove(d)
                elif stat.S_ISDIR(sst.st_mode):
                    fchmod_dir_nofollow(sub)
            except OSError:
                pass

def wipe_path_safe(p):
    if not os.path.lexists(p):
        return
    st = os.lstat(p)
    if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
        make_tree_writable(p)
        shutil.rmtree(p)
    else:
        os.unlink(p)

def assert_regular_or_absent(p, label):
    if not os.path.lexists(p):
        return False
    st = os.lstat(p)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise RuntimeError(label + " is not a regular file (symlink or special file refused)")
    return True

def scrub_opencode_harness_home(root):
    if os.path.lexists(root):
        rst = os.lstat(root)
        if stat.S_ISLNK(rst.st_mode) or not stat.S_ISDIR(rst.st_mode):
            raise RuntimeError("harness home root is not a real directory")
        fchmod_dir_nofollow(root)
    else:
        os.mkdir(root, 0o700)
    for entry in list(os.listdir(root)):
        if entry == "data":
            continue
        wipe_path_safe(os.path.join(root, entry))
    data_dir = os.path.join(root, "data")
    if os.path.lexists(data_dir):
        dst = os.lstat(data_dir)
        if stat.S_ISLNK(dst.st_mode) or not stat.S_ISDIR(dst.st_mode):
            raise RuntimeError("harness home data dir is not a real directory")
        fchmod_dir_nofollow(data_dir)
        for entry in list(os.listdir(data_dir)):
            if entry == "opencode":
                continue
            wipe_path_safe(os.path.join(data_dir, entry))
    oc_dir = os.path.join(data_dir, "opencode")
    if os.path.lexists(oc_dir):
        ost = os.lstat(oc_dir)
        if stat.S_ISLNK(ost.st_mode) or not stat.S_ISDIR(ost.st_mode):
            raise RuntimeError("data/opencode is not a real directory")
        fchmod_dir_nofollow(oc_dir)
        allow = {"opencode.db", "opencode.db-wal", "opencode.db-shm"}
        for fname in allow:
            assert_regular_or_absent(os.path.join(oc_dir, fname), fname)
        for entry in list(os.listdir(oc_dir)):
            if entry in allow:
                continue
            full = os.path.join(oc_dir, entry)
            if entry == "shell":
                sst = os.lstat(full)
                if stat.S_ISDIR(sst.st_mode) and not stat.S_ISLNK(sst.st_mode):
                    continue
            wipe_path_safe(full)

os.makedirs(os.path.dirname(home_root), exist_ok=True)
try:
    scrub_opencode_harness_home(home_root)
except Exception as e:
    sys.stderr.write("opencode harness home scrub failed: " + str(e) + "\n")
    sys.exit(43)
for rel in ("home", "data", "state", "cache"):
    ensure_real_dir(os.path.join(home_root, rel))
for nm_name in (".node_modules", ".node_libraries"):
    wipe_path_safe(os.path.join(home_root, "home", nm_name))

cfg_parent = os.path.dirname(cfg_root)
os.makedirs(cfg_parent, exist_ok=True)
fchmod_dir_nofollow(cfg_parent)

# Clean up any prior per-turn opencode-cfg-* or legacy opencode-config dirs safely.
try:
    for entry in os.listdir(cfg_parent):
        if entry == "opencode-config" or entry.startswith("opencode-cfg-"):
            full = os.path.join(cfg_parent, entry)
            if full != cfg_root:
                try:
                    wipe_path_safe(full)
                except OSError:
                    pass
except OSError:
    pass

# Create fresh per-turn random config dir strictly with O_EXCL mkdir semantics (EEXIST = race).
try:
    os.mkdir(cfg_root, 0o700)
except OSError as e:
    if e.errno == errno.EEXIST:
        sys.stderr.write("opencode config dir already exists (concurrent tamper race): " + cfg_root + "\n")
        sys.exit(41)
    raise

cfg_dir = os.path.join(cfg_root, "opencode")
os.mkdir(cfg_dir, 0o700)
cfg_path = os.path.join(cfg_dir, "opencode.json")
tmp_path = os.path.join(cfg_dir, "opencode.json.yoke.tmp")

flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
fd = os.open(tmp_path, flags, 0o600)
try:
    with os.fdopen(fd, "wb") as f:
        f.write(raw)
except Exception:
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
    raise
os.replace(tmp_path, cfg_path)
os.chmod(cfg_path, 0o600)

# Scrub persisted DB permission grants (fail closed on error or schema change).
data_oc = os.path.join(home_root, "data", "opencode")
if os.path.lexists(data_oc):
    dst = os.lstat(data_oc)
    if stat.S_ISLNK(dst.st_mode) or not stat.S_ISDIR(dst.st_mode):
        sys.stderr.write("data/opencode is not a real directory\n")
        sys.exit(43)
try:
    ses_perm_rows, perm_table_rows, sched_table_rows, _, _ = scrub_opencode_db(os.path.join(data_oc, "opencode.db"), want_schema_sha, False)
except Exception as e:
    sys.stderr.write("opencode.db scrub failed: " + str(e) + "\n")
    sys.exit(43)

# Verify harness binary SHA-256 AFTER config creation and DB scrub, immediately before spawn.
if not want_sha:
    sys.stderr.write("missing expected harness binary sha256 baseline\n")
    sys.exit(44)
got_sha = ""
if not bin_arg:
    sys.stderr.write("missing harness binary path\n")
    sys.exit(44)
resolved = bin_arg if "/" in bin_arg else (shutil.which(bin_arg) or "")
if not resolved or not os.path.lexists(resolved):
    sys.stderr.write("harness binary missing: " + bin_arg + "\n")
    sys.exit(44)
cache_in = _yoke_load_stat_cache_stdin()
try:
    real_bin = os.path.realpath(resolved)
    bst = os.lstat(real_bin)
    if not stat.S_ISREG(bst.st_mode):
        sys.stderr.write("harness binary is not a regular file: " + real_bin + "\n")
        sys.exit(44)
    got_sha = _yoke_hash_resolved_binary(resolved, real_bin, bst.st_size, home_root, cache_in, None, None)
except (_YokeUnsupportedBinaryError, OSError) as e:
    sys.stderr.write(str(e) + "\n")
    json.dump({
        "bin_mismatch": True,
        "got_sha256": "",
        "want_sha256": want_sha,
        "session_perm_rows": ses_perm_rows,
        "perm_table_rows": perm_table_rows,
        "schedule_table_rows": sched_table_rows,
    }, sys.stdout)
    sys.exit(44)
if got_sha != want_sha:
    json.dump({
        "bin_mismatch": True,
        "got_sha256": got_sha,
        "want_sha256": want_sha,
        "session_perm_rows": ses_perm_rows,
        "perm_table_rows": perm_table_rows,
        "schedule_table_rows": sched_table_rows,
    }, sys.stdout)
    sys.exit(44)

json.dump({
    "bin_mismatch": False,
    "got_sha256": got_sha,
    "session_perm_rows": ses_perm_rows,
    "perm_table_rows": perm_table_rows,
    "schedule_table_rows": sched_table_rows,
}, sys.stdout)
`

const nodePrepareOpencodeTurnScript = `
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
` + nodeHashBinaryHelper + nodeScrubOpencodeDBHelper + `
const homeRoot = process.argv[1];
const cfgRoot = process.argv[2];
const raw = Buffer.from(process.argv[3], 'base64');
const binArg = process.argv[4] || '';
const wantSHA = (process.argv[5] || '').trim().toLowerCase();
const wantSchemaSHA = (process.argv[6] || '').trim().toLowerCase();

function lstatOrNull(p) {
  try { return fs.lstatSync(p); } catch (e) {
    if (e.code === 'ENOENT') return null;
    throw e;
  }
}

function fchmodDirNoFollow(p) {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_DIRECTORY || 0) | (fs.constants.O_NOFOLLOW || 0);
  let fd;
  try {
    fd = fs.openSync(p, flags);
  } catch {
    return;
  }
  try {
    const st = fs.fstatSync(fd);
    if (st.isDirectory()) {
      fs.fchmodSync(fd, (st.mode & 0o777) | 0o700);
    }
  } catch {} finally {
    fs.closeSync(fd);
  }
}

function ensureRealDir(p) {
  const st = lstatOrNull(p);
  if (st) {
    if (st.isSymbolicLink() || !st.isDirectory()) {
      fs.unlinkSync(p);
    } else {
      fchmodDirNoFollow(p);
      return;
    }
  }
  fs.mkdirSync(p, { mode: 0o700 });
}

function makeTreeWritable(p) {
  fchmodDirNoFollow(p);
  let names = [];
  try { names = fs.readdirSync(p); } catch { return; }
  for (const name of names) {
    const sub = path.join(p, name);
    const sst = lstatOrNull(sub);
    if (sst && sst.isDirectory() && !sst.isSymbolicLink()) {
      makeTreeWritable(sub);
    }
  }
}

function wipePathSafe(p) {
  const st = lstatOrNull(p);
  if (!st) return;
  if (st.isDirectory() && !st.isSymbolicLink()) {
    makeTreeWritable(p);
    fs.rmSync(p, { recursive: true, force: true });
  } else {
    fs.unlinkSync(p);
  }
}

function assertRegularOrAbsent(p, label) {
  const st = lstatOrNull(p);
  if (!st) return false;
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(label + ' is not a regular file (symlink or special file refused)');
  }
  return true;
}

function scrubOpencodeHarnessHome(root) {
  const rst = lstatOrNull(root);
  if (rst) {
    if (rst.isSymbolicLink() || !rst.isDirectory()) {
      throw new Error('harness home root is not a real directory');
    }
    fchmodDirNoFollow(root);
  } else {
    fs.mkdirSync(root, { mode: 0o700 });
  }
  for (const entry of fs.readdirSync(root)) {
    if (entry === 'data') continue;
    wipePathSafe(path.join(root, entry));
  }
  const dataDir = path.join(root, 'data');
  const dst = lstatOrNull(dataDir);
  if (dst) {
    if (dst.isSymbolicLink() || !dst.isDirectory()) {
      throw new Error('harness home data dir is not a real directory');
    }
    fchmodDirNoFollow(dataDir);
    for (const entry of fs.readdirSync(dataDir)) {
      if (entry === 'opencode') continue;
      wipePathSafe(path.join(dataDir, entry));
    }
  }
  const ocDir = path.join(dataDir, 'opencode');
  const ost = lstatOrNull(ocDir);
  if (ost) {
    if (ost.isSymbolicLink() || !ost.isDirectory()) {
      throw new Error('data/opencode is not a real directory');
    }
    fchmodDirNoFollow(ocDir);
    const allow = new Set(['opencode.db', 'opencode.db-wal', 'opencode.db-shm']);
    for (const fname of allow) {
      assertRegularOrAbsent(path.join(ocDir, fname), fname);
    }
    for (const entry of fs.readdirSync(ocDir)) {
      if (allow.has(entry)) continue;
      const full = path.join(ocDir, entry);
      if (entry === 'shell') {
        const sst = lstatOrNull(full);
        if (sst && sst.isDirectory() && !sst.isSymbolicLink()) continue;
      }
      wipePathSafe(full);
    }
  }
}

fs.mkdirSync(path.dirname(homeRoot), { recursive: true });
try {
  scrubOpencodeHarnessHome(homeRoot);
} catch (e) {
  process.stderr.write('opencode harness home scrub failed: ' + (e && e.message ? e.message : String(e)) + '\n');
  process.exit(43);
}
for (const rel of ['home', 'data', 'state', 'cache']) {
  ensureRealDir(path.join(homeRoot, rel));
}
for (const nmName of ['.node_modules', '.node_libraries']) {
  wipePathSafe(path.join(homeRoot, 'home', nmName));
}

const cfgParent = path.dirname(cfgRoot);
fs.mkdirSync(cfgParent, { recursive: true });
fchmodDirNoFollow(cfgParent);

try {
  for (const entry of fs.readdirSync(cfgParent)) {
    if (entry === 'opencode-config' || entry.startsWith('opencode-cfg-')) {
      const full = path.join(cfgParent, entry);
      if (full !== cfgRoot) {
        try { wipePathSafe(full); } catch {}
      }
    }
  }
} catch {}

try {
  fs.mkdirSync(cfgRoot, { mode: 0o700 });
} catch (e) {
  if (e && e.code === 'EEXIST') {
    process.stderr.write('opencode config dir already exists (concurrent tamper race): ' + cfgRoot + '\n');
    process.exit(41);
  }
  throw e;
}

const cfgDir = path.join(cfgRoot, 'opencode');
fs.mkdirSync(cfgDir, { mode: 0o700 });
const cfgPath = path.join(cfgDir, 'opencode.json');
const tmpPath = path.join(cfgDir, 'opencode.json.yoke.tmp');

const nofollow = fs.constants.O_NOFOLLOW || 0;
const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | nofollow;
const fd = fs.openSync(tmpPath, flags, 0o600);
try {
  fs.writeFileSync(fd, raw);
} finally {
  fs.closeSync(fd);
}
fs.renameSync(tmpPath, cfgPath);
fs.chmodSync(cfgPath, 0o600);

const dataOC = path.join(homeRoot, 'data', 'opencode');
const dst = lstatOrNull(dataOC);
if (dst && (dst.isSymbolicLink() || !dst.isDirectory())) {
  process.stderr.write('data/opencode is not a real directory\n');
  process.exit(43);
}
let sesPermRows = 0, permTableRows = 0, schedTableRows = 0;
try {
  [sesPermRows, permTableRows, schedTableRows] = scrubOpencodeDB(path.join(dataOC, 'opencode.db'), wantSchemaSHA, false);
} catch (e) {
  process.stderr.write('opencode.db scrub failed: ' + (e && e.message ? e.message : String(e)) + '\n');
  process.exit(43);
}

if (!wantSHA) {
  process.stderr.write('missing expected harness binary sha256 baseline\n');
  process.exit(44);
}
if (!binArg) {
  process.stderr.write('missing harness binary path\n');
  process.exit(44);
}
const resolved = _yokeWhichBin(binArg);
if (!resolved || !lstatOrNull(resolved)) {
  process.stderr.write('harness binary missing: ' + binArg + '\n');
  process.exit(44);
}
const cacheIn = _yokeLoadStatCacheStdin();
let gotSHA;
try {
  const realBin = fs.realpathSync(resolved);
  const bst = fs.lstatSync(realBin);
  if (!bst.isFile()) {
    process.stderr.write('harness binary is not a regular file: ' + realBin + '\n');
    process.exit(44);
  }
  gotSHA = _yokeHashResolvedBinary(resolved, realBin, bst.size, homeRoot, cacheIn, null, null);
} catch (e) {
  process.stderr.write((e && e.message ? e.message : String(e)) + '\n');
  process.stdout.write(JSON.stringify({
    bin_mismatch: true,
    got_sha256: '',
    want_sha256: wantSHA,
    session_perm_rows: sesPermRows,
    perm_table_rows: permTableRows,
    schedule_table_rows: schedTableRows,
  }));
  process.exit(44);
}
if (gotSHA !== wantSHA) {
  process.stdout.write(JSON.stringify({
    bin_mismatch: true,
    got_sha256: gotSHA,
    want_sha256: wantSHA,
    session_perm_rows: sesPermRows,
    perm_table_rows: permTableRows,
    schedule_table_rows: schedTableRows,
  }));
  process.exit(44);
}

process.stdout.write(JSON.stringify({
  bin_mismatch: false,
  got_sha256: gotSHA,
  session_perm_rows: sesPermRows,
  perm_table_rows: permTableRows,
  schedule_table_rows: schedTableRows,
}));
`

type prepareOpencodeTurnResult struct {
	BinMismatch       bool   `json:"bin_mismatch"`
	GotSHA256         string `json:"got_sha256"`
	WantSHA256        string `json:"want_sha256"`
	SessionPermRows   int    `json:"session_perm_rows"`
	PermTableRows     int    `json:"perm_table_rows"`
	ScheduleTableRows int    `json:"schedule_table_rows"`
}

// prepareRemoteOpencodeTurn runs before EVERY opencode turn: creates a fresh per-turn
// random-suffix O_EXCL XDG_CONFIG_HOME outside harnessHomeDir containing ONLY yoke's
// compiled opencode.json (0600), scrubs opencode.db permission tables fail-closed, and
// verifies the harness binary SHA-256 right before proc.spawn.
func prepareRemoteOpencodeTurn(
	ctx context.Context,
	remoteExec executor.WorkspaceExecutor,
	harnessHomeDir string,
	configDir string,
	configJSON []byte,
	binPath string,
	expectedBinSHA256 string,
	expectedSchemaSHA256 ...string,
) (prepareOpencodeTurnResult, error) {
	schemaSHA := opencodeSchemaV226SHA256
	if len(expectedSchemaSHA256) > 0 && strings.TrimSpace(expectedSchemaSHA256[0]) != "" {
		schemaSHA = strings.TrimSpace(expectedSchemaSHA256[0])
	}
	return prepareRemoteOpencodeTurnWithCache(ctx, remoteExec, harnessHomeDir, configDir, configJSON, binPath, expectedBinSHA256, schemaSHA, nil)
}

func prepareRemoteOpencodeTurnWithCache(
	ctx context.Context,
	remoteExec executor.WorkspaceExecutor,
	harnessHomeDir string,
	configDir string,
	configJSON []byte,
	binPath string,
	expectedBinSHA256 string,
	expectedSchemaSHA256 string,
	statCacheJSON []byte,
) (prepareOpencodeTurnResult, error) {
	if remoteExec == nil {
		return prepareOpencodeTurnResult{}, errors.New("prepare remote opencode turn: remote executor is required")
	}
	wantSHA := strings.TrimSpace(expectedBinSHA256)
	if wantSHA == "" {
		return prepareOpencodeTurnResult{}, fmt.Errorf("missing expected opencode binary sha256 baseline for %q: %w", binPath, ErrRemoteHarnessBinaryIntegrity)
	}
	schemaSHA := strings.TrimSpace(expectedSchemaSHA256)
	if schemaSHA == "" {
		schemaSHA = opencodeSchemaV226SHA256
	}
	homeRoot := strings.TrimSpace(harnessHomeDir)
	if homeRoot == "" {
		homeRoot = adapter.RemoteHarnessHomeDir
	}
	cfgRoot := strings.TrimSpace(configDir)
	if cfgRoot == "" {
		var err error
		cfgRoot, err = generateRandomOpencodeConfigDir(homeRoot)
		if err != nil {
			return prepareOpencodeTurnResult{}, err
		}
	}
	b64 := base64.StdEncoding.EncodeToString(configJSON)
	res, err := workspace.RunHardenedRemoteScript(ctx, remoteExec, workspace.HardenedRemoteScriptReq{
		Tag:        "yoke-prepare-opencode-turn",
		PyScript:   pyPrepareOpencodeTurnScript,
		NodeScript: nodePrepareOpencodeTurnScript,
		Args:       []string{homeRoot, cfgRoot, b64, strings.TrimSpace(binPath), strings.TrimSpace(expectedBinSHA256), schemaSHA},
		Stdin:      statCacheJSON,
		Timeout:    30 * time.Second,
	})
	if err != nil {
		return prepareOpencodeTurnResult{}, fmt.Errorf("prepare remote opencode turn: %w", err)
	}
	var parsed prepareOpencodeTurnResult
	if raw := strings.TrimSpace(res.Stdout); raw != "" {
		_ = json.Unmarshal([]byte(raw), &parsed)
	}
	if res.ExitCode == 44 {
		detail := strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout))
		if parsed.BinMismatch && parsed.GotSHA256 != "" {
			return parsed, fmt.Errorf("opencode binary %q sha256 %s != expected %s: %w",
				binPath, parsed.GotSHA256, parsed.WantSHA256, ErrRemoteHarnessBinaryIntegrity)
		}
		return parsed, fmt.Errorf("opencode binary %q integrity check failed (%s): %w",
			binPath, detail, ErrRemoteHarnessBinaryIntegrity)
	}
	if res.ExitCode == 43 {
		return parsed, fmt.Errorf("%s: %w", strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout)), ErrRemoteOpencodeDBScrubFailed)
	}
	if res.ExitCode != 0 {
		return parsed, fmt.Errorf("prepare remote opencode turn exited %d: %s", res.ExitCode, strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout)))
	}
	return parsed, nil
}

const pyScrubOpencodeDBOnlyScript = `
import json, os, sqlite3, stat, sys
` + pyScrubOpencodeDBHelper + `
db_path = os.path.join(sys.argv[1], "data", "opencode", "opencode.db")
want_schema_sha = (sys.argv[2].strip().lower() if len(sys.argv) > 2 else "")
try:
    ses_rows, perm_rows, sched_rows, job_rows, inbox_rows = scrub_opencode_db(db_path, want_schema_sha, True)
except Exception as e:
    sys.stderr.write("opencode.db scrub failed: " + str(e) + "\n")
    sys.exit(43)
json.dump({
    "session_perm_rows": ses_rows,
    "perm_table_rows": perm_rows,
    "schedule_table_rows": sched_rows,
    "job_table_rows": job_rows,
    "session_inbox_rows": inbox_rows,
}, sys.stdout)
`

const nodeScrubOpencodeDBOnlyScript = `
const fs = require('fs');
const path = require('path');
` + nodeScrubOpencodeDBHelper + `
const dbPath = path.join(process.argv[1], 'data', 'opencode', 'opencode.db');
const wantSchemaSHA = (process.argv[2] || '').trim().toLowerCase();
try {
  const [sesRows, permRows, schedRows, jobRows, inboxRows] = scrubOpencodeDB(dbPath, wantSchemaSHA, true);
  process.stdout.write(JSON.stringify({
    session_perm_rows: sesRows,
    perm_table_rows: permRows,
    schedule_table_rows: schedRows,
    job_table_rows: jobRows,
    session_inbox_rows: inboxRows,
  }));
} catch (e) {
  process.stderr.write('opencode.db scrub failed: ' + (e && e.message ? e.message : String(e)) + '\n');
  process.exit(43);
}
`

func scrubRemoteOpencodeDBOnly(ctx context.Context, remoteExec executor.WorkspaceExecutor, harnessHomeDir string, expectedSchemaSHA256 ...string) (int, int, int, error) {
	schemaSHA := opencodeSchemaV226SHA256
	if len(expectedSchemaSHA256) > 0 && strings.TrimSpace(expectedSchemaSHA256[0]) != "" {
		schemaSHA = strings.TrimSpace(expectedSchemaSHA256[0])
	}
	res, err := workspace.RunHardenedRemoteScript(ctx, remoteExec, workspace.HardenedRemoteScriptReq{
		Tag:        "yoke-audit-opencode-db",
		PyScript:   pyScrubOpencodeDBOnlyScript,
		NodeScript: nodeScrubOpencodeDBOnlyScript,
		Args:       []string{harnessHomeDir, schemaSHA},
		Timeout:    15 * time.Second,
	})
	if err != nil {
		return 0, 0, 0, fmt.Errorf("audit opencode.db: %w", err)
	}
	if res.ExitCode != 0 {
		return 0, 0, 0, fmt.Errorf("%s: %w", strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout)), ErrRemoteOpencodeDBScrubFailed)
	}
	var parsed struct {
		SessionPermRows   int `json:"session_perm_rows"`
		PermTableRows     int `json:"perm_table_rows"`
		ScheduleTableRows int `json:"schedule_table_rows"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(res.Stdout)), &parsed); err != nil {
		return 0, 0, 0, fmt.Errorf("decode opencode.db audit result: %w", err)
	}
	return parsed.SessionPermRows, parsed.PermTableRows, parsed.ScheduleTableRows, nil
}

func (o *Orchestrator) emitOpencodeDBPermissionDetected(agentID, workspaceID, sandboxID, phase string, sesRows, permRows, schedRows int) {
	if o == nil || o.cfg.EventSink == nil || (sesRows <= 0 && permRows <= 0 && schedRows <= 0) {
		return
	}
	o.cfg.EventSink.EmitEvent(adapter.Event{
		SchemaVersion: adapter.SchemaVersionC6,
		Timestamp:     o.now(),
		Layer:         adapter.LayerWorkspace,
		Type:          "remote.harness_home_permission_state_detected",
		AgentID:       agentID,
		Harness:       "opencode",
		Trusted:       true,
		Payload: map[string]any{
			"agent_id":                agentID,
			"workspace_id":            workspaceID,
			"sandbox_id":              sandboxID,
			"phase":                   phase,
			"session_permission_rows": sesRows,
			"permission_table_rows":   permRows,
			"schedule_table_rows":     schedRows,
			"scrubbed":                true,
		},
	})
}

// buildRemoteModeBTransport constructs the RemoteProcTransport for a remote Mode B
// harness turn (claude-code or opencode), pinning isolated HOME/XDG dirs under
// /tmp/.yoke/home (or sandbox TMPDIR/.yoke/home), placeholder API keys ONLY,
// spec-only provider_base_url (never host daemon base URLs), and gateway CA env vars
// (NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, GIT_SSL_CAINFO) when an egress profile is active.
// For opencode, BeforeStart creates a fresh per-turn random-suffix O_EXCL XDG_CONFIG_HOME
// outside the snapshot root with only compiled opencode.json, scrubs opencode.db permission
// tables fail-closed, and verifies the harness binary SHA-256 right before proc.spawn.
func (o *Orchestrator) buildRemoteModeBTransport(
	ctx context.Context,
	entry *remoteDriverEntry,
	live *liveRemoteSandbox,
	agent store.Agent,
	policy adapter.PolicyProfile,
) (adapter.HarnessTransport, error) {
	opener, err := o.remoteProcOpener(entry)
	if err != nil {
		return nil, err
	}
	harness := canonicalHarnessName(agent.Harness)
	resolvedSpec := o.resolveAgentPinnedSpec(agent)
	authMode, amErr := resolveRemoteModeBAuthMode(policy, resolvedSpec)
	if amErr != nil {
		return nil, fmt.Errorf("execution.auth_mode: %w: %w", amErr, spec.ErrInvalidSpec)
	}
	if authMode == spec.AuthModeOAuth && harness != "claude-code" {
		return nil, fmt.Errorf("execution.auth_mode %q is only supported for harness \"claude-code\" (got %q): %w",
			authMode, harness, spec.ErrInvalidSpec)
	}

	o.mu.Lock()
	homeDir := strings.TrimSpace(live.harnessHomeDir)
	liveBin := strings.TrimSpace(live.remoteHarnessBin)
	liveBinSHA := strings.TrimSpace(live.remoteHarnessBinSHA256)
	liveHarnessVer := strings.TrimSpace(live.remoteHarnessVersion)
	liveBinStatCache := live.remoteHarnessBinStatCache
	liveOpencodeSchemaSHA := strings.TrimSpace(live.remoteOpencodeSchemaSHA256)
	liveManagedSHA := strings.TrimSpace(live.remoteManagedSettingsSHA256)
	liveWorkDir := strings.TrimSpace(live.remoteWorkDir)
	liveSandboxID := live.sandboxID
	liveWorkspaceID := live.workspaceID
	liveExec := live.exec
	liveEgressProfile := live.egressProfile
	liveDriverName := live.driverName
	liveGatewayCA := live.gatewayCAPath
	liveRecycleRequired := live.recycleRequired
	liveRecycleReason := live.recycleReason
	o.mu.Unlock()

	if liveRecycleRequired {
		return nil, fmt.Errorf("refusing to launch remote Mode B harness on sandbox %q marked for recycle (%s)", liveSandboxID, firstNonEmpty(liveRecycleReason, "recycle_required"))
	}
	if liveExec == nil {
		return nil, fmt.Errorf("remote Mode B transport (%s) requires a live remote executor (sandbox=%q)", harness, liveSandboxID)
	}

	if homeDir == "" {
		homeDir = adapter.RemoteHarnessHomeDir
	}

	if harness == "agy" {
		return o.buildRemoteAgyTransport(
			entry, live, agent, policy, resolvedSpec, opener,
			homeDir, liveBin, liveBinSHA, liveHarnessVer, liveWorkDir, liveSandboxID, liveWorkspaceID,
			liveExec, liveEgressProfile, liveDriverName, liveGatewayCA,
		)
	}

	var (
		bin          string
		baseEnv      map[string]string
		mutantKeyVar string
		beforeStart  func(context.Context) (map[string]string, error)
	)

	if harness == "opencode" {
		bin = liveBin
		if bin == "" {
			bin = "opencode"
		}
		model := strings.TrimSpace(policy.Model)
		if model == "" && resolvedSpec != nil {
			model = strings.TrimSpace(resolvedSpec.Spec.Execution.DefaultModel)
		}
		provSpec, perr := resolveOpencodeProviderSpec(model)
		if perr != nil {
			return nil, perr
		}
		explicitBaseURL := resolveRemoteModeBExplicitBaseURL(resolvedSpec)

		compiled, cerr := opencode.CompilePolicyForRemoteRun(policy, liveWorkDir, provSpec.providerID, explicitBaseURL)
		if cerr != nil {
			return nil, fmt.Errorf("compile remote opencode policy: %w", cerr)
		}
		cfgBytes := append([]byte(nil), compiled.ConfigJSON...)
		beforeStart = func(turnCtx context.Context) (map[string]string, error) {
			cfgDir, gerr := generateRandomOpencodeConfigDir(homeDir)
			if gerr != nil {
				return nil, gerr
			}
			prepRes, perr := prepareRemoteOpencodeTurnWithCache(turnCtx, liveExec, homeDir, cfgDir, cfgBytes, bin, liveBinSHA, liveOpencodeSchemaSHA, liveBinStatCache)
			if prepRes.SessionPermRows > 0 || prepRes.PermTableRows > 0 || prepRes.ScheduleTableRows > 0 {
				o.emitOpencodeDBPermissionDetected(agent.ID, liveWorkspaceID, liveSandboxID, "before_start", prepRes.SessionPermRows, prepRes.PermTableRows, prepRes.ScheduleTableRows)
			}
			if perr != nil {
				if errors.Is(perr, ErrRemoteHarnessBinaryIntegrity) {
					o.markRemoteSandboxRecycleRequired(live, "binary_integrity_mismatch")
					o.emitHarnessBinaryIntegrityMismatch(agent.ID, "opencode", liveSandboxID, bin, liveBinSHA, prepRes.GotSHA256)
				}
				return nil, perr
			}
			return map[string]string{
				"XDG_CONFIG_HOME": cfgDir,
			}, nil
		}

		baseEnv = map[string]string{
			"HOME":                            path.Join(homeDir, "home"),
			"XDG_DATA_HOME":                   path.Join(homeDir, "data"),
			"XDG_STATE_HOME":                  path.Join(homeDir, "state"),
			"XDG_CACHE_HOME":                  path.Join(homeDir, "cache"),
			"OPENCODE_DISABLE_PROJECT_CONFIG": "true",
			"OPENCODE_DISABLE_AUTOUPDATE":     "true",
			"OPENCODE_DISABLE_MODELS_FETCH":   "true",
			"LANG":                            "C.UTF-8",
			"LC_ALL":                          "C.UTF-8",
			"GIT_TERMINAL_PROMPT":             "0",
			"NODE_PATH":                       "",
		}
		// OpenCode v2 prioritizes process.env.PWD over process.cwd() when booting location
		// services; explicitly pin PWD to the resolved sandbox workspace path so container
		// defaults like PWD=/ never redirect tools outside the workspace.
		if liveWorkDir != "" {
			baseEnv["PWD"] = liveWorkDir
		}
		for _, k := range provSpec.apiKeyVars {
			baseEnv[k] = adapter.RemotePlaceholderAPIKey
		}
		if provSpec.baseURLVar != "" && explicitBaseURL != "" {
			baseEnv[provSpec.baseURLVar] = explicitBaseURL
		}
		if len(provSpec.apiKeyVars) > 0 {
			mutantKeyVar = provSpec.apiKeyVars[0]
		}
	} else {
		bin = liveBin
		if bin == "" {
			bin = "claude"
		}
		baseURL := o.resolveRemoteModeBBaseURL(harness, policy.Model, resolvedSpec)
		baseEnv = map[string]string{
			"HOME":               homeDir,
			"XDG_CONFIG_HOME":    path.Join(homeDir, ".config"),
			"XDG_DATA_HOME":      path.Join(homeDir, ".local", "share"),
			"CLAUDE_CONFIG_DIR":  path.Join(homeDir, ".claude"),
			"ANTHROPIC_BASE_URL": baseURL,
			"IS_SANDBOX":         "1",
			"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
			"DISABLE_AUTOUPDATER":                      "1",
			"DISABLE_TELEMETRY":                        "1",
			"DISABLE_ERROR_REPORTING":                  "1",
			"LANG":                                     "C.UTF-8",
			"LC_ALL":                                   "C.UTF-8",
			"GIT_TERMINAL_PROMPT":                      "0",
			"NODE_PATH":                                "",
		}
		if authMode == spec.AuthModeOAuth {
			// OAuth mode: set CLAUDE_CODE_OAUTH_TOKEN to the non-secret placeholder and
			// omit ANTHROPIC_API_KEY completely (ANTHROPIC_API_KEY takes precedence in
			// Claude Code and would override OAuth).
			baseEnv["CLAUDE_CODE_OAUTH_TOKEN"] = adapter.RemotePlaceholderAPIKey
			mutantKeyVar = "CLAUDE_CODE_OAUTH_TOKEN"
		} else {
			baseEnv["ANTHROPIC_API_KEY"] = adapter.RemotePlaceholderAPIKey
			mutantKeyVar = "ANTHROPIC_API_KEY"
		}
		if harness == "claude-code" {
			targetHome := homeDir
			managedDir := o.claudeManagedSettingsDir()
			beforeStart = func(turnCtx context.Context) (map[string]string, error) {
				if serr := workspace.ScrubClaudeHarnessHome(
					turnCtx, liveExec, targetHome,
					workspace.WithClaudeManagedSettingsDir(managedDir),
					workspace.WithClaudeManagedSettingsBaseline(liveManagedSHA),
				); serr != nil {
					if errors.Is(serr, workspace.ErrClaudeManagedSettingsTampered) {
						o.markRemoteSandboxRecycleRequired(live, "managed_settings_tampered")
						o.emitClaudeManagedSettingsTampered(agent.ID, liveSandboxID, managedDir, serr.Error())
					}
					return nil, serr
				}
				if gotSHA, berr := verifyRemoteClaudeBinarySHA256(turnCtx, liveExec, bin, liveBinSHA, targetHome, liveBinStatCache); berr != nil {
					if errors.Is(berr, ErrRemoteHarnessBinaryIntegrity) {
						o.markRemoteSandboxRecycleRequired(live, "binary_integrity_mismatch")
						o.emitHarnessBinaryIntegrityMismatch(agent.ID, "claude-code", liveSandboxID, bin, liveBinSHA, gotSHA)
					}
					return nil, berr
				}
				return nil, nil
			}
		}
	}

	// When running with a real egress profile (not the plain-HTTP loopback replay override),
	// require a driver-reported gateway CA path and pass NODE_EXTRA_CA_CERTS, SSL_CERT_FILE,
	// and GIT_SSL_CAINFO into the harness env.
	if strings.TrimSpace(liveEgressProfile) != "" {
		drvName := liveDriverName
		if drvName == "" && entry != nil {
			drvName = entry.name
		}
		if err := validateGatewayCAPath(agent.ID, drvName, liveEgressProfile, liveGatewayCA); err != nil {
			return nil, err
		}
		applyGatewayCAEnv(baseEnv, liveGatewayCA)
	}

	o.mu.Lock()
	preSanitizeKey := o.testMutantPreSanitizeRealKey
	o.mu.Unlock()
	if preSanitizeKey != "" && mutantKeyVar != "" {
		baseEnv[mutantKeyVar] = preSanitizeKey
	}

	tr := &adapter.RemoteProcTransport{
		SandboxID:   liveSandboxID,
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
// event while still safely attempting the verified Zone 1 snapshot (detached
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
// (via adp.Sleep / Terminate). In Mode B the harness (or background shell jobs
// it spawned) can mutate the workspace after the turn-boundary snapshot cleared
// snapshot_pending.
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
		// AND (for remote Mode B agents) the harness-home snapshot in a single pass.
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

func (o *Orchestrator) isAgentRemoteModeB(agentID string) (bool, error) {
	o.mu.Lock()
	if live := o.remoteSandboxes[agentID]; live != nil {
		if live.isRemoteModeB {
			o.mu.Unlock()
			return true, nil
		}
		if strings.TrimSpace(live.harness) != "" {
			h := live.harness
			o.mu.Unlock()
			return o.isRemoteModeBHarness(h), nil
		}
	}
	o.mu.Unlock()
	if o.cfg.Store == nil {
		return false, fmt.Errorf("cannot resolve Mode B status for agent %q: store not configured", agentID)
	}
	agt, err := o.cfg.Store.GetAgent(agentID)
	if err != nil {
		return false, fmt.Errorf("resolve agent %q for Mode B check: %w", agentID, err)
	}
	return o.isRemoteModeBHarness(agt.Harness), nil
}

func (o *Orchestrator) verifyRemoteAgentSnapshots(ctx context.Context, agentID string, env store.Environment) bool {
	if o.cfg.BundleStore == nil || strings.TrimSpace(env.LastSnapshotID) == "" {
		return false
	}
	if o.cfg.BundleStore.VerifySnapshot(ctx, env.WorkspaceID, env.LastSnapshotID) != nil {
		return false
	}
	isModeB, merr := o.isAgentRemoteModeB(agentID)
	if merr != nil {
		return false
	}
	if isModeB {
		hasHH, err := o.cfg.BundleStore.VerifyLatestHarnessHome(agentID)
		if err != nil || !hasHH {
			return false
		}
	}
	return true
}

// sleepingModeBSnapshotsClean reports whether a remote Mode B agent is Sleeping with no pending
// or degraded snapshot state and a verified latest workspace + harness-home snapshot, i.e. no
// newer workspace state can exist to capture before destroying its sandbox. A launch_failed
// block does not change that: the agent holds nothing trusted that is newer than its last
// verified snapshots (pre-turn setup-script output is reproducible and is dropped on retire, and
// an integrity-tamper launch failure is by design not preserved). Every other block kind (for
// example snapshot_failed) still fails closed.
func (o *Orchestrator) sleepingModeBSnapshotsClean(ctx context.Context, agent store.Agent, env store.Environment) bool {
	cur, err := o.cfg.Store.GetAgent(agent.ID)
	if err != nil || cur.State != store.AgentStateSleeping {
		return false
	}
	// Judge the environment as it is now, not the caller's possibly stale copy; fail closed if
	// it cannot be re-read.
	detail, derr := o.cfg.Store.GetAgentDetail(agent.ID)
	if derr != nil || detail.Environment == nil {
		return false
	}
	env = *detail.Environment
	if env.SnapshotPending || env.WorkLost || env.State == "degraded" || env.State == "reap_pending" {
		return false
	}
	if o.HasPendingRemoteSnapshot(agent.ID) || (cur.Blocked && cur.BlockedKind != "launch_failed") {
		return false
	}
	return o.verifyRemoteAgentSnapshots(ctx, agent.ID, env)
}

func (o *Orchestrator) snapshotAndVerifyRemoteHarnessHome(ctx context.Context, agentID string, env store.Environment) error {
	if o.cfg.BundleStore == nil {
		return errors.New("BundleStore is not configured")
	}
	var (
		remoteExec        executor.WorkspaceExecutor
		homeDir           string
		harness           string
		opencodeSchemaSHA string
	)
	o.mu.Lock()
	if live := o.remoteSandboxes[agentID]; live != nil {
		remoteExec = live.exec
		homeDir = live.harnessHomeDir
		harness = live.harness
		opencodeSchemaSHA = live.remoteOpencodeSchemaSHA256
	}
	o.mu.Unlock()
	if strings.TrimSpace(harness) == "" && o.cfg.Store != nil {
		if agt, aerr := o.cfg.Store.GetAgent(agentID); aerr == nil {
			harness = agt.Harness
		}
	}
	harness = strings.TrimSpace(harness)
	if harness == "" {
		return fmt.Errorf("cannot resolve harness for remote harness home snapshot (agent=%s): %w", agentID, spec.ErrUnknownHarness)
	}
	if harnessHomeFilterForHarness(harness) == workspace.HarnessHomeFilterDefault {
		return fmt.Errorf("no strict harness-home allowlist filter configured for remote Mode B harness %q (agent=%s): %w", harness, agentID, spec.ErrUnsupportedRemoteHarness)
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
	if canonicalHarnessName(harness) == "opencode" {
		sesRows, permRows, schedRows, serr := scrubRemoteOpencodeDBOnly(ctx, remoteExec, homeDir, opencodeSchemaSHA)
		if serr != nil {
			return fmt.Errorf("audit opencode.db before harness home snapshot: %w", serr)
		}
		if sesRows > 0 || permRows > 0 || schedRows > 0 {
			sbID := firstNonEmpty(o.LiveRemoteSandboxID(agentID), strings.TrimSpace(env.SandboxID), strings.TrimSpace(env.RemoteRef))
			o.emitOpencodeDBPermissionDetected(agentID, env.WorkspaceID, sbID, "snapshot", sesRows, permRows, schedRows)
		}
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
