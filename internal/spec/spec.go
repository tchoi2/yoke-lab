package spec

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/tchoi2/yoke/internal/sandbox"
)

const (
	DefaultAPIVersion = "fabric.yoke/v1"
	DefaultKind       = "AgentSpec"

	MaxDepthCeiling   = 4
	MinReportCapBytes = 2048
	MaxReportCapBytes = 8192

	// Remote Mode B authentication modes for execution.auth_mode.
	AuthModeAPIKey = "api_key"
	AuthModeOAuth  = "oauth"
)

var (
	ErrNotFound                 = errors.New("spec not found")
	ErrAmbiguousHash            = errors.New("ambiguous spec hash prefix")
	ErrExtendsUnsupported       = errors.New("spec inheritance (extends) is not supported in v1; specs must be flat files")
	ErrInvalidSpec              = sandbox.ErrInvalidSpec
	ErrDirtySpecRemote          = errors.New("dirty spec is not allowed for remote placement")
	ErrUnsupportedRemoteHarness = errors.New("harness does not support remote WorkspaceExecutor placement")
	ErrHarnessNotAllowed        = errors.New("harness not allowed by agent spec")
	ErrUnknownHarness           = errors.New("unknown harness descriptor")
	ErrOverrideRequiresIdle     = errors.New("bounded overrides are only allowed while agent is idle")
	ErrOverrideWeakensPolicy    = errors.New("override cannot weaken spec safety policy or remove denied tools")
	ErrSecurityPolicyGap        = errors.New("security-relevant policy gap")
	ErrInsufficientIsolation    = sandbox.ErrInsufficientIsolation
)

// Metadata holds identity and descriptive fields for an AgentSpec (Contract C10).
type Metadata struct {
	Name        string `toml:"name" json:"name"`
	Description string `toml:"description" json:"description,omitempty"`
}

// FanoutLimits bounds active and cumulative child spawns.
type FanoutLimits struct {
	Active int `toml:"active" json:"active,omitempty"`
	Total  int `toml:"total" json:"total,omitempty"`
}

// BudgetPolicy declares per-task spend caps and parent budget carving.
type BudgetPolicy struct {
	USDPerTask      float64 `toml:"usd_per_task" json:"usd_per_task,omitempty"`
	CarveFromParent bool    `toml:"carve_from_parent" json:"carve_from_parent,omitempty"`
}

// LifecyclePolicy declares sleep/wake and idle-warm lifecycle defaults.
type LifecyclePolicy struct {
	IdleWarmGrace    string `toml:"idle_warm_grace" json:"idle_warm_grace,omitempty"`
	SleepToHibernate string `toml:"sleep_to_hibernate" json:"sleep_to_hibernate,omitempty"`
	WakeMode         string `toml:"wake_mode" json:"wake_mode,omitempty"`
	// MinSleepTier pins the lowest tier the ladder may demote this agent to; it is
	// also evicted last when a hot cap forces a demotion. MaxSleepTier caps the
	// highest tier the agent may enter. Each is "", "hot" or "cold".
	MinSleepTier string `toml:"min_sleep_tier" json:"min_sleep_tier,omitempty"`
	MaxSleepTier string `toml:"max_sleep_tier" json:"max_sleep_tier,omitempty"`
}

// SleepPolicy declares explicit per-agent overrides for tiered remote sleep.
// Built-in presets leave this unset so an operator's global [sandbox.sleep]
// settings apply unless explicitly overridden on the agent spec.
type SleepPolicy struct {
	// ColdAfter overrides [sandbox.sleep].cold_after for this agent: how long
	// its sandbox stays in hot before the ladder demotes it to cold. Empty or
	// "0" inherits the global [sandbox.sleep].cold_after.
	ColdAfter string `toml:"cold_after" json:"cold_after,omitempty"`
}

// BlockedRoutingPolicy declares how input, approval, and auth blockers route.
type BlockedRoutingPolicy struct {
	Input    string `toml:"input" json:"input,omitempty"`
	Approval string `toml:"approval" json:"approval,omitempty"`
	Auth     string `toml:"auth" json:"auth,omitempty"`
}

// ContextPolicy declares compaction, memory flush, report/output caps, and cache TTL.
type ContextPolicy struct {
	CompactAt           string `toml:"compact_at" json:"compact_at,omitempty"`
	KeepTail            string `toml:"keep_tail" json:"keep_tail,omitempty"`
	MemoryFlush         bool   `toml:"memory_flush" json:"memory_flush,omitempty"`
	ReportCapBytes      int    `toml:"report_cap_bytes" json:"report_cap_bytes,omitempty"`
	OutputCapShellBytes int    `toml:"output_cap_shell_bytes" json:"output_cap_shell_bytes,omitempty"`
	CacheTTL            string `toml:"cache_ttl" json:"cache_ttl,omitempty"`
}

// WorkspacePolicy declares Zone 2 path boundaries.
type WorkspacePolicy struct {
	RWPaths     []string `toml:"rw_paths" json:"rw_paths,omitempty"`
	ROPaths     []string `toml:"ro_paths" json:"ro_paths,omitempty"`
	DeniedPaths []string `toml:"denied_paths" json:"denied_paths,omitempty"`
}

const (
	// DefaultSnapshotRetain is the number of verified snapshots kept per workspace
	// when execution.snapshot.retain is unset.
	DefaultSnapshotRetain = 20
	// DefaultSetupTimeout bounds the declared sandbox setup script when
	// execution.sandbox.setup_timeout is unset.
	DefaultSetupTimeout = 10 * time.Minute
	// MaxSetupTimeout is the Zone 1 ceiling for execution.sandbox.setup_timeout.
	MaxSetupTimeout = time.Hour
	// MaxSetupScriptBytes bounds execution.sandbox.setup_script.
	MaxSetupScriptBytes = 16 * 1024
)

// DefaultSnapshotIgnore lists heavy, reproducible directories that are excluded from
// workspace snapshots (at any depth) unless execution.snapshot.no_default_ignore is set.
// Directories that commonly hold real source (target, build, dist) are opt-in only.
var DefaultSnapshotIgnore = []string{"node_modules", ".venv"}

// SnapshotPolicy declares which workspace paths are excluded from snapshots and
// how many verified snapshots are retained per workspace.
type SnapshotPolicy struct {
	// Ignore lists directories excluded from snapshots. An entry without "/" matches a
	// directory of that name at any depth; an entry with "/" is anchored at the workspace root.
	Ignore []string `toml:"ignore" json:"ignore,omitempty"`
	// NoDefaultIgnore disables DefaultSnapshotIgnore.
	NoDefaultIgnore bool `toml:"no_default_ignore" json:"no_default_ignore,omitempty"`
	// Retain is the number of newest verified snapshots kept per workspace
	// (0 selects DefaultSnapshotRetain). Referenced snapshots are always kept.
	Retain int `toml:"retain" json:"retain,omitempty"`
}

// EffectiveIgnore returns the deduplicated ignore list: defaults (unless disabled) plus Ignore.
func (p SnapshotPolicy) EffectiveIgnore() []string {
	var raw []string
	if !p.NoDefaultIgnore {
		raw = append(raw, DefaultSnapshotIgnore...)
	}
	raw = append(raw, p.Ignore...)
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		r = strings.TrimSpace(r)
		if r == "" || seen[r] {
			continue
		}
		seen[r] = true
		out = append(out, r)
	}
	return out
}

// EffectiveRetain returns Retain, or DefaultSnapshotRetain when unset.
func (p SnapshotPolicy) EffectiveRetain() int {
	if p.Retain <= 0 {
		return DefaultSnapshotRetain
	}
	return p.Retain
}

// SandboxPolicy declares per-agent sandbox preparation for remote placement.
type SandboxPolicy struct {
	// SetupScript is a shell script run inside the remote workspace each time a sandbox is
	// freshly created or rehydrated, before the harness starts.
	SetupScript string `toml:"setup_script" json:"setup_script,omitempty"`
	// SetupTimeout bounds SetupScript (Go duration; default DefaultSetupTimeout).
	SetupTimeout string `toml:"setup_timeout" json:"setup_timeout,omitempty"`
	// RootPolicy controls what happens when a remote Mode B sandbox reports effective UID 0
	// after create: "warn" (default) logs a warning and proceeds, "require_non_root" fails
	// closed and destroys the new sandbox, "allow_root" proceeds silently.
	RootPolicy string `toml:"root_policy" json:"root_policy,omitempty"`
}

// Remote Mode B root policies for execution.sandbox.root_policy.
const (
	RootPolicyWarn           = "warn"
	RootPolicyRequireNonRoot = "require_non_root"
	RootPolicyAllowRoot      = "allow_root"
)

// EffectiveRootPolicy returns the normalized RootPolicy, defaulting to RootPolicyWarn.
func (p SandboxPolicy) EffectiveRootPolicy() string {
	if v := strings.TrimSpace(p.RootPolicy); v != "" {
		return v
	}
	return RootPolicyWarn
}

// EffectiveSetupTimeout returns the parsed SetupTimeout or DefaultSetupTimeout.
func (p SandboxPolicy) EffectiveSetupTimeout() time.Duration {
	if d, err := time.ParseDuration(strings.TrimSpace(p.SetupTimeout)); err == nil && d > 0 {
		return d
	}
	return DefaultSetupTimeout
}

// AgyExecutionPolicy declares agy-specific execution options.
type AgyExecutionPolicy struct {
	TrustWorkspaceExtensions bool     `toml:"trust_workspace_extensions" json:"trust_workspace_extensions,omitempty"`
	GatewayWireProtocol      string   `toml:"gateway_wire_protocol" json:"gateway_wire_protocol,omitempty"`
	GatewayModels            []string `toml:"gateway_models" json:"gateway_models,omitempty"`
}

// ExecutionContract is the small, typed Layer B / Zone 1 + Zone 2 contract section (D3.3).
type ExecutionContract struct {
	Harnesses       []string             `toml:"harnesses" json:"harnesses,omitempty"`
	DefaultModel    string               `toml:"default_model" json:"default_model,omitempty"`
	MinIsolation    string               `toml:"min_isolation" json:"min_isolation,omitempty"`
	MaySpawn        bool                 `toml:"may_spawn" json:"may_spawn"`
	MaxDepth        int                  `toml:"max_depth" json:"max_depth,omitempty"`
	MaxFanout       FanoutLimits         `toml:"max_fanout" json:"max_fanout,omitempty"`
	Budget          BudgetPolicy         `toml:"budget" json:"budget,omitempty"`
	Lifecycle       LifecyclePolicy      `toml:"lifecycle" json:"lifecycle,omitempty"`
	Sleep           SleepPolicy          `toml:"sleep" json:"sleep,omitempty"`
	BlockedRouting  BlockedRoutingPolicy `toml:"blocked_routing" json:"blocked_routing,omitempty"`
	ContextPolicy   ContextPolicy        `toml:"context_policy" json:"context_policy,omitempty"`
	WorkspacePolicy WorkspacePolicy      `toml:"workspace_policy" json:"workspace_policy,omitempty"`
	Snapshot        SnapshotPolicy       `toml:"snapshot" json:"snapshot,omitempty"`
	Sandbox         SandboxPolicy        `toml:"sandbox" json:"sandbox,omitempty"`
	Agy             AgyExecutionPolicy   `toml:"agy" json:"agy,omitempty"`
	Egress          string               `toml:"egress" json:"egress,omitempty"`
	Capabilities    []string             `toml:"capabilities" json:"capabilities,omitempty"`
	HarnessVersion  string               `toml:"harness_version" json:"harness_version,omitempty"`
	ProviderBaseURL string               `toml:"provider_base_url" json:"provider_base_url,omitempty"`
	AuthMode        string               `toml:"auth_mode" json:"auth_mode,omitempty"`
}

// ContextSource is one entry in an AgentSpec's ordered ContextRecipe (D3.3).
type ContextSource struct {
	Source       string `toml:"source" json:"source"`
	InheritPaths bool   `toml:"inherit_paths" json:"inherit_paths,omitempty"`
}

// ToolPolicy holds harness tool allow/deny lists inside the opaque payload.
type ToolPolicy struct {
	Allow []string `toml:"allow" json:"allow,omitempty"`
	Deny  []string `toml:"deny" json:"deny,omitempty"`
}

// OpaquePayload is passed to the Zone 3 HarnessAdapter after Zone 1 compilation (D3.3).
type OpaquePayload struct {
	InstructionsFile string     `toml:"instructions_file" json:"instructions_file,omitempty"`
	Instructions     string     `toml:"instructions" json:"instructions,omitempty"`
	PermissionMode   string     `toml:"permission_mode" json:"permission_mode,omitempty"`
	Trimmed          bool       `toml:"trimmed" json:"trimmed,omitempty"`
	Tools            ToolPolicy `toml:"tools" json:"tools,omitempty"`
	MCPServers       []string   `toml:"mcp_servers" json:"mcp_servers,omitempty"`
	Skills           []string   `toml:"skills" json:"skills,omitempty"`
}

// AgentSpec is the immutable Contract C10 role specification with strict 3-section split.
type AgentSpec struct {
	APIVersion    string            `toml:"api_version" json:"api_version,omitempty"`
	Kind          string            `toml:"kind" json:"kind,omitempty"`
	Metadata      Metadata          `toml:"metadata" json:"metadata"`
	Execution     ExecutionContract `toml:"execution" json:"execution"`
	ContextRecipe []ContextSource   `toml:"context_recipe" json:"context_recipe,omitempty"`
	Payload       OpaquePayload     `toml:"payload" json:"payload,omitempty"`
}

// Clone returns a deep copy of the AgentSpec so callers cannot mutate shared state.
func (s AgentSpec) Clone() AgentSpec {
	out := s
	out.Execution.Harnesses = cloneStrings(s.Execution.Harnesses)
	out.Execution.Capabilities = cloneStrings(s.Execution.Capabilities)
	out.Execution.WorkspacePolicy.RWPaths = cloneStrings(s.Execution.WorkspacePolicy.RWPaths)
	out.Execution.WorkspacePolicy.ROPaths = cloneStrings(s.Execution.WorkspacePolicy.ROPaths)
	out.Execution.WorkspacePolicy.DeniedPaths = cloneStrings(s.Execution.WorkspacePolicy.DeniedPaths)
	out.Execution.Agy.GatewayModels = cloneStrings(s.Execution.Agy.GatewayModels)
	out.Execution.Snapshot.Ignore = cloneStrings(s.Execution.Snapshot.Ignore)
	if s.ContextRecipe != nil {
		out.ContextRecipe = make([]ContextSource, len(s.ContextRecipe))
		copy(out.ContextRecipe, s.ContextRecipe)
	}
	out.Payload.Tools.Allow = cloneStrings(s.Payload.Tools.Allow)
	out.Payload.Tools.Deny = cloneStrings(s.Payload.Tools.Deny)
	out.Payload.MCPServers = cloneStrings(s.Payload.MCPServers)
	out.Payload.Skills = cloneStrings(s.Payload.Skills)
	return out
}

func cloneStrings(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

// ParseFile reads and parses a flat .toml or .json AgentSpec file, returning the parsed spec and raw bytes.
func ParseFile(path string) (AgentSpec, []byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return AgentSpec{}, nil, fmt.Errorf("read spec %q: %w", path, err)
	}
	sp, err := ParseBytes(raw, filepath.Ext(path))
	if err != nil {
		return AgentSpec{}, nil, fmt.Errorf("parse spec %q: %w", path, err)
	}
	return sp, raw, nil
}

// ParseBytes parses a flat AgentSpec in ".toml" or ".json" format and validates Zone 1 constraints.
func ParseBytes(raw []byte, format string) (AgentSpec, error) {
	ext := strings.ToLower(strings.TrimSpace(format))
	if ext != "" && !strings.HasPrefix(ext, ".") {
		ext = "." + ext
	}

	var sp AgentSpec
	switch ext {
	case ".toml":
		md, err := toml.Decode(string(raw), &sp)
		if err != nil {
			return AgentSpec{}, fmt.Errorf("decode toml: %w: %w", err, ErrInvalidSpec)
		}
		for _, k := range md.Keys() {
			if len(k) > 0 && strings.EqualFold(k[0], "extends") {
				return AgentSpec{}, ErrExtendsUnsupported
			}
		}
	case ".json":
		var rawTop map[string]json.RawMessage
		if err := json.Unmarshal(raw, &rawTop); err != nil {
			return AgentSpec{}, fmt.Errorf("decode json: %w: %w", err, ErrInvalidSpec)
		}
		for k := range rawTop {
			if strings.EqualFold(k, "extends") {
				return AgentSpec{}, ErrExtendsUnsupported
			}
		}
		if err := json.Unmarshal(raw, &sp); err != nil {
			return AgentSpec{}, fmt.Errorf("decode json spec: %w: %w", err, ErrInvalidSpec)
		}
	default:
		return AgentSpec{}, fmt.Errorf("unsupported spec format %q (expected .toml or .json): %w", format, ErrInvalidSpec)
	}

	if sp.APIVersion == "" {
		sp.APIVersion = DefaultAPIVersion
	}
	if sp.Kind == "" {
		sp.Kind = DefaultKind
	}
	if err := sp.Validate(); err != nil {
		return AgentSpec{}, err
	}
	return sp, nil
}

// Validate checks Contract C10 structure and Zone 1 immutable safety ceilings.
func (s AgentSpec) Validate() error {
	if s.APIVersion != "" && s.APIVersion != DefaultAPIVersion {
		return fmt.Errorf("unsupported api_version %q (expected %q): %w", s.APIVersion, DefaultAPIVersion, ErrInvalidSpec)
	}
	if s.Kind != "" && s.Kind != DefaultKind {
		return fmt.Errorf("unsupported kind %q (expected %q): %w", s.Kind, DefaultKind, ErrInvalidSpec)
	}

	if strings.TrimSpace(s.Metadata.Name) == "" {
		return fmt.Errorf("metadata.name is required: %w", ErrInvalidSpec)
	}
	if strings.ContainsAny(s.Metadata.Name, "@:/ \t\r\n") {
		return fmt.Errorf("metadata.name %q contains forbidden characters (@, :, /, or whitespace): %w", s.Metadata.Name, ErrInvalidSpec)
	}

	exec := s.Execution
	if exec.MinIsolation != "" {
		switch exec.MinIsolation {
		case "I0", "I1", "I2", "I3", "I4":
		default:
			return fmt.Errorf("execution.min_isolation %q must be one of I0..I4: %w", exec.MinIsolation, ErrInvalidSpec)
		}
	}
	if exec.MaxDepth < 0 || exec.MaxDepth > MaxDepthCeiling {
		return fmt.Errorf("execution.max_depth %d exceeds Zone 1 ceiling (0..%d): %w", exec.MaxDepth, MaxDepthCeiling, ErrInvalidSpec)
	}
	if exec.MaxFanout.Active < 0 || exec.MaxFanout.Total < 0 {
		return fmt.Errorf("execution.max_fanout limits must be non-negative: %w", ErrInvalidSpec)
	}
	if exec.MaxFanout.Active > 0 && exec.MaxFanout.Total > 0 && exec.MaxFanout.Active > exec.MaxFanout.Total {
		return fmt.Errorf("execution.max_fanout.active (%d) exceeds total (%d): %w", exec.MaxFanout.Active, exec.MaxFanout.Total, ErrInvalidSpec)
	}
	if exec.Budget.USDPerTask < 0 {
		return fmt.Errorf("execution.budget.usd_per_task must be non-negative: %w", ErrInvalidSpec)
	}

	if err := validateOptionalDuration("execution.lifecycle.idle_warm_grace", exec.Lifecycle.IdleWarmGrace); err != nil {
		return err
	}
	if err := validateOptionalDuration("execution.lifecycle.sleep_to_hibernate", exec.Lifecycle.SleepToHibernate); err != nil {
		return err
	}
	if err := validateOptionalDuration("execution.sleep.cold_after", exec.Sleep.ColdAfter); err != nil {
		return err
	}
	if err := validateSleepTierPins(exec.Lifecycle.MinSleepTier, exec.Lifecycle.MaxSleepTier); err != nil {
		return err
	}
	if wm := strings.TrimSpace(exec.Lifecycle.WakeMode); wm != "" {
		switch wm {
		case "auto", "resume", "rollover", "rollover:summary", "rollover:summary+transcript", "rollover:full":
		default:
			return fmt.Errorf("execution.lifecycle.wake_mode %q is invalid: %w", wm, ErrInvalidSpec)
		}
	}

	if err := validateSnapshotAndSandbox(exec); err != nil {
		return err
	}

	cp := exec.ContextPolicy
	if cp.ReportCapBytes != 0 && (cp.ReportCapBytes < MinReportCapBytes || cp.ReportCapBytes > MaxReportCapBytes) {
		return fmt.Errorf("execution.context_policy.report_cap_bytes %d must be between %d and %d when set: %w",
			cp.ReportCapBytes, MinReportCapBytes, MaxReportCapBytes, ErrInvalidSpec)
	}
	if cp.OutputCapShellBytes < 0 {
		return fmt.Errorf("execution.context_policy.output_cap_shell_bytes must be non-negative: %w", ErrInvalidSpec)
	}
	if hv := strings.TrimSpace(exec.HarnessVersion); hv != "" {
		if err := ValidatePinnedHarnessVersion(hv); err != nil {
			return fmt.Errorf("execution.harness_version: %w: %w", err, ErrInvalidSpec)
		}
	}
	if bu := strings.TrimSpace(exec.ProviderBaseURL); bu != "" {
		u, uerr := url.Parse(bu)
		if uerr != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Host) == "" {
			return fmt.Errorf("execution.provider_base_url %q must be a valid http(s) URL: %w", bu, ErrInvalidSpec)
		}
	}
	authMode, amErr := NormalizeAuthMode(exec.AuthMode)
	if amErr != nil {
		return fmt.Errorf("execution.auth_mode: %w: %w", amErr, ErrInvalidSpec)
	}
	if authMode == AuthModeOAuth {
		hasClaude := false
		for _, h := range exec.Harnesses {
			if strings.TrimSpace(h) == "claude-code" {
				hasClaude = true
				break
			}
		}
		if !hasClaude {
			return fmt.Errorf("execution.auth_mode %q is only supported for harness \"claude-code\" and requires \"claude-code\" in execution.harnesses: %w",
				authMode, ErrInvalidSpec)
		}
	}
	if wp := strings.ToLower(strings.TrimSpace(exec.Agy.GatewayWireProtocol)); wp != "" {
		if wp != "openai" && wp != "genai" {
			return fmt.Errorf("execution.agy.gateway_wire_protocol %q must be \"openai\" or \"genai\": %w", exec.Agy.GatewayWireProtocol, ErrInvalidSpec)
		}
	}

	for i, src := range s.ContextRecipe {
		if strings.TrimSpace(src.Source) == "" {
			return fmt.Errorf("context_recipe[%d].source must not be empty: %w", i, ErrInvalidSpec)
		}
	}
	return nil
}

func validateSnapshotAndSandbox(exec ExecutionContract) error {
	if exec.Snapshot.Retain < 0 {
		return fmt.Errorf("execution.snapshot.retain must be non-negative: %w", ErrInvalidSpec)
	}
	for _, ig := range exec.Snapshot.Ignore {
		v := strings.TrimSpace(ig)
		norm := strings.Trim(strings.ReplaceAll(v, "\\", "/"), "/")
		if v == "" || norm == "" || norm == "." || norm == ".." || strings.HasPrefix(norm, "../") ||
			strings.Contains(norm, "/../") || strings.HasPrefix(v, "/") || strings.ContainsAny(v, "*?[\x00") {
			return fmt.Errorf("execution.snapshot.ignore entry %q must be a relative directory name or path without wildcards: %w", ig, ErrInvalidSpec)
		}
		first := strings.SplitN(norm, "/", 2)[0]
		if strings.EqualFold(first, ".git") {
			return fmt.Errorf("execution.snapshot.ignore entry %q must not target .git: %w", ig, ErrInvalidSpec)
		}
	}
	if len(exec.Sandbox.SetupScript) > MaxSetupScriptBytes {
		return fmt.Errorf("execution.sandbox.setup_script exceeds %d bytes: %w", MaxSetupScriptBytes, ErrInvalidSpec)
	}
	if strings.ContainsRune(exec.Sandbox.SetupScript, 0) {
		return fmt.Errorf("execution.sandbox.setup_script contains a NUL byte: %w", ErrInvalidSpec)
	}
	switch strings.TrimSpace(exec.Sandbox.RootPolicy) {
	case "":
	case RootPolicyWarn, RootPolicyRequireNonRoot, RootPolicyAllowRoot:
		// root_policy applies only to remote Mode B harnesses; reject a spec that lists
		// harnesses and none of them is one, so the setting cannot silently do nothing.
		if len(exec.Harnesses) > 0 {
			modeB := false
			for _, h := range exec.Harnesses {
				switch strings.TrimSpace(h) {
				case "claude-code", "opencode", "agy":
					modeB = true
				}
			}
			if !modeB {
				return fmt.Errorf("execution.sandbox.root_policy only applies to remote Mode B harnesses (claude-code, opencode, agy) but execution.harnesses lists none: %w", ErrInvalidSpec)
			}
		}
	default:
		return fmt.Errorf("execution.sandbox.root_policy %q must be one of %q, %q, %q: %w", exec.Sandbox.RootPolicy,
			RootPolicyWarn, RootPolicyRequireNonRoot, RootPolicyAllowRoot, ErrInvalidSpec)
	}
	if err := validateOptionalDuration("execution.sandbox.setup_timeout", exec.Sandbox.SetupTimeout); err != nil {
		return err
	}
	if t := strings.TrimSpace(exec.Sandbox.SetupTimeout); t != "" && t != "0" {
		if d, _ := time.ParseDuration(t); d > MaxSetupTimeout {
			return fmt.Errorf("execution.sandbox.setup_timeout %q exceeds %s: %w", t, MaxSetupTimeout, ErrInvalidSpec)
		}
	}
	return nil
}

func validateOptionalDuration(field, raw string) error {
	v := strings.TrimSpace(raw)
	if v == "" || v == "0" {
		return nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return fmt.Errorf("%s %q must be a non-negative duration: %w", field, raw, ErrInvalidSpec)
	}
	return nil
}

// NormalizePathPatterns trims, deduplicates, and drops empty or whitespace-only
// path policy entries without failing spec load (preserving backwards compatibility
// with existing specs). When any blank entries are dropped, it returns a non-empty
// warning string for CompiledPolicy.Warnings.
func NormalizePathPatterns(field string, paths []string) ([]string, string) {
	if len(paths) == 0 {
		return nil, ""
	}
	out := make([]string, 0, len(paths))
	seen := make(map[string]bool, len(paths))
	dropped := 0
	for _, raw := range paths {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			dropped++
			continue
		}
		if !seen[trimmed] {
			seen[trimmed] = true
			out = append(out, trimmed)
		}
	}
	var warn string
	if dropped > 0 {
		warn = fmt.Sprintf("%s dropped %d blank/whitespace-only path entry(s)", field, dropped)
	}
	return out, warn
}

var pinnedSemverRE = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$`)

// ValidatePinnedHarnessVersion validates that v is an exact pinned semver version
// (e.g. "2.1.72" or "1.0.24-beta.1") and refuses unpinned tags or ranges ("latest", "^1.0.0", "*").
func ValidatePinnedHarnessVersion(v string) error {
	s := strings.TrimSpace(v)
	if s == "" {
		return errors.New("harness version is empty (unpinned installs are refused)")
	}
	if !pinnedSemverRE.MatchString(s) {
		return fmt.Errorf("harness version %q must be an exact pinned semver (e.g. 2.1.72); tags and ranges are refused", v)
	}
	return nil
}

// NormalizeAuthMode trims and validates execution.auth_mode, defaulting empty
// values to AuthModeAPIKey ("api_key"). Unknown values fail closed.
func NormalizeAuthMode(raw string) (string, error) {
	switch strings.TrimSpace(raw) {
	case "", AuthModeAPIKey:
		return AuthModeAPIKey, nil
	case AuthModeOAuth:
		return AuthModeOAuth, nil
	default:
		return "", fmt.Errorf("unsupported auth_mode %q (expected %q or %q)", raw, AuthModeAPIKey, AuthModeOAuth)
	}
}

// sleepTierPinRank orders the pinnable sleep tiers (hot above cold).
func sleepTierPinRank(t string) (int, bool) {
	switch t {
	case "":
		return 0, true
	case "cold":
		return 1, true
	case "hot":
		return 3, true
	default:
		return 0, false
	}
}

// validateSleepTierPins checks execution.lifecycle.min_sleep_tier and
// max_sleep_tier: each is empty, "hot" or "cold", and min must not rank above max.
func validateSleepTierPins(minTier, maxTier string) error {
	minR, ok := sleepTierPinRank(minTier)
	if !ok {
		return fmt.Errorf("execution.lifecycle.min_sleep_tier %q must be \"hot\" or \"cold\": %w", minTier, ErrInvalidSpec)
	}
	maxR, ok := sleepTierPinRank(maxTier)
	if !ok {
		return fmt.Errorf("execution.lifecycle.max_sleep_tier %q must be \"hot\" or \"cold\": %w", maxTier, ErrInvalidSpec)
	}
	if minTier != "" && maxTier != "" && minR > maxR {
		return fmt.Errorf("execution.lifecycle.min_sleep_tier %q ranks above max_sleep_tier %q: %w", minTier, maxTier, ErrInvalidSpec)
	}
	return nil
}
