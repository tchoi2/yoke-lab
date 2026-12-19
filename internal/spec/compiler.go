package spec

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/agy"
	"github.com/tchoi2/yoke/internal/adapter/claudecode"
	"github.com/tchoi2/yoke/internal/adapter/native"
	"github.com/tchoi2/yoke/internal/adapter/opencode"
)

const (
	HarnessYokeNative = native.HarnessID
	HarnessClaudeCode = claudecode.HarnessID
	HarnessOpenCode   = opencode.HarnessID
	HarnessAgy        = agy.HarnessID
)

// YokeNativeDescriptor returns the pure-data HarnessDescriptor for the Mode A native Go engine.
func YokeNativeDescriptor() adapter.HarnessDescriptor {
	return native.Descriptor()
}

// OpenCodeDescriptor returns the pure-data HarnessDescriptor for the Mode B opencode harness.
func OpenCodeDescriptor() adapter.HarnessDescriptor {
	return opencode.Descriptor()
}

// AgyDescriptor returns the pure-data HarnessDescriptor for the Antigravity CLI (agy) harness.
func AgyDescriptor() adapter.HarnessDescriptor {
	return agy.Descriptor()
}

// DescriptorCatalog stores pure-data HarnessDescriptors keyed by harness_id (Q3.1).
type DescriptorCatalog struct {
	mu          sync.RWMutex
	descriptors map[string]adapter.HarnessDescriptor
}

// DefaultDescriptorCatalog returns a catalog preloaded with yoke-native, claude-code, opencode, and agy.
func DefaultDescriptorCatalog() *DescriptorCatalog {
	c := &DescriptorCatalog{
		descriptors: make(map[string]adapter.HarnessDescriptor, 4),
	}
	for _, d := range []adapter.HarnessDescriptor{
		YokeNativeDescriptor(),
		claudecode.Descriptor(),
		OpenCodeDescriptor(),
		AgyDescriptor(),
	} {
		c.descriptors[d.HarnessID] = d.Clone()
	}
	return c
}

// Register adds or replaces a validated HarnessDescriptor in the catalog.
func (c *DescriptorCatalog) Register(d adapter.HarnessDescriptor) error {
	if err := d.Validate(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.descriptors[d.HarnessID] = d.Clone()
	return nil
}

// LoadOverrideFile loads a local JSON HarnessDescriptor override via adapter.LoadDescriptorOverride (Q3.1)
// and registers it in the catalog.
func (c *DescriptorCatalog) LoadOverrideFile(path string) (adapter.HarnessDescriptor, error) {
	d, err := adapter.LoadDescriptorOverride(path)
	if err != nil {
		return adapter.HarnessDescriptor{}, err
	}
	if err := c.Register(d); err != nil {
		return adapter.HarnessDescriptor{}, err
	}
	return d.Clone(), nil
}

// Get returns a cloned HarnessDescriptor by harness_id.
func (c *DescriptorCatalog) Get(harnessID string) (adapter.HarnessDescriptor, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	d, ok := c.descriptors[strings.TrimSpace(harnessID)]
	if !ok {
		return adapter.HarnessDescriptor{}, false
	}
	return d.Clone(), true
}

// List returns all registered descriptors sorted by harness_id.
func (c *DescriptorCatalog) List() []adapter.HarnessDescriptor {
	c.mu.RLock()
	defer c.mu.RUnlock()
	ids := make([]string, 0, len(c.descriptors))
	for id := range c.descriptors {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]adapter.HarnessDescriptor, 0, len(ids))
	for _, id := range ids {
		out = append(out, c.descriptors[id].Clone())
	}
	return out
}

// BoundedOverrides holds the only per-agent knobs mutable at runtime (D3.5: tools and MCP servers only, idle-only).
type BoundedOverrides struct {
	AddAllowTools []string `json:"add_allow_tools,omitempty"`
	AddDenyTools  []string `json:"add_deny_tools,omitempty"`
	AddMCPServers []string `json:"add_mcp_servers,omitempty"`
}

// IsEmpty reports whether any override field was provided.
func (o BoundedOverrides) IsEmpty() bool {
	return len(cleanNonEmpty(o.AddAllowTools)) == 0 &&
		len(cleanNonEmpty(o.AddDenyTools)) == 0 &&
		len(cleanNonEmpty(o.AddMCPServers)) == 0
}

// CompileOptions controls placement, idle-gate, and security enforcement during Zone 1 policy compilation.
type CompileOptions struct {
	RemotePlacement  bool      `json:"remote_placement,omitempty"`
	RemoteProcSpawn  bool      `json:"remote_proc_spawn,omitempty"`
	RuntimeIsolation string    `json:"runtime_isolation,omitempty"`
	AgentIdle        bool      `json:"agent_idle,omitempty"`
	StrictSecurity   bool      `json:"strict_security,omitempty"`
	AllowAdvisory    bool      `json:"allow_advisory,omitempty"`
	AgentID          string    `json:"agent_id,omitempty"`
	SessionID        string    `json:"session_id,omitempty"`
	Now              time.Time `json:"-"`
}

// CompileRequest is a serializable request for compiling a spec against a harness ID.
type CompileRequest struct {
	SpecRef          string           `json:"spec_ref"`
	Harness          string           `json:"harness"`
	Remote           bool             `json:"remote,omitempty"`
	RuntimeIsolation string           `json:"runtime_isolation,omitempty"`
	AgentIdle        bool             `json:"agent_idle,omitempty"`
	StrictSecurity   bool             `json:"strict_security,omitempty"`
	AllowAdvisory    bool             `json:"allow_advisory,omitempty"`
	AgentID          string           `json:"agent_id,omitempty"`
	SessionID        string           `json:"session_id,omitempty"`
	Overrides        BoundedOverrides `json:"overrides,omitempty"`
}

// PolicyGap records a requested execution contract knob that the target harness cannot enforce natively or via extension.
type PolicyGap struct {
	Knob             string                  `json:"knob"`
	Slot             string                  `json:"slot,omitempty"`
	Requested        string                  `json:"requested"`
	Level            adapter.PolicySlotLevel `json:"level"`
	SecurityRelevant bool                    `json:"security_relevant"`
	Reason           string                  `json:"reason,omitempty"`
	Message          string                  `json:"message"`
}

// CompiledPolicy is the Zone 1 Contract C7 compilation output, including PolicyProfile, PolicyGaps, and C6 events.
type CompiledPolicy struct {
	SpecRef         string                `json:"spec_ref"`
	HarnessID       string                `json:"harness_id"`
	Dirty           bool                  `json:"dirty"`
	Warnings        []string              `json:"warnings,omitempty"`
	Profile         adapter.PolicyProfile `json:"profile"`
	WorkspacePolicy WorkspacePolicy       `json:"workspace_policy,omitempty"`
	Gaps            []PolicyGap           `json:"gaps"`
	Events          []adapter.Event       `json:"events"`
}

// Compile compiles an immutable IndexedSpec against a pure-data HarnessDescriptor in Zone 1 (Contract C7).
func Compile(sp IndexedSpec, desc adapter.HarnessDescriptor, overrides BoundedOverrides, opts CompileOptions) (CompiledPolicy, error) {
	if err := sp.Spec.Validate(); err != nil {
		return CompiledPolicy{}, err
	}
	if err := desc.Validate(); err != nil {
		return CompiledPolicy{}, fmt.Errorf("invalid harness descriptor: %w", err)
	}

	specRef := strings.TrimSpace(sp.Ref)
	if specRef == "" {
		if sp.Hash != "" {
			specRef = fmt.Sprintf("spec:%s@%s", sp.Spec.Metadata.Name, sp.Hash)
		} else {
			specRef = "spec:" + sp.Spec.Metadata.Name
		}
	}

	if opts.RemotePlacement && sp.Dirty {
		return CompiledPolicy{}, formatDirtySpecRemoteError(sp, specRef)
	}
	if opts.RemotePlacement {
		canRemote := desc.Capabilities.RemoteExecutor || (desc.Capabilities.RemoteProcTransport && opts.RemoteProcSpawn)
		if !canRemote {
			return CompiledPolicy{}, fmt.Errorf("harness %q does not support remote placement on this driver: %w",
				desc.HarnessID, ErrUnsupportedRemoteHarness)
		}
	}

	var warnings []string
	if sp.Dirty {
		warnings = append(warnings, formatDirtySpecLocalWarning(sp, specRef))
	}

	if len(sp.Spec.Execution.Harnesses) > 0 && !slices.Contains(sp.Spec.Execution.Harnesses, desc.HarnessID) {
		return CompiledPolicy{}, fmt.Errorf("harness %q not in spec %q allowed harnesses %v: %w",
			desc.HarnessID, sp.Name, sp.Spec.Execution.Harnesses, ErrHarnessNotAllowed)
	}

	authMode, amErr := NormalizeAuthMode(sp.Spec.Execution.AuthMode)
	if amErr != nil {
		return CompiledPolicy{}, fmt.Errorf("execution.auth_mode: %w: %w", amErr, ErrInvalidSpec)
	}
	if authMode == AuthModeOAuth && desc.HarnessID != HarnessClaudeCode {
		return CompiledPolicy{}, fmt.Errorf("execution.auth_mode %q is only supported for harness %q (got %q): %w",
			authMode, HarnessClaudeCode, desc.HarnessID, ErrInvalidSpec)
	}

	// Fail closed immediately when placement isolation is below spec.min_isolation (NEVER bypassed by AllowAdvisory).
	minIso := strings.TrimSpace(sp.Spec.Execution.MinIsolation)
	effectiveIso := minIso
	if rtIso := strings.TrimSpace(opts.RuntimeIsolation); rtIso != "" {
		rtRank, ok := isolationRank(rtIso)
		if !ok {
			return CompiledPolicy{}, fmt.Errorf("invalid runtime_isolation %q (must be I0..I4): %w", rtIso, ErrInvalidSpec)
		}
		minRank, _ := isolationRank(minIso)
		if rtRank < minRank {
			return CompiledPolicy{}, fmt.Errorf("spec %q requires min_isolation=%s, placement provides %s: %w",
				specRef, minIso, rtIso, ErrInsufficientIsolation)
		}
		effectiveIso = rtIso
	}

	// D3.5: Bounded per-agent overrides (tools & MCP only), mutable ONLY while idle, never weakening safety floors.
	if !overrides.IsEmpty() && !opts.AgentIdle {
		return CompiledPolicy{}, ErrOverrideRequiresIdle
	}

	specDeny := cleanNonEmpty(sp.Spec.Payload.Tools.Deny)
	addDeny := cleanNonEmpty(overrides.AddDenyTools)
	addAllow := cleanNonEmpty(overrides.AddAllowTools)
	addMCP := cleanNonEmpty(overrides.AddMCPServers)

	deniedSet := make(map[string]bool, len(specDeny)+len(addDeny))
	for _, t := range specDeny {
		deniedSet[t] = true
	}
	for _, t := range addDeny {
		deniedSet[t] = true
	}

	for _, t := range addAllow {
		if deniedSet[t] {
			return CompiledPolicy{}, fmt.Errorf("cannot allow denied tool %q: %w", t, ErrOverrideWeakensPolicy)
		}
	}

	disallowedTools := dedupePreserveOrder(append(append([]string(nil), specDeny...), addDeny...))
	rawAllowed := dedupePreserveOrder(append(cleanNonEmpty(sp.Spec.Payload.Tools.Allow), addAllow...))
	var allowedTools []string
	for _, t := range rawAllowed {
		if !deniedSet[t] {
			allowedTools = append(allowedTools, t)
		}
	}
	mcpServers := dedupePreserveOrder(append(cleanNonEmpty(sp.Spec.Payload.MCPServers), addMCP...))

	mcpConfigJSON := buildMCPConfigJSON(mcpServers, sp.Spec.Payload.Trimmed)
	settingsJSON := buildSettingsJSON(sp.Spec, desc)

	env := map[string]string{
		"YOKE_SPEC_REF": specRef,
	}
	if sp.Spec.Execution.MinIsolation != "" {
		env["YOKE_MIN_ISOLATION"] = sp.Spec.Execution.MinIsolation
	}
	if sp.Spec.Execution.Egress != "" {
		env["YOKE_EGRESS_PROFILE"] = sp.Spec.Execution.Egress
	}
	// Local jailed claude-code routes model traffic through the egress broker gateway
	// at the spec's upstream. Remote Mode B resolves its own base URL and is unchanged.
	if bu := strings.TrimSpace(sp.Spec.Execution.ProviderBaseURL); bu != "" && !opts.RemotePlacement && desc.HarnessID == HarnessClaudeCode {
		env[claudecode.SpecProviderBaseURLEnv] = bu
	}
	// Local jailed agy does the same: the jail launcher resolves the Zone 1 key for
	// this upstream from [[providers]] (kind from the wire protocol) and hands the
	// jail only the placeholder and the broker URL. The wire protocol and model
	// list are non-secret and configure agy itself.
	if !opts.RemotePlacement && desc.HarnessID == HarnessAgy {
		bu := strings.TrimSpace(sp.Spec.Execution.ProviderBaseURL)
		if bu != "" {
			env[agy.SpecProviderBaseURLEnv] = bu
		}
		if wp := strings.ToLower(strings.TrimSpace(sp.Spec.Execution.Agy.GatewayWireProtocol)); wp != "" {
			env["AGY_LLM_GATEWAY_WIRE_PROTOCOL"] = wp
		}
		if bu != "" || len(sp.Spec.Execution.Agy.GatewayModels) > 0 {
			if models := agyGatewayModels(sp.Spec.Execution.Agy.GatewayModels, sp.Spec.Execution.DefaultModel); models != "" {
				env["AGY_LLM_GATEWAY_MODELS"] = models
			}
		}
	}
	if sp.Spec.Execution.ContextPolicy.CacheTTL != "" {
		env["YOKE_CACHE_TTL"] = sp.Spec.Execution.ContextPolicy.CacheTTL
	}

	profile := adapter.PolicyProfile{
		Model:                    sp.Spec.Execution.DefaultModel,
		AuthMode:                 authMode,
		PermissionMode:           sp.Spec.Payload.PermissionMode,
		AllowedTools:             allowedTools,
		DisallowedTools:          disallowedTools,
		MCPConfigJSON:            mcpConfigJSON,
		SettingsJSON:             settingsJSON,
		ReportCapBytes:           sp.Spec.Execution.ContextPolicy.ReportCapBytes,
		Trimmed:                  sp.Spec.Payload.Trimmed,
		TrustWorkspaceExtensions: sp.Spec.Execution.Agy.TrustWorkspaceExtensions,
		Env:                      env,
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	gaps := []PolicyGap{}
	events := []adapter.Event{}
	addGap := func(knob, requested string, lvl adapter.PolicySlotLevel, secRel bool, reason, msg string) {
		gaps = append(gaps, PolicyGap{
			Knob:             knob,
			Slot:             knob,
			Requested:        requested,
			Level:            lvl,
			SecurityRelevant: secRel,
			Reason:           reason,
			Message:          msg,
		})
		payload := map[string]any{
			"spec_ref":          specRef,
			"slot":              knob,
			"knob":              knob,
			"requested":         requested,
			"level":             string(lvl),
			"security_relevant": secRel,
			"message":           msg,
		}
		if reason != "" {
			payload["reason"] = reason
		}
		events = append(events, adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     now,
			Layer:         adapter.LayerHarness,
			Type:          "policy.gap",
			AgentID:       opts.AgentID,
			SessionID:     opts.SessionID,
			Harness:       desc.HarnessID,
			Trusted:       true,
			Payload:       payload,
		})
	}

	slotLevel := func(slot string) adapter.PolicySlotLevel {
		if lvl, ok := desc.Slots[slot]; ok {
			return lvl
		}
		return adapter.SlotUnsupported
	}

	// Evaluate canonical execution contract knobs against HarnessDescriptor.Slots.
	cp := sp.Spec.Execution.ContextPolicy
	if cp.CompactAt != "" {
		if lvl := slotLevel("compact_at"); lvl == adapter.SlotMeasured || lvl == adapter.SlotUnsupported {
			addGap("compact_at", cp.CompactAt, lvl, false, "",
				fmt.Sprintf("harness %q enforces compact_at as %s; drift will be measured from trajectory logs", desc.HarnessID, lvl))
		}
	}
	if cp.OutputCapShellBytes > 0 {
		if lvl := slotLevel("output_cap"); lvl == adapter.SlotMeasured || lvl == adapter.SlotUnsupported {
			addGap("output_cap", fmt.Sprintf("%dB", cp.OutputCapShellBytes), lvl, false, "",
				fmt.Sprintf("harness %q enforces output_cap as %s", desc.HarnessID, lvl))
		}
	}
	if cp.ReportCapBytes > 0 {
		if lvl := slotLevel("report_cap"); lvl == adapter.SlotMeasured || lvl == adapter.SlotUnsupported {
			addGap("report_cap", fmt.Sprintf("%dB", cp.ReportCapBytes), lvl, false, "",
				fmt.Sprintf("harness %q enforces report_cap as %s", desc.HarnessID, lvl))
		}
	}
	if len(allowedTools) > 0 || len(disallowedTools) > 0 {
		if lvl := slotLevel("tool_allowlist"); lvl == adapter.SlotMeasured || lvl == adapter.SlotUnsupported {
			secRel := len(disallowedTools) > 0
			addGap("tool_allowlist", fmt.Sprintf("allow=%d,deny=%d", len(allowedTools), len(disallowedTools)), lvl, secRel, "",
				fmt.Sprintf("harness %q enforces tool_allowlist as %s", desc.HarnessID, lvl))
		}
	}
	if sp.Spec.Execution.DefaultModel != "" {
		if lvl := slotLevel("model_override"); lvl == adapter.SlotMeasured || lvl == adapter.SlotUnsupported {
			addGap("model_override", sp.Spec.Execution.DefaultModel, lvl, false, "",
				fmt.Sprintf("harness %q enforces model_override as %s", desc.HarnessID, lvl))
		}
	}
	// Check optional slots only when explicitly declared in desc.Slots as measured/unsupported.
	if cp.MemoryFlush {
		if lvl, ok := desc.Slots["memory_flush"]; ok && (lvl == adapter.SlotMeasured || lvl == adapter.SlotUnsupported) {
			addGap("memory_flush", "true", lvl, false, "",
				fmt.Sprintf("harness %q enforces memory_flush as %s", desc.HarnessID, lvl))
		}
	}
	if cp.CacheTTL != "" {
		if lvl, ok := desc.Slots["cache_ttl"]; ok && (lvl == adapter.SlotMeasured || lvl == adapter.SlotUnsupported) {
			addGap("cache_ttl", cp.CacheTTL, lvl, false, "",
				fmt.Sprintf("harness %q enforces cache_ttl as %s", desc.HarnessID, lvl))
		}
	}

	// Security-relevant gap check: workspace_policy (rw_paths/ro_paths/denied_paths) or strict read-only
	// at advisory I0/I1 placement (where no M3 I2+ OS jail exists).
	// File-tool rules are compiled natively into all harnesses, while bash/shell filesystem isolation
	// at I0/I1 cannot be guaranteed without an OS jail -> emit policy.gap with reason="isolation".
	wp := sp.Spec.Execution.WorkspacePolicy
	rwClean, rwWarn := NormalizePathPatterns("execution.workspace_policy.rw_paths", wp.RWPaths)
	roClean, roWarn := NormalizePathPatterns("execution.workspace_policy.ro_paths", wp.ROPaths)
	deniedClean, deniedWarn := NormalizePathPatterns("execution.workspace_policy.denied_paths", wp.DeniedPaths)
	for _, w := range []string{rwWarn, roWarn, deniedWarn} {
		if w != "" {
			warnings = append(warnings, w)
		}
	}
	effRank, _ := isolationRank(effectiveIso)
	isAdvisoryIso := effRank <= 1
	requestsWorkspaceRestriction := len(rwClean) > 0 || len(roClean) > 0 || len(deniedClean) > 0 ||
		strings.EqualFold(strings.TrimSpace(sp.Spec.Payload.PermissionMode), "plan")
	allowsBash := isBashAllowed(allowedTools, disallowedTools, sp.Spec.Payload.PermissionMode)
	if isAdvisoryIso && requestsWorkspaceRestriction {
		if desc.LoopLocation == adapter.LoopLocationWorkspace ||
			(desc.LoopLocation == adapter.LoopLocationControlPlane && allowsBash) {
			isoLabel := effectiveIso
			if isoLabel == "" {
				isoLabel = "I0"
			}
			requested := fmt.Sprintf("isolation=%s rw_paths=%d ro_paths=%d denied_paths=%d bash=%v",
				isoLabel, len(rwClean), len(roClean), len(deniedClean), allowsBash)
			addGap("workspace_policy", requested, adapter.SlotMeasured, true, "isolation",
				fmt.Sprintf("file-tool workspace_policy rules are compiled natively, but bash/shell filesystem isolation at %s on harness %q requires an M3 I2+ OS jail (or disable bash on Mode A / set allow_advisory=true)", isoLabel, desc.HarnessID))
		}
	}

	// Security-relevant gap check (S1): human approval integrity at advisory I0/I1 placement.
	// Same-UID agent bash processes can double-fork/reparent and unset env to attempt Unix socket
	// access without an M3 I2+ OS jail (mount/user namespace hiding api.sock).
	if isAdvisoryIso && reliesOnHumanApproval(sp.Spec.Payload.PermissionMode) {
		isoLabel := effectiveIso
		if isoLabel == "" {
			isoLabel = "I0"
		}
		pmLabel := strings.TrimSpace(sp.Spec.Payload.PermissionMode)
		if pmLabel == "" {
			pmLabel = "default"
		}
		addGap("approval_integrity", fmt.Sprintf("isolation=%s permission_mode=%s", isoLabel, pmLabel), adapter.SlotMeasured, true, "isolation",
			fmt.Sprintf("human approval integrity on harness %q at %s cannot be isolated from same-UID agent bash processes without an M3 I2+ OS jail", desc.HarnessID, isoLabel))
	}

	hasSecurityGap := false
	for _, g := range gaps {
		if g.SecurityRelevant {
			hasSecurityGap = true
			break
		}
	}
	if hasSecurityGap {
		if opts.StrictSecurity && !opts.AllowAdvisory {
			return CompiledPolicy{}, fmt.Errorf("harness %q cannot enforce security-relevant policy constraints at current isolation (pass allow_advisory=true to accept advisory enforcement): %w",
				desc.HarnessID, ErrSecurityPolicyGap)
		}
		if opts.StrictSecurity && opts.AllowAdvisory {
			warnings = append(warnings, fmt.Sprintf("accepted advisory security policy gap on harness %q (allow_advisory=true)", desc.HarnessID))
		}
	}

	return CompiledPolicy{
		SpecRef:   specRef,
		HarnessID: desc.HarnessID,
		Dirty:     sp.Dirty,
		Warnings:  warnings,
		Profile:   profile,
		WorkspacePolicy: WorkspacePolicy{
			RWPaths:     rwClean,
			ROPaths:     roClean,
			DeniedPaths: deniedClean,
		},
		Gaps:   gaps,
		Events: events,
	}, nil
}

func buildMCPConfigJSON(servers []string, trimmed bool) string {
	if len(servers) == 0 {
		if trimmed {
			return `{"mcpServers":{}}`
		}
		return ""
	}
	sorted := append([]string(nil), servers...)
	sort.Strings(sorted)
	m := make(map[string]map[string]any, len(sorted))
	for _, s := range sorted {
		m[s] = map[string]any{"enabled": true}
	}
	b, err := json.Marshal(map[string]any{"mcpServers": m})
	if err != nil {
		return `{"mcpServers":{}}`
	}
	return string(b)
}

func buildSettingsJSON(sp AgentSpec, desc adapter.HarnessDescriptor) string {
	settings := map[string]any{}
	cp := sp.Execution.ContextPolicy
	if cp.CompactAt != "" && desc.Slots["compact_at"] == adapter.SlotNative {
		comp := map[string]any{"compact_at": cp.CompactAt}
		if cp.KeepTail != "" {
			comp["keep_tail"] = cp.KeepTail
		}
		if cp.MemoryFlush {
			comp["memory_flush"] = true
		}
		settings["compaction"] = comp
	}
	if cp.OutputCapShellBytes > 0 && desc.Slots["output_cap"] == adapter.SlotNative {
		settings["tool_output"] = map[string]any{"shell_bytes": cp.OutputCapShellBytes}
	}
	wp := sp.Execution.WorkspacePolicy
	rwPaths := cleanNonEmpty(wp.RWPaths)
	roPaths := cleanNonEmpty(wp.ROPaths)
	deniedPaths := cleanNonEmpty(wp.DeniedPaths)
	if len(rwPaths) > 0 || len(roPaths) > 0 || len(deniedPaths) > 0 {
		wpObj := map[string]any{}
		if len(rwPaths) > 0 {
			wpObj["rw_paths"] = rwPaths
		}
		if len(roPaths) > 0 {
			wpObj["ro_paths"] = roPaths
		}
		if len(deniedPaths) > 0 {
			wpObj["denied_paths"] = deniedPaths
		}
		settings["workspace_policy"] = wpObj
	}
	if desc.HarnessID == HarnessClaudeCode && (len(roPaths) > 0 || len(deniedPaths) > 0) {
		denyRules := buildClaudePermissionDenyRules(roPaths, deniedPaths)
		if len(denyRules) > 0 {
			settings["permissions"] = map[string]any{
				"deny": denyRules,
			}
		}
	}
	if len(settings) == 0 {
		if sp.Payload.Trimmed {
			return `{}`
		}
		return `{}`
	}
	b, err := json.Marshal(settings)
	if err != nil {
		return `{}`
	}
	return string(b)
}

func isolationRank(level string) (int, bool) {
	switch strings.TrimSpace(level) {
	case "", "I0":
		return 0, true
	case "I1":
		return 1, true
	case "I2":
		return 2, true
	case "I3":
		return 3, true
	case "I4":
		return 4, true
	default:
		return 0, false
	}
}

func reliesOnHumanApproval(permissionMode string) bool {
	switch strings.ToLower(strings.TrimSpace(permissionMode)) {
	case "bypasspermissions", "dontask", "plan":
		return false
	default:
		return true
	}
}

func isBashAllowed(allowedTools, disallowedTools []string, permMode string) bool {
	if strings.EqualFold(strings.TrimSpace(permMode), "plan") {
		return false
	}
	for _, d := range disallowedTools {
		switch strings.ToLower(strings.TrimSpace(d)) {
		case "*", "bash", "shell", "execute":
			return false
		}
	}
	if len(allowedTools) == 0 {
		return true
	}
	for _, a := range allowedTools {
		switch strings.ToLower(strings.TrimSpace(a)) {
		case "*", "bash", "shell", "execute":
			return true
		}
	}
	return false
}

func buildClaudePermissionDenyRules(roPaths, deniedPaths []string) []string {
	var rules []string
	for _, raw := range deniedPaths {
		for _, pat := range claudePathPatterns(raw) {
			rules = append(rules,
				fmt.Sprintf("Read(%s)", pat),
				fmt.Sprintf("Edit(%s)", pat),
				fmt.Sprintf("Write(%s)", pat),
			)
		}
	}
	for _, raw := range roPaths {
		for _, pat := range claudePathPatterns(raw) {
			rules = append(rules,
				fmt.Sprintf("Edit(%s)", pat),
				fmt.Sprintf("Write(%s)", pat),
			)
		}
	}
	return dedupePreserveOrder(rules)
}

func claudePathPatterns(raw string) []string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return nil
	}
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.TrimPrefix(p, "./")
	if p == "." || p == "*" || p == "**" {
		return []string{"**"}
	}
	var pats []string
	if strings.HasSuffix(p, "/") {
		base := strings.TrimSuffix(p, "/")
		if base == "" {
			return []string{"**"}
		}
		pat := base + "/**"
		pats = append(pats, pat)
		if !strings.HasPrefix(pat, "**/") && !strings.HasPrefix(pat, "/") {
			pats = append(pats, "**/"+pat)
		}
		return dedupePreserveOrder(pats)
	}
	pats = append(pats, p)
	if !strings.HasPrefix(p, "**/") && !strings.HasPrefix(p, "/") {
		pats = append(pats, "**/"+p)
	}
	if !strings.ContainsAny(p, "*?[") {
		sub := p + "/**"
		pats = append(pats, sub)
		if !strings.HasPrefix(sub, "**/") && !strings.HasPrefix(sub, "/") {
			pats = append(pats, "**/"+sub)
		}
	}
	return dedupePreserveOrder(pats)
}

func cleanNonEmpty(in []string) []string {
	var out []string
	for _, s := range in {
		if v := strings.TrimSpace(s); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func dedupePreserveOrder(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// agyGatewayModels joins the spec's execution.agy.gateway_models and default
// model into agy's comma-separated AGY_LLM_GATEWAY_MODELS (deduplicated, order
// kept), matching remote Mode B; "" when both are empty, so agy then discovers
// models through the gateway's model listing.
func agyGatewayModels(listed []string, defaultModel string) string {
	raw := append(append([]string(nil), listed...), defaultModel)
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		for _, part := range strings.Split(entry, ",") {
			m := strings.TrimSpace(part)
			if m == "" || seen[m] {
				continue
			}
			seen[m] = true
			out = append(out, m)
		}
	}
	return strings.Join(out, ",")
}
