package sessionbundle

import (
	"fmt"
	"slices"
	"strings"

	"github.com/tchoi2/yoke/internal/spec"
)

// PolicyDiffEntry describes one security-relevant field difference between the
// importer's default compiled policy and a bundled spec's compiled policy.
type PolicyDiffEntry struct {
	Field    string `json:"field"`
	Baseline string `json:"baseline"`
	Bundled  string `json:"bundled"`
}

// CompiledPolicyDiff summarizes the compiled policy diff when reviewing or accepting a bundled spec.
type CompiledPolicyDiff struct {
	BaselineSpecRef string            `json:"baseline_spec_ref"`
	BundledSpecRef  string            `json:"bundled_spec_ref"`
	Changes         []PolicyDiffEntry `json:"changes"`
}

// FormatText returns a human-readable ASCII summary of the compiled policy diff.
func (d CompiledPolicyDiff) FormatText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Compiled policy diff (%s -> %s):\n", d.BaselineSpecRef, d.BundledSpecRef)
	if len(d.Changes) == 0 {
		b.WriteString("  (no compiled policy differences)\n")
		return b.String()
	}
	for _, c := range d.Changes {
		fmt.Fprintf(&b, "  - %s: %s -> %s\n", c.Field, c.Baseline, c.Bundled)
	}
	return b.String()
}

// DiffCompiledPolicies compares a baseline spec/compiled policy (importer default) against
// a bundled spec/compiled policy across isolation, egress, tools, paths, MCP, spawning, and budget.
func DiffCompiledPolicies(
	baselineSpec spec.IndexedSpec,
	baselineCompiled spec.CompiledPolicy,
	bundledSpec spec.IndexedSpec,
	bundledCompiled spec.CompiledPolicy,
) CompiledPolicyDiff {
	diff := CompiledPolicyDiff{
		BaselineSpecRef: baselineCompiled.SpecRef,
		BundledSpecRef:  bundledCompiled.SpecRef,
	}
	add := func(field, a, b string) {
		if a != b {
			diff.Changes = append(diff.Changes, PolicyDiffEntry{
				Field:    field,
				Baseline: a,
				Bundled:  b,
			})
		}
	}
	fmtSlice := func(xs []string) string {
		if len(xs) == 0 {
			return "[]"
		}
		cp := append([]string(nil), xs...)
		slices.Sort(cp)
		return "[" + strings.Join(cp, ", ") + "]"
	}

	add("execution.min_isolation", baselineSpec.Spec.Execution.MinIsolation, bundledSpec.Spec.Execution.MinIsolation)
	add("execution.egress", baselineSpec.Spec.Execution.Egress, bundledSpec.Spec.Execution.Egress)
	add("execution.may_spawn", fmt.Sprintf("%v", baselineSpec.Spec.Execution.MaySpawn), fmt.Sprintf("%v", bundledSpec.Spec.Execution.MaySpawn))
	add("execution.max_depth", fmt.Sprintf("%d", baselineSpec.Spec.Execution.MaxDepth), fmt.Sprintf("%d", bundledSpec.Spec.Execution.MaxDepth))
	add("execution.max_fanout.active", fmt.Sprintf("%d", baselineSpec.Spec.Execution.MaxFanout.Active), fmt.Sprintf("%d", bundledSpec.Spec.Execution.MaxFanout.Active))
	add("execution.max_fanout.total", fmt.Sprintf("%d", baselineSpec.Spec.Execution.MaxFanout.Total), fmt.Sprintf("%d", bundledSpec.Spec.Execution.MaxFanout.Total))
	add("execution.harnesses", fmtSlice(baselineSpec.Spec.Execution.Harnesses), fmtSlice(bundledSpec.Spec.Execution.Harnesses))
	add("execution.capabilities", fmtSlice(baselineSpec.Spec.Execution.Capabilities), fmtSlice(bundledSpec.Spec.Execution.Capabilities))
	add("execution.lifecycle.idle_warm_grace", baselineSpec.Spec.Execution.Lifecycle.IdleWarmGrace, bundledSpec.Spec.Execution.Lifecycle.IdleWarmGrace)
	add("execution.lifecycle.sleep_to_hibernate", baselineSpec.Spec.Execution.Lifecycle.SleepToHibernate, bundledSpec.Spec.Execution.Lifecycle.SleepToHibernate)
	add("execution.lifecycle.min_sleep_tier", baselineSpec.Spec.Execution.Lifecycle.MinSleepTier, bundledSpec.Spec.Execution.Lifecycle.MinSleepTier)
	add("execution.lifecycle.max_sleep_tier", baselineSpec.Spec.Execution.Lifecycle.MaxSleepTier, bundledSpec.Spec.Execution.Lifecycle.MaxSleepTier)
	add("execution.sleep.cold_after", baselineSpec.Spec.Execution.Sleep.ColdAfter, bundledSpec.Spec.Execution.Sleep.ColdAfter)
	add("execution.lifecycle.wake_mode", baselineSpec.Spec.Execution.Lifecycle.WakeMode, bundledSpec.Spec.Execution.Lifecycle.WakeMode)
	add("execution.snapshot.ignore", fmtSlice(baselineSpec.Spec.Execution.Snapshot.Ignore), fmtSlice(bundledSpec.Spec.Execution.Snapshot.Ignore))
	add("execution.snapshot.no_default_ignore", fmt.Sprintf("%v", baselineSpec.Spec.Execution.Snapshot.NoDefaultIgnore), fmt.Sprintf("%v", bundledSpec.Spec.Execution.Snapshot.NoDefaultIgnore))
	add("execution.snapshot.retain", fmt.Sprintf("%d", baselineSpec.Spec.Execution.Snapshot.Retain), fmt.Sprintf("%d", bundledSpec.Spec.Execution.Snapshot.Retain))
	add("execution.sandbox.setup_script", baselineSpec.Spec.Execution.Sandbox.SetupScript, bundledSpec.Spec.Execution.Sandbox.SetupScript)
	add("execution.sandbox.setup_timeout", baselineSpec.Spec.Execution.Sandbox.SetupTimeout, bundledSpec.Spec.Execution.Sandbox.SetupTimeout)
	add("execution.blocked_routing.input", baselineSpec.Spec.Execution.BlockedRouting.Input, bundledSpec.Spec.Execution.BlockedRouting.Input)
	add("execution.blocked_routing.approval", baselineSpec.Spec.Execution.BlockedRouting.Approval, bundledSpec.Spec.Execution.BlockedRouting.Approval)
	add("execution.blocked_routing.auth", baselineSpec.Spec.Execution.BlockedRouting.Auth, bundledSpec.Spec.Execution.BlockedRouting.Auth)
	add("execution.context_policy.compact_at", baselineSpec.Spec.Execution.ContextPolicy.CompactAt, bundledSpec.Spec.Execution.ContextPolicy.CompactAt)
	add("execution.context_policy.keep_tail", baselineSpec.Spec.Execution.ContextPolicy.KeepTail, bundledSpec.Spec.Execution.ContextPolicy.KeepTail)
	add("execution.context_policy.memory_flush", fmt.Sprintf("%v", baselineSpec.Spec.Execution.ContextPolicy.MemoryFlush), fmt.Sprintf("%v", bundledSpec.Spec.Execution.ContextPolicy.MemoryFlush))
	add("execution.context_policy.report_cap_bytes", fmt.Sprintf("%d", baselineSpec.Spec.Execution.ContextPolicy.ReportCapBytes), fmt.Sprintf("%d", bundledSpec.Spec.Execution.ContextPolicy.ReportCapBytes))
	add("execution.context_policy.output_cap_shell_bytes", fmt.Sprintf("%d", baselineSpec.Spec.Execution.ContextPolicy.OutputCapShellBytes), fmt.Sprintf("%d", bundledSpec.Spec.Execution.ContextPolicy.OutputCapShellBytes))
	add("execution.context_policy.cache_ttl", baselineSpec.Spec.Execution.ContextPolicy.CacheTTL, bundledSpec.Spec.Execution.ContextPolicy.CacheTTL)
	add("payload.instructions_file", baselineSpec.Spec.Payload.InstructionsFile, bundledSpec.Spec.Payload.InstructionsFile)
	add("payload.instructions", strings.TrimSpace(baselineSpec.Spec.Payload.Instructions), strings.TrimSpace(bundledSpec.Spec.Payload.Instructions))
	add("payload.skills", fmtSlice(baselineSpec.Spec.Payload.Skills), fmtSlice(bundledSpec.Spec.Payload.Skills))
	add("payload.trimmed", fmt.Sprintf("%v", baselineSpec.Spec.Payload.Trimmed), fmt.Sprintf("%v", bundledSpec.Spec.Payload.Trimmed))
	add("profile.model", baselineCompiled.Profile.Model, bundledCompiled.Profile.Model)
	add("profile.permission_mode", baselineCompiled.Profile.PermissionMode, bundledCompiled.Profile.PermissionMode)
	add("profile.allowed_tools", fmtSlice(baselineCompiled.Profile.AllowedTools), fmtSlice(bundledCompiled.Profile.AllowedTools))
	add("profile.disallowed_tools", fmtSlice(baselineCompiled.Profile.DisallowedTools), fmtSlice(bundledCompiled.Profile.DisallowedTools))
	add("profile.mcp_config", baselineCompiled.Profile.MCPConfigJSON, bundledCompiled.Profile.MCPConfigJSON)
	add("workspace.rw_paths", fmtSlice(baselineCompiled.WorkspacePolicy.RWPaths), fmtSlice(bundledCompiled.WorkspacePolicy.RWPaths))
	add("workspace.ro_paths", fmtSlice(baselineCompiled.WorkspacePolicy.ROPaths), fmtSlice(bundledCompiled.WorkspacePolicy.ROPaths))
	add("workspace.denied_paths", fmtSlice(baselineCompiled.WorkspacePolicy.DeniedPaths), fmtSlice(bundledCompiled.WorkspacePolicy.DeniedPaths))
	add("budget.usd_per_task", fmt.Sprintf("%.2f", baselineSpec.Spec.Execution.Budget.USDPerTask), fmt.Sprintf("%.2f", bundledSpec.Spec.Execution.Budget.USDPerTask))
	add("budget.carve_from_parent", fmt.Sprintf("%v", baselineSpec.Spec.Execution.Budget.CarveFromParent), fmt.Sprintf("%v", bundledSpec.Spec.Execution.Budget.CarveFromParent))
	return diff
}
