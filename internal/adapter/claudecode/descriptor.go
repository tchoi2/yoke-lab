package claudecode

import "github.com/tchoi2/tawl/internal/adapter"

const HarnessID = "claude-code"

// Descriptor returns the pure-data HarnessDescriptor for Claude Code (Mode B).
func Descriptor() adapter.HarnessDescriptor {
	return adapter.HarnessDescriptor{
		HarnessID:       HarnessID,
		LoopLocation:    adapter.LoopLocationWorkspace,
		InstructionFile: "CLAUDE.md",
		Slots: map[string]adapter.PolicySlotLevel{
			"compact_at":       adapter.SlotMeasured,
			"output_cap":       adapter.SlotExtension,
			"report_cap":       adapter.SlotExtension,
			"tool_allowlist":   adapter.SlotNative,
			"model_override":   adapter.SlotNative,
			"workspace_policy": adapter.SlotMeasured,
		},
		Capabilities: adapter.Capabilities{
			Steer:               true,
			Interrupt:           true,
			PTYAttach:           true,
			Fork:                true,
			NativeResume:        true,
			PermissionSTDIO:     true,
			RemoteProcTransport: true,
		},
	}
}
