package opencode

import "github.com/tchoi2/yoke/internal/adapter"

const HarnessID = "opencode"

// Descriptor returns the pure-data HarnessDescriptor for opencode (Mode B).
func Descriptor() adapter.HarnessDescriptor {
	return adapter.HarnessDescriptor{
		HarnessID:       HarnessID,
		LoopLocation:    adapter.LoopLocationWorkspace,
		InstructionFile: "AGENTS.md",
		Slots: map[string]adapter.PolicySlotLevel{
			"compact_at":       adapter.SlotNative,
			"context_window":   adapter.SlotNative,
			"compaction":       adapter.SlotNative,
			"tool_allowlist":   adapter.SlotNative,
			"output_cap":       adapter.SlotNative,
			"model_override":   adapter.SlotNative,
			"report_cap":       adapter.SlotExtension,
			"workspace_policy": adapter.SlotMeasured,
		},
		Capabilities: adapter.Capabilities{
			Steer:               true,
			Interrupt:           true,
			PTYAttach:           true,
			Fork:                true,
			NativeResume:        true,
			PermissionSTDIO:     false, // Permissions are mediated via HTTP permission endpoint locally; opencode.json permissions[] remotely.
			RemoteProcTransport: true,
		},
	}
}
