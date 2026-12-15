package agy

import "github.com/tchoi2/yoke/internal/adapter"

const HarnessID = "agy"

// Descriptor returns the pure-data HarnessDescriptor for the Antigravity CLI (agy).
func Descriptor() adapter.HarnessDescriptor {
	return adapter.HarnessDescriptor{
		HarnessID:       HarnessID,
		LoopLocation:    adapter.LoopLocationWorkspace,
		InstructionFile: "AGENTS.md",
		Slots: map[string]adapter.PolicySlotLevel{
			"compact_at":       adapter.SlotMeasured,
			"output_cap":       adapter.SlotMeasured,
			"report_cap":       adapter.SlotExtension,
			"tool_allowlist":   adapter.SlotNative,
			"model_override":   adapter.SlotNative,
			"workspace_policy": adapter.SlotMeasured,
		},
		Capabilities: adapter.Capabilities{
			Steer:               false,
			Interrupt:           true,
			PTYAttach:           false,
			Fork:                false,
			NativeResume:        true,
			PermissionSTDIO:     false,
			RemoteProcTransport: true,
		},
	}
}
