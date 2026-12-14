package native

import "github.com/tchoi2/yoke/internal/adapter"

const HarnessID = "yoke-native"

// Descriptor returns the canonical pure-data HarnessDescriptor for yoke's Mode A native Go engine.
func Descriptor() adapter.HarnessDescriptor {
	return adapter.HarnessDescriptor{
		HarnessID:       HarnessID,
		LoopLocation:    adapter.LoopLocationControlPlane,
		InstructionFile: "AGENTS.md",
		Slots: map[string]adapter.PolicySlotLevel{
			"compact_at":       adapter.SlotNative,
			"memory_flush":     adapter.SlotNative,
			"cache_ttl":        adapter.SlotNative,
			"output_cap":       adapter.SlotNative,
			"report_cap":       adapter.SlotNative,
			"tool_allowlist":   adapter.SlotNative,
			"model_override":   adapter.SlotNative,
			"workspace_policy": adapter.SlotNative,
		},
		Capabilities: adapter.Capabilities{
			Steer:           true,
			Interrupt:       true,
			PTYAttach:       true,
			Fork:            true,
			ForkAtTurn:      true,
			NativeResume:    true,
			PermissionSTDIO: true,
			RemoteExecutor:  true,
		},
	}
}
