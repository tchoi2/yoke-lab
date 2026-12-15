package opencode

import (
	"testing"

	"github.com/tchoi2/yoke/internal/adapter"
)

func TestDescriptorContract(t *testing.T) {
	d := Descriptor()
	if err := d.Validate(); err != nil {
		t.Fatalf("Descriptor().Validate(): %v", err)
	}
	if d.HarnessID != "opencode" {
		t.Fatalf("HarnessID = %q, want %q", d.HarnessID, "opencode")
	}
	if d.LoopLocation != adapter.LoopLocationWorkspace {
		t.Fatalf("LoopLocation = %q, want %q", d.LoopLocation, adapter.LoopLocationWorkspace)
	}
	if d.InstructionFile != "AGENTS.md" {
		t.Fatalf("InstructionFile = %q, want %q", d.InstructionFile, "AGENTS.md")
	}

	wantSlots := map[string]adapter.PolicySlotLevel{
		"compact_at":       adapter.SlotNative,
		"context_window":   adapter.SlotNative,
		"compaction":       adapter.SlotNative,
		"tool_allowlist":   adapter.SlotNative,
		"output_cap":       adapter.SlotNative,
		"model_override":   adapter.SlotNative,
		"report_cap":       adapter.SlotExtension,
		"workspace_policy": adapter.SlotMeasured,
	}
	for slot, want := range wantSlots {
		if got := d.Slots[slot]; got != want {
			t.Errorf("slot %q = %q, want %q", slot, got, want)
		}
	}

	wantCaps := adapter.Capabilities{
		Steer:               true,
		Interrupt:           true,
		PTYAttach:           true,
		Fork:                true,
		NativeResume:        true,
		PermissionSTDIO:     false,
		RemoteProcTransport: true,
	}
	if d.Capabilities != wantCaps {
		t.Fatalf("Capabilities = %+v, want %+v", d.Capabilities, wantCaps)
	}
}
