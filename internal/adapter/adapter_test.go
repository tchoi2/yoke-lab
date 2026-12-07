package adapter

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

type stubAdapter struct {
	desc HarnessDescriptor
}

func (s *stubAdapter) Descriptor() HarnessDescriptor                                      { return s.desc }
func (s *stubAdapter) StartOrWake(context.Context, StartOrWakeReq) (StartOrWakeResp, error) { return StartOrWakeResp{}, nil }
func (s *stubAdapter) RunTask(context.Context, RunTaskReq, EventSink) (TaskOutcome, error) { return TaskOutcome{}, nil }
func (s *stubAdapter) Deliver(context.Context, DeliverReq) error                           { return nil }
func (s *stubAdapter) Interrupt(context.Context, string, int) error                        { return nil }
func (s *stubAdapter) CancelTask(context.Context, string, string) error                    { return nil }
func (s *stubAdapter) Terminate(context.Context, string) error                             { return nil }
func (s *stubAdapter) RespondPermission(context.Context, PermissionDecision) error         { return nil }
func (s *stubAdapter) Sleep(context.Context, string) error                                 { return nil }
func (s *stubAdapter) AttachPTY(context.Context, AttachPTYReq) error                       { return nil }
func (s *stubAdapter) Fork(context.Context, ForkReq) (ForkResp, error)                     { return ForkResp{}, nil }

func TestCapReportBoundsHeadTailAndUTF8(t *testing.T) {
	short := "short report"
	got, truncated := CapReport(short, 0)
	if truncated || got != short {
		t.Fatalf("short report: truncated=%v got=%q", truncated, got)
	}

	// Default cap (0 -> 2048), 25% head / 75% tail.
	headMark := "HEAD_START_" + strings.Repeat("A", 1200)
	mid := strings.Repeat("M", 4000)
	tailMark := strings.Repeat("Z", 1800) + "_TAIL_END"
	big := headMark + mid + tailMark

	capped, truncated := CapReport(big, 0)
	if !truncated {
		t.Fatalf("expected truncation for %d-byte report", len(big))
	}
	if len(capped) > DefaultReportCapBytes {
		t.Fatalf("len(capped)=%d > default %d", len(capped), DefaultReportCapBytes)
	}
	if !strings.HasPrefix(capped, "HEAD_START_") {
		t.Fatalf("expected head preserved, got prefix %q", capped[:32])
	}
	if !strings.HasSuffix(capped, "_TAIL_END") {
		t.Fatalf("expected tail preserved, got suffix %q", capped[len(capped)-32:])
	}
	if !strings.Contains(capped, "truncated") {
		t.Fatalf("expected truncation marker in capped report")
	}

	// Check 25/75 ratio approximately: tail after marker should be ~3x head before marker.
	markerIdx := strings.Index(capped, "\n\n[... truncated ")
	if markerIdx <= 0 {
		t.Fatalf("missing truncation marker")
	}
	endMarkerIdx := strings.Index(capped[markerIdx:], "...]\n\n")
	headBytes := markerIdx
	tailBytes := len(capped) - (markerIdx + endMarkerIdx + len("...]\n\n"))
	if tailBytes < headBytes*2 || tailBytes > headBytes*4 {
		t.Fatalf("unexpected head/tail split: head=%d tail=%d", headBytes, tailBytes)
	}

	// Clamp below MinReportCapBytes (2048) -> 2048.
	smallCap, truncSmall := CapReport(strings.Repeat("x", 3000), 100)
	if !truncSmall || len(smallCap) > MinReportCapBytes || len(smallCap) < 1900 {
		t.Fatalf("clamped min cap len=%d trunc=%v", len(smallCap), truncSmall)
	}

	// Clamp above MaxReportCapBytes (8192) -> 8192.
	largeCap, truncLarge := CapReport(strings.Repeat("y", 12000), 65536)
	if !truncLarge || len(largeCap) > MaxReportCapBytes || len(largeCap) < 8000 {
		t.Fatalf("clamped max cap len=%d trunc=%v", len(largeCap), truncLarge)
	}

	// Multi-byte UTF-8 boundary preservation (4-byte runes).
	emoji := strings.Repeat("🔥", 1000) // 4000 bytes
	cappedUTF8, truncUTF8 := CapReport(emoji, 2048)
	if !truncUTF8 || len(cappedUTF8) > 2048 || !utf8.ValidString(cappedUTF8) {
		t.Fatalf("invalid UTF-8 after CapReport: len=%d valid=%v", len(cappedUTF8), utf8.ValidString(cappedUTF8))
	}
}

func TestLoadDescriptorOverride(t *testing.T) {
	tmp := t.TempDir()
	goodPath := filepath.Join(tmp, "override.json")
	goodJSON := `{
		"harness_id": "claude-code",
		"loop_location": "workspace",
		"instruction_file": "CLAUDE.md",
		"slots": {
			"compact_at": "measured",
			"tool_allowlist": "native"
		},
		"capabilities": {
			"steer": true,
			"interrupt": true,
			"pty_attach": true,
			"fork": true,
			"native_resume": true,
			"permission_stdio": true
		}
	}`
	if err := os.WriteFile(goodPath, []byte(goodJSON), 0o600); err != nil {
		t.Fatalf("write override: %v", err)
	}
	d, err := LoadDescriptorOverride(goodPath)
	if err != nil {
		t.Fatalf("LoadDescriptorOverride: %v", err)
	}
	if d.HarnessID != "claude-code" || d.Slots["compact_at"] != SlotMeasured || !d.Capabilities.Steer {
		t.Fatalf("unexpected descriptor: %+v", d)
	}

	badPath := filepath.Join(tmp, "bad.json")
	if err := os.WriteFile(badPath, []byte(`{"harness_id":"x","slots":{"a":"bogus"}}`), 0o600); err != nil {
		t.Fatalf("write bad: %v", err)
	}
	if _, err := LoadDescriptorOverride(badPath); err == nil {
		t.Fatalf("expected validation error for bogus slot level")
	}

	if _, err := LoadDescriptorOverride(filepath.Join(tmp, "missing.json")); err == nil {
		t.Fatalf("expected error for missing file")
	}
}

func TestRegistryRegisterLookupAndOverride(t *testing.T) {
	reg := NewRegistry()
	a1 := &stubAdapter{desc: HarnessDescriptor{
		HarnessID:       "claude-code",
		LoopLocation:    LoopLocationWorkspace,
		InstructionFile: "CLAUDE.md",
		Slots:           map[string]PolicySlotLevel{"model_override": SlotNative},
		Capabilities:    Capabilities{Steer: true},
	}}
	a2 := &stubAdapter{desc: HarnessDescriptor{
		HarnessID:       "alpha-cli",
		LoopLocation:    LoopLocationWorkspace,
		InstructionFile: "AGENTS.md",
		Slots:           map[string]PolicySlotLevel{"model_override": SlotMeasured},
	}}

	if err := reg.Register(a1); err != nil {
		t.Fatalf("Register a1: %v", err)
	}
	if err := reg.Register(a1); err == nil {
		t.Fatalf("expected error on duplicate registration")
	}
	if err := reg.Register(a2); err != nil {
		t.Fatalf("Register a2: %v", err)
	}

	gotA, ok := reg.Adapter("claude-code")
	if !ok || gotA != a1 {
		t.Fatalf("Adapter lookup failed: ok=%v", ok)
	}

	// Returned descriptor is cloned so caller mutation does not corrupt registry.
	d, ok := reg.Descriptor("claude-code")
	if !ok {
		t.Fatalf("Descriptor lookup failed")
	}
	d.Slots["model_override"] = SlotUnsupported
	d2, _ := reg.Descriptor("claude-code")
	if d2.Slots["model_override"] != SlotNative {
		t.Fatalf("registry descriptor mutated through caller clone")
	}

	// RegisterDescriptor applies override.
	override := d2.Clone()
	override.Slots["compact_at"] = SlotExtension
	if err := reg.RegisterDescriptor(override); err != nil {
		t.Fatalf("RegisterDescriptor override: %v", err)
	}
	d3, _ := reg.Descriptor("claude-code")
	if d3.Slots["compact_at"] != SlotExtension {
		t.Fatalf("expected override slot compact_at=extension, got %+v", d3.Slots)
	}

	ids := reg.ListHarnessIDs()
	if len(ids) != 2 || ids[0] != "alpha-cli" || ids[1] != "claude-code" {
		t.Fatalf("unexpected sorted ids: %v", ids)
	}
	descs := reg.ListDescriptors()
	if len(descs) != 2 || descs[0].HarnessID != "alpha-cli" || descs[1].HarnessID != "claude-code" {
		t.Fatalf("unexpected sorted descriptors: %+v", descs)
	}
}
