package claudecode

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/adapter"
)

func TestNDJSONReaderLargeLineAndCeiling(t *testing.T) {
	// 256 KB single line (far above bufio.Scanner's 64 KB default token limit).
	bigPayload := strings.Repeat("x", 256*1024)
	line1 := `{"type":"assistant","text":"` + bigPayload + `"}`
	line2 := `{"type":"result","result":"ok"}`
	input := "\n" + line1 + "\n\n" + line2

	nr := NewNDJSONReader(strings.NewReader(input))
	got1, err := nr.ReadLine()
	if err != nil {
		t.Fatalf("ReadLine 1: %v", err)
	}
	if string(got1) != line1 {
		t.Fatalf("line 1 mismatch: len=%d want=%d", len(got1), len(line1))
	}

	got2, err := nr.ReadLine()
	if err != nil {
		t.Fatalf("ReadLine 2: %v", err)
	}
	if string(got2) != line2 {
		t.Fatalf("line 2=%q want=%q", string(got2), line2)
	}

	if _, err := nr.ReadLine(); !errors.Is(err, io.EOF) {
		t.Fatalf("ReadLine 3 err=%v, want io.EOF", err)
	}

	// Enforce ceiling (use smaller custom cap to test fast without allocating 16 MB).
	nrSmall := &NDJSONReader{
		r:        NewNDJSONReader(bytes.NewReader([]byte(strings.Repeat("a", 512) + "\n"))).r,
		maxBytes: 128,
	}
	if _, err := nrSmall.ReadLine(); !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("oversized line err=%v, want ErrLineTooLong", err)
	}
}

func TestWireEncoders(t *testing.T) {
	uBytes, err := EncodeUserMessage("hello steer")
	if err != nil {
		t.Fatalf("EncodeUserMessage: %v", err)
	}
	if !bytes.HasSuffix(uBytes, []byte("\n")) {
		t.Fatalf("expected trailing newline")
	}
	var uObj map[string]any
	if err := json.Unmarshal(uBytes, &uObj); err != nil {
		t.Fatalf("unmarshal user: %v", err)
	}
	if uObj["type"] != "user" {
		t.Fatalf("type=%v want user", uObj["type"])
	}

	intBytes, err := EncodeControlInterrupt("req-1")
	if err != nil {
		t.Fatalf("EncodeControlInterrupt: %v", err)
	}
	var cr ControlRequestFrame
	if err := json.Unmarshal(intBytes, &cr); err != nil {
		t.Fatalf("unmarshal interrupt: %v", err)
	}
	if cr.Type != "control_request" || cr.RequestID != "req-1" || cr.Request.Subtype != "interrupt" {
		t.Fatalf("unexpected interrupt frame: %+v", cr)
	}

	origInput := json.RawMessage(`{"command":"ls"}`)
	allowBytes, err := EncodePermissionResponse("perm-1", adapter.PermissionDecision{
		Behavior: adapter.PermissionAllow,
	}, origInput)
	if err != nil {
		t.Fatalf("EncodePermissionResponse allow: %v", err)
	}
	var allowResp ControlResponseFrame
	if err := json.Unmarshal(allowBytes, &allowResp); err != nil {
		t.Fatalf("unmarshal allow: %v", err)
	}
	if allowResp.Response.RequestID != "perm-1" || !strings.Contains(string(allowResp.Response.Response), `"behavior":"allow"`) || !strings.Contains(string(allowResp.Response.Response), `"command":"ls"`) {
		t.Fatalf("unexpected allow response: %s", string(allowBytes))
	}

	denyBytes, err := EncodePermissionResponse("perm-2", adapter.PermissionDecision{
		Behavior: adapter.PermissionDeny,
		Reason:   "not allowed",
	}, origInput)
	if err != nil {
		t.Fatalf("EncodePermissionResponse deny: %v", err)
	}
	if !strings.Contains(string(denyBytes), `"behavior":"deny"`) || !strings.Contains(string(denyBytes), `"message":"not allowed"`) {
		t.Fatalf("unexpected deny response: %s", string(denyBytes))
	}
}

func TestEncodeUserMessageBlocksSendsNoticeAsSeparateContentBlock(t *testing.T) {
	notice := adapter.RenderNoticeBlock("wake", "recreated")
	b, err := EncodeUserMessageBlocks([]string{notice, "do the thing"})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Type    string `json:"type"`
		Message struct {
			Role    string `json:"role"`
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"message"`
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("not a content-block array: %v (%s)", err, b)
	}
	c := got.Message.Content
	if got.Type != "user" || len(c) != 2 || c[0].Type != "text" || c[0].Text != notice || c[1].Text != "do the thing" {
		t.Fatalf("notice must be its own text block ahead of the user block: %s", b)
	}
	single, err := EncodeUserMessageBlocks([]string{"plain"})
	if err != nil || !strings.Contains(string(single), `"content":"plain"`) {
		t.Fatalf("a single block keeps the string form: %s err=%v", single, err)
	}
}
