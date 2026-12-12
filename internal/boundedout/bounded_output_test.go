package boundedout

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsValidSpillIDAndBoundOutputRejectsTraversal(t *testing.T) {
	for _, good := range []string{"call_123", "run-1.log", "abc_DEF.09"} {
		if !IsValidSpillID(good) {
			t.Errorf("IsValidSpillID(%q) = false, want true", good)
		}
	}
	for _, bad := range []string{
		"",
		".",
		"..",
		"../escape",
		"/../../escape",
		`..\escape`,
		"a/b",
		"a..b",
		"bad space",
		"bad\x00nul",
		strings.Repeat("a", 129),
	} {
		if IsValidSpillID(bad) {
			t.Errorf("IsValidSpillID(%q) = true, want false", bad)
		}
	}

	outerDir := t.TempDir()
	innerTmp := filepath.Join(outerDir, "inner-tmp")
	if err := os.MkdirAll(innerTmp, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", innerTmp)

	payload := strings.Repeat("Z", 1024)
	res := BoundOutputWithLimit(payload, "/../../escaped-spill", 64)
	if res.SpillPath != "" {
		_ = os.Remove(res.SpillPath)
		t.Fatalf("BoundOutputWithLimit accepted traversal spillID and wrote %q", res.SpillPath)
	}
	escaped := filepath.Join(outerDir, "escaped-spill.log")
	if _, err := os.Stat(escaped); err == nil {
		_ = os.Remove(escaped)
		t.Fatalf("BoundOutputWithLimit escaped TMPDIR and created %q", escaped)
	}
	if !res.IsTruncated {
		t.Fatalf("expected truncated result")
	}

	// Valid spillID writes strictly inside TMPDIR.
	validRes := BoundOutputWithLimit(payload, "safe_spill_1", 64)
	if validRes.SpillPath == "" {
		t.Fatalf("expected SpillPath for valid spillID")
	}
	defer func() { _ = os.Remove(validRes.SpillPath) }()
	if filepath.Dir(validRes.SpillPath) != filepath.Clean(innerTmp) {
		t.Fatalf("SpillPath %q not inside %q", validRes.SpillPath, innerTmp)
	}
}

func TestBoundOutputLineCapAndDefaultLimit(t *testing.T) {
	innerTmp := t.TempDir()
	t.Setenv("TMPDIR", innerTmp)

	// Under both limits -> untouched.
	ok := BoundOutput("hello\nworld", "no_spill")
	if ok.IsTruncated || ok.SpillPath != "" || ok.Text != "hello\nworld" {
		t.Fatalf("unexpected non-truncated result: %+v", ok)
	}

	// Exceeding MaxOutputLines while under MaxOutputBytes triggers line truncation + spill.
	var sb strings.Builder
	for i := 0; i < MaxOutputLines+50; i++ {
		sb.WriteString("x\n")
	}
	res := BoundOutput(sb.String(), "line_spill")
	if !res.IsTruncated || res.SpillPath == "" {
		t.Fatalf("expected line truncation with spill file, got %+v", res)
	}
	defer func() { _ = os.Remove(res.SpillPath) }()
	if !strings.Contains(res.Text, res.SpillPath) {
		t.Fatalf("expected spill pointer in truncated text, got %q", res.Text)
	}
}
