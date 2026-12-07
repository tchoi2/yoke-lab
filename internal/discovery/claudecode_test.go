package discovery

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDiscoverClaudeCode(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".claude", "sessions")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("100.json", `{"pid":100,"sessionId":"s-live","cwd":"/w/a","kind":"interactive","tmux":"⑂ repo a:@1.%2","name":"live-one","status":"idle","updatedAt":1796450686961}`)
	write("200.json", `{"pid":200,"sessionId":"s-dead","cwd":"/w/b","status":"busy","updatedAt":1796450686961}`)
	write("300.json", `not json`)
	write("100.abcdef.key", `SECRET-MUST-NOT-BE-READ`)

	alive := func(pid int) bool { return pid == 100 }
	got, err := DiscoverClaudeCode(home, alive)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("want 1 live session, got %d: %+v", len(got), got)
	}
	s := got[0]
	if s.Harness != "claude-code" || s.ID != "s-live" || s.PID != 100 || s.Name != "live-one" ||
		s.TmuxTarget != "⑂ repo a:@1.%2" || s.Status != "idle" || s.UpdatedAt.UnixMilli() != 1796450686961 {
		t.Fatalf("bad mapping: %+v", s)
	}
}

func TestDiscoverClaudeCodeMissingDir(t *testing.T) {
	got, err := DiscoverClaudeCode(t.TempDir(), func(int) bool { return true })
	if err != nil || len(got) != 0 {
		t.Fatalf("missing dir should be empty, nil: %v %v", got, err)
	}
}
