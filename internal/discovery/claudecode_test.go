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
	write("100.json", `{"pid":100,"sessionId":"s-live","cwd":"/w/myrepo","kind":"interactive","entrypoint":"cli","tmux":"myrepo:@1.%2","name":"live-one","status":"idle","updatedAt":1796450686961}`)
	write("200.json", `{"pid":200,"sessionId":"s-dead","cwd":"/w/other","status":"busy","updatedAt":1796450686961}`)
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
		s.TmuxTarget != "myrepo:@1.%2" || s.Status != "idle" || s.Entrypoint != "cli" ||
		s.WaitingFor != "" || s.Headless || s.UpdatedAt.UnixMilli() != 1796450686961 {
		t.Fatalf("bad mapping: %+v", s)
	}
}

func TestDiscoverClaudeCodeTable(t *testing.T) {
	cases := []struct {
		name           string
		body           string
		wantID         string
		wantStatus     string
		wantWaitingFor string
		wantEntrypoint string
		wantHeadless   bool
		wantTmux       string
	}{
		{
			name:           "interactive idle",
			body:           `{"pid":101,"sessionId":"s-idle","cwd":"/w/myrepo","kind":"interactive","entrypoint":"cli","tmux":"myrepo:@1.%2","name":"feature-x","status":"idle","updatedAt":1796450686961}`,
			wantID:         "s-idle",
			wantStatus:     "idle",
			wantEntrypoint: "cli",
			wantHeadless:   false,
			wantTmux:       "myrepo:@1.%2",
		},
		{
			name:           "interactive waiting",
			body:           `{"pid":102,"sessionId":"s-wait","cwd":"/w/myrepo","kind":"interactive","entrypoint":"cli","tmux":"myrepo:@2.%5","name":"feature-x-wait","status":"waiting","waitingFor":"permission prompt","updatedAt":1796450686962}`,
			wantID:         "s-wait",
			wantStatus:     "waiting",
			wantWaitingFor: "permission prompt",
			wantEntrypoint: "cli",
			wantHeadless:   false,
			wantTmux:       "myrepo:@2.%5",
		},
		{
			name:           "sdk-cli headless with inherited tmux",
			body:           `{"pid":103,"sessionId":"s-sdk","cwd":"/w/myrepo","kind":"interactive","entrypoint":"sdk-cli","tmux":"myrepo:@1.%9","name":"worker-1","status":"idle","updatedAt":1796450686963}`,
			wantID:         "s-sdk",
			wantStatus:     "idle",
			wantEntrypoint: "sdk-cli",
			wantHeadless:   true,
			wantTmux:       "myrepo:@1.%9",
		},
		{
			name:           "non-interactive kind",
			body:           `{"pid":104,"sessionId":"s-bg","cwd":"/w/myrepo","kind":"background","entrypoint":"cli","name":"bg-1","status":"busy","updatedAt":1796450686964}`,
			wantID:         "s-bg",
			wantStatus:     "busy",
			wantEntrypoint: "cli",
			wantHeadless:   true,
		},
		{
			name:       "minimal optional fields omitted",
			body:       `{"pid":105,"sessionId":"s-min","cwd":"/w/myrepo","status":"idle","startedAt":1796450686965}`,
			wantID:     "s-min",
			wantStatus: "idle",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			dir := filepath.Join(home, ".claude", "sessions")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "100.json"), []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "100.secret.key"), []byte("DO-NOT-OPEN"), 0o000); err != nil {
				t.Fatal(err)
			}
			got, err := DiscoverClaudeCode(home, func(int) bool { return true })
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 {
				t.Fatalf("want 1 session, got %d: %+v", len(got), got)
			}
			s := got[0]
			if s.ID != tc.wantID || s.Status != tc.wantStatus || s.WaitingFor != tc.wantWaitingFor ||
				s.Entrypoint != tc.wantEntrypoint || s.Headless != tc.wantHeadless || s.TmuxTarget != tc.wantTmux {
				t.Fatalf("got %+v, want id=%q status=%q waitingFor=%q entrypoint=%q headless=%v tmux=%q",
					s, tc.wantID, tc.wantStatus, tc.wantWaitingFor, tc.wantEntrypoint, tc.wantHeadless, tc.wantTmux)
			}
		})
	}
}

func TestDiscoverClaudeCodeMissingDir(t *testing.T) {
	got, err := DiscoverClaudeCode(t.TempDir(), func(int) bool { return true })
	if err != nil || len(got) != 0 {
		t.Fatalf("missing dir should be empty, nil: %v %v", got, err)
	}
}
