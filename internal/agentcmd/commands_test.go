package agentcmd

import (
	"strings"
	"testing"
)

func TestParse_WebSurfaceCommandsAndSafety(t *testing.T) {
	t.Run("empty_and_whitespace", func(t *testing.T) {
		for _, in := range []string{"", "   ", "\n\t  "} {
			got := Parse(in, SurfaceWeb)
			if got.Kind != KindEmpty {
				t.Fatalf("Parse(%q) = %q, want %q", in, got.Kind, KindEmpty)
			}
		}
	})

	t.Run("known_non_destructive_slash_commands", func(t *testing.T) {
		cases := []struct {
			in      string
			wantCmd string
			wantKA  KeepAliveAction
		}{
			{"/status", "status", ""},
			{"  /status  ", "status", ""},
			{"/diff", "diff", ""},
			{"/interrupt", "interrupt", ""},
			{"/cancel", "interrupt", ""},
			{"/keepalive", "keepalive", KeepAliveToggle},
			{"/keepalive on", "keepalive", KeepAliveOn},
			{"/keepalive off", "keepalive", KeepAliveOff},
			{"/keepalive true", "keepalive", KeepAliveOn},
			{"/keepalive false", "keepalive", KeepAliveOff},
			{"/help", "help", ""},
		}
		for _, tc := range cases {
			got := Parse(tc.in, SurfaceWeb)
			if got.Kind != KindSlash || got.Command != tc.wantCmd {
				t.Fatalf("Parse(%q) = (%q, %q, err=%q), want (%q, %q)", tc.in, got.Kind, got.Command, got.Error, KindSlash, tc.wantCmd)
			}
			if got.Destructive || got.RequiresConfirm {
				t.Fatalf("Parse(%q) should not be destructive/confirm: %+v", tc.in, got)
			}
			if tc.wantKA != "" && got.KeepAlive != tc.wantKA {
				t.Fatalf("Parse(%q) keepalive=%q want %q", tc.in, got.KeepAlive, tc.wantKA)
			}
		}
	})

	t.Run("destructive_commands_require_confirmation", func(t *testing.T) {
		cases := []struct {
			in          string
			wantCmd     string
			wantArgs    string
			wantConfirm bool
		}{
			{"/promote", "promote", "", true},
			{"/promote feat/demo", "promote", "feat/demo", true},
			{"/retire", "retire", "", true},
			{"/rewind turn:2", "rewind", "turn:2", true},
			{"/rewind turn:2 --code", "rewind", "turn:2 --code", true},
			{"/rewind snap:s1 --conversation", "rewind", "snap:s1 --conversation", true},
			{"/rewind undo", "rewind", "undo", true},
			{"/rewind undo --discard-unsnapshotted", "rewind", "undo --discard-unsnapshotted", true},
			// Bare /rewind is read-only listing of checkpoints (no mutation fired).
			{"/rewind", "rewind", "", false},
		}
		for _, tc := range cases {
			got := Parse(tc.in, SurfaceWeb)
			if got.Kind != KindSlash || got.Command != tc.wantCmd {
				t.Fatalf("Parse(%q) = (%q, %q, err=%q), want (%q, %q)", tc.in, got.Kind, got.Command, got.Error, KindSlash, tc.wantCmd)
			}
			if !got.Destructive {
				t.Fatalf("Parse(%q) Destructive=false, want true", tc.in)
			}
			if got.RequiresConfirm != tc.wantConfirm {
				t.Fatalf("Parse(%q) RequiresConfirm=%v, want %v", tc.in, got.RequiresConfirm, tc.wantConfirm)
			}
			if got.Args != tc.wantArgs {
				t.Fatalf("Parse(%q) Args=%q, want %q", tc.in, got.Args, tc.wantArgs)
			}
		}
	})

	t.Run("unknown_slash_never_becomes_prompt", func(t *testing.T) {
		for _, in := range []string{"/", "/bogus", "/x", "/foo bar", "/detach", "/quit", "/steer hi", "/STATUS"} {
			got := Parse(in, SurfaceWeb)
			if got.Kind != KindUnknownSlash {
				t.Fatalf("Parse(%q) = %q, want %q (must never fall through to prompt)", in, got.Kind, KindUnknownSlash)
			}
			if got.Error == "" {
				t.Fatalf("Parse(%q) expected non-empty error message", in)
			}
		}
	})

	t.Run("invalid_args_on_known_slash_never_become_prompt", func(t *testing.T) {
		for _, in := range []string{
			"/status extra",
			"/diff extra",
			"/help now",
			"/retire now",
			"/interrupt extra",
			"/keepalive maybe",
			"/promote a b",
			"/rewind --bogus",
			"/rewind --code --both turn:1",
			"/rewind --code",
			"/rewind undo turn:1",
			"/rewind --to",
		} {
			got := Parse(in, SurfaceWeb)
			if got.Kind != KindSlashError {
				t.Fatalf("Parse(%q) = %q, want %q", in, got.Kind, KindSlashError)
			}
			if got.Error == "" {
				t.Fatalf("Parse(%q) expected non-empty usage error", in)
			}
		}
	})

	t.Run("double_slash_escapes_literal_leading_slash", func(t *testing.T) {
		cases := []struct {
			in   string
			want string
		}{
			{"//foo", "/foo"},
			{"//status", "/status"},
			{"//", "/"},
			{"///bar", "//bar"},
			{"  //hello world  ", "/hello world"},
		}
		for _, tc := range cases {
			got := Parse(tc.in, SurfaceWeb)
			if got.Kind != KindPrompt || !got.EscapedSlash || got.Text != tc.want {
				t.Fatalf("Parse(%q) = (%q, escaped=%v, text=%q), want (prompt, true, %q)", tc.in, got.Kind, got.EscapedSlash, got.Text, tc.want)
			}
		}
	})

	t.Run("bang_commands_and_unsupported_double_bang", func(t *testing.T) {
		got := Parse("!echo hello world", SurfaceWeb)
		if got.Kind != KindBang || got.Command != "exec" || got.Args != "echo hello world" {
			t.Fatalf("Parse(!echo hello world) = %+v", got)
		}
		got2 := Parse("!  ls -la", SurfaceWeb)
		if got2.Kind != KindBang || got2.Args != "ls -la" {
			t.Fatalf("Parse(!  ls -la) = %+v", got2)
		}
		// !!<cmd> is not yet supported on Web UI and must never become a prompt or exec.
		for _, in := range []string{"!", "!   ", "!!echo hi", "!!ls"} {
			bad := Parse(in, SurfaceWeb)
			if bad.Kind != KindUnsupportedBang || bad.Error == "" {
				t.Fatalf("Parse(%q) = %+v, want KindUnsupportedBang with error", in, bad)
			}
		}
	})

	t.Run("normal_prompts", func(t *testing.T) {
		got := Parse("please check internal/web/web.go", SurfaceWeb)
		if got.Kind != KindPrompt || got.EscapedSlash || got.Text != "please check internal/web/web.go" {
			t.Fatalf("Parse(normal) = %+v", got)
		}
	})
}

func TestSharedCommandTable_TUISyncAndHelpText(t *testing.T) {
	webCmds := CommandsForSurface(SurfaceWeb)
	tuiCmds := CommandsForSurface(SurfaceTUI)
	if len(webCmds) != 8 {
		t.Fatalf("expected 8 canonical Web UI slash commands, got %d: %+v", len(webCmds), webCmds)
	}
	if len(tuiCmds) != 10 {
		t.Fatalf("expected 10 canonical TUI slash commands, got %d: %+v", len(tuiCmds), tuiCmds)
	}

	// Every Web UI command must also exist in TUI with matching canonical name and destructive bit.
	tuiByName := make(map[string]CommandSpec, len(tuiCmds))
	for _, c := range tuiCmds {
		tuiByName[c.Name] = c
	}
	for _, wc := range webCmds {
		tc, ok := tuiByName[wc.Name]
		if !ok {
			t.Fatalf("Web UI command %q missing from TUI surface", wc.Name)
		}
		if tc.Destructive != wc.Destructive {
			t.Fatalf("command %q destructive mismatch between Web (%v) and TUI (%v)", wc.Name, wc.Destructive, tc.Destructive)
		}
	}

	// HelpText covers every command on each surface.
	webHelp := HelpText(SurfaceWeb)
	for _, want := range []string{"/status", "/diff", "/promote", "/rewind", "/interrupt", "/keepalive", "/retire", "/help", "!<cmd>", "//<text>", "[requires confirmation]"} {
		if !strings.Contains(webHelp, want) {
			t.Fatalf("Web HelpText missing %q:\n%s", want, webHelp)
		}
	}
	tuiHelp := HelpText(SurfaceTUI)
	for _, want := range []string{"/status", "/diff", "/promote", "/rewind", "/steer", "/interrupt", "/keepalive", "/retire", "/detach", "/help", "!<cmd>"} {
		if !strings.Contains(tuiHelp, want) {
			t.Fatalf("TUI HelpText missing %q:\n%s", want, tuiHelp)
		}
	}
}
