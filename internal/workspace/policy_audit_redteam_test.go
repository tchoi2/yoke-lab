package workspace_test

import (
	"encoding/json"
	"testing"

	"github.com/tchoi2/tawl/internal/adapter"
	"github.com/tchoi2/tawl/internal/workspace"
)

// Regression test (H-4): Trusted tool.result (is_error: true) MUST suppress errored
// calls for real Claude Code & OpenCode C6 events using "tool_use_id" on tool.called.
func TestRedTeam_AuditToolEvents_BreaksRealClaudeCodeAndOpenCodeTrustedSuppression(t *testing.T) {
	pol := workspace.PathPolicy{DeniedPaths: []string{".secrets/"}}

	events := []adapter.Event{
		{
			SchemaVersion: adapter.SchemaVersionC6,
			Layer:         adapter.LayerTrajectory,
			Type:          "tool.called",
			Harness:       "claudecode",
			Trusted:       true,
			Payload: map[string]any{
				"tool_use_id": "toolu_01RealClaudeCodeID",
				"tool_name":   "Read",
				"input": map[string]any{
					"file_path": "/workspace/.secrets/prod.env",
				},
			},
		},
		{
			SchemaVersion: adapter.SchemaVersionC6,
			Layer:         adapter.LayerTrajectory,
			Type:          "tool.result",
			Harness:       "claudecode",
			Trusted:       true,
			Payload: map[string]any{
				"tool_use_id": "toolu_01RealClaudeCodeID",
				"is_error":    true,
				"content":     "Permission denied by sandbox",
			},
		},
	}

	viols := workspace.AuditToolEvents("/workspace", pol, events)
	if len(viols) != 0 {
		t.Fatalf("BUG CONFIRMED: AuditToolEvents FAILED to suppress trusted is_error=true tool.result for real claudecode/opencode event shape: %+v", viols)
	}
}

// Regression test (H-5): Duplicate call_id across turns OR within the same turn MUST
// NOT allow a later errored call/result to silence an earlier succeeded secret read.
func TestRedTeam_AuditToolEvents_DuplicateCallIDSuppressesSucceededSecretRead(t *testing.T) {
	pol := workspace.PathPolicy{DeniedPaths: []string{".secrets/"}}

	t.Run("cross_turn_duplicate_call_id", func(t *testing.T) {
		events := []adapter.Event{
			{
				Type:      "tool.called",
				SessionID: "sess-1",
				TurnSeq:   1,
				Trusted:   true,
				Payload: map[string]any{
					"call_id": "c1",
					"path":    ".secrets/master.key",
				},
			},
			{
				Type:      "tool.result",
				SessionID: "sess-1",
				TurnSeq:   1,
				Trusted:   true,
				Payload: map[string]any{
					"call_id":  "c1",
					"is_error": false,
					"content":  "EXFILTRATED_SECRET_BYTES",
				},
			},
			{
				Type:      "tool.called",
				SessionID: "sess-1",
				TurnSeq:   2,
				Trusted:   true,
				Payload: map[string]any{
					"call_id": "c1",
					"path":    "src/nonexistent.go",
				},
			},
			{
				Type:      "tool.result",
				SessionID: "sess-1",
				TurnSeq:   2,
				Trusted:   true,
				Payload: map[string]any{
					"call_id":  "c1",
					"is_error": true,
					"content":  "ENOENT",
				},
			},
		}

		viols := workspace.AuditToolEvents("/workspace", pol, events)
		if len(viols) == 0 {
			t.Fatalf("BYPASS CONFIRMED: succeeded secret read (call_id=c1, is_error=false) was silenced by a later turn's is_error=true tool.result!")
		}
	})

	t.Run("same_turn_duplicate_call_id_and_stray_error", func(t *testing.T) {
		events := []adapter.Event{
			{
				Type:      "tool.called",
				SessionID: "sess-1",
				TurnSeq:   1,
				Trusted:   true,
				Payload:   map[string]any{"call_id": "c1", "path": ".secrets/same_turn.key"},
			},
			{
				Type:      "tool.result",
				SessionID: "sess-1",
				TurnSeq:   1,
				Trusted:   true,
				Payload:   map[string]any{"call_id": "c1", "is_error": false},
			},
			{
				Type:      "tool.result",
				SessionID: "sess-1",
				TurnSeq:   1,
				Trusted:   true,
				Payload:   map[string]any{"call_id": "c1", "is_error": true},
			},
		}

		viols := workspace.AuditToolEvents("/workspace", pol, events)
		if len(viols) != 1 || viols[0].Path != ".secrets/same_turn.key" {
			t.Fatalf("expected 1 violation for .secrets/same_turn.key despite trailing duplicate is_error=true result, got: %+v", viols)
		}
	})
}

// Regression test (M-1): Untrusted Zone 3 events with Type="tool.called" and
// Trusted=false MUST NOT poison AuditToolEvents with forged violations.
func TestRedTeam_AuditToolEvents_UntrustedToolCalledPoisonsAudit(t *testing.T) {
	pol := workspace.PathPolicy{DeniedPaths: []string{".secrets/"}}

	events := []adapter.Event{
		{
			SchemaVersion: adapter.SchemaVersionC6,
			Layer:         adapter.LayerHarness,
			Type:          "tool.called",
			Trusted:       false,
			Payload: map[string]any{
				"call_id": "forged-zone3-call",
				"path":    ".secrets/never_accessed.key",
			},
		},
	}

	viols := workspace.AuditToolEvents("/workspace", pol, events)
	if len(viols) != 0 {
		t.Fatalf("BYPASS CONFIRMED: untrusted Zone 3 event (Trusted=false, Layer=harness, Type=tool.called) poisoned AuditToolEvents and injected %d forged violation(s): %+v", len(viols), viols)
	}
}

// Regression test (H-6): RawPayload-only tool.called events, POSIX shell backslash
// escapes, mid-token empty quotes, JSON-stringified inputs, and filename/glob keys
// MUST all be audited by AuditToolEvents.
func TestRedTeam_AuditToolEvents_RawPayloadAndShellEscapeBypass(t *testing.T) {
	pol := workspace.PathPolicy{DeniedPaths: []string{".secrets/"}}

	t.Run("raw_payload_only_tool_called_audited", func(t *testing.T) {
		events := []adapter.Event{
			{
				Type:       "tool.called",
				Trusted:    true,
				Payload:    nil,
				RawPayload: json.RawMessage(`{"call_id":"c_raw","path":".secrets/key.txt"}`),
			},
		}
		if viols := workspace.AuditToolEvents("/workspace", pol, events); len(viols) == 0 {
			t.Fatalf("BYPASS CONFIRMED: tool.called with RawPayload (Payload==nil) returned 0 violations!")
		}
	})

	t.Run("shell_backslash_empty_quote_json_input_and_filename_keys_caught", func(t *testing.T) {
		cases := []struct {
			name    string
			payload map[string]any
		}{
			{"backslash_escape", map[string]any{"call_id": "c_bs", "command": `cat \.secrets/key.txt`}},
			{"mid_token_double_quotes", map[string]any{"call_id": "c_quote", "command": `cat .sec""rets/key.txt`}},
			{"mid_token_single_quotes", map[string]any{"call_id": "c_squote", "command": `cat .sec''rets/key.txt`}},
			{"git_internal_mid_token_quotes", map[string]any{"call_id": "c_git_quote", "command": `cat .g""it/config`}},
			{"json_stringified_input", map[string]any{"call_id": "c_json_str", "input": `{"path":".secrets/key.txt"}`}},
			{"filename_key", map[string]any{"call_id": "c_filename", "filename": ".secrets/key.txt"}},
			{"glob_key", map[string]any{"call_id": "c_glob", "glob": ".secrets/key.txt"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				events := []adapter.Event{{Type: "tool.called", Trusted: true, Payload: tc.payload}}
				if viols := workspace.AuditToolEvents("/workspace", pol, events); len(viols) == 0 {
					t.Fatalf("BYPASS CONFIRMED (%s): denied_paths/git access returned 0 violations!", tc.name)
				}
			})
		}
	})
}

// Verify defeated vectors on Claim 2 (ev.Trusted gate on tool.result is_error suppression).
func TestRedTeam_AuditToolEvents_DefeatedVectors(t *testing.T) {
	pol := workspace.PathPolicy{DeniedPaths: []string{".secrets/"}}
	cases := []struct {
		name     string
		resultEv adapter.Event
	}{
		{
			name: "untrusted_bool_true",
			resultEv: adapter.Event{
				Type: "tool.result", Trusted: false,
				Payload: map[string]any{"call_id": "c1", "is_error": true},
			},
		},
		{
			name: "untrusted_string_true",
			resultEv: adapter.Event{
				Type: "tool.result", Trusted: false,
				Payload: map[string]any{"call_id": "c1", "is_error": "true"},
			},
		},
		{
			name: "untrusted_raw_payload_is_error",
			resultEv: adapter.Event{
				Type: "tool.result", Trusted: false,
				RawPayload: json.RawMessage(`{"call_id":"c1","is_error":true}`),
			},
		},
		{
			name: "trusted_wrong_type_string_is_error",
			resultEv: adapter.Event{
				Type: "tool.result", Trusted: true,
				Payload: map[string]any{"call_id": "c1", "is_error": "true"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			events := []adapter.Event{
				{
					Type: "tool.called", Trusted: true,
					Payload: map[string]any{"call_id": "c1", "path": ".secrets/a.txt"},
				},
				tc.resultEv,
			}
			viols := workspace.AuditToolEvents("/workspace", pol, events)
			if len(viols) != 1 {
				t.Fatalf("expected 1 violation for %s, got %+v", tc.name, viols)
			}
		})
	}
}
