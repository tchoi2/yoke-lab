package agy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSeedAndSyncIsolatedHomeOAuth(t *testing.T) {
	hostHome := t.TempDir()
	isoHome := t.TempDir()

	hostCLIDir := filepath.Join(hostHome, ".gemini", "antigravity-cli")
	if err := os.MkdirAll(hostCLIDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostCLIDir, "antigravity-oauth-token"), []byte("tok-v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostCLIDir, "installation_id"), []byte("inst-123"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostCLIDir, "unrelated-secret.txt"), []byte("do-not-copy"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := WipeIsolatedHomeAllowlist(isoHome, ""); err != nil {
		t.Fatal(err)
	}
	if err := SeedIsolatedHomeOAuth(hostHome, isoHome); err != nil {
		t.Fatalf("SeedIsolatedHomeOAuth: %v", err)
	}

	isoTok := filepath.Join(isoHome, ".gemini", "antigravity-cli", "antigravity-oauth-token")
	got, err := os.ReadFile(isoTok)
	if err != nil || string(got) != "tok-v1\n" {
		t.Fatalf("seeded oauth token = (%q, %v), want tok-v1", string(got), err)
	}
	info, err := os.Stat(isoTok)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("seeded oauth token mode = %v, want 0600", info.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(isoHome, ".gemini", "antigravity-cli", "unrelated-secret.txt")); !os.IsNotExist(err) {
		t.Fatalf("unrelated file leaked into isoHome")
	}

	// Simulate token refresh during turn and verify SyncBackRefreshedOAuthToken updates hostHome.
	if err := os.WriteFile(isoTok, []byte("tok-v2-refreshed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SyncBackRefreshedOAuthToken(hostHome, isoHome); err != nil {
		t.Fatalf("SyncBackRefreshedOAuthToken: %v", err)
	}
	hostGot, err := os.ReadFile(filepath.Join(hostCLIDir, "antigravity-oauth-token"))
	if err != nil || string(hostGot) != "tok-v2-refreshed\n" {
		t.Fatalf("host synced token = (%q, %v), want tok-v2-refreshed", string(hostGot), err)
	}

	// Subsequent WipeIsolatedHomeAllowlist wipes the seeded OAuth files before re-seeding.
	if err := WipeIsolatedHomeAllowlist(isoHome, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(isoTok); !os.IsNotExist(err) {
		t.Fatalf("expected WipeIsolatedHomeAllowlist to remove seeded oauth token")
	}

	// Symlink at host oauth token MUST fail closed.
	symHost := t.TempDir()
	symCLIDir := filepath.Join(symHost, ".gemini", "antigravity-cli")
	if err := os.MkdirAll(symCLIDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(hostCLIDir, "antigravity-oauth-token"), filepath.Join(symCLIDir, "antigravity-oauth-token")); err != nil {
		t.Fatal(err)
	}
	if err := SeedIsolatedHomeOAuth(symHost, isoHome); err == nil {
		t.Fatalf("expected symlink host oauth token to be rejected")
	}
}

func TestNormalizeOAuthModelID(t *testing.T) {
	cases := []struct {
		model, effort, want string
	}{
		{"", "", "gemini-4-neon-high"},
		{"gemini-4-neon", "xhigh", "gemini-4-neon-xhigh"},
		{"agy/gemini-4-neon", "medium", "gemini-4-neon-medium"},
		{"agy/gemini-4-carbon", "xhigh", "gemini-4-carbon-high"},
		{"gemini-4-hydrogen", "low", "gemini-4-hydrogen-low"},
		{"sonnet", "", "claude-sonnet-5-5-high"},
		{"agy/claude-sonnet-5-5", "medium", "claude-sonnet-5-5-medium"},
		{"opus", "low", "claude-opus-5-5-low"},
		{"gemini-4-neon-low", "high", "gemini-4-neon-low"},
	}
	for _, tc := range cases {
		if got := NormalizeOAuthModelID(tc.model, tc.effort); got != tc.want {
			t.Errorf("NormalizeOAuthModelID(%q, %q) = %q, want %q", tc.model, tc.effort, got, tc.want)
		}
	}
}
