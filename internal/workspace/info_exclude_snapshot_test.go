package workspace

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSnapshotSourceInfoExclude(t *testing.T) {
	t.Run("regular_file_copied", func(t *testing.T) {
		gitDir := t.TempDir()
		privDir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(gitDir, "info"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(gitDir, "info", "exclude"), []byte("secret.key\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		snapshotSourceInfoExclude(gitDir, gitDir, privDir)
		got, err := os.ReadFile(filepath.Join(privDir, "info", "yoke-source-exclude"))
		if err != nil {
			t.Fatalf("read snapshot: %v", err)
		}
		if string(got) != "secret.key\n" {
			t.Fatalf("snapshot content = %q, want %q", string(got), "secret.key\n")
		}
	})

	t.Run("missing_file_writes_empty_snapshot", func(t *testing.T) {
		gitDir := t.TempDir()
		privDir := t.TempDir()
		snapshotSourceInfoExclude(gitDir, gitDir, privDir)
		got, err := os.ReadFile(filepath.Join(privDir, "info", "yoke-source-exclude"))
		if err != nil {
			t.Fatalf("expected empty snapshot when source info/exclude does not exist: %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("expected empty snapshot, got %q", string(got))
		}
	})

	t.Run("symlink_skips_writing", func(t *testing.T) {
		gitDir := t.TempDir()
		privDir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(gitDir, "info"), 0o700); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(t.TempDir(), "real-exclude")
		if err := os.WriteFile(target, []byte("secret.key\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(gitDir, "info", "exclude")); err != nil {
			t.Fatal(err)
		}
		snapshotSourceInfoExclude(gitDir, gitDir, privDir)
		snapPath := filepath.Join(privDir, "info", "yoke-source-exclude")
		if _, err := os.Lstat(snapPath); !os.IsNotExist(err) {
			t.Fatalf("expected symlinked info/exclude to skip writing snapshot, stat err=%v", err)
		}
	})

	t.Run("unreadable_file_skips_writing", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 000 remains readable as root")
		}
		gitDir := t.TempDir()
		privDir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(gitDir, "info"), 0o700); err != nil {
			t.Fatal(err)
		}
		src := filepath.Join(gitDir, "info", "exclude")
		if err := os.WriteFile(src, []byte("secret.key\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(src, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(src, 0o600) })

		snapshotSourceInfoExclude(gitDir, gitDir, privDir)
		snapPath := filepath.Join(privDir, "info", "yoke-source-exclude")
		if _, err := os.Lstat(snapPath); !os.IsNotExist(err) {
			t.Fatalf("expected unreadable info/exclude to skip writing snapshot, stat err=%v", err)
		}
	})
}
