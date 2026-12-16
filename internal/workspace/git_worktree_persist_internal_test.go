package workspace

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidatePersistedPrivateGitDirUsesSameFile(t *testing.T) {
	tmp := t.TempDir()
	realParent := filepath.Join(tmp, "real-objs")
	if err := os.MkdirAll(realParent, 0o700); err != nil {
		t.Fatal(err)
	}
	aliasParent := filepath.Join(tmp, "alias-objs")
	if err := os.Symlink(realParent, aliasParent); err != nil {
		t.Fatal(err)
	}
	otherParent := filepath.Join(tmp, "other-objs")
	if err := os.MkdirAll(otherParent, 0o700); err != nil {
		t.Fatal(err)
	}

	wsID := "ws_samefile"
	validDir := filepath.Join(realParent, wsID+"-123456")
	if err := os.MkdirAll(validDir, 0o700); err != nil {
		t.Fatal(err)
	}
	otherDir := filepath.Join(otherParent, wsID+"-123456")
	if err := os.MkdirAll(otherDir, 0o700); err != nil {
		t.Fatal(err)
	}
	nonDirFile := filepath.Join(realParent, wsID+"-654321")
	if err := os.WriteFile(nonDirFile, []byte("not-a-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	nestedDir := filepath.Join(validDir, wsID+"-777777")
	if err := os.MkdirAll(nestedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	siblingDir := filepath.Join(realParent, "ws_other-999999")
	if err := os.MkdirAll(siblingDir, 0o700); err != nil {
		t.Fatal(err)
	}
	symlinkToSibling := filepath.Join(realParent, wsID+"-888888")
	if err := os.Symlink(siblingDir, symlinkToSibling); err != nil {
		t.Fatal(err)
	}
	symlinkToOutside := filepath.Join(realParent, wsID+"-999998")
	if err := os.Symlink(otherDir, symlinkToOutside); err != nil {
		t.Fatal(err)
	}

	st := NewGitWorktreeStore(GitWorktreeStoreConfig{
		PrivateStoreDir:         aliasParent,
		AllowUnfencedForTesting: true,
	})

	// 1. Symlinked parent alias resolves cleanly and matches via os.SameFile.
	if got := st.validatePersistedPrivateGitDir(wsID, validDir); got == "" {
		t.Fatalf("expected validDir %q under symlinked parent %q to be accepted", validDir, aliasParent)
	}
	if got := st.validatePersistedPrivateGitDir(wsID, filepath.Join(aliasParent, wsID+"-123456")); got == "" {
		t.Fatalf("expected aliased privDir under aliased parent to be accepted")
	}

	// 2. Simulate a bind mount where EvalSymlinks returns distinct path strings for the
	//    same underlying directory inode: filepath.Dir(realPriv) != realParent as strings,
	//    so ONLY os.SameFile accepts the valid bind-mounted path while still rejecting
	//    distinct parent directories.
	t.Run("bind_mount_distinct_resolved_paths_same_inode", func(t *testing.T) {
		origEval := evalSymlinksForValidate
		evalSymlinksForValidate = func(p string) (string, error) {
			return p, nil
		}
		t.Cleanup(func() { evalSymlinksForValidate = origEval })

		if filepath.Dir(validDir) == aliasParent {
			t.Fatalf("test setup invariant violated: expected distinct string paths")
		}
		got := st.validatePersistedPrivateGitDir(wsID, validDir)
		if got != filepath.Clean(validDir) {
			t.Fatalf("expected bind-mounted same-inode parent to pass via os.SameFile, got %q want %q", got, filepath.Clean(validDir))
		}
		if got := st.validatePersistedPrivateGitDir(wsID, otherDir); got != "" {
			t.Fatalf("expected distinct parent directory %q to be rejected, got %q", otherDir, got)
		}
	})

	// 3. Reject distinct parent dir, non-directory, nested dir, symlink escape, wrong wsID, and missing path.
	for _, tc := range []struct {
		name string
		path string
	}{
		{"distinct_parent", otherDir},
		{"regular_file_not_dir", nonDirFile},
		{"nested_dir", nestedDir},
		{"sibling_workspace_dir", siblingDir},
		{"symlink_to_sibling", symlinkToSibling},
		{"symlink_to_outside", symlinkToOutside},
		{"missing_dir", filepath.Join(realParent, wsID+"-404404")},
		{"non_digit_suffix", filepath.Join(realParent, wsID+"-abc")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := st.validatePersistedPrivateGitDir(wsID, tc.path); got != "" {
				t.Fatalf("case %s: expected rejection for %q, got %q", tc.name, tc.path, got)
			}
		})
	}

	// 4. Missing PrivateStoreDir fails closed on stat error.
	stMissing := NewGitWorktreeStore(GitWorktreeStoreConfig{
		PrivateStoreDir:         filepath.Join(tmp, "does-not-exist"),
		AllowUnfencedForTesting: true,
	})
	if got := stMissing.validatePersistedPrivateGitDir(wsID, validDir); got != "" {
		t.Fatalf("expected missing PrivateStoreDir to fail closed, got %q", got)
	}
}
