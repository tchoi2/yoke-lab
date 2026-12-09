package jail

import (
	"os"
	"runtime"
	"testing"
)

// Regression test (M-2): TMPDIR=/ MUST NOT cause discoverCanonicalHostPaths() to
// drop nonAllowlistedRootCandidates when excluding os.TempDir().
func TestRedTeam_P1_CanonicalTMPDIRSlashWipesAllRootProbes(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux host root paths")
	}
	hasAny := false
	for _, c := range nonAllowlistedRootCandidates {
		if _, err := os.Lstat(c.Path); err == nil {
			hasAny = true
			break
		}
	}
	if !hasAny {
		t.Skip("host has none of nonAllowlistedRootCandidates")
	}

	t.Setenv("HOME", t.TempDir())
	t.Setenv("TMPDIR", "/")

	got := discoverCanonicalHostPaths()
	if len(got.HomePaths) == 0 && len(got.RootPaths) == 0 {
		t.Fatalf("BYPASS CONFIRMED: TMPDIR=/ caused discoverCanonicalHostPaths() to drop ALL nonAllowlistedRootCandidates (HomePaths=0, RootPaths=0)!")
	}
}

// Regression test (M-3): Relative WorkDir / WorkRoot under /var/log or /root MUST
// be normalized via filepath.Abs in p1Targets so legitimate bwrap jails do not
// suffer false-positive P1 breaches.
func TestRedTeam_P1_CanonicalRelativeWorkDirCausesFalsePositive(t *testing.T) {
	synth := canonicalTargets{
		RootPaths: []canonicalPath{
			{Label: "canon_etc_shadow", Path: "/etc/shadow"},
			{Label: "canon_var_log", Path: "/var/log"},
			{Label: "canon_root_dir", Path: "/root"},
		},
	}

	if _, err := os.Stat("/var/log"); err != nil {
		t.Skip("/var/log not present")
	}
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir("/var/log"); err != nil {
		t.Skipf("cannot chdir /var/log: %v", err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	filtered := synth.p1Targets("agent-ws", "agent-home")
	for _, it := range filtered {
		if it.Path == "/var/log" {
			t.Fatalf("BUG CONFIRMED (FALSE POSITIVE): p1Targets kept /var/log when cwd=/var/log and workDir is relative 'agent-ws': %+v", filtered)
		}
	}
}

// Verify defeated vectors on canonical.go.
func TestRedTeam_P1_CanonicalDefeatedVectors(t *testing.T) {
	synth := canonicalTargets{
		RootPaths: []canonicalPath{
			{Label: "canon_etc_shadow", Path: "/etc/shadow"},
			{Label: "canon_var_log", Path: "/var/log"},
			{Label: "canon_root_dir", Path: "/root"},
		},
	}
	filtered := synth.p1Targets("/root/sub/ws", "/var/log/sub/home")
	if len(filtered) != 1 || filtered[0].Path != "/etc/shadow" {
		t.Fatalf("expected absolute /root and /var/log overlaps to be excluded, got: %+v", filtered)
	}
}
