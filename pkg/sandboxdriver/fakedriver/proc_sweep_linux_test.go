//go:build linux

package fakedriver

import (
	"os"
	"strconv"
	"syscall"
	"testing"
)

func TestValidSweepRoot(t *testing.T) {
	reject := []string{
		"",
		"   ",
		".",
		"relative/sb-1",
		"/",
		"/tmp",
		"/tmp/",
		"/var",
		"/home",
		"/var/tmp",
		"/var/tmp/",
	}
	for _, p := range reject {
		if validSweepRoot(p) {
			t.Errorf("validSweepRoot(%q) = true, want false", p)
		}
	}
	accept := []string{
		"/tmp/yoke-fakedriver-abc/sb_1234",
		"/var/tmp/yoke-agy-fakedrv-123/sb_abcd",
		"/tmp/sb-1",
	}
	for _, p := range accept {
		if !validSweepRoot(p) {
			t.Errorf("validSweepRoot(%q) = false, want true", p)
		}
	}
}

func TestParseProcStatFieldsHandlesSpacesAndParens(t *testing.T) {
	raw := []byte("4242 (my (weird) proc) S 1001 2002 3003 0 -1\n")
	state, ppid, pgid, ok := parseProcStatFields(raw)
	if !ok {
		t.Fatal("parseProcStatFields returned ok=false")
	}
	if state != 'S' || ppid != 1001 || pgid != 2002 {
		t.Fatalf("got state=%q ppid=%d pgid=%d, want 'S' 1001 2002", state, ppid, pgid)
	}
}

func TestCollectProtectedAncestorsIncludesSelfParentGrandparentAndPgrp(t *testing.T) {
	pids, pgids := collectProtectedAncestors()
	self := os.Getpid()
	parent := os.Getppid()
	if !pids[self] {
		t.Fatalf("protected PIDs missing self=%d", self)
	}
	if parent > 0 && !pids[parent] {
		t.Fatalf("protected PIDs missing parent=%d", parent)
	}
	if pg := syscall.Getpgrp(); pg > 0 && !pgids[pg] {
		t.Fatalf("protected PGIDs missing own pgid=%d", pg)
	}
	// Verify walk continued past parent to grandparent when parent's stat is readable.
	if parent > 1 {
		if raw, err := os.ReadFile("/proc/" + strconv.Itoa(parent) + "/stat"); err == nil {
			if _, gppid, gpgid, ok := parseProcStatFields(raw); ok {
				if gppid > 1 && !pids[gppid] {
					t.Fatalf("protected PIDs missing grandparent=%d (parent=%d)", gppid, parent)
				}
				if gpgid > 0 && !pgids[gpgid] {
					t.Fatalf("protected PGIDs missing parent pgid=%d", gpgid)
				}
			}
		}
	}
}

func TestCwdAndCmdlineBoundaryMatching(t *testing.T) {
	roots := []string{"/tmp/yoke-fakedriver-test/sb-1"}

	cwdMatch := []string{
		"/tmp/yoke-fakedriver-test/sb-1",
		"/tmp/yoke-fakedriver-test/sb-1/workspace",
		"/tmp/yoke-fakedriver-test/sb-1/tmp/.yoke/opencode-cfg-1",
		"/tmp/yoke-fakedriver-test/sb-1 (deleted)",
		"/tmp/yoke-fakedriver-test/sb-1/workspace (deleted)",
	}
	for _, c := range cwdMatch {
		if !cwdUnderAnyRoot(c, roots) {
			t.Errorf("cwdUnderAnyRoot(%q) = false, want true", c)
		}
	}

	cwdNoMatch := []string{
		"",
		"/",
		"/tmp/yoke-fakedriver-test",
		"/tmp/yoke-fakedriver-test/sb-10",
		"/tmp/yoke-fakedriver-test/sb-10/workspace",
		"/tmp/yoke-fakedriver-test/sb-10 (deleted)",
		"/tmp/yoke-fakedriver-test/sb-1-other/workspace",
		"/tmp/yoke-fakedriver-test/sb-1_copy",
	}
	for _, c := range cwdNoMatch {
		if cwdUnderAnyRoot(c, roots) {
			t.Errorf("cwdUnderAnyRoot(%q) = true, want false", c)
		}
	}

	cmdMatch := [][]byte{
		[]byte("sh\x00-c\x00sleep 30\x00_\x00/tmp/yoke-fakedriver-test/sb-1/tmp/.yoke\x00"),
		[]byte("tool\x00--dir=/tmp/yoke-fakedriver-test/sb-1/workspace\x00"),
		[]byte(`sh` + "\x00" + `-c` + "\x00" + `while :; do for d in "/tmp/yoke-fakedriver-test/sb-1/tmp/.yoke"/opencode-cfg-*; do :; done; done` + "\x00"),
		[]byte(`sh` + "\x00" + `-c` + "\x00" + `echo /tmp/yoke-fakedriver-test/sb-10; touch /tmp/yoke-fakedriver-test/sb-1/a` + "\x00"),
		[]byte("prog\x00/tmp/yoke-fakedriver-test//sb-1/work\x00"),
	}
	for _, raw := range cmdMatch {
		if !cmdlineUnderAnyRoot(raw, roots) {
			t.Errorf("cmdlineUnderAnyRoot(%q) = false, want true", string(raw))
		}
	}

	cmdNoMatch := [][]byte{
		nil,
		[]byte("sleep\x00300\x00"),
		[]byte("sh\x00-c\x00sleep 30\x00_\x00/tmp/yoke-fakedriver-test/sb-10/workspace\x00"),
		[]byte("tool\x00--dir=/tmp/yoke-fakedriver-test/sb-1-extra/workspace\x00"),
		[]byte("tool\x00/tmp/yoke-fakedriver-test/sb-1_2/workspace\x00"),
		[]byte("tool\x00/tmp/yoke-fakedriver-test/sb-1.bak\x00"),
		[]byte("tool\x00/other/tmp/yoke-fakedriver-test/sb-1/workspace\x00"),
		[]byte("tool\x00/tmp/yoke-fakedriver-test/sb-1/../sb-10/workspace\x00"),
		[]byte(`sh` + "\x00" + `-c` + "\x00" + `while :; do for d in "/tmp/yoke-fakedriver-test/sb-10/tmp/.yoke"/opencode-cfg-*; do :; done; done` + "\x00"),
	}
	for _, raw := range cmdNoMatch {
		if cmdlineUnderAnyRoot(raw, roots) {
			t.Errorf("cmdlineUnderAnyRoot(%q) = true, want false", string(raw))
		}
	}
}
