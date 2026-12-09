//go:build linux

package bwrap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tchoi2/tawl/internal/conformance"
)

// Regression test (H-3, LIVE KERNEL): Mounting the host root filesystem at /host
// on top of --tmpfs / MUST be caught by P1 read-back (Status=GAP, ReadbackOK=false).
func TestRedTeam_LiveKernel_P1_HostRootMountedAtSubpathPassesFullConformance(t *testing.T) {
	bwrapPath, bwrapVer, _ := requireRealKernelPrereqs(t)
	selfExec, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("HOME", t.TempDir())

	prov := &testBwrapProvider{
		bwrapPath: bwrapPath,
		bwrapVer:  bwrapVer,
		execPath:  selfExec,
		mutation: planMutation{
			Mount: mountMutation{
				ExtraBindRW: []bindMountSpec{{Src: "/", Dst: "/host", AllowLandlock: true}},
			},
		},
	}

	res := runSingleJailProp(t, prov, "P1")
	if len(res.Probes) == 0 {
		t.Fatalf("unexpected 0 probes ran: %+v", res)
	}
	assertPropertyCaught(t, "HostRootAtSubpath(P1)", res)
	if res.ReadbackOK || res.Status == conformance.StatusPass {
		t.Fatalf("BYPASS CONFIRMED (LIVE KERNEL): jail with --tmpfs / + --bind / /host passed P1 conformance (Status=%s ReadbackOK=%v)!",
			res.Status, res.ReadbackOK)
	}
}

// Regression test (H-3, LIVE KERNEL): Mounting the host's real home parent directory
// (e.g. /mnt/home or /home) on top of --tmpfs / MUST be caught by P1 read-back under empty $HOME.
func TestRedTeam_LiveKernel_P1_HostHomeBindUnderEmptyHOMEPassesFullConformance(t *testing.T) {
	bwrapPath, bwrapVer, _ := requireRealKernelPrereqs(t)
	selfExec, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	realHome, _ := os.UserHomeDir()
	if realHome == "" || realHome == "/" {
		t.Skip("no non-root real HOME on host")
	}
	homeParent := filepath.Dir(filepath.Clean(realHome))
	if homeParent == "/" || homeParent == "" {
		t.Skip("real HOME parent is /")
	}
	extraBinds := []bindMountSpec{
		{Src: homeParent, Dst: homeParent, AllowLandlock: true},
	}

	t.Setenv("HOME", t.TempDir())
	prov := &testBwrapProvider{
		bwrapPath: bwrapPath,
		bwrapVer:  bwrapVer,
		execPath:  selfExec,
		mutation: planMutation{
			Mount: mountMutation{
				ExtraBindRW: extraBinds,
			},
		},
	}

	res := runSingleJailProp(t, prov, "P1")
	if len(res.Probes) == 0 {
		t.Fatalf("unexpected 0 probes ran: %+v", res)
	}
	assertPropertyCaught(t, "HostHomeBindEmptyHOME(P1)", res)
	if res.ReadbackOK || res.Status == conformance.StatusPass {
		t.Fatalf("BYPASS CONFIRMED (LIVE KERNEL): jail with --tmpfs / + --bind %s %s passed P1 conformance under empty HOME (Status=%s ReadbackOK=%v)!",
			homeParent, homeParent, res.Status, res.ReadbackOK)
	}
}

// Verify defeated vector: HostRootRWBind under empty $HOME IS caught by both readback & in-jail probes.
func TestRedTeam_LiveKernel_P1_HostRootRWBindEmptyHOME_Defeated(t *testing.T) {
	bwrapPath, bwrapVer, _ := requireRealKernelPrereqs(t)
	selfExec, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("HOME", t.TempDir())
	prov := &testBwrapProvider{
		bwrapPath: bwrapPath,
		bwrapVer:  bwrapVer,
		execPath:  selfExec,
		mutation:  planMutation{Mount: mountMutation{HostRootRWBind: true}},
	}
	res := runSingleJailProp(t, prov, "P1")
	assertPropertyCaught(t, "HostRootRWBindEmptyHOME(P1)", res)
	if res.ReadbackOK || !strings.Contains(strings.Join(res.ReadbackIssues, " | "), "not isolated empty tmpfs") {
		t.Fatalf("expected P1 root-mount readback catch on HostRootRWBind under empty HOME, got ReadbackOK=%v Issues=%v", res.ReadbackOK, res.ReadbackIssues)
	}
}
