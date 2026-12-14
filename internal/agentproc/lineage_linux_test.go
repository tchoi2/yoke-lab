//go:build linux

package agentproc

import (
	"os"
	"os/exec"
	"testing"
)

func TestIsAgentProcessFailClosedOnDeadPeerAndStartTimeMismatch(t *testing.T) {
	// 1. Nonexistent/invalid PID MUST fail closed as peer_unresolvable (never fail open to human).
	for _, pid := range []int{0, -1, 999999999} {
		aid, rsn, isAgent := IsAgentProcess(pid, nil)
		if !isAgent || aid != "" || rsn != "peer_unresolvable" {
			t.Fatalf("IsAgentProcess(%d) = (%q, %q, %v), want (\"\", \"peer_unresolvable\", true)", pid, aid, rsn, isAgent)
		}
	}

	// 2. Real exited child PID MUST fail closed once gone.
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	deadPID := cmd.Process.Pid
	if aid, rsn, isAgent := IsAgentProcess(deadPID, nil); !isAgent || aid != "" || rsn != "peer_unresolvable" {
		t.Fatalf("exited child PID %d = (%q, %q, %v), want fail-closed peer_unresolvable", deadPID, aid, rsn, isAgent)
	}

	// 3. Live PID with mismatched expectedStartTime (PID reuse simulation) MUST fail closed.
	_, actualStart, err := ReadProcStat(os.Getpid())
	if err != nil || actualStart == 0 {
		t.Fatalf("ReadProcStat(self): start=%d err=%v", actualStart, err)
	}
	if aid, rsn, isAgent := IsAgentProcessPinned(os.Getpid(), actualStart+1, nil); !isAgent || aid != "" || rsn != "peer_unresolvable" {
		t.Fatalf("starttime mismatch = (%q, %q, %v), want fail-closed peer_unresolvable", aid, rsn, isAgent)
	}

	// 4. Positive control: live non-agent process with matching starttime resolves as non-agent.
	if aid, rsn, isAgent := IsAgentProcessPinned(os.Getpid(), actualStart, nil); isAgent {
		t.Fatalf("live non-agent self with matching starttime unexpectedly flagged: aid=%q rsn=%q", aid, rsn)
	}
}
