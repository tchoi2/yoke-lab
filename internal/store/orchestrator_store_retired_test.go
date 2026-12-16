package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestTransitionAgentStateRefusesRetired(t *testing.T) {
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })
	now := time.Now().UTC()
	fence := seedLeaderAndAgent(t, ds, "agt_ret", now)
	if err := ds.TransitionAgentState(fence, "agt_ret", AgentStateRetired, "", nil, now); err != nil {
		t.Fatalf("transition to retired must be allowed: %v", err)
	}
	err = ds.TransitionAgentState(fence, "agt_ret", AgentStateIdleWarm, "", nil, now)
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("transition out of retired must be refused with ErrConflict, got %v", err)
	}
	a, gerr := ds.GetAgent("agt_ret")
	if gerr != nil || a.State != AgentStateRetired {
		t.Fatalf("agent must stay retired: %+v err=%v", a, gerr)
	}
}
