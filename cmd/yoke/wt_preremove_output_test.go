package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/orchestrator"
)

func TestWritePreRemoveResultListsEveryRetiredAgent(t *testing.T) {
	res := orchestrator.WTPreRemoveResult{
		WorktreePath: "/wt/x",
		Allowed:      true,
		Retired: []orchestrator.WTRetiredAgent{
			{AgentID: "agt_a", Name: "alpha"},
			{AgentID: "agt_b", Name: "beta", WorkLost: true},
		},
	}

	var out, errOut bytes.Buffer
	if err := writeWTPreRemoveResult(&out, &errOut, res, false); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Fatalf("human mode must not write stdout, got %q", out.String())
	}
	human := errOut.String()
	for _, want := range []string{
		"Retired agt_a (name=alpha work_lost=false)",
		"Retired agt_b (name=beta work_lost=true;",
	} {
		if !strings.Contains(human, want) {
			t.Fatalf("human output missing %q:\n%s", want, human)
		}
	}

	out.Reset()
	errOut.Reset()
	if err := writeWTPreRemoveResult(&out, &errOut, res, true); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Allowed bool `json:"allowed"`
		Retired []struct {
			AgentID  string `json:"agent_id"`
			Name     string `json:"name"`
			WorkLost *bool  `json:"work_lost"`
		} `json:"retired"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("invalid JSON %q: %v", out.String(), err)
	}
	if !got.Allowed || len(got.Retired) != 2 {
		t.Fatalf("unexpected JSON: %s", out.String())
	}
	for i, want := range []struct {
		id, name string
		lost     bool
	}{{"agt_a", "alpha", false}, {"agt_b", "beta", true}} {
		r := got.Retired[i]
		if r.AgentID != want.id || r.Name != want.name || r.WorkLost == nil || *r.WorkLost != want.lost {
			t.Fatalf("retired[%d] = %+v, want %+v", i, r, want)
		}
	}
}
