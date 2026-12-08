package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/sessionmanager"
	"github.com/tchoi2/tawl/internal/store"
)

type cliNoopProv struct{}

func (cliNoopProv) ContextWindow(string) int { return 1_048_576 }
func (cliNoopProv) GenerateStream(context.Context, provider.GenerateRequest, provider.StreamCallbacks) (provider.GenerateResult, error) {
	return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
}

func TestApprovalsCLILSAndResolve(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TAWL_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	now := time.Now().UTC()
	l, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orchestrator:cli-test", "orchestrator", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	fence := store.LeaderFence{HolderID: l.HolderID, FenceToken: l.FenceToken}
	if err := ds.UpsertManagedAgent(store.Agent{ID: "agt-cli-1", Name: "cli-agent", Kind: "worker", State: store.AgentStateActive}, "", tmp, now); err != nil {
		t.Fatal(err)
	}
	app1, err := ds.RecordAgentBlocked(fence, store.RecordBlockedReq{
		AgentID: "agt-cli-1", AdapterRequestID: "req-c1", Kind: "approval", Summary: "deploy staging", MintApproval: true,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	app2, err := ds.RecordAgentBlocked(fence, store.RecordBlockedReq{
		AgentID: "agt-cli-1", AdapterRequestID: "req-c2", Kind: "input", Summary: "pick region", MintApproval: true,
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	mgr, err := sessionmanager.New(cfg, ds, cliNoopProv{})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	srv := api.NewServer(mgr, "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	cli := api.NewRemoteClient(ts.URL, "")
	ctx := context.Background()

	// 1. `tawl approvals ls` table output.
	var lsBuf bytes.Buffer
	if err := runApprovalsWithClient(ctx, cli, []string{"ls", "--agent", "agt-cli-1"}, &lsBuf); err != nil {
		t.Fatalf("approvals ls: %v", err)
	}
	lsOut := lsBuf.String()
	if !strings.Contains(lsOut, "deploy staging") || !strings.Contains(lsOut, "pick region") {
		t.Fatalf("approvals ls missing summaries:\n%s", lsOut)
	}

	// 2. `tawl approvals ls --json` JSON output.
	var jsonBuf bytes.Buffer
	if err := runApprovalsWithClient(ctx, cli, []string{"ls", "--json"}, &jsonBuf); err != nil {
		t.Fatalf("approvals ls --json: %v", err)
	}
	var listed []store.Approval
	if err := json.Unmarshal(jsonBuf.Bytes(), &listed); err != nil || len(listed) != 2 {
		t.Fatalf("approvals ls --json unexpected: len=%d err=%v out=%s", len(listed), err, jsonBuf.String())
	}

	// 3. `tawl approvals resolve <nonce> --decision allow` (approver identity is server-derived).
	var resBuf bytes.Buffer
	if err := runApprovalsWithClient(ctx, cli, []string{"resolve", app1.Nonce, "--decision", "allow"}, &resBuf); err != nil {
		t.Fatalf("approvals resolve allow: %v", err)
	}
	if !strings.Contains(resBuf.String(), "decision=allow") || !strings.Contains(resBuf.String(), "approver=tcp:bearer:remote=") || !strings.Contains(resBuf.String(), ":surface=cli") {
		t.Fatalf("unexpected resolve output: %s", resBuf.String())
	}

	// 4. `tawl approvals resolve <nonce> --decision reply --text "us-west-2" --json`.
	var repBuf bytes.Buffer
	if err := runApprovalsWithClient(ctx, cli, []string{"resolve", app2.Nonce, "--decision", "reply", "--text", "us-west-2", "--json"}, &repBuf); err != nil {
		t.Fatalf("approvals resolve reply: %v", err)
	}
	var resolved store.Approval
	if err := json.Unmarshal(repBuf.Bytes(), &resolved); err != nil || resolved.Decision != "reply" {
		t.Fatalf("unexpected reply JSON: %+v err=%v", resolved, err)
	}

	// 5. Replay must fail cleanly; invalid decision must fail cleanly.
	if err := runApprovalsWithClient(ctx, cli, []string{"resolve", app1.Nonce, "--decision", "deny"}, &resBuf); err == nil {
		t.Fatal("expected error resolving consumed nonce")
	}
	if err := runApprovalsWithClient(ctx, cli, []string{"resolve", app1.Nonce, "--decision", "bogus"}, &resBuf); err == nil {
		t.Fatal("expected error for invalid decision")
	}

	// 6. `tawl approvals ls --all` still shows resolved approvals while default `ls` shows 0 open.
	var openBuf, allBuf bytes.Buffer
	if err := runApprovalsWithClient(ctx, cli, []string{"ls", "--json"}, &openBuf); err != nil {
		t.Fatal(err)
	}
	var openAfter []store.Approval
	_ = json.Unmarshal(openBuf.Bytes(), &openAfter)
	if len(openAfter) != 0 {
		t.Fatalf("expected 0 open approvals, got %d", len(openAfter))
	}
	if err := runApprovalsWithClient(ctx, cli, []string{"ls", "--all", "--json"}, &allBuf); err != nil {
		t.Fatal(err)
	}
	var allAfter []store.Approval
	_ = json.Unmarshal(allBuf.Bytes(), &allAfter)
	if len(allAfter) != 2 {
		t.Fatalf("expected 2 total approvals with --all, got %d", len(allAfter))
	}
}
