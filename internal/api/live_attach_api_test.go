package api_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

func setupLiveAttachAPITestServer(t *testing.T) (*api.Client, *orchestrator.Orchestrator, *store.DaemonStore, func()) {
	t.Helper()
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.Normalize()

	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	prov := provider.NewRouter(cfg)
	mgr, err := sessionmanager.New(cfg, ds, prov)
	if err != nil {
		ds.Close()
		t.Fatalf("sessionmanager.New: %v", err)
	}
	drv := orchestrator.NewLocalPlacementDriver(ds, tmp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:            ds,
		Driver:           drv,
		SpecIndex:        mgr.SpecIndex(),
		Descriptors:      mgr.DescriptorCatalog(),
		RuntimeIsolation: "I2",
		TickInterval:     50 * time.Millisecond,
	})
	if err != nil {
		mgr.Close()
		ds.Close()
		t.Fatalf("orchestrator.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	orch.Start(ctx)

	dl := time.Now().Add(5 * time.Second)
	for !orch.Leader().IsReady() {
		if time.Now().After(dl) {
			cancel()
			orch.Stop()
			mgr.Close()
			ds.Close()
			t.Fatalf("orchestrator did not become ready")
		}
		time.Sleep(10 * time.Millisecond)
	}

	srv := api.NewServer(mgr, filepath.Join(tmp, "api.sock"))
	srv.SetOrchestrator(orch)
	ts := httptest.NewServer(srv.Handler())

	cli := api.NewRemoteClient(ts.URL, "")
	cleanup := func() {
		ts.Close()
		cancel()
		orch.Stop()
		mgr.Close()
		ds.Close()
	}
	return cli, orch, ds, cleanup
}

func TestAgentLiveAttach_SSERedactionResyncPrewarmAndKeepAlive(t *testing.T) {
	cli, orch, _, cleanup := setupLiveAttachAPITestServer(t)
	defer cleanup()

	ctx := context.Background()
	spawned, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		Name:    "sse-alpha",
		SpecRef: "coordinator",
		Harness: "yoke-native",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	aid := spawned.Detail.Agent.ID

	// 1. Prewarm local agent returns 200 ready via canonical target resolver (using agent name!).
	pw, err := cli.PrewarmAgent(ctx, "sse-alpha")
	if err != nil {
		t.Fatalf("PrewarmAgent by name: %v", err)
	}
	if pw.AgentID != aid || pw.Status != "ready" || !pw.Phase.Valid() {
		t.Fatalf("unexpected prewarm result: %+v", pw)
	}

	// 2. KeepAlive acquire -> renew -> release via HTTP API.
	lease, err := cli.HeartbeatAgentKeepAlive(ctx, "sse-alpha", api.KeepAliveRequest{
		Owner:      "tui-test",
		TTLSeconds: 45,
	})
	if err != nil {
		t.Fatalf("HeartbeatAgentKeepAlive acquire: %v", err)
	}
	if lease.LeaseID == "" || lease.AgentID != aid || lease.TTLSeconds != 45 {
		t.Fatalf("unexpected keepalive lease: %+v", lease)
	}
	if orch.ActiveKeepAliveCount(aid) != 1 {
		t.Fatalf("ActiveKeepAliveCount=%d want 1", orch.ActiveKeepAliveCount(aid))
	}
	renewed, err := cli.HeartbeatAgentKeepAlive(ctx, aid, api.KeepAliveRequest{
		LeaseID:    lease.LeaseID,
		TTLSeconds: 90,
	})
	if err != nil || renewed.LeaseID != lease.LeaseID || renewed.TTLSeconds != 90 {
		t.Fatalf("renew keepalive failed: %+v err=%v", renewed, err)
	}
	if err := cli.ReleaseAgentKeepAlive(ctx, aid, lease.LeaseID); err != nil {
		t.Fatalf("ReleaseAgentKeepAlive: %v", err)
	}
	if orch.ActiveKeepAliveCount(aid) != 0 {
		t.Fatalf("ActiveKeepAliveCount after release=%d want 0", orch.ActiveKeepAliveCount(aid))
	}

	// 3. ListManagedAgentDetails (?details=1) returns managed agent with environment/mount metadata.
	details, err := cli.ListManagedAgentDetails(ctx, false)
	if err != nil {
		t.Fatalf("ListManagedAgentDetails: %v", err)
	}
	if len(details) != 1 || details[0].Agent.ID != aid {
		t.Fatalf("unexpected ListManagedAgentDetails: %+v", details)
	}

	// 4. Stream SSE via owning session ID and verify redaction of secrets, env, hold_id, and host bundle paths!
	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()
	readyCh := make(chan struct{}, 1)
	evCh := make(chan orchestrator.AgentStreamEvent, 32)
	streamDone := make(chan error, 1)
	go func() {
		streamDone <- cli.StreamAgentEvents(streamCtx, spawned.Detail.Agent.ActiveSessionID, 0, func() {
			readyCh <- struct{}{}
		}, func(ev orchestrator.AgentStreamEvent) {
			evCh <- ev
		})
	}()

	select {
	case <-readyCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("SSE stream did not become ready")
	}

	// Consume initial lifecycle snapshot event (M3: seq must be 0 so it never advances replay cursor).
	select {
	case initEv := <-evCh:
		if initEv.Type != orchestrator.StreamEventLifecycle || !initEv.Phase.Valid() || initEv.Seq != 0 || initEv.Epoch != orch.StreamEpoch() {
			t.Fatalf("initial SSE event=%+v want valid lifecycle seq=0 epoch=%s", initEv, orch.StreamEpoch())
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("missing initial SSE lifecycle event")
	}

	// Publish an event containing secrets, driver env, hold_id, and host bundle paths.
	pub, err := orch.PublishAgentEvent(orchestrator.AgentStreamEvent{
		Type:     orchestrator.StreamEventToolStart,
		AgentID:  aid,
		ToolName: "bash",
		Text:     "leaked Bearer supersecrettoken123 MY_API_KEY=topsecret hld_abcdef123456 /home/u/.local/share/yoke/remote-workspace-objects/ws1/snap.bundle",
		ToolArgs: `{"cmd":"echo hi","driver_env":"SECRET=1","token":"sk-ant-secret123456","hold_id":"hld_9988776655","bundle_path":"/tmp/remote-workspace-objects/a.bundle"}`,
	})
	if err != nil {
		t.Fatalf("PublishAgentEvent: %v", err)
	}

	select {
	case got := <-evCh:
		if got.Seq != pub.Seq {
			t.Fatalf("got seq=%d want %d", got.Seq, pub.Seq)
		}
		for _, leaked := range []string{"supersecrettoken123", "topsecret", "hld_abcdef123456", "hld_9988776655", "remote-workspace-objects", "sk-ant-secret123456", "SECRET=1"} {
			if strings.Contains(got.Text, leaked) || strings.Contains(got.ToolArgs, leaked) {
				t.Fatalf("SSE event leaked %q:\n text=%q\n args=%q", leaked, got.Text, got.ToolArgs)
			}
		}
		if !strings.Contains(got.Text, "[redacted]") || !strings.Contains(got.Text, "[redacted-path]") {
			t.Fatalf("expected redaction markers in text=%q", got.Text)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for redacted SSE event")
	}

	cancelStream()
	<-streamDone

	// 5. Resync using ?epoch=<ep>&after_seq=<seq> on SSE (hub ring) and /logs tail metadata!
	_, err = orch.PublishAgentEvent(orchestrator.AgentStreamEvent{
		Type:    orchestrator.StreamEventTextDelta,
		AgentID: aid,
		Text:    "resynced delta",
	})
	if err != nil {
		t.Fatalf("PublishAgentEvent(pub2): %v", err)
	}
	// Publish run_end so the hub redactor flushes "resynced delta" with its own monotonic seq!
	runEndEv, err := orch.PublishAgentEvent(orchestrator.AgentStreamEvent{
		Type:    orchestrator.StreamEventRunEnd,
		AgentID: aid,
	})
	if err != nil {
		t.Fatalf("PublishAgentEvent(run_end): %v", err)
	}
	resyncCtx, cancelResync := context.WithCancel(ctx)
	defer cancelResync()
	resyncCh := make(chan orchestrator.AgentStreamEvent, 8)
	go func() {
		_ = cli.StreamAgentEventsWithCursor(resyncCtx, aid, orch.StreamEpoch(), pub.Seq, nil, func(ev orchestrator.AgentStreamEvent) {
			resyncCh <- ev
		})
	}()
	foundPub2 := false
	dl := time.After(3 * time.Second)
	for !foundPub2 {
		select {
		case ev := <-resyncCh:
			if ev.Seq > pub.Seq && ev.Type == orchestrator.StreamEventTextDelta && ev.Text == "resynced delta" {
				foundPub2 = true
			}
		case <-dl:
			t.Fatalf("did not receive replayed event after_seq=%d", pub.Seq)
		}
	}
	cancelResync()

	logsResp, err := cli.GetAgentLogs(ctx, aid, 25)
	if err != nil {
		t.Fatalf("GetAgentLogs: %v", err)
	}
	if logsResp.StreamEpoch != orch.StreamEpoch() || logsResp.LastStreamSeq < runEndEv.Seq || !logsResp.LifecyclePhase.Valid() {
		t.Fatalf("unexpected logs metadata: epoch=%q last_stream_seq=%d phase=%q", logsResp.StreamEpoch, logsResp.LastStreamSeq, logsResp.LifecyclePhase)
	}

	// Verify 404 on unknown target.
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, cli.Target()+"/v1/agents/does-not-exist/events", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET unknown events: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown target status=%d want 404", resp.StatusCode)
	}
}

func TestAgentLiveAttach_DropDuringReplayZeroEventsLostAndNoInitialID(t *testing.T) {
	cli, orch, _, cleanup := setupLiveAttachAPITestServer(t)
	defer cleanup()

	ctx := context.Background()
	spawned, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		Name:    "replay-drop",
		SpecRef: "coordinator",
		Harness: "yoke-native",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	aid := spawned.Detail.Agent.ID
	epoch := orch.StreamEpoch()

	// Publish 5 distinct non-delta events into the hub ring (seqs 1..5).
	var seqs []int64
	for i := 1; i <= 5; i++ {
		ev, perr := orch.PublishAgentEvent(orchestrator.AgentStreamEvent{
			Type:     orchestrator.StreamEventToolStart,
			AgentID:  aid,
			ToolName: fmt.Sprintf("tool_%d", i),
		})
		if perr != nil {
			t.Fatalf("publish %d: %v", i, perr)
		}
		seqs = append(seqs, ev.Seq)
	}

	// Connect with Last-Event-ID: <epoch>:<seqs[0]> to replay seqs[1..4], inspect raw SSE lines:
	// 1. Initial lifecycle snapshot MUST have NO id: line and seq==0.
	// 2. Drop the HTTP connection after receiving seqs[2] (mid-replay!).
	req1, _ := http.NewRequestWithContext(ctx, http.MethodGet, cli.Target()+"/v1/agents/"+aid+"/events", nil)
	req1.Header.Set("Last-Event-ID", fmt.Sprintf("%s:%d", epoch, seqs[0]))
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatalf("GET events #1: %v", err)
	}

	sc := bufio.NewScanner(resp1.Body)
	var (
		lastID     string
		sawInit    bool
		gotPart1   []int64
		dropCursor string
	)
	for sc.Scan() {
		ln := sc.Text()
		if strings.HasPrefix(ln, "id:") {
			lastID = strings.TrimSpace(strings.TrimPrefix(ln, "id:"))
			continue
		}
		if !strings.HasPrefix(ln, "data:") {
			continue
		}
		var ev orchestrator.AgentStreamEvent
		if err := json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(ln, "data:"))), &ev); err != nil {
			t.Fatalf("unmarshal SSE: %v", err)
		}
		if !sawInit {
			sawInit = true
			if lastID != "" || ev.Seq != 0 {
				resp1.Body.Close()
				t.Fatalf("M3 violation: initial snapshot had id=%q seq=%d (must have no id: and seq=0)", lastID, ev.Seq)
			}
			continue
		}
		if lastID != fmt.Sprintf("%s:%d", epoch, ev.Seq) {
			resp1.Body.Close()
			t.Fatalf("unexpected SSE id=%q for seq=%d epoch=%s", lastID, ev.Seq, epoch)
		}
		gotPart1 = append(gotPart1, ev.Seq)
		dropCursor = lastID
		lastID = ""
		if ev.Seq == seqs[2] {
			// Simulate abrupt mid-replay network drop!
			resp1.Body.Close()
			break
		}
	}
	if len(gotPart1) != 2 || gotPart1[0] != seqs[1] || gotPart1[1] != seqs[2] {
		t.Fatalf("part1=%v want [%d %d]", gotPart1, seqs[1], seqs[2])
	}

	// Reconnect using dropCursor (<epoch>:<seqs[2]>) -> MUST receive seqs[3] and seqs[4] with ZERO events lost!
	reconnCtx, reconnCancel := context.WithCancel(ctx)
	defer reconnCancel()
	req2, _ := http.NewRequestWithContext(reconnCtx, http.MethodGet, cli.Target()+"/v1/agents/"+aid+"/events", nil)
	req2.Header.Set("Last-Event-ID", dropCursor)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("GET events #2: %v", err)
	}
	defer resp2.Body.Close()

	var gotPart2 []int64
	sc2 := bufio.NewScanner(resp2.Body)
	for sc2.Scan() {
		ln := sc2.Text()
		if !strings.HasPrefix(ln, "data:") {
			continue
		}
		var ev orchestrator.AgentStreamEvent
		if json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(ln, "data:"))), &ev) != nil || ev.Seq == 0 {
			continue
		}
		gotPart2 = append(gotPart2, ev.Seq)
		if len(gotPart2) == 2 {
			reconnCancel()
			break
		}
	}
	if len(gotPart2) != 2 || gotPart2[0] != seqs[3] || gotPart2[1] != seqs[4] {
		t.Fatalf("part2=%v want [%d %d] (events lost across mid-replay drop!)", gotPart2, seqs[3], seqs[4])
	}
}

func TestAgentLiveAttach_DaemonRestartEpochReset(t *testing.T) {
	// Start Daemon #1, emit events on epoch1, shut it down, start Daemon #2 on the SAME daemon.db -> new epoch2.
	// Client reconnecting with (epoch1, seq=5) MUST receive gap(reason="reset", epoch=epoch2, current_seq=0)
	// and then receive live events on epoch2!
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.Normalize()

	startDaemon := func() (*api.Client, *orchestrator.Orchestrator, func()) {
		ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
		if err != nil {
			t.Fatalf("OpenDaemonStore: %v", err)
		}
		mgr, err := sessionmanager.New(cfg, ds, provider.NewRouter(cfg))
		if err != nil {
			ds.Close()
			t.Fatalf("sessionmanager.New: %v", err)
		}
		orch, err := orchestrator.New(orchestrator.Config{
			Store:            ds,
			Driver:           orchestrator.NewLocalPlacementDriver(ds, tmp),
			SpecIndex:        mgr.SpecIndex(),
			Descriptors:      mgr.DescriptorCatalog(),
			RuntimeIsolation: "I2",
			TickInterval:     50 * time.Millisecond,
		})
		if err != nil {
			mgr.Close()
			ds.Close()
			t.Fatalf("orchestrator.New: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		orch.Start(ctx)
		dl := time.Now().Add(5 * time.Second)
		for !orch.Leader().IsReady() {
			if time.Now().After(dl) {
				t.Fatalf("daemon not ready")
			}
			time.Sleep(10 * time.Millisecond)
		}
		srv := api.NewServer(mgr, filepath.Join(tmp, "api.sock"))
		srv.SetOrchestrator(orch)
		ts := httptest.NewServer(srv.Handler())
		return api.NewRemoteClient(ts.URL, ""), orch, func() {
			ts.Close()
			cancel()
			orch.Stop()
			mgr.Close()
			ds.Close()
		}
	}

	ctx := context.Background()
	_, orch1, stop1 := startDaemon()
	spawned, err := orch1.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		Name:    "restart-agent",
		SpecRef: "coordinator",
		Harness: "yoke-native",
	})
	if err != nil {
		stop1()
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	aid := spawned.Detail.Agent.ID
	epoch1 := orch1.StreamEpoch()
	var lastSeq1 int64
	for i := 0; i < 5; i++ {
		ev, _ := orch1.PublishAgentEvent(orchestrator.AgentStreamEvent{Type: orchestrator.StreamEventToolStart, AgentID: aid, ToolName: "t"})
		lastSeq1 = ev.Seq
	}
	stop1()

	// Start Daemon #2 on the same daemon.db!
	cli2, orch2, stop2 := startDaemon()
	defer stop2()
	epoch2 := orch2.StreamEpoch()
	if epoch2 == "" || epoch2 == epoch1 {
		t.Fatalf("expected new epoch after daemon restart: epoch1=%q epoch2=%q", epoch1, epoch2)
	}

	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()
	readyCh := make(chan struct{}, 1)
	evCh := make(chan orchestrator.AgentStreamEvent, 16)
	go func() {
		_ = cli2.StreamAgentEventsWithCursor(streamCtx, aid, epoch1, lastSeq1, func() {
			readyCh <- struct{}{}
		}, func(ev orchestrator.AgentStreamEvent) {
			evCh <- ev
		})
	}()

	select {
	case <-readyCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("SSE reconnect not ready")
	}

	// Must receive gap(reason="reset", epoch=epoch2, current_seq=0)!
	var sawReset bool
	dl := time.After(3 * time.Second)
	for !sawReset {
		select {
		case ev := <-evCh:
			if ev.Type == orchestrator.StreamEventGap {
				if ev.Reason != orchestrator.GapReasonReset || ev.Epoch != epoch2 || ev.CurrentSeq != 0 {
					t.Fatalf("unexpected reset gap event: %+v (want reason=reset epoch=%s current_seq=0)", ev, epoch2)
				}
				sawReset = true
			}
		case <-dl:
			t.Fatalf("timed out waiting for gap(reason=reset) after daemon restart")
		}
	}

	// Subsequent live event on daemon #2 MUST arrive cleanly on epoch2!
	_, _ = orch2.PublishAgentEvent(orchestrator.AgentStreamEvent{
		Type:     orchestrator.StreamEventToolStart,
		AgentID:  aid,
		ToolName: "after_restart",
	})
	select {
	case ev := <-evCh:
		if ev.Type != orchestrator.StreamEventToolStart || ev.ToolName != "after_restart" || ev.Epoch != epoch2 || ev.Seq != 1 {
			t.Fatalf("post-reset live event=%+v want tool_start after_restart epoch=%s seq=1", ev, epoch2)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for post-restart live event")
	}
	cancelStream()
}

func TestAgentLiveAttach_SecretSplitAcrossStreamingDeltasRedactedOnSSE(t *testing.T) {
	cli, orch, _, cleanup := setupLiveAttachAPITestServer(t)
	defer cleanup()

	ctx := context.Background()
	spawned, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		Name:    "split-secret",
		SpecRef: "coordinator",
		Harness: "yoke-native",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	aid := spawned.Detail.Agent.ID

	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()
	readyCh := make(chan struct{}, 1)
	evCh := make(chan orchestrator.AgentStreamEvent, 64)
	go func() {
		_ = cli.StreamAgentEvents(streamCtx, aid, 0, func() {
			readyCh <- struct{}{}
		}, func(ev orchestrator.AgentStreamEvent) {
			evCh <- ev
		})
	}()
	select {
	case <-readyCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("SSE not ready")
	}

	// Stream an sk-ant-... secret AND a Bearer token split across 3+ deltas, plus >200 bytes of prose after to test mid-stream flush too!
	deltas := []string{
		"prefix text before secret: sk-",
		"ant-api03-",
		"SECRETTOKEN123456 ",
		"and auth Bea",
		"rer MYBEARERTOKEN998877 ",
		strings.Repeat("normal safe streaming text ", 8),
		"tail sk-",
		"ant-tail-",
		"ENDSECRET999999 done",
	}
	for _, d := range deltas {
		if _, perr := orch.PublishAgentEvent(orchestrator.AgentStreamEvent{
			Type:    orchestrator.StreamEventTextDelta,
			AgentID: aid,
			Text:    d,
		}); perr != nil {
			t.Fatalf("PublishAgentEvent: %v", perr)
		}
	}
	if _, perr := orch.PublishAgentEvent(orchestrator.AgentStreamEvent{
		Type:    orchestrator.StreamEventRunEnd,
		AgentID: aid,
	}); perr != nil {
		t.Fatalf("PublishAgentEvent(run_end): %v", perr)
	}

	var combined strings.Builder
	dl := time.After(3 * time.Second)
	for {
		select {
		case ev := <-evCh:
			if ev.Type == orchestrator.StreamEventTextDelta {
				// Every individual SSE frame MUST contain ZERO raw secret fragments!
				for _, bad := range []string{"SECRETTOKEN123456", "sk-ant-api03", "MYBEARERTOKEN998877", "ENDSECRET999999", "sk-ant-tail"} {
					if strings.Contains(ev.Text, bad) {
						t.Fatalf("SSE delta leaked raw secret fragment %q in frame %q", bad, ev.Text)
					}
				}
				combined.WriteString(ev.Text)
			}
			if ev.Type == orchestrator.StreamEventRunEnd {
				goto done
			}
		case <-dl:
			t.Fatalf("timed out waiting for run_end; combined=%q", combined.String())
		}
	}
done:
	cancelStream()
	out := combined.String()
	if strings.Count(out, "[redacted]") < 3 {
		t.Fatalf("expected >=3 [redacted] replacements in %q", out)
	}
	if !strings.Contains(out, "prefix text before secret:") || !strings.Contains(out, "done") {
		t.Fatalf("non-secret surrounding text lost: %q", out)
	}
}

func TestAgentLiveAttach_PrewarmLaunchFailedReturnsHTTP409(t *testing.T) {
	cli, orch, ds, cleanup := setupLiveAttachAPITestServer(t)
	defer cleanup()

	ctx := context.Background()
	spawned, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		Name:    "http-launch-fail",
		SpecRef: "coordinator",
		Harness: "yoke-native",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	aid := spawned.Detail.Agent.ID
	fence, _ := orch.Leader().Fence()
	now := time.Now().UTC()
	if err := ds.CommitTurnOutcome(fence, store.CommitTurnOutcomeReq{
		AgentID:            aid,
		State:              store.AgentStateSleeping,
		Blocked:            true,
		BlockedKind:        "launch_failed",
		BlockedPayloadJSON: `{"kind":"launch_failed","error":"bad ref"}`,
		BlockedAt:          now,
	}, now); err != nil {
		t.Fatalf("CommitTurnOutcome: %v", err)
	}

	_, err = cli.PrewarmAgent(ctx, aid)
	var apiErr *api.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict {
		t.Fatalf("expected HTTP 409 Conflict on launch_failed prewarm, got err=%v", err)
	}
}

func TestAgentLiveAttach_SSEReconnectZeroLossesZeroDuplicatesZeroLeaks(t *testing.T) {
	// Because the orchestrator event hub redacts once at publish time and assigns a
	// unique monotonic seq to every emitted frame, every SSE frame carries an `id:`
	// cursor and reconnecting mid-turn with Last-Event-ID replays with 0 losses,
	// 0 duplicates, and 0 secret leaks.
	cli, orch, _, cleanup := setupLiveAttachAPITestServer(t)
	defer cleanup()

	ctx := context.Background()
	spawned, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		Name:    "sse-publish-redacted-reconnect",
		SpecRef: "coordinator",
		Harness: "yoke-native",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	aid := spawned.Detail.Agent.ID
	epoch := orch.StreamEpoch()
	secret := "hunter2Xk7PlmQzSSE99"

	// Connection #1: connect live, wait for initial snapshot, then publish a turn with
	// a split secret and concurrent tool chunks; drop mid-stream and reconnect with Last-Event-ID.
	req1Ctx, cancel1 := context.WithTimeout(ctx, 5*time.Second)
	defer cancel1()
	req1, _ := http.NewRequestWithContext(req1Ctx, http.MethodGet, cli.Target()+"/v1/agents/"+aid+"/events", nil)
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatalf("GET events #1: %v", err)
	}

	sc1 := bufio.NewScanner(resp1.Body)
	var (
		frameID      string
		lastCursorID string
		lastSeq      int64
		sawInit      bool
		part1        []orchestrator.AgentStreamEvent
	)
	for sc1.Scan() {
		ln := sc1.Text()
		if strings.HasPrefix(ln, "id:") {
			frameID = strings.TrimSpace(strings.TrimPrefix(ln, "id:"))
			continue
		}
		if !strings.HasPrefix(ln, "data:") {
			continue
		}
		var ev orchestrator.AgentStreamEvent
		if uerr := json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(ln, "data:"))), &ev); uerr != nil {
			resp1.Body.Close()
			t.Fatalf("unmarshal SSE #1: %v", uerr)
		}
		curID := frameID
		frameID = ""
		if !sawInit {
			sawInit = true
			// Publish turn: split secret in text_delta -> tool_start -> large tool_chunks -> tool_end -> text_delta -> run_end.
			_, _ = orch.PublishAgentEvent(orchestrator.AgentStreamEvent{Type: orchestrator.StreamEventTextDelta, AgentID: aid, Text: "Checking API_KEY=" + secret[:7]})
			_, _ = orch.PublishAgentEvent(orchestrator.AgentStreamEvent{Type: orchestrator.StreamEventToolStart, AgentID: aid, CallID: "c1", ToolName: "bash"})
			for i := 0; i < 3; i++ {
				_, _ = orch.PublishAgentEvent(orchestrator.AgentStreamEvent{Type: orchestrator.StreamEventToolChunk, AgentID: aid, CallID: "c1", Text: strings.Repeat("log line output ", 20) + "\n"})
			}
			_, _ = orch.PublishAgentEvent(orchestrator.AgentStreamEvent{Type: orchestrator.StreamEventToolEnd, AgentID: aid, CallID: "c1", ToolName: "bash"})
			_, _ = orch.PublishAgentEvent(orchestrator.AgentStreamEvent{Type: orchestrator.StreamEventTextDelta, AgentID: aid, Text: secret[7:] + " All green."})
			_, _ = orch.PublishAgentEvent(orchestrator.AgentStreamEvent{Type: orchestrator.StreamEventRunEnd, AgentID: aid})
			continue
		}
		wantID := fmt.Sprintf("%s:%d", epoch, ev.Seq)
		if curID != wantID {
			resp1.Body.Close()
			t.Fatalf("every published SSE frame must carry id=%q, got %q", wantID, curID)
		}
		if ev.Seq != lastSeq+1 {
			resp1.Body.Close()
			t.Fatalf("non-contiguous seq on conn1: got %d after %d", ev.Seq, lastSeq)
		}
		lastSeq = ev.Seq
		lastCursorID = curID
		part1 = append(part1, ev)
		if len(part1) == 3 {
			// Drop mid-turn after 3 frames!
			resp1.Body.Close()
			break
		}
	}
	if len(part1) != 3 {
		t.Fatalf("expected 3 frames on conn1, got %d", len(part1))
	}

	// Reconnect with Last-Event-ID and receive the remaining frames through run_end.
	req2Ctx, cancel2 := context.WithTimeout(ctx, 5*time.Second)
	defer cancel2()
	req2, _ := http.NewRequestWithContext(req2Ctx, http.MethodGet, cli.Target()+"/v1/agents/"+aid+"/events", nil)
	req2.Header.Set("Last-Event-ID", lastCursorID)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("GET events #2: %v", err)
	}
	defer resp2.Body.Close()

	sc2 := bufio.NewScanner(resp2.Body)
	all := append([]orchestrator.AgentStreamEvent(nil), part1...)
	var frameID2 string
	for sc2.Scan() {
		ln := sc2.Text()
		if strings.HasPrefix(ln, "id:") {
			frameID2 = strings.TrimSpace(strings.TrimPrefix(ln, "id:"))
			continue
		}
		if !strings.HasPrefix(ln, "data:") {
			continue
		}
		var ev orchestrator.AgentStreamEvent
		if json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(ln, "data:"))), &ev) != nil || ev.Seq == 0 {
			frameID2 = ""
			continue
		}
		wantID := fmt.Sprintf("%s:%d", epoch, ev.Seq)
		if frameID2 != wantID {
			t.Fatalf("replayed frame id=%q, want %q", frameID2, wantID)
		}
		frameID2 = ""
		if ev.Seq != lastSeq+1 {
			t.Fatalf("non-contiguous seq on reconnect: got %d after %d", ev.Seq, lastSeq)
		}
		lastSeq = ev.Seq
		all = append(all, ev)
		if ev.Type == orchestrator.StreamEventRunEnd {
			break
		}
	}

	var combinedText strings.Builder
	for _, ev := range all {
		if strings.Contains(ev.Text, secret[:7]) || strings.Contains(ev.Text, secret[7:]) {
			t.Fatalf("SSE frame leaked secret fragment: %+v", ev)
		}
		if ev.Type == orchestrator.StreamEventTextDelta {
			combinedText.WriteString(ev.Text)
		}
	}
	if !strings.Contains(combinedText.String(), "Checking API_KEY=[redacted]") || !strings.Contains(combinedText.String(), "All green.") {
		t.Fatalf("unexpected combined text across reconnect: %q", combinedText.String())
	}
}

func TestAgentLiveAttach_RetiredAgentSSEEmitsTerminalLifecycleAndCloses(t *testing.T) {
	ctx := context.Background()
	cli, orch, _, cleanup := setupLiveAttachAPITestServer(t)
	defer cleanup()

	spawned, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		Name:    "retired-sse",
		SpecRef: "coordinator",
		Harness: "yoke-native",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	aid := spawned.Detail.Agent.ID
	if _, err := orch.RetireAgent(ctx, aid, store.RetireRejectIfActive); err != nil {
		t.Fatalf("RetireAgent: %v", err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, cli.Target()+"/v1/agents/"+aid+"/events", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET retired agent SSE: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll retired agent SSE (must close cleanly without blocking): %v", err)
	}
	body := string(bodyBytes)
	sawRetiredLifecycle := false
	for _, ln := range strings.Split(body, "\n") {
		if !strings.HasPrefix(ln, "data:") {
			continue
		}
		var ev orchestrator.AgentStreamEvent
		if json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(ln, "data:"))), &ev) != nil {
			continue
		}
		if ev.Type == orchestrator.StreamEventLifecycle && ev.Phase == orchestrator.PhaseRetired {
			sawRetiredLifecycle = true
		}
	}
	if !sawRetiredLifecycle {
		t.Fatalf("expected terminal lifecycle phase=retired SSE frame before clean close, got:\n%s", body)
	}
}
