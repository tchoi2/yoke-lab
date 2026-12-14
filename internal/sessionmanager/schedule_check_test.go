package sessionmanager

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/authz"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/sandbox/bwrap"
	"github.com/tchoi2/tawl/internal/store"
	_ "modernc.org/sqlite"
)

func TestMain(m *testing.M) {
	bwrap.MaybeRunJailExec()
	os.Exit(m.Run())
}

func TestScheduleCheckCmdJailedAtI2AndRefusedWithoutSandbox(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TAWL_HOME", tmp)
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")

	wsDir := filepath.Join(tmp, "workspace")
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "workspace_ok.txt"), []byte("IN_WORKSPACE_OK\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Host-only secret file outside the workspace.
	hostSecretDir := t.TempDir()
	hostSecretPath := filepath.Join(hostSecretDir, "host-only-secret.txt")
	const hostSecret = "HOST_ONLY_SECRET_CANARY_W10"
	if err := os.WriteFile(hostSecretPath, []byte(hostSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	mgr, err := New(cfg, ds, ownershipNoopProv{})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := context.Background()
	owner := authz.DaemonOwner()
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)

	// Create session and set its active workspace_mounts isolation_level to I2.
	if _, err := mgr.CreateSession(CreateSessionReq{
		ID:             "ses-i2-check",
		Title:          "I2 Check Session",
		Cwd:            wsDir,
		OwnerPrincipal: owner,
	}, false); err != nil {
		t.Fatal(err)
	}
	rawDB, err := sql.Open("sqlite", cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()
	res, err := rawDB.Exec(`UPDATE workspace_mounts SET isolation_level = 'I2' WHERE agent_id = 'ses-i2-check' AND active = 1`)
	if err != nil {
		t.Fatalf("update workspace_mounts to I2: %v", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("expected 1 active workspace_mounts row for ses-i2-check, updated %d", n)
	}

	// Subtest 1: When sandbox provider is NOT configured for an I2 mount, check_cmd MUST refuse
	// cleanly and NEVER fall back to raw host bash -c.
	t.Run("i2_without_sandbox_refuses_cleanly", func(t *testing.T) {
		sentinel := filepath.Join(hostSecretDir, "should-not-exist.txt")
		if err := ds.AddSchedule(store.Schedule{
			ID:             "sch-i2-refuse",
			Name:           "i2-refuse",
			SessionID:      "ses-i2-check",
			OwnerPrincipal: owner,
			TargetMode:     "fixed",
			EverySec:       300,
			CheckCmd:       "touch " + sentinel + " && echo leaked",
			Prompt:         "should not run",
			Enabled:        true,
			CreatedAt:      nowStr,
		}); err != nil {
			t.Fatal(err)
		}
		scRefuse, err := ds.GetSchedule("sch-i2-refuse")
		if err != nil {
			t.Fatal(err)
		}
		mgr.TriggerScheduleNow(scRefuse)
		got, err := ds.GetSchedule("sch-i2-refuse")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(got.LastStatus, "refused:") {
			t.Fatalf("expected last_status to start with 'refused:', got %q", got.LastStatus)
		}
		if _, statErr := os.Stat(sentinel); !os.IsNotExist(statErr) {
			t.Fatalf("check_cmd fell back to host execution and created %s!", sentinel)
		}
	})

	// Subtest 2: Real-kernel I2 bwrap jail MUST prevent check_cmd from reading a host-only file
	// while still allowing in-workspace reads.
	t.Run("i2_bwrap_real_kernel_blocks_host_file", func(t *testing.T) {
		bp := bwrap.NewProvider()
		prereqs := bp.Prerequisites(ctx)
		if !prereqs.Supported {
			t.Skipf("bwrap I2 prerequisites unavailable on this host: %+v", prereqs)
		}
		mgr.SetSandbox(bp)
		defer mgr.SetSandbox(nil)

		// Direct check_cmd proof: try to read hostSecretPath and copy it into workspace if readable.
		leakOut := filepath.Join(wsDir, "leaked.txt")
		_ = os.Remove(leakOut)
		if err := ds.AddSchedule(store.Schedule{
			ID:             "sch-i2-host-read",
			Name:           "i2-host-read",
			SessionID:      "ses-i2-check",
			OwnerPrincipal: owner,
			TargetMode:     "fixed",
			EverySec:       300,
			CheckCmd:       "cat " + hostSecretPath + " | tee " + leakOut,
			Prompt:         "should not trigger",
			Enabled:        true,
			CreatedAt:      nowStr,
		}); err != nil {
			t.Fatal(err)
		}
		// Use pipefail via bash inside check_cmd directly as well: plain cat returns exit!=0 when file is hidden.
		if err := ds.AddSchedule(store.Schedule{
			ID:             "sch-i2-host-cat",
			Name:           "i2-host-cat",
			SessionID:      "ses-i2-check",
			OwnerPrincipal: owner,
			TargetMode:     "fixed",
			EverySec:       300,
			CheckCmd:       "cat " + hostSecretPath,
			Prompt:         "should not trigger",
			Enabled:        true,
			CreatedAt:      nowStr,
		}); err != nil {
			t.Fatal(err)
		}
		scHostCat, err := ds.GetSchedule("sch-i2-host-cat")
		if err != nil {
			t.Fatal(err)
		}
		mgr.TriggerScheduleNow(scHostCat)
		gotHost, err := ds.GetSchedule("sch-i2-host-cat")
		if err != nil {
			t.Fatal(err)
		}
		if gotHost.LastStatus != "check_failed" {
			t.Fatalf("CRITICAL: expected jailed host-file read to fail with 'check_failed', got %q", gotHost.LastStatus)
		}

		// Also verify runScheduleCheckCmd directly returns non-nil error and empty/non-secret stdout.
		scDirect, err := ds.GetSchedule("sch-i2-host-cat")
		if err != nil {
			t.Fatal(err)
		}
		parentRow, err := ds.GetSessionIndex("ses-i2-check")
		if err != nil {
			t.Fatal(err)
		}
		outStr, refused, refReason, runErr := mgr.runScheduleCheckCmd(ctx, scDirect, parentRow)
		if strings.Contains(outStr, hostSecret) {
			t.Fatalf("CRITICAL: I2 jailed check_cmd leaked host secret! out=%q", outStr)
		}
		if runErr == nil && !refused {
			t.Fatalf("CRITICAL: I2 jailed check_cmd succeeded reading host-only file %s! out=%q refReason=%q", hostSecretPath, outStr, refReason)
		}

		// Positive control: in-workspace read succeeds inside the I2 jail (and empty output -> empty_ok).
		if err := ds.AddSchedule(store.Schedule{
			ID:             "sch-i2-ws-read",
			Name:           "i2-ws-read",
			SessionID:      "ses-i2-check",
			OwnerPrincipal: owner,
			TargetMode:     "fixed",
			EverySec:       300,
			CheckCmd:       "test -f workspace_ok.txt",
			Prompt:         "only if non-empty",
			Enabled:        true,
			CreatedAt:      nowStr,
		}); err != nil {
			t.Fatal(err)
		}
		scWS, err := ds.GetSchedule("sch-i2-ws-read")
		if err != nil {
			t.Fatal(err)
		}
		mgr.TriggerScheduleNow(scWS)
		gotWS, err := ds.GetSchedule("sch-i2-ws-read")
		if err != nil {
			t.Fatal(err)
		}
		if gotWS.LastStatus != "empty_ok (0 tokens)" {
			t.Fatalf("expected in-workspace jailed check_cmd to succeed with empty_ok, got status=%q", gotWS.LastStatus)
		}
	})

	// Subtest 3: Local I1 session keeps existing human-owner check_cmd behavior AND sanitizes daemon secrets.
	t.Run("i1_local_session_keeps_human_owner_behavior_and_sanitizes_env", func(t *testing.T) {
		t.Setenv("TAWL_AUTH_TOKEN", "S4_DAEMON_SECRET_TOKEN_CANARY")
		t.Setenv("OPENAI_API_KEY", "sk-S4-PROVIDER-KEY-CANARY")
		if _, err := mgr.CreateSession(CreateSessionReq{
			ID:             "ses-i1-check",
			Title:          "I1 Check Session",
			Cwd:            wsDir,
			OwnerPrincipal: owner,
		}, false); err != nil {
			t.Fatal(err)
		}
		if err := ds.AddSchedule(store.Schedule{
			ID:             "sch-i1-ok",
			Name:           "i1-ok",
			SessionID:      "ses-i1-check",
			OwnerPrincipal: owner,
			TargetMode:     "fixed",
			EverySec:       300,
			CheckCmd:       "true",
			Prompt:         "noop",
			Enabled:        true,
			CreatedAt:      nowStr,
		}); err != nil {
			t.Fatal(err)
		}
		scI1, err := ds.GetSchedule("sch-i1-ok")
		if err != nil {
			t.Fatal(err)
		}
		mgr.TriggerScheduleNow(scI1)
		gotI1, err := ds.GetSchedule("sch-i1-ok")
		if err != nil {
			t.Fatal(err)
		}
		if gotI1.LastStatus != "empty_ok (0 tokens)" {
			t.Fatalf("expected I1 human schedule to succeed with empty_ok, got status=%q", gotI1.LastStatus)
		}

		// S4: verify host I1 check_cmd env strips daemon auth token & provider API keys.
		parentRow, err := ds.GetSessionIndex("ses-i1-check")
		if err != nil {
			t.Fatal(err)
		}
		outStr, refused, refReason, runErr := mgr.runScheduleCheckCmd(ctx, store.Schedule{
			ID:             "sch-i1-env",
			SessionID:      "ses-i1-check",
			OwnerPrincipal: owner,
			CheckCmd:       `printf "AUTH=%s KEY=%s PROC=%s" "$TAWL_AUTH_TOKEN" "$OPENAI_API_KEY" "$TAWL_AGENT_PROCESS"`,
		}, parentRow)
		if refused || runErr != nil {
			t.Fatalf("unexpected refusal/error on I1 env check: refused=%v reason=%q err=%v", refused, refReason, runErr)
		}
		if strings.Contains(outStr, "S4_DAEMON_SECRET_TOKEN_CANARY") || strings.Contains(outStr, "sk-S4-PROVIDER-KEY-CANARY") {
			t.Fatalf("S4 violation: I1 host check_cmd leaked daemon secrets! out=%q", outStr)
		}
		if !strings.Contains(outStr, "PROC=1") {
			t.Fatalf("expected I1 host check_cmd to carry TAWL_AGENT_PROCESS=1, got %q", outStr)
		}

		// S4: non-local owner MUST be refused on host I1 path.
		_, nonLocalRefused, nonLocalReason, _ := mgr.runScheduleCheckCmd(ctx, store.Schedule{
			ID:             "sch-i1-nonlocal",
			SessionID:      "ses-i1-check",
			OwnerPrincipal: "agent:agt-rogue",
			CheckCmd:       "echo should-not-run",
		}, store.SessionIndexRow{SessionMeta: store.SessionMeta{ID: "ses-i1-check", Cwd: wsDir, OwnerPrincipal: "agent:agt-rogue"}})
		if !nonLocalRefused || !strings.Contains(nonLocalReason, "local human owner") {
			t.Fatalf("S4 expected refusal for non-local owner, got refused=%v reason=%q", nonLocalRefused, nonLocalReason)
		}

		// S4: schedule targeting missing session records refusal on schedule row.
		if err := ds.AddSchedule(store.Schedule{
			ID:             "sch-missing-ses",
			Name:           "missing-ses",
			SessionID:      "ses-does-not-exist",
			OwnerPrincipal: owner,
			TargetMode:     "fixed",
			EverySec:       300,
			CheckCmd:       "echo nope",
			Prompt:         "noop",
			Enabled:        true,
			CreatedAt:      nowStr,
		}); err != nil {
			t.Fatal(err)
		}
		scMissing, err := ds.GetSchedule("sch-missing-ses")
		if err != nil {
			t.Fatal(err)
		}
		mgr.TriggerScheduleNow(scMissing)
		gotMissing, err := ds.GetSchedule("sch-missing-ses")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(gotMissing.LastStatus, "refused:") {
			t.Fatalf("S4 expected refusal recorded for missing session schedule, got %q", gotMissing.LastStatus)
		}
	})

	// Subtest 4 (SF4): A transient / non-ErrNotFound GetAgentDetail DB error MUST refuse cleanly
	// and NEVER default to unjailed host bash -c execution.
	t.Run("transient_placement_lookup_error_refuses_cleanly", func(t *testing.T) {
		tmp2 := t.TempDir()
		cfg2 := config.Default()
		cfg2.DataDir = filepath.Join(tmp2, "data")
		ds2, err := store.OpenDaemonStore(cfg2.DaemonDBPath())
		if err != nil {
			t.Fatal(err)
		}
		mgr2, err := New(cfg2, ds2, ownershipNoopProv{})
		if err != nil {
			t.Fatal(err)
		}
		defer mgr2.Close()

		// Close ds2 to force a real non-ErrNotFound DB error in GetAgentDetail.
		_ = ds2.Close()

		sentinel := filepath.Join(tmp2, "host-should-not-run.txt")
		_, refused, refReason, _ := mgr2.runScheduleCheckCmd(ctx, store.Schedule{
			ID:             "sch-transient-err",
			SessionID:      "ses-any",
			OwnerPrincipal: owner,
			CheckCmd:       "touch " + sentinel + " && echo leaked",
		}, store.SessionIndexRow{SessionMeta: store.SessionMeta{ID: "ses-any", Cwd: tmp2, OwnerPrincipal: owner}})
		if !refused || !strings.Contains(refReason, "cannot verify session placement") {
			t.Fatalf("SF4 expected refusal on transient GetAgentDetail error, got refused=%v reason=%q", refused, refReason)
		}
		if _, statErr := os.Stat(sentinel); !os.IsNotExist(statErr) {
			t.Fatalf("SF4 transient error fell through to host bash -c and created %s!", sentinel)
		}
	})
}

func TestRunCheckCmdLocalHostDrainsOutputBeforeClosingPipe(t *testing.T) {
	tmp := t.TempDir()
	wsDir := filepath.Join(tmp, "ws")
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()
	mgr, err := New(cfg, ds, ownershipNoopProv{})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	owner := "local:uid=1000"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	for i := 0; i < 100; i++ {
		out, refused, reason, err := mgr.runScheduleCheckCmd(ctx, store.Schedule{
			ID:             "sch-pipe-drain",
			SessionID:      "ses-pipe-drain",
			OwnerPrincipal: owner,
			CheckCmd:       "printf ok-pipe-drain",
		}, store.SessionIndexRow{SessionMeta: store.SessionMeta{ID: "ses-pipe-drain", Cwd: wsDir, OwnerPrincipal: owner}})
		if err != nil || refused {
			t.Fatalf("iter %d: unexpected err=%v refused=%v reason=%q", i, err, refused, reason)
		}
		if out != "ok-pipe-drain" {
			t.Fatalf("iter %d: truncated/empty output due to pipe close race: got %q, want %q", i, out, "ok-pipe-drain")
		}
	}
}
