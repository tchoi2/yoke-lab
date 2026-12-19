package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

func TestAgentsLsTierColumn(t *testing.T) {
	var buf bytes.Buffer
	writeAgentsTable(&buf, []store.Agent{
		{
			ID: "agt-hot", Kind: "worker", State: store.AgentStateSleeping, Harness: "yoke-native", Name: "Hot Worker",
			Environment: &store.Environment{SleepTier: "hot"},
		},
		{
			ID: "agt-demoting", Kind: "worker", State: store.AgentStateSleeping, Harness: "yoke-native", Name: "Demoting Worker",
			Environment: &store.Environment{
				SleepTier:              "hot",
				FilesystemGenerationID: "gen-1",
				Demotion: &store.EnvironmentDemotion{
					State:      store.DemotionStateInProgress,
					TargetTier: "cold",
					Reason:     "memory_pressure",
					StartedAt:  "2026-12-19T12:00:00Z",
				},
			},
		},
		{
			ID: "agt-warm-demote", Kind: "worker", State: store.AgentStateSleeping, Harness: "yoke-native", Name: "Warm Demoting",
			Environment: &store.Environment{
				SleepTier:                "warm",
				FilesystemGenerationID:   "gen-w1",
				DemotionState:            store.DemotionStateInProgress,
				DemotionTargetTier:       "cold",
				DemotionGenerationID:     "gen-w1",
				DemotionInProgressReason: "policy",
			},
		},
		{
			ID: "agt-cold", Kind: "worker", State: store.AgentStateSleeping, Harness: "yoke-native", Name: "Cold Worker",
			Environment: &store.Environment{SleepTier: "cold"},
		},
		{
			ID: "agt-running", Kind: "worker", State: store.AgentStateActive, Harness: "yoke-native", Name: "Active Worker",
			Environment: &store.Environment{State: "running", HeldDiskBytes: 12 << 20},
		},
	})
	out := buf.String()
	if !strings.Contains(out, "TIER") {
		t.Fatalf("expected TIER header in table:\n%s", out)
	}
	for _, want := range []string{
		"agt-hot", " hot ",
		"agt-demoting", "hot->cold",
		"agt-warm-demote", "warm->cold",
		"agt-cold", " cold ",
		"agt-running", " - ",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected table output to contain %q:\n%s", want, out)
		}
	}
}

func TestAgentsShowSleepDetail(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 42, 0, time.UTC)

	// 1. Demoting hot agent: full generation, held memory & disk, opaque placement key,
	//    last wake path, prior demotion reason, and live demotion target/reason/elapsed.
	var buf bytes.Buffer
	writeAgentInspectWithOptions(&buf, store.AgentDetail{
		Agent: store.Agent{
			ID:      "agt-sleep-1",
			Name:    "Sleep Worker",
			Kind:    "worker",
			Harness: "yoke-native",
			State:   store.AgentStateSleeping,
		},
		Environment: &store.Environment{
			ID:                     "env-1",
			Kind:                   store.EnvKindRemoteSandbox,
			DriverName:             "cloud",
			SandboxID:              "sb-1",
			State:                  "suspended",
			SleepTier:              "hot",
			FilesystemGenerationID: "gen-full-untruncated-0123456789abcdef",
			HeldMemoryBytes:        8 << 20,
			HeldDiskBytes:          16 << 20,
			PlacementKey:           "pk-opaque/rack-7:node-2",
			LastWakePath:           "hot_wake",
			DemotionReason:         "policy",
			Demotion: &store.EnvironmentDemotion{
				State:      store.DemotionStateInProgress,
				TargetTier: "cold",
				Reason:     "memory_pressure",
				StartedAt:  "2026-12-19T12:00:00Z",
			},
		},
	}, agentInspectOptions{Now: now})
	out := buf.String()
	for _, want := range []string{
		"Sleep tier:    hot->cold",
		"Generation:    gen-full-untruncated-0123456789abcdef",
		"Held memory:   8.0 MiB",
		"Held disk:     16.0 MiB",
		"Placement key: pk-opaque/rack-7:node-2",
		"Last wake:     hot_wake",
		"Demotion reason: policy",
		"Demotion:      in_progress -> cold (reason=memory_pressure, elapsed=42s)",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected inspect output to contain %q:\n%s", want, out)
		}
	}

	// 2. Running agent still shows held_disk_bytes and last_wake_path when present.
	buf.Reset()
	writeAgentInspectWithOptions(&buf, store.AgentDetail{
		Agent: store.Agent{
			ID:      "agt-run-1",
			Name:    "Running Worker",
			Kind:    "worker",
			Harness: "yoke-native",
			State:   store.AgentStateIdleWarm,
		},
		Environment: &store.Environment{
			ID:            "env-2",
			Kind:          store.EnvKindRemoteSandbox,
			DriverName:    "cloud",
			SandboxID:     "sb-2",
			State:         "running",
			HeldDiskBytes: 24 << 20,
			PlacementKey:  "pk-run-1",
			LastWakePath:  "cold_wake",
		},
	}, agentInspectOptions{Now: now})
	runOut := buf.String()
	for _, want := range []string{
		"Held disk:     24.0 MiB",
		"Placement key: pk-run-1",
		"Last wake:     cold_wake",
	} {
		if !strings.Contains(runOut, want) {
			t.Fatalf("expected running agent inspect output to contain %q:\n%s", want, runOut)
		}
	}
	if strings.Contains(runOut, "Sleep tier:") || strings.Contains(runOut, "Demotion:") {
		t.Fatalf("running agent should not display Sleep tier or Demotion:\n%s", runOut)
	}

	// 3. `yoke agents show <id>` dispatches identically to `yoke agents inspect <id>`.
	var sawGet bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt-sleep-1" {
			sawGet = true
			_ = json.NewEncoder(w).Encode(store.AgentDetail{
				Agent: store.Agent{ID: "agt-sleep-1", Name: "Sleep Worker", State: store.AgentStateSleeping, Harness: "yoke-native"},
				Environment: &store.Environment{
					Kind:                   store.EnvKindRemoteSandbox,
					State:                  "suspended",
					SleepTier:              "cold",
					FilesystemGenerationID: "gen-cold-999",
					HeldDiskBytes:          10 << 20,
					PlacementKey:           "pk-0",
					DemotionReason:         "hot_cap",
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()

	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("YOKE_HOME", tmp)
	t.Setenv("YOKE_SERVER", ts.URL)
	t.Setenv("YOKE_AUTH_TOKEN", "test-cli-token")

	if err := run([]string{"agents", "show", "agt-sleep-1"}); err != nil {
		t.Fatalf("run(agents show) failed: %v", err)
	}
	if !sawGet {
		t.Fatal("expected `agents show` to GET /v1/agents/agt-sleep-1")
	}
}

func TestStatusPrintsSleep(t *testing.T) {
	// 1. Disabled sleep (Sleep == nil) must NOT print Sleep block.
	var noSleep bytes.Buffer
	writeStatusText(&noSleep, sessionmanager.ManagerStatus{
		ActiveSessions: 1,
		ModelLimit:     4,
		APIModelShare:  2,
		ToolLimit:      8,
	})
	if strings.Contains(noSleep.String(), "Sleep:") {
		t.Fatalf("expected no Sleep block when Sleep is nil:\n%s", noSleep.String())
	}

	// 2. Enabled sleep prints exact golden block.
	var buf bytes.Buffer
	writeStatusText(&buf, sessionmanager.ManagerStatus{
		ActiveSessions: 2,
		ModelInFlight:  1,
		ModelLimit:     4,
		APIShareUsed:   0,
		APIModelShare:  2,
		ToolInFlight:   0,
		ToolLimit:      8,
		TodaySpendUSD:  0.25,
		Sleep: &sessionmanager.SleepStatus{
			TiersEnabled: []string{"hot", "cold"},
			WakePaths: sessionmanager.SleepWakePathCounts{
				HotWake:           3,
				WarmWake:          0,
				ColdWake:          2,
				RehydrateFallback: 1,
				UncleanRecovered:  1,
			},
			Placements: []sessionmanager.SleepPlacementStatus{
				{
					PlacementKey:       "pk-0",
					HotCount:           2,
					HotHeldMemoryBytes: 16 << 20,
					HotCapBytes:        64 << 20,
				},
				{
					PlacementKey:       "pk-1",
					HotCount:           1,
					HotHeldMemoryBytes: 8 << 20,
					HotCapBytes:        0,
				},
			},
		},
	})
	want := strings.Join([]string{
		"Active sessions: 2",
		"Model slots:     1/4 (API share 0/2)",
		"Tool slots:      0/8",
		"Today spend:     $0.2500",
		"Sleep:",
		"  Tiers enabled: hot, cold",
		"  Wake paths:    hot_wake=3 warm_wake=0 cold_wake=2 rehydrate_fallback=1 unclean_recovered=1",
		"  Placements:",
		"    pk-0: hot_count=2 held_memory=16.0 MiB cap=64.0 MiB",
		"    pk-1: hot_count=1 held_memory=8.0 MiB cap=none",
		"",
	}, "\n")
	if buf.String() != want {
		t.Fatalf("status golden mismatch:\ngot:\n%s\nwant:\n%s", buf.String(), want)
	}
}
