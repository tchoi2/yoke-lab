package topology

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/discovery"
	"github.com/tchoi2/yoke/internal/store"
)

func nodeMap(snap Snapshot) map[string]Node {
	m := make(map[string]Node, len(snap.Nodes))
	for _, n := range snap.Nodes {
		m[n.ID] = n
	}
	return m
}

func hasEdge(snap Snapshot, from, to, kind, confidence string) bool {
	for _, e := range snap.Edges {
		if e.From == from && e.To == to && e.Kind == kind && (confidence == "" || e.Confidence == confidence) {
			return true
		}
	}
	return false
}

func TestParseTmuxPanesAndExtractPaneID(t *testing.T) {
	raw := "work - api\x1f0\x1fcoordinator\x1f1\x1f%12\x1f1\x1f4321\x1fclaude\x1f/tmp/repo\x1fTitle with\ttabs and spaces\n" +
		"work - api\x1f2\x1fauth-svc\x1f0\x1f%15\x1f0\x1f4322\x1fzsh\x1f/tmp/repo2\x1fhost-title\n" +
		"malformed-line\n"
	panes := ParseTmuxPanes(raw)
	if len(panes) != 2 {
		t.Fatalf("got %d panes, want 2: %+v", len(panes), panes)
	}
	if panes[0].SessionName != "work - api" || panes[0].WindowIndex != 0 || panes[0].WindowName != "coordinator" ||
		!panes[0].WindowActive || panes[0].PaneID != "%12" || !panes[0].PaneActive || panes[0].PanePID != 4321 ||
		panes[0].Command != "claude" || panes[0].Cwd != "/tmp/repo" || panes[0].Title != "Title with\ttabs and spaces" {
		t.Fatalf("unexpected pane[0]: %+v", panes[0])
	}
	if panes[1].WindowIndex != 2 || panes[1].WindowActive || panes[1].PaneActive || panes[1].PaneID != "%15" {
		t.Fatalf("unexpected pane[1]: %+v", panes[1])
	}

	cases := []struct {
		in   string
		want string
	}{
		{"%42", "%42"},
		{"tmux:%42", "%42"},
		{"repo:@1.%42", "%42"},
		{"tmux:repo:@1.%42", "%42"},
		{"repo:@42", ""},
		{"work", ""},
		{"", ""},
		{"%abc", ""},
	}
	for _, tc := range cases {
		if got := ExtractPaneID(tc.in); got != tc.want {
			t.Errorf("ExtractPaneID(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSessionNamespaceHierarchy(t *testing.T) {
	panes := []TmuxPane{
		// Real parent session "alpha" with direct child session "alpha - api"
		{SessionName: "alpha", WindowIndex: 0, WindowName: "main", PaneID: "%1", Command: "zsh"},
		{SessionName: "alpha - api", WindowIndex: 0, WindowName: "srv", PaneID: "%2", Command: "zsh"},
		// Synthetic multi-level namespace "beta" -> "beta - svc" -> ("beta - svc - a", "beta - svc - b") and "beta - ops"
		{SessionName: "beta - svc - a", WindowIndex: 0, WindowName: "w1", PaneID: "%3", Command: "zsh"},
		{SessionName: "beta - svc - b", WindowIndex: 0, WindowName: "w2", PaneID: "%4", Command: "zsh"},
		{SessionName: "beta - ops", WindowIndex: 0, WindowName: "w3", PaneID: "%5", Command: "zsh"},
		// Solo prefix should NOT create a synthetic namespace
		{SessionName: "solo - only", WindowIndex: 0, WindowName: "w4", PaneID: "%6", Command: "zsh"},
	}

	snap := Build(BuildInput{
		TmuxAvailable: true,
		Panes:         panes,
		Options:       BuildOptions{IncludeInferred: true, IncludeShells: true},
	})
	nm := nodeMap(snap)

	// alpha -> alpha - api (no synthetic namespace)
	if _, exists := nm["ns:alpha"]; exists {
		t.Fatalf("did not expect synthetic ns:alpha when session alpha exists")
	}
	if nm["tmux_session:alpha - api"].ParentID != "tmux_session:alpha" {
		t.Fatalf("expected alpha - api parent to be tmux_session:alpha, got %q", nm["tmux_session:alpha - api"].ParentID)
	}
	if !hasEdge(snap, "tmux_session:alpha", "tmux_session:alpha - api", EdgeContains, ConfidenceExact) {
		t.Fatalf("missing exact contains edge alpha -> alpha - api")
	}

	// beta synthetic hierarchy
	if nm["ns:beta"].Kind != KindNamespace || nm["ns:beta"].ParentID != "" {
		t.Fatalf("unexpected ns:beta: %+v", nm["ns:beta"])
	}
	if nm["ns:beta - svc"].Kind != KindNamespace || nm["ns:beta - svc"].ParentID != "ns:beta" {
		t.Fatalf("unexpected ns:beta - svc: %+v", nm["ns:beta - svc"])
	}
	if nm["tmux_session:beta - svc - a"].ParentID != "ns:beta - svc" ||
		nm["tmux_session:beta - svc - b"].ParentID != "ns:beta - svc" ||
		nm["tmux_session:beta - ops"].ParentID != "ns:beta" {
		t.Fatalf("unexpected beta children parent links: a=%q b=%q ops=%q",
			nm["tmux_session:beta - svc - a"].ParentID,
			nm["tmux_session:beta - svc - b"].ParentID,
			nm["tmux_session:beta - ops"].ParentID)
	}

	// solo - only has no synthetic namespace
	if _, exists := nm["ns:solo"]; exists {
		t.Fatalf("did not expect synthetic ns:solo for a single session")
	}
	if nm["tmux_session:solo - only"].ParentID != "" {
		t.Fatalf("expected solo - only to be top-level, got parent %q", nm["tmux_session:solo - only"].ParentID)
	}
}

func TestExternalSessionAgentJoinAndExplicitParent(t *testing.T) {
	ts := time.Date(2026, 12, 8, 4, 0, 0, 0, time.UTC)
	panes := []TmuxPane{
		{SessionName: "dev", WindowIndex: 1, WindowName: "lead", PaneID: "%10", PanePID: 1001, Command: "claude", Cwd: "/tmp/a"},
		{SessionName: "dev", WindowIndex: 2, WindowName: "auth-fix", PaneID: "%11", PanePID: 1002, Command: "bash", Cwd: "/tmp/b"},
		{SessionName: "dev", WindowIndex: 3, WindowName: "pid-match", PaneID: "%12", PanePID: 1003, Command: "node", Cwd: "/tmp/c"},
	}

	snap := Build(BuildInput{
		Now:           ts,
		TmuxAvailable: true,
		Panes:         panes,
		ExternalSessions: []discovery.ExternalSession{
			{
				Harness:    "claude-code",
				ID:         "cc-1",
				PID:        2001,
				Name:       "Auth Fixer",
				Status:     "waiting",
				WaitingFor: "permission prompt",
				TmuxTarget: "dev:@2.%11",
				UpdatedAt:  ts,
			},
			{
				Harness:   "claude-code",
				ID:        "cc-pid",
				PID:       1003,
				Name:      "PID Matched",
				Status:    "busy",
				UpdatedAt: ts,
			},
			{
				// Headless sdk-cli inheriting %10 MUST NOT overwrite interactive %10!
				Harness:    "claude-code",
				ID:         "cc-headless",
				PID:        9999,
				Name:       "Headless Worker",
				Status:     "idle",
				Headless:   true,
				TmuxTarget: "dev:@1.%10",
				UpdatedAt:  ts,
			},
		},
		Agents: []AgentInput{
			{
				Agent:   store.Agent{ID: "agt-lead", Name: "Lead Agent", Harness: "claude-code", Origin: store.AgentOriginExternal, State: store.AgentStateActive},
				Process: &store.Process{AgentID: "agt-lead", Harness: "claude-code", TmuxTarget: "%10", PID: 1001},
			},
			{
				Agent:    store.Agent{ID: "agt-worker", Name: "Worker Agent", Harness: "claude-code", Origin: store.AgentOriginExternal, State: store.AgentStateActive},
				Process:  &store.Process{AgentID: "agt-worker", Harness: "claude-code", TmuxTarget: "%11", NativeSessionID: "cc-1"},
				ParentID: "agt-lead",
			},
			{
				Agent: store.Agent{ID: "yoke-1", Name: "Native CoS", Harness: "yoke", Origin: store.AgentOriginManaged, ActiveSessionID: "yoke-1", State: store.AgentStateActive},
			},
			{
				Agent:    store.Agent{ID: "yoke-2", Name: "Native Worker", Harness: "yoke", Origin: store.AgentOriginManaged, ActiveSessionID: "yoke-2", State: store.AgentStateIdle},
				ParentID: "yoke-1",
			},
		},
		YokeSessions: []store.SessionIndexRow{
			{SessionMeta: store.SessionMeta{ID: "yoke-1", Title: "Native CoS", Kind: store.KindBot, Cwd: "/tmp/t1"}, ActiveStatus: "running"},
			{SessionMeta: store.SessionMeta{ID: "yoke-2", Title: "Native Worker", Kind: store.KindWorker, ParentSessionID: "yoke-1", Cwd: "/tmp/t2"}, ActiveStatus: "idle"},
		},
		Options: BuildOptions{IncludeInferred: false, IncludeShells: true},
	})

	nm := nodeMap(snap)

	// Pane %11 joined both ExternalSession (waiting) and Agent (agt-worker) without downgrading waiting status.
	p11 := nm["pane:%11"]
	if p11.Status != StatusWaiting || p11.WaitingFor != "permission prompt" || p11.AgentID != "agt-worker" || p11.Harness != "claude-code" || p11.Label != "Auth Fixer" {
		t.Fatalf("unexpected pane %%11: %+v", p11)
	}

	// Pane %12 matched via PID fallback and normalized busy -> active.
	p12 := nm["pane:%12"]
	if p12.Status != StatusActive || p12.Label != "PID Matched" || p12.Harness != "claude-code" {
		t.Fatalf("unexpected pane %%12: %+v", p12)
	}

	// Pane %10 was NOT hijacked by headless session and has agt-lead attached.
	p10 := nm["pane:%10"]
	if p10.AgentID != "agt-lead" || p10.Label != "Lead Agent" {
		t.Fatalf("unexpected pane %%10: %+v", p10)
	}

	// Headless external session is placed under ns:external.
	extHeadless := nm["ext:claude-code:cc-headless"]
	if extHeadless.ParentID != "ns:external" || extHeadless.Kind != KindAgent {
		t.Fatalf("unexpected headless external node: %+v", extHeadless)
	}

	// Exact explicit_parent edges exist for both pane-bound agents and native yoke sessions.
	if !hasEdge(snap, "pane:%10", "pane:%11", EdgeExplicitParent, ConfidenceExact) {
		t.Fatalf("missing exact explicit_parent edge pane:%%10 -> pane:%%11")
	}
	if !hasEdge(snap, "yoke_session:yoke-1", "yoke_session:yoke-2", EdgeExplicitParent, ConfidenceExact) {
		t.Fatalf("missing exact explicit_parent edge yoke_session:yoke-1 -> yoke_session:yoke-2")
	}
	if nm["yoke_session:yoke-1"].ParentID != "ns:yoke" || nm["yoke_session:yoke-2"].ParentID != "yoke_session:yoke-1" {
		t.Fatalf("unexpected yoke parent links: t1=%q t2=%q", nm["yoke_session:yoke-1"].ParentID, nm["yoke_session:yoke-2"].ParentID)
	}

	// Status rollup and WaitingWindows rollup on tmux_session:dev!
	devSess := nm["tmux_session:dev"]
	if devSess.Status != StatusWaiting || devSess.WaitingChildren != 1 || devSess.ActiveChildren != 2 {
		t.Fatalf("unexpected dev session rollup: %+v", devSess)
	}
	if len(devSess.WaitingWindows) != 1 || devSess.WaitingWindows[0].WindowIndex != 2 || devSess.WaitingWindows[0].WindowName != "auth-fix" || devSess.WaitingWindows[0].TmuxTarget != "%11" {
		t.Fatalf("unexpected dev WaitingWindows: %+v", devSess.WaitingWindows)
	}
}

func TestRoleHubInferenceAndAcyclicity(t *testing.T) {
	panes := []TmuxPane{
		// Parent session "proj" has a coordinator hub and two non-hub sibling windows.
		{SessionName: "proj", WindowIndex: 0, WindowName: "coordinator", PaneID: "%1", Command: "claude"},
		{SessionName: "proj", WindowIndex: 1, WindowName: "api-worker", PaneID: "%2", Command: "claude"},
		{SessionName: "proj", WindowIndex: 2, WindowName: "reviewer", PaneID: "%3", Command: "claude"},
		// Direct child session under "proj" with its own steward hub.
		{SessionName: "proj - backend", WindowIndex: 0, WindowName: "steward", PaneID: "%4", Command: "claude"},
		{SessionName: "proj - backend", WindowIndex: 1, WindowName: "db-migration", PaneID: "%5", Command: "claude"},
		// Ambiguous session with two owners at identical rank -> NO role_hub edges.
		{SessionName: "tied", WindowIndex: 0, WindowName: "owner-a", PaneID: "%6", Command: "claude"},
		{SessionName: "tied", WindowIndex: 1, WindowName: "owner-b", PaneID: "%7", Command: "claude"},
		{SessionName: "tied", WindowIndex: 2, WindowName: "worker-c", PaneID: "%8", Command: "claude"},
	}

	snap := Build(BuildInput{
		TmuxAvailable: true,
		Panes:         panes,
		Options:       BuildOptions{IncludeInferred: true, IncludeShells: true},
	})
	nm := nodeMap(snap)

	if nm["pane:%1"].Role != RoleCoordinator || nm["pane:%3"].Role != RoleReviewer || nm["pane:%4"].Role != RoleSteward {
		t.Fatalf("unexpected roles: %%1=%q %%3=%q %%4=%q", nm["pane:%1"].Role, nm["pane:%3"].Role, nm["pane:%4"].Role)
	}

	// Within "proj": coordinator %1 -> %2 and %3.
	if !hasEdge(snap, "pane:%1", "pane:%2", EdgeRoleHub, ConfidenceInferred) {
		t.Fatalf("expected inferred role_hub pane:%%1 -> pane:%%2")
	}
	if !hasEdge(snap, "pane:%1", "pane:%3", EdgeRoleHub, ConfidenceInferred) {
		t.Fatalf("expected inferred role_hub pane:%%1 -> pane:%%3")
	}
	// Parent session hub -> direct child session "proj - backend".
	if !hasEdge(snap, "pane:%1", "tmux_session:proj - backend", EdgeRoleHub, ConfidenceInferred) {
		t.Fatalf("expected inferred role_hub pane:%%1 -> tmux_session:proj - backend")
	}
	// Within "proj - backend": steward %4 -> %5.
	if !hasEdge(snap, "pane:%4", "pane:%5", EdgeRoleHub, ConfidenceInferred) {
		t.Fatalf("expected inferred role_hub pane:%%4 -> pane:%%5")
	}
	// Tied session emits no role_hub edges.
	for _, e := range snap.Edges {
		if e.Kind == EdgeRoleHub && (e.From == "pane:%6" || e.From == "pane:%7") {
			t.Fatalf("did not expect role_hub edge from tied owners: %+v", e)
		}
	}

	// With IncludeInferred=false, zero inferred edges.
	snapExact := Build(BuildInput{
		TmuxAvailable: true,
		Panes:         panes,
		Options:       BuildOptions{IncludeInferred: false, IncludeShells: true},
	})
	if snapExact.Summary.InferredEdges != 0 {
		t.Fatalf("expected 0 inferred edges when IncludeInferred=false, got %d", snapExact.Summary.InferredEdges)
	}
}

func TestPureFSGitResolverAndSharedRepoStarTopology(t *testing.T) {
	tmp := t.TempDir()

	// Create main repo with .git/HEAD
	mainRepo := filepath.Join(tmp, "repos", "app")
	mainGitDir := filepath.Join(mainRepo, ".git")
	if err := os.MkdirAll(filepath.Join(mainGitDir, "worktrees", "wt-a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(mainGitDir, "worktrees", "wt-b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mainGitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Worktree A uses commondir file + subdirectory cwd
	wtA := filepath.Join(tmp, "worktrees", "wt-a")
	wtASub := filepath.Join(wtA, "cmd", "server")
	if err := os.MkdirAll(wtASub, 0o755); err != nil {
		t.Fatal(err)
	}
	wtAGitDir := filepath.Join(mainGitDir, "worktrees", "wt-a")
	if err := os.WriteFile(filepath.Join(wtA, ".git"), []byte("gitdir: "+wtAGitDir+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtAGitDir, "commondir"), []byte("../..\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtAGitDir, "HEAD"), []byte("ref: refs/heads/feat/alpha\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Worktree B has NO commondir (tests /worktrees/<name> fallback) + detached HEAD
	wtB := filepath.Join(tmp, "worktrees", "wt-b")
	if err := os.MkdirAll(wtB, 0o755); err != nil {
		t.Fatal(err)
	}
	wtBGitDir := filepath.Join(mainGitDir, "worktrees", "wt-b")
	if err := os.WriteFile(filepath.Join(wtB, ".git"), []byte("gitdir: "+wtBGitDir+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtBGitDir, "HEAD"), []byte("0123456789abcdef0123456789abcdef01234567\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	res := NewGitResolver()
	giMain := res.Resolve(mainRepo)
	if giMain.RepoRoot != mainRepo || giMain.WorktreeBranch != "main" || giMain.IsWorktree {
		t.Fatalf("unexpected main git info: %+v", giMain)
	}
	giA := res.Resolve(wtASub)
	if giA.RepoRoot != mainRepo || giA.WorktreeBranch != "feat/alpha" || !giA.IsWorktree {
		t.Fatalf("unexpected wt-a git info: %+v", giA)
	}
	giB := res.Resolve(wtB)
	if giB.RepoRoot != mainRepo || giB.WorktreeBranch != "0123456" || !giB.IsWorktree {
		t.Fatalf("unexpected wt-b git info: %+v", giB)
	}

	// Build topology with main + 2 worktrees -> star topology of exactly 2 shared_repo edges (never N^2!).
	snap := Build(BuildInput{
		TmuxAvailable: true,
		GitResolver:   res,
		Panes: []TmuxPane{
			{SessionName: "s1", WindowIndex: 0, WindowName: "main", PaneID: "%1", Command: "nvim", Cwd: mainRepo},
			{SessionName: "s2", WindowIndex: 0, WindowName: "wt-a", PaneID: "%2", Command: "claude", Cwd: wtASub},
			{SessionName: "s3", WindowIndex: 0, WindowName: "wt-b", PaneID: "%3", Command: "claude", Cwd: wtB},
		},
		Options: BuildOptions{IncludeInferred: true, IncludeShells: true},
	})

	sharedCount := 0
	for _, e := range snap.Edges {
		if e.Kind == EdgeSharedRepo {
			sharedCount++
		}
	}
	if sharedCount != 2 {
		t.Fatalf("expected star topology of 2 shared_repo edges, got %d: %+v", sharedCount, snap.Edges)
	}
	if !hasEdge(snap, "pane:%1", "pane:%2", EdgeSharedRepo, ConfidenceInferred) ||
		!hasEdge(snap, "pane:%1", "pane:%3", EdgeSharedRepo, ConfidenceInferred) {
		t.Fatalf("expected main pane:%%1 -> worktree panes %%2 and %%3, got %+v", snap.Edges)
	}
}

func TestIncludeShellsFalsePruning(t *testing.T) {
	panes := []TmuxPane{
		// Session with ONLY plain shells -> pruned entirely (including its namespace if empty)
		{SessionName: "empty - sh1", WindowIndex: 0, WindowName: "zsh", PaneID: "%1", Command: "zsh"},
		{SessionName: "empty - sh2", WindowIndex: 0, WindowName: "bash", PaneID: "%2", Command: "bash"},
		// Mixed session: one plain shell pruned, one bash pane WITH external session kept, one nvim pane kept
		{SessionName: "live", WindowIndex: 0, WindowName: "plain", PaneID: "%3", Command: "zsh"},
		{SessionName: "live", WindowIndex: 1, WindowName: "agent-in-bash", PaneID: "%4", Command: "bash"},
		{SessionName: "live", WindowIndex: 2, WindowName: "editor", PaneID: "%5", Command: "nvim"},
	}

	snap := Build(BuildInput{
		TmuxAvailable: true,
		Panes:         panes,
		ExternalSessions: []discovery.ExternalSession{
			{Harness: "claude-code", ID: "cc-in-bash", Name: "Worker", Status: "waiting", WaitingFor: "input needed", TmuxTarget: "%4"},
		},
		Options: BuildOptions{IncludeInferred: true, IncludeShells: false},
	})
	nm := nodeMap(snap)

	for _, pruned := range []string{"ns:empty", "tmux_session:empty - sh1", "tmux_session:empty - sh2", "pane:%1", "pane:%2", "pane:%3", "tmux_window:live:0"} {
		if _, exists := nm[pruned]; exists {
			t.Fatalf("expected %q to be pruned when IncludeShells=false", pruned)
		}
	}
	for _, kept := range []string{"tmux_session:live", "tmux_window:live:1", "pane:%4", "tmux_window:live:2", "pane:%5"} {
		if _, exists := nm[kept]; !exists {
			t.Fatalf("expected %q to be kept when IncludeShells=false", kept)
		}
	}
}

func TestMissingTmuxGracefulFallback(t *testing.T) {
	snap := Build(BuildInput{
		Host:          "devbox",
		TmuxAvailable: false,
		TmuxError:     "no server running",
		YokeSessions: []store.SessionIndexRow{
			{SessionMeta: store.SessionMeta{ID: "s1", Title: "Planner"}, ActiveStatus: "running"},
		},
		ExternalSessions: []discovery.ExternalSession{
			{Harness: "claude-code", ID: "c1", Name: "CLI", Status: "waiting:approval"},
		},
		Options: BuildOptions{IncludeInferred: true, IncludeShells: true},
	})

	if snap.TmuxAvailable {
		t.Fatalf("expected TmuxAvailable=false")
	}
	if snap.TmuxError != "no server running" {
		t.Fatalf("unexpected TmuxError: %q", snap.TmuxError)
	}
	if snap.Summary.YokeSessions != 1 || snap.Summary.ExternalSessions != 1 || snap.Summary.WaitingCount != 1 || snap.Summary.ActiveCount != 1 {
		t.Fatalf("unexpected fallback summary: %+v", snap.Summary)
	}
}

func TestLargeScalePerformanceAndStarEdgeBound(t *testing.T) {
	tmp := t.TempDir()
	mainRepo := filepath.Join(tmp, "bigrepo")
	mainGit := filepath.Join(mainRepo, ".git")
	if err := os.MkdirAll(filepath.Join(mainGit, "worktrees"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(mainGit, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644)

	const numSessions = 30
	const panesPerSess = 12 // 360 panes total
	panes := make([]TmuxPane, 0, numSessions*panesPerSess)
	paneNum := 1

	// Create 20 worktrees sharing bigrepo
	wtDirs := make([]string, 20)
	for i := 0; i < 20; i++ {
		wname := fmt.Sprintf("wt-%02d", i)
		wdir := filepath.Join(tmp, "wts", wname)
		wgit := filepath.Join(mainGit, "worktrees", wname)
		_ = os.MkdirAll(wdir, 0o755)
		_ = os.MkdirAll(wgit, 0o755)
		_ = os.WriteFile(filepath.Join(wdir, ".git"), []byte("gitdir: "+wgit+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(wgit, "commondir"), []byte("../..\n"), 0o644)
		_ = os.WriteFile(filepath.Join(wgit, "HEAD"), []byte("ref: refs/heads/feat/"+wname+"\n"), 0o644)
		wtDirs[i] = wdir
	}

	for s := 0; s < numSessions; s++ {
		sessName := fmt.Sprintf("group-%d - svc-%02d", s/5, s)
		for w := 0; w < panesPerSess; w++ {
			wName := fmt.Sprintf("win-%d", w)
			cmd := "zsh"
			cwd := mainRepo
			if w == 0 {
				wName = "coordinator"
				cmd = "claude"
			} else if w%3 == 0 {
				cmd = "claude"
				cwd = wtDirs[(s+w)%len(wtDirs)]
			}
			panes = append(panes, TmuxPane{
				SessionName: sessName,
				WindowIndex: w,
				WindowName:  wName,
				PaneID:      fmt.Sprintf("%%%d", paneNum),
				PanePID:     10000 + paneNum,
				Command:     cmd,
				Cwd:         cwd,
			})
			paneNum++
		}
	}

	start := time.Now()
	snap := Build(BuildInput{
		TmuxAvailable: true,
		Panes:         panes,
		Options:       BuildOptions{IncludeInferred: true, IncludeShells: true},
	})
	elapsed := time.Since(start)

	if snap.Summary.Panes != numSessions*panesPerSess {
		t.Fatalf("panes=%d want %d", snap.Summary.Panes, numSessions*panesPerSess)
	}
	// Star topology must keep shared_repo edges strictly linear (<= total panes), never N^2 (~10000+).
	sharedEdges := 0
	for _, e := range snap.Edges {
		if e.Kind == EdgeSharedRepo {
			sharedEdges++
		}
	}
	if sharedEdges == 0 || sharedEdges >= snap.Summary.Panes {
		t.Fatalf("unexpected shared_repo edge count for 360 panes: %d", sharedEdges)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("Build for 360 panes took too long: %v", elapsed)
	}
}

func TestDetectRoleTableAndWaitingWindowsNamespaceRollup(t *testing.T) {
	roleCases := []struct {
		text     string
		wantRole string
		wantRank int
	}{
		{"coordinator", RoleCoordinator, 3},
		{"main-orchestrator", RoleCoordinator, 3},
		{"release_manager", RoleManager, 3},
		{"repo-steward", RoleSteward, 2},
		{"exec-owner", RoleOwner, 2},
		{"exec_owner", RoleOwner, 2},
		{"api-owner", RoleOwner, 1},
		{"tech-lead", RoleOwner, 1},
		{"sys-architect", RoleOwner, 1},
		{"pr-reviewer", RoleReviewer, 0},
		{"bg-worker", RoleWorker, 0},
		{"contractor", "", 0},
	}
	for _, tc := range roleCases {
		gotRole, gotRank, _ := detectRole(tc.text)
		if gotRole != tc.wantRole || gotRank != tc.wantRank {
			t.Errorf("detectRole(%q) = (%q, %d), want (%q, %d)", tc.text, gotRole, gotRank, tc.wantRole, tc.wantRank)
		}
	}

	// Verify WaitingWindows bubbles from pane -> window -> session -> namespace.
	snap := Build(BuildInput{
		TmuxAvailable: true,
		Panes: []TmuxPane{
			{SessionName: "team - api", WindowIndex: 2, WindowName: "auth-handler", PaneID: "%21", Command: "claude"},
			{SessionName: "team - ui", WindowIndex: 1, WindowName: "web-panel", PaneID: "%22", Command: "claude"},
		},
		ExternalSessions: []discovery.ExternalSession{
			{Harness: "claude-code", ID: "c1", Name: "Auth", Status: "waiting", WaitingFor: "permission prompt", TmuxTarget: "team - api:@2.%21"},
			{Harness: "claude-code", ID: "c2", Name: "UI", Status: "waiting:input needed", TmuxTarget: "team - ui:@1.%22"},
		},
		Options: BuildOptions{IncludeInferred: true, IncludeShells: true},
	})
	nm := nodeMap(snap)
	ns := nm["ns:team"]
	if ns.Status != StatusWaiting || ns.WaitingChildren != 2 || len(ns.WaitingWindows) != 2 {
		t.Fatalf("unexpected ns:team waiting rollup: %+v", ns)
	}
	if ns.WaitingWindows[0].TmuxSession != "team - api" || ns.WaitingWindows[0].WindowIndex != 2 || ns.WaitingWindows[0].WindowName != "auth-handler" || ns.WaitingWindows[0].TmuxTarget != "%21" || ns.WaitingWindows[0].WaitingFor != "permission prompt" {
		t.Fatalf("unexpected waiting window[0]: %+v", ns.WaitingWindows[0])
	}
	if ns.WaitingWindows[1].TmuxSession != "team - ui" || ns.WaitingWindows[1].WindowIndex != 1 || ns.WaitingWindows[1].WindowName != "web-panel" || ns.WaitingWindows[1].TmuxTarget != "%22" || ns.WaitingWindows[1].WaitingFor != "input needed" {
		t.Fatalf("unexpected waiting window[1]: %+v", ns.WaitingWindows[1])
	}

	// Verify ExecTmuxCollector returns error gracefully when tmux binary is absent.
	c := ExecTmuxCollector{TmuxBin: "/nonexistent/tmux-binary-xyz"}
	if _, err := c.ListPanes(t.Context()); err == nil {
		t.Fatalf("expected error from missing tmux binary")
	}
}

func TestPriorityRankerAndDeterministicOrdering(t *testing.T) {
	// 1. Canonical tier ordering: permission prompt > input needed > waiting other > active > idle > paused > shell > unknown.
	tiers := []struct {
		status     string
		waitingFor string
		want       int
	}{
		{StatusWaiting, "permission prompt", PriorityWaitingPermission},
		{"waiting:permission prompt", "", PriorityWaitingPermission},
		{StatusWaiting, "input needed", PriorityWaitingInput},
		{StatusWaiting, "dialog open", PriorityWaitingOther},
		{StatusWaiting, "", PriorityWaitingOther},
		{StatusActive, "", PriorityActive},
		{"running", "", PriorityActive},
		{StatusIdle, "", PriorityIdle},
		{StatusPaused, "", PriorityPaused},
		{StatusShell, "", PriorityShell},
		{StatusUnknown, "", PriorityUnknown},
	}
	for _, tc := range tiers {
		if got := StatusPriority(tc.status, tc.waitingFor); got != tc.want {
			t.Errorf("StatusPriority(%q, %q) = %d, want %d", tc.status, tc.waitingFor, got, tc.want)
		}
	}
	if !(PriorityWaitingPermission > PriorityWaitingInput &&
		PriorityWaitingInput > PriorityWaitingOther &&
		PriorityWaitingOther > PriorityActive &&
		PriorityActive > PriorityIdle &&
		PriorityIdle > PriorityPaused &&
		PriorityPaused > PriorityShell &&
		PriorityShell > PriorityUnknown) {
		t.Fatalf("priority tier constants out of order")
	}

	// 2. End-to-end Build sorts sessions, panes, and WaitingWindows by server priority ranker.
	tOld := time.Date(2026, 12, 8, 1, 0, 0, 0, time.UTC)
	tNew := time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC)
	snap := Build(BuildInput{
		TmuxAvailable: true,
		Panes: []TmuxPane{
			{SessionName: "s-shell", WindowIndex: 0, WindowName: "sh", PaneID: "%1", Command: "zsh"},
			{SessionName: "s-idle", WindowIndex: 0, WindowName: "ed", PaneID: "%2", Command: "nvim"},
			{SessionName: "s-active", WindowIndex: 0, WindowName: "run", PaneID: "%3", Command: "claude"},
			{SessionName: "s-dialog", WindowIndex: 0, WindowName: "dlg", PaneID: "%4", Command: "claude"},
			{SessionName: "s-input", WindowIndex: 0, WindowName: "inp", PaneID: "%5", Command: "claude"},
			{SessionName: "s-perm", WindowIndex: 3, WindowName: "other-wait", PaneID: "%6", Command: "claude"},
			{SessionName: "s-perm", WindowIndex: 1, WindowName: "perm-win", PaneID: "%7", Command: "claude"},
			{SessionName: "s-perm", WindowIndex: 2, WindowName: "input-win", PaneID: "%8", Command: "claude"},
		},
		ExternalSessions: []discovery.ExternalSession{
			{Harness: "claude-code", ID: "c-act", Name: "Active", Status: "busy", TmuxTarget: "%3", UpdatedAt: tOld},
			{Harness: "claude-code", ID: "c-dlg", Name: "Dialog", Status: "waiting", WaitingFor: "dialog open", TmuxTarget: "%4", UpdatedAt: tNew},
			{Harness: "claude-code", ID: "c-inp", Name: "Input", Status: "waiting", WaitingFor: "input needed", TmuxTarget: "%5", UpdatedAt: tOld},
			{Harness: "claude-code", ID: "c-w1", Name: "OtherW", Status: "waiting", WaitingFor: "dialog open", TmuxTarget: "%6", UpdatedAt: tNew},
			{Harness: "claude-code", ID: "c-w2", Name: "PermW", Status: "waiting", WaitingFor: "permission prompt", TmuxTarget: "%7", UpdatedAt: tOld},
			{Harness: "claude-code", ID: "c-w3", Name: "InputW", Status: "waiting", WaitingFor: "input needed", TmuxTarget: "%8", UpdatedAt: tNew},
		},
		Options: BuildOptions{IncludeInferred: false, IncludeShells: true},
	})

	// Sessions in Snapshot.Nodes must be ordered strictly by urgency: s-perm > s-input > s-dialog > s-active > s-idle > s-shell!
	var sessOrder []string
	for _, n := range snap.Nodes {
		if n.Kind == KindTmuxSession {
			sessOrder = append(sessOrder, n.TmuxSession)
		}
	}
	wantSess := []string{"s-perm", "s-input", "s-dialog", "s-active", "s-idle", "s-shell"}
	if len(sessOrder) != len(wantSess) {
		t.Fatalf("session order=%v want %v", sessOrder, wantSess)
	}
	for i := range wantSess {
		if sessOrder[i] != wantSess[i] {
			t.Fatalf("session order[%d]=%q want %q (full=%v)", i, sessOrder[i], wantSess[i], sessOrder)
		}
	}

	// Inside s-perm, WaitingWindows must also be ordered permission prompt -> input needed -> dialog open!
	nm := nodeMap(snap)
	permSess := nm["tmux_session:s-perm"]
	if permSess.Priority != PriorityWaitingPermission || len(permSess.WaitingWindows) != 3 {
		t.Fatalf("unexpected s-perm rollup: %+v", permSess)
	}
	if permSess.WaitingWindows[0].WindowName != "perm-win" ||
		permSess.WaitingWindows[1].WindowName != "input-win" ||
		permSess.WaitingWindows[2].WindowName != "other-wait" {
		t.Fatalf("WaitingWindows not sorted by priority: %+v", permSess.WaitingWindows)
	}

	// 3. Tie-break stability: WaitingChildren desc -> ActiveChildren desc -> UpdatedAt desc -> TmuxWindowIndex asc -> Label asc -> ID asc.
	nodes := []Node{
		{ID: "n5", Label: "b", Priority: PriorityActive, TmuxWindowIndex: 2, UpdatedAt: "2026-12-08T01:00:00Z"},
		{ID: "n4", Label: "a", Priority: PriorityActive, TmuxWindowIndex: 2, UpdatedAt: "2026-12-08T01:00:00Z"},
		{ID: "n3", Label: "z", Priority: PriorityActive, TmuxWindowIndex: 1, UpdatedAt: "2026-12-08T01:00:00Z"},
		{ID: "n2", Label: "newer", Priority: PriorityActive, TmuxWindowIndex: 9, UpdatedAt: "2026-12-08T02:00:00Z"},
		{ID: "n1", Label: "more-active", Priority: PriorityActive, ActiveChildren: 2, UpdatedAt: "2026-12-08T00:00:00Z"},
		{ID: "n0", Label: "more-wait", Priority: PriorityActive, WaitingChildren: 1, UpdatedAt: "2026-12-08T00:00:00Z"},
	}
	SortNodesByPriority(nodes)
	wantIDs := []string{"n0", "n1", "n2", "n3", "n4", "n5"}
	for i, wid := range wantIDs {
		if nodes[i].ID != wid {
			t.Fatalf("tie-break[%d]=%q want %q (got=%+v)", i, nodes[i].ID, wid, nodes)
		}
	}
}
