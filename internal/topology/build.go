package topology

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/discovery"
	"github.com/tchoi2/yoke/internal/store"
)

// Build constructs a read-only topology Snapshot from tmux panes, discovered
// external sessions, registered agents, and native yoke sessions.
func Build(input BuildInput) Snapshot {
	now := input.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	resolver := input.GitResolver
	if resolver == nil {
		resolver = NewGitResolver()
	}

	b := &builder{
		input:       input,
		resolver:    resolver,
		nodes:       make(map[string]*Node),
		edgeSeen:    make(map[[3]string]bool),
		paneByID:    make(map[string]*Node),
		paneByPID:   make(map[int]*Node),
		paneTitle:   make(map[string]string),
		hasExternal: make(map[string]bool),
		nodeHubRank: make(map[string]int),
		nodeHubTag:  make(map[string]string),
	}

	b.buildTmuxHierarchy()
	b.joinLiveWork()
	b.assignRoles()
	if !input.Options.IncludeShells {
		b.prunePlainShells()
	}
	if input.Options.IncludeInferred {
		b.inferRoleHubEdges()
		b.inferSharedRepoEdges()
	}
	b.rollupStatusAndCounts()

	nodes := b.sortedNodes()
	edges := b.sortedEdges()
	summary := computeSummary(nodes, edges, b.hasExternal)

	return Snapshot{
		GeneratedAt:   now,
		Host:          input.Host,
		TmuxAvailable: input.TmuxAvailable,
		TmuxError:     input.TmuxError,
		Summary:       summary,
		Nodes:         nodes,
		Edges:         edges,
	}
}

type builder struct {
	input       BuildInput
	resolver    *GitResolver
	nodes       map[string]*Node
	edges       []Edge
	edgeSeen    map[[3]string]bool
	paneByID    map[string]*Node
	paneByPID   map[int]*Node
	paneTitle   map[string]string
	hasExternal map[string]bool
	nodeHubRank map[string]int
	nodeHubTag  map[string]string
}

func (b *builder) addNode(n *Node) {
	b.nodes[n.ID] = n
}

func (b *builder) addEdge(from, to, kind, confidence, reason string) {
	if from == "" || to == "" || from == to {
		return
	}
	key := [3]string{from, to, kind}
	if b.edgeSeen[key] {
		return
	}
	b.edgeSeen[key] = true
	b.edges = append(b.edges, Edge{
		ID:         fmt.Sprintf("edge:%s:%s->%s", kind, from, to),
		From:       from,
		To:         to,
		Kind:       kind,
		Confidence: confidence,
		Reason:     reason,
	})
}

type nsTrieNode struct {
	segment    string
	fullPrefix string
	isSession  bool
	children   map[string]*nsTrieNode
}

func newNSTrieNode(seg, full string) *nsTrieNode {
	return &nsTrieNode{
		segment:    seg,
		fullPrefix: full,
		children:   make(map[string]*nsTrieNode),
	}
}

func relativeLabel(full, parentPrefix string) string {
	if parentPrefix == "" {
		return full
	}
	if trimmed, ok := strings.CutPrefix(full, parentPrefix+" - "); ok && trimmed != "" {
		return trimmed
	}
	return full
}

func (b *builder) buildTmuxHierarchy() {
	if len(b.input.Panes) == 0 {
		return
	}

	// Copy and sort panes deterministically.
	panes := make([]TmuxPane, len(b.input.Panes))
	copy(panes, b.input.Panes)
	sort.Slice(panes, func(i, j int) bool {
		if panes[i].SessionName != panes[j].SessionName {
			return panes[i].SessionName < panes[j].SessionName
		}
		if panes[i].WindowIndex != panes[j].WindowIndex {
			return panes[i].WindowIndex < panes[j].WindowIndex
		}
		if panes[i].PaneID != panes[j].PaneID {
			return panes[i].PaneID < panes[j].PaneID
		}
		return panes[i].PanePID < panes[j].PanePID
	})

	// 1. Build session namespace prefix trie on " - ".
	sessSet := make(map[string]bool)
	var sessNames []string
	for _, p := range panes {
		name := p.SessionName
		if name == "" {
			name = "(unnamed)"
		}
		if !sessSet[name] {
			sessSet[name] = true
			sessNames = append(sessNames, name)
		}
	}
	sort.Strings(sessNames)

	root := newNSTrieNode("", "")
	for _, name := range sessNames {
		segs := strings.Split(name, " - ")
		cur := root
		var prefix string
		for idx, seg := range segs {
			if idx == 0 {
				prefix = seg
			} else {
				prefix = prefix + " - " + seg
			}
			child, ok := cur.children[seg]
			if !ok {
				child = newNSTrieNode(seg, prefix)
				cur.children[seg] = child
			}
			cur = child
		}
		cur.isSession = true
	}

	var walkTrie func(node *nsTrieNode, parentID, parentPrefix string)
	walkTrie = func(node *nsTrieNode, parentID, parentPrefix string) {
		keys := make([]string, 0, len(node.children))
		for k := range node.children {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		for _, k := range keys {
			ch := node.children[k]
			switch {
			case ch.isSession:
				sid := "tmux_session:" + ch.fullPrefix
				b.addNode(&Node{
					ID:          sid,
					Kind:        KindTmuxSession,
					Label:       relativeLabel(ch.fullPrefix, parentPrefix),
					ParentID:    parentID,
					Status:      StatusUnknown,
					TmuxSession: ch.fullPrefix,
				})
				if parentID != "" {
					b.addEdge(parentID, sid, EdgeContains, ConfidenceExact, "tmux session namespace")
				}
				walkTrie(ch, sid, ch.fullPrefix)

			case len(ch.children) >= 2:
				nsID := "ns:" + ch.fullPrefix
				b.addNode(&Node{
					ID:       nsID,
					Kind:     KindNamespace,
					Label:    relativeLabel(ch.fullPrefix, parentPrefix),
					ParentID: parentID,
					Status:   StatusUnknown,
				})
				if parentID != "" {
					b.addEdge(parentID, nsID, EdgeContains, ConfidenceExact, "nested session namespace")
				}
				walkTrie(ch, nsID, ch.fullPrefix)

			default:
				// Single-child non-session intermediate prefix: compress without creating a synthetic namespace.
				walkTrie(ch, parentID, parentPrefix)
			}
		}
	}
	walkTrie(root, "", "")

	// 2. Build tmux_window and pane containment nodes.
	for i, p := range panes {
		sessName := p.SessionName
		if sessName == "" {
			sessName = "(unnamed)"
		}
		sessNodeID := "tmux_session:" + sessName
		winNodeID := fmt.Sprintf("tmux_window:%s:%d", sessName, p.WindowIndex)
		if _, exists := b.nodes[winNodeID]; !exists {
			winLabel := p.WindowName
			if winLabel == "" {
				winLabel = fmt.Sprintf("window %d", p.WindowIndex)
			}
			b.addNode(&Node{
				ID:              winNodeID,
				Kind:            KindTmuxWindow,
				Label:           winLabel,
				ParentID:        sessNodeID,
				Status:          StatusUnknown,
				TmuxSession:     sessName,
				TmuxWindow:      p.WindowName,
				TmuxWindowIndex: p.WindowIndex,
			})
			b.addEdge(sessNodeID, winNodeID, EdgeContains, ConfidenceExact, "tmux window")
		}

		paneTarget := ExtractPaneID(p.PaneID)
		if paneTarget == "" {
			paneTarget = strings.TrimSpace(p.PaneID)
		}
		paneNodeID := "pane:" + paneTarget
		if paneTarget == "" || b.nodes[paneNodeID] != nil {
			paneNodeID = fmt.Sprintf("pane:%s:%d:%d", sessName, p.WindowIndex, i)
		}

		status := StatusIdle
		harness := ""
		if isShellCommand(p.Command) {
			status = StatusShell
		} else {
			harness = inferHarnessFromCommand(p.Command)
		}

		label := buildInitialPaneLabel(p, paneTarget, b.input.Host)
		gitInfo := b.resolver.Resolve(p.Cwd)

		pn := &Node{
			ID:              paneNodeID,
			Kind:            KindPane,
			Label:           label,
			ParentID:        winNodeID,
			Status:          status,
			Harness:         harness,
			TmuxSession:     sessName,
			TmuxWindow:      p.WindowName,
			TmuxWindowIndex: p.WindowIndex,
			TmuxTarget:      paneTarget,
			PID:             p.PanePID,
			Command:         p.Command,
			Cwd:             p.Cwd,
			RepoRoot:        gitInfo.RepoRoot,
			WorktreeBranch:  gitInfo.WorktreeBranch,
			IsWorktree:      gitInfo.IsWorktree,
		}
		b.addNode(pn)
		b.addEdge(winNodeID, paneNodeID, EdgeContains, ConfidenceExact, "tmux pane")
		if p.Title != "" {
			b.paneTitle[paneNodeID] = p.Title
		}

		if paneTarget != "" {
			b.paneByID[paneTarget] = pn
		}
		if p.PanePID > 0 {
			b.paneByPID[p.PanePID] = pn
		}
	}
}

func (b *builder) joinLiveWork() {
	// Index non-archived native yoke sessions.
	yokeByID := make(map[string]store.SessionIndexRow, len(b.input.YokeSessions))
	for _, ts := range b.input.YokeSessions {
		if ts.Archived || ts.ID == "" {
			continue
		}
		yokeByID[ts.ID] = ts
	}

	// 1. Match discovered external sessions onto tmux panes first.
	exts := make([]discovery.ExternalSession, len(b.input.ExternalSessions))
	copy(exts, b.input.ExternalSessions)
	sort.SliceStable(exts, func(i, j int) bool {
		if exts[i].Headless != exts[j].Headless {
			return !exts[i].Headless // non-headless first
		}
		si, wi := normalizeStatus(exts[i].Status, exts[i].WaitingFor, false, "")
		sj, wj := normalizeStatus(exts[j].Status, exts[j].WaitingFor, false, "")
		pi, pj := StatusPriority(si, wi), StatusPriority(sj, wj)
		if pi != pj {
			return pi > pj
		}
		return exts[i].UpdatedAt.After(exts[j].UpdatedAt)
	})

	matchedExtNode := make(map[[2]string]*Node)
	paneHasExtName := make(map[string]bool)
	var unmatchedExts []discovery.ExternalSession

	for _, ext := range exts {
		st, wf := normalizeStatus(ext.Status, ext.WaitingFor, false, "")
		var pane *Node
		if !ext.Headless {
			if target := ExtractPaneID(ext.TmuxTarget); target != "" {
				pane = b.paneByID[target]
			}
			if pane == nil && ext.PID > 0 {
				pane = b.paneByPID[ext.PID]
			}
		} else if ext.PID > 0 {
			// Headless processes inherit TMUX_PANE; only match on exact PID.
			pane = b.paneByPID[ext.PID]
		}

		if pane == nil {
			unmatchedExts = append(unmatchedExts, ext)
			continue
		}

		b.hasExternal[pane.ID] = true
		if ext.Harness != "" {
			pane.Harness = ext.Harness
		}
		if pane.Origin == "" {
			pane.Origin = "discovered"
		}
		if ext.ID != "" {
			pane.SessionID = ext.ID
		}
		if strings.TrimSpace(ext.Name) != "" && !paneHasExtName[pane.ID] {
			pane.Label = strings.TrimSpace(ext.Name)
			paneHasExtName[pane.ID] = true
		}
		pane.Status, pane.WaitingFor = mergeStatus(pane.Status, pane.WaitingFor, st, wf)
		if !ext.UpdatedAt.IsZero() && pane.UpdatedAt == "" {
			pane.UpdatedAt = ext.UpdatedAt.UTC().Format(time.RFC3339)
		}
		if pane.Cwd == "" && ext.Cwd != "" {
			pane.Cwd = ext.Cwd
			b.applyGitInfo(pane, "")
		}
		if ext.ID != "" {
			matchedExtNode[[2]string{strings.ToLower(strings.TrimSpace(ext.Harness)), ext.ID}] = pane
		}
	}

	// 2. Join store.Agent + store.Process.
	agentNodeID := make(map[string]string)
	sessionNodeID := make(map[string]string)
	agentByNative := make(map[[2]string]*Node)

	for _, ai := range b.input.Agents {
		a := ai.Agent
		if a.ID == "" || a.State == store.AgentStateRetired {
			continue
		}
		aStatus, aWait := normalizeStatus(string(a.State), "", a.Blocked, a.BlockedKind)
		origin := firstNonEmpty(a.Origin, store.AgentOriginManaged)

		// Try matching an existing tmux pane.
		var pane *Node
		if ai.Process != nil {
			if target := ExtractPaneID(ai.Process.TmuxTarget); target != "" {
				pane = b.paneByID[target]
			}
			if pane == nil && ai.Process.PID > 0 {
				pane = b.paneByPID[ai.Process.PID]
			}
			if pane == nil && ai.Process.NativeSessionID != "" {
				pane = matchedExtNode[[2]string{strings.ToLower(strings.TrimSpace(a.Harness)), ai.Process.NativeSessionID}]
			}
		}

		if pane != nil {
			pane.AgentID = a.ID
			pane.Origin = origin
			if a.Harness != "" {
				pane.Harness = a.Harness
			}
			if a.ActiveSessionID != "" {
				pane.SessionID = a.ActiveSessionID
			}
			if strings.TrimSpace(a.Name) != "" && !paneHasExtName[pane.ID] {
				pane.Label = strings.TrimSpace(a.Name)
			}
			pane.Status, pane.WaitingFor = mergeStatus(pane.Status, pane.WaitingFor, aStatus, aWait)
			if pane.Cwd == "" && ai.WorkDir != "" {
				pane.Cwd = ai.WorkDir
				b.applyGitInfo(pane, ai.WorktreeBranch)
			} else if pane.WorktreeBranch == "" && ai.WorktreeBranch != "" {
				pane.WorktreeBranch = ai.WorktreeBranch
			}
			if pane.UpdatedAt == "" && a.UpdatedAt != "" {
				pane.UpdatedAt = a.UpdatedAt
			}
			agentNodeID[a.ID] = pane.ID
			if a.ActiveSessionID != "" {
				sessionNodeID[a.ActiveSessionID] = pane.ID
			}
			if ai.Process != nil && ai.Process.NativeSessionID != "" {
				agentByNative[[2]string{strings.ToLower(strings.TrimSpace(a.Harness)), ai.Process.NativeSessionID}] = pane
			}
			continue
		}

		// Link to native yoke session if ActiveSessionID matches one.
		if a.ActiveSessionID != "" {
			if ts, ok := yokeByID[a.ActiveSessionID]; ok {
				nid := "yoke_session:" + ts.ID
				tStatus, tWait := normalizeStatus(ts.ActiveStatus, "", a.Blocked, a.BlockedKind)
				st, wf := mergeStatus(tStatus, tWait, aStatus, aWait)
				cwd := firstNonEmpty(ts.WorktreePath, ts.Cwd, ai.WorkDir)
				node := &Node{
					ID:         nid,
					Kind:       KindYokeSession,
					Label:      firstNonEmpty(ts.Title, a.Name, ts.ID),
					Status:     st,
					WaitingFor: wf,
					Harness:    firstNonEmpty(a.Harness, "yoke"),
					Origin:     origin,
					Cwd:        cwd,
					AgentID:    a.ID,
					SessionID:  ts.ID,
					UpdatedAt:  firstNonEmpty(ts.UpdatedAt, a.UpdatedAt),
				}
				b.applyGitInfo(node, firstNonEmpty(ts.WorktreeBranch, ai.WorktreeBranch))
				b.addNode(node)
				agentNodeID[a.ID] = nid
				sessionNodeID[ts.ID] = nid
				continue
			}
		}

		// Otherwise create a standalone agent node.
		nid := "agent:" + a.ID
		var pid int
		var tmuxTarget string
		if ai.Process != nil {
			pid = ai.Process.PID
			tmuxTarget = ExtractPaneID(ai.Process.TmuxTarget)
		}
		node := &Node{
			ID:         nid,
			Kind:       KindAgent,
			Label:      firstNonEmpty(a.Name, a.ID),
			Status:     aStatus,
			WaitingFor: aWait,
			Harness:    a.Harness,
			Origin:     origin,
			TmuxTarget: tmuxTarget,
			PID:        pid,
			Cwd:        ai.WorkDir,
			AgentID:    a.ID,
			SessionID:  a.ActiveSessionID,
			UpdatedAt:  a.UpdatedAt,
		}
		b.applyGitInfo(node, ai.WorktreeBranch)
		b.addNode(node)
		agentNodeID[a.ID] = nid
		if ai.Process != nil && ai.Process.NativeSessionID != "" {
			agentByNative[[2]string{strings.ToLower(strings.TrimSpace(a.Harness)), ai.Process.NativeSessionID}] = node
		}
	}

	// 3. Create nodes for native yoke sessions not already covered by an Agent.
	for _, ts := range b.input.YokeSessions {
		if ts.Archived || ts.ID == "" {
			continue
		}
		if _, ok := sessionNodeID[ts.ID]; ok {
			continue
		}
		nid := "yoke_session:" + ts.ID
		st, wf := normalizeStatus(ts.ActiveStatus, "", false, "")
		node := &Node{
			ID:         nid,
			Kind:       KindYokeSession,
			Label:      firstNonEmpty(ts.Title, ts.ID),
			Status:     st,
			WaitingFor: wf,
			Harness:    "yoke",
			Origin:     store.AgentOriginManaged,
			Cwd:        firstNonEmpty(ts.WorktreePath, ts.Cwd),
			SessionID:  ts.ID,
			UpdatedAt:  ts.UpdatedAt,
		}
		b.applyGitInfo(node, ts.WorktreeBranch)
		b.addNode(node)
		sessionNodeID[ts.ID] = nid
		if _, exists := agentNodeID[ts.ID]; !exists {
			agentNodeID[ts.ID] = nid
		}
	}

	// 4. Add unmatched external sessions (deduped against registered agents by harness+nativeSessionID).
	for _, ext := range unmatchedExts {
		st, wf := normalizeStatus(ext.Status, ext.WaitingFor, false, "")
		key := [2]string{strings.ToLower(strings.TrimSpace(ext.Harness)), strings.TrimSpace(ext.ID)}
		if ext.ID != "" {
			if existing, ok := agentByNative[key]; ok {
				b.hasExternal[existing.ID] = true
				existing.Status, existing.WaitingFor = mergeStatus(existing.Status, existing.WaitingFor, st, wf)
				if existing.Cwd == "" && ext.Cwd != "" {
					existing.Cwd = ext.Cwd
					b.applyGitInfo(existing, "")
				}
				if !ext.UpdatedAt.IsZero() && existing.UpdatedAt == "" {
					existing.UpdatedAt = ext.UpdatedAt.UTC().Format(time.RFC3339)
				}
				continue
			}
		}

		extGroupID := "ns:external"
		if _, exists := b.nodes[extGroupID]; !exists {
			b.addNode(&Node{
				ID:     extGroupID,
				Kind:   KindNamespace,
				Label:  "External Sessions",
				Status: StatusUnknown,
			})
		}

		nid := fmt.Sprintf("ext:%s:%s", firstNonEmpty(ext.Harness, "external"), firstNonEmpty(ext.ID, fmt.Sprintf("pid-%d", ext.PID)))
		label := ext.Name
		if label == "" {
			if ext.Cwd != "" {
				label = filepath.Base(ext.Cwd)
			} else {
				label = ext.ID
			}
		}
		var tmuxTarget string
		if !ext.Headless {
			tmuxTarget = ExtractPaneID(ext.TmuxTarget)
		}
		var updatedAt string
		if !ext.UpdatedAt.IsZero() {
			updatedAt = ext.UpdatedAt.UTC().Format(time.RFC3339)
		}
		node := &Node{
			ID:         nid,
			Kind:       KindAgent,
			Label:      label,
			ParentID:   extGroupID,
			Status:     st,
			WaitingFor: wf,
			Harness:    ext.Harness,
			Origin:     "discovered",
			TmuxTarget: tmuxTarget,
			PID:        ext.PID,
			Cwd:        ext.Cwd,
			SessionID:  ext.ID,
			UpdatedAt:  updatedAt,
		}
		b.applyGitInfo(node, "")
		b.addNode(node)
		b.addEdge(extGroupID, nid, EdgeContains, ConfidenceExact, "external session group")
		b.hasExternal[nid] = true
	}

	// 5. Emit exact explicit_parent edges for agents and native yoke sessions.
	for _, ai := range b.input.Agents {
		if ai.Agent.ID == "" || ai.ParentID == "" || ai.Agent.State == store.AgentStateRetired {
			continue
		}
		childID := agentNodeID[ai.Agent.ID]
		parentID := agentNodeID[ai.ParentID]
		if parentID == "" {
			parentID = sessionNodeID[ai.ParentID]
		}
		if childID == "" || parentID == "" || childID == parentID {
			continue
		}
		b.addEdge(parentID, childID, EdgeExplicitParent, ConfidenceExact, fmt.Sprintf("agent %s reports to %s", ai.Agent.ID, ai.ParentID))
		if b.nodes[childID].ParentID == "" && !b.isStructuralAncestor(childID, parentID) {
			b.nodes[childID].ParentID = parentID
		}
	}

	for _, ts := range b.input.YokeSessions {
		if ts.Archived || ts.ID == "" || ts.ParentSessionID == "" {
			continue
		}
		childID := sessionNodeID[ts.ID]
		parentID := sessionNodeID[ts.ParentSessionID]
		if childID == "" || parentID == "" || childID == parentID {
			continue
		}
		b.addEdge(parentID, childID, EdgeExplicitParent, ConfidenceExact, fmt.Sprintf("session %s spawned by %s", ts.ID, ts.ParentSessionID))
		if b.nodes[childID].ParentID == "" && !b.isStructuralAncestor(childID, parentID) {
			b.nodes[childID].ParentID = parentID
		}
	}

	// 6. Attach any remaining root yoke_session or agent nodes under the yoke root group.
	var unparented []string
	for id, n := range b.nodes {
		if (n.Kind == KindYokeSession || n.Kind == KindAgent) && n.ParentID == "" {
			unparented = append(unparented, id)
		}
	}
	if len(unparented) > 0 {
		sort.Strings(unparented)
		yokeGroupID := "ns:yoke"
		if _, exists := b.nodes[yokeGroupID]; !exists {
			b.addNode(&Node{
				ID:     yokeGroupID,
				Kind:   KindNamespace,
				Label:  "YOKE",
				Status: StatusUnknown,
			})
		}
		for _, id := range unparented {
			b.nodes[id].ParentID = yokeGroupID
			b.addEdge(yokeGroupID, id, EdgeContains, ConfidenceExact, "yoke root group")
		}
	}
}

func (b *builder) applyGitInfo(n *Node, fallbackBranch string) {
	if n.Cwd != "" {
		gi := b.resolver.Resolve(n.Cwd)
		if gi.RepoRoot != "" {
			n.RepoRoot = gi.RepoRoot
			n.IsWorktree = gi.IsWorktree
			if gi.WorktreeBranch != "" {
				n.WorktreeBranch = gi.WorktreeBranch
			}
		}
	}
	if n.WorktreeBranch == "" && fallbackBranch != "" {
		n.WorktreeBranch = fallbackBranch
	}
}

func (b *builder) isStructuralAncestor(candidateAncestor, nodeID string) bool {
	seen := make(map[string]bool)
	cur := nodeID
	for cur != "" && !seen[cur] {
		if cur == candidateAncestor {
			return true
		}
		seen[cur] = true
		n := b.nodes[cur]
		if n == nil {
			break
		}
		cur = n.ParentID
	}
	return false
}

func (b *builder) assignRoles() {
	agentKindByID := make(map[string]string, len(b.input.Agents))
	for _, ai := range b.input.Agents {
		agentKindByID[ai.Agent.ID] = ai.Agent.Kind
	}
	sessKindByID := make(map[string]string, len(b.input.YokeSessions))
	for _, ts := range b.input.YokeSessions {
		sessKindByID[ts.ID] = string(ts.Kind)
	}

	// Count panes per window so single-pane windows can inherit window role cleanly.
	windowPanes := make(map[string]int)
	for _, n := range b.nodes {
		if n.Kind == KindPane && n.ParentID != "" {
			windowPanes[n.ParentID]++
		}
	}

	for _, n := range b.nodes {
		var role, tag string
		var rank int
		switch n.Kind {
		case KindTmuxWindow:
			role, rank, tag = detectRole(n.TmuxWindow, n.Label)
		case KindPane:
			role, rank, tag = detectRole(n.Label, b.paneTitle[n.ID])
			if role == "" && windowPanes[n.ParentID] == 1 {
				role, rank, tag = detectRole(n.TmuxWindow)
			}
			if role == "" && n.AgentID != "" {
				role, rank, tag = detectRole(agentKindByID[n.AgentID])
			}
		case KindAgent, KindYokeSession:
			role, rank, tag = detectRole(n.Label)
			if role == "" && n.AgentID != "" {
				role, rank, tag = detectRole(agentKindByID[n.AgentID])
			}
			if role == "" && n.SessionID != "" {
				role, rank, tag = detectRole(sessKindByID[n.SessionID])
			}
		}
		n.Role = role
		if rank > 0 {
			b.nodeHubRank[n.ID] = rank
			b.nodeHubTag[n.ID] = tag
		}
	}
}

func (b *builder) prunePlainShells() {
	// 1. Remove plain shell panes with no harness, agent, or session attached.
	for id, n := range b.nodes {
		if n.Kind == KindPane &&
			n.Status == StatusShell &&
			n.Harness == "" &&
			n.AgentID == "" &&
			n.SessionID == "" &&
			!b.hasExternal[id] {
			delete(b.nodes, id)
		}
	}

	// 2. Iteratively prune empty container nodes (windows -> sessions -> namespaces).
	for {
		hasChild := make(map[string]bool, len(b.nodes))
		for _, n := range b.nodes {
			if n.ParentID != "" && b.nodes[n.ParentID] != nil {
				hasChild[n.ParentID] = true
			}
		}
		removed := 0
		for id, n := range b.nodes {
			if n.Kind == KindTmuxWindow || n.Kind == KindTmuxSession || n.Kind == KindNamespace {
				if !hasChild[id] {
					delete(b.nodes, id)
					removed++
				}
			}
		}
		if removed == 0 {
			break
		}
	}

	// 3. Remove edges referencing pruned nodes.
	kept := b.edges[:0]
	b.edgeSeen = make(map[[3]string]bool, len(b.edges))
	for _, e := range b.edges {
		if b.nodes[e.From] != nil && b.nodes[e.To] != nil {
			kept = append(kept, e)
			b.edgeSeen[[3]string{e.From, e.To, e.Kind}] = true
		}
	}
	b.edges = kept
}

func (b *builder) inferRoleHubEdges() {
	type winCandidate struct {
		win        *Node
		panes      []*Node
		hubNodeID  string
		rank       int
		tag        string
		targetNode string
	}
	type sessHubInfo struct {
		nodeID string
		rank   int
		tag    string
	}

	// Build direct children lookup.
	windowsBySession := make(map[string][]*Node)
	panesByWindow := make(map[string][]*Node)
	var sessions []*Node
	for _, n := range b.nodes {
		switch n.Kind {
		case KindTmuxSession:
			sessions = append(sessions, n)
		case KindTmuxWindow:
			windowsBySession[n.ParentID] = append(windowsBySession[n.ParentID], n)
		case KindPane:
			panesByWindow[n.ParentID] = append(panesByWindow[n.ParentID], n)
		}
	}
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].ID < sessions[j].ID })

	// Track role_hub adjacency for explicit acyclicity verification.
	roleAdj := make(map[string][]string)
	wouldCycle := func(from, to string) bool {
		if from == to {
			return true
		}
		visited := map[string]bool{to: true}
		queue := []string{to}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for _, nxt := range roleAdj[cur] {
				if nxt == from {
					return true
				}
				if !visited[nxt] {
					visited[nxt] = true
					queue = append(queue, nxt)
				}
			}
		}
		return false
	}
	addRoleEdge := func(from, to, reason string) {
		if wouldCycle(from, to) {
			return
		}
		key := [3]string{from, to, EdgeRoleHub}
		if b.edgeSeen[key] {
			return
		}
		b.addEdge(from, to, EdgeRoleHub, ConfidenceInferred, reason)
		roleAdj[from] = append(roleAdj[from], to)
	}

	sessionHubs := make(map[string]sessHubInfo)

	for _, sess := range sessions {
		wins := windowsBySession[sess.ID]
		sort.Slice(wins, func(i, j int) bool {
			if wins[i].TmuxWindowIndex != wins[j].TmuxWindowIndex {
				return wins[i].TmuxWindowIndex < wins[j].TmuxWindowIndex
			}
			return wins[i].ID < wins[j].ID
		})

		cands := make([]winCandidate, 0, len(wins))
		for _, w := range wins {
			panes := panesByWindow[w.ID]
			sort.Slice(panes, func(i, j int) bool { return panes[i].ID < panes[j].ID })

			// Intra-window hub inference when a single multi-pane window has a clear hub pane.
			if len(panes) >= 2 {
				maxPRank := 0
				maxPCount := 0
				var hubP *Node
				for _, p := range panes {
					r := b.nodeHubRank[p.ID]
					if r > maxPRank {
						maxPRank = r
						maxPCount = 1
						hubP = p
					} else if r == maxPRank && r > 0 {
						maxPCount++
					}
				}
				if maxPRank > 0 && maxPCount == 1 && hubP != nil {
					tag := b.nodeHubTag[hubP.ID]
					for _, p := range panes {
						if p.ID != hubP.ID && b.nodeHubRank[p.ID] < maxPRank {
							addRoleEdge(hubP.ID, p.ID, fmt.Sprintf("window %q %s hub -> sibling pane %s", w.Label, tag, p.Label))
						}
					}
				}
			}

			// Determine best hub rank for this window (checking window and its panes).
			rank := b.nodeHubRank[w.ID]
			tag := b.nodeHubTag[w.ID]
			hubNodeID := w.ID
			if len(panes) == 1 {
				hubNodeID = panes[0].ID
			}
			for _, p := range panes {
				pr := b.nodeHubRank[p.ID]
				if pr > rank {
					rank = pr
					tag = b.nodeHubTag[p.ID]
					hubNodeID = p.ID
				}
			}

			targetNode := w.ID
			if len(panes) == 1 {
				targetNode = panes[0].ID
			}

			cands = append(cands, winCandidate{
				win:        w,
				panes:      panes,
				hubNodeID:  hubNodeID,
				rank:       rank,
				tag:        tag,
				targetNode: targetNode,
			})
		}

		// Find clear primary hub across windows in this session.
		maxRank := 0
		maxCount := 0
		hubIdx := -1
		for i, c := range cands {
			if c.rank > maxRank {
				maxRank = c.rank
				maxCount = 1
				hubIdx = i
			} else if c.rank == maxRank && c.rank > 0 {
				maxCount++
			}
		}

		if maxRank > 0 && maxCount == 1 && hubIdx >= 0 {
			hub := cands[hubIdx]
			sessionHubs[sess.ID] = sessHubInfo{
				nodeID: hub.hubNodeID,
				rank:   hub.rank,
				tag:    hub.tag,
			}
			for i, sib := range cands {
				if i == hubIdx || sib.rank >= maxRank {
					continue
				}
				toID := sib.targetNode
				addRoleEdge(hub.hubNodeID, toID, fmt.Sprintf("session %q %s hub -> %s", sess.TmuxSession, hub.tag, b.nodes[toID].Label))
			}
		}
	}

	// Cross-session namespace hierarchy: parent session hub -> direct child tmux_session nodes.
	for _, child := range sessions {
		if child.ParentID == "" {
			continue
		}
		parent := b.nodes[child.ParentID]
		if parent == nil || parent.Kind != KindTmuxSession {
			continue
		}
		hub, ok := sessionHubs[parent.ID]
		if !ok || hub.rank < 1 {
			continue
		}
		addRoleEdge(hub.nodeID, child.ID, fmt.Sprintf("parent session %q %s hub -> child session %q", parent.TmuxSession, hub.tag, child.TmuxSession))
	}
}

func (b *builder) inferSharedRepoEdges() {
	groups := make(map[string][]*Node)
	for _, n := range b.nodes {
		if n.RepoRoot == "" {
			continue
		}
		if n.Kind != KindPane && n.Kind != KindAgent && n.Kind != KindYokeSession {
			continue
		}
		groups[n.RepoRoot] = append(groups[n.RepoRoot], n)
	}

	repos := make([]string, 0, len(groups))
	for r := range groups {
		repos = append(repos, r)
	}
	sort.Strings(repos)

	sortHubPriority := func(list []*Node) {
		sort.Slice(list, func(i, j int) bool {
			ri, rj := b.nodeHubRank[list[i].ID], b.nodeHubRank[list[j].ID]
			if ri != rj {
				return ri > rj
			}
			si, sj := StatusPriority(list[i].Status, list[i].WaitingFor), StatusPriority(list[j].Status, list[j].WaitingFor)
			if si != sj {
				return si > sj
			}
			hi := list[i].Harness != "" || list[i].AgentID != ""
			hj := list[j].Harness != "" || list[j].AgentID != ""
			if hi != hj {
				return hi
			}
			return list[i].ID < list[j].ID
		})
	}

	for _, repo := range repos {
		group := groups[repo]
		if len(group) < 2 {
			continue
		}
		var mains, worktrees []*Node
		for _, n := range group {
			if n.IsWorktree {
				worktrees = append(worktrees, n)
			} else {
				mains = append(mains, n)
			}
		}
		if len(worktrees) == 0 {
			continue
		}

		repoName := filepath.Base(repo)
		if len(mains) > 0 {
			sortHubPriority(mains)
			hub := mains[0]
			sort.Slice(worktrees, func(i, j int) bool { return worktrees[i].ID < worktrees[j].ID })
			for _, wt := range worktrees {
				wtTag := firstNonEmpty(wt.WorktreeBranch, filepath.Base(wt.Cwd))
				reason := fmt.Sprintf("shared repo %s (main -> worktree %s)", repoName, wtTag)
				b.addEdge(hub.ID, wt.ID, EdgeSharedRepo, ConfidenceInferred, reason)
			}
			continue
		}

		// All nodes in this repo are worktrees: pick highest-priority hub and connect to other worktrees (star topology).
		sortHubPriority(worktrees)
		hub := worktrees[0]
		hubTag := firstNonEmpty(hub.WorktreeBranch, filepath.Base(hub.Cwd))
		for _, wt := range worktrees[1:] {
			if wt.Cwd != "" && hub.Cwd != "" && filepath.Clean(wt.Cwd) == filepath.Clean(hub.Cwd) && wt.WorktreeBranch == hub.WorktreeBranch {
				continue
			}
			wtTag := firstNonEmpty(wt.WorktreeBranch, filepath.Base(wt.Cwd))
			reason := fmt.Sprintf("shared repo %s (worktree %s -> %s)", repoName, hubTag, wtTag)
			b.addEdge(hub.ID, wt.ID, EdgeSharedRepo, ConfidenceInferred, reason)
		}
	}
}

func (b *builder) rollupStatusAndCounts() {
	children := make(map[string][]*Node)
	var roots []*Node
	for _, n := range b.nodes {
		if n.ParentID != "" && b.nodes[n.ParentID] != nil {
			children[n.ParentID] = append(children[n.ParentID], n)
		} else {
			roots = append(roots, n)
		}
	}

	visited := make(map[string]bool, len(b.nodes))
	type stats struct {
		waiting        int
		active         int
		status         string
		priority       int
		waitingWindows []WaitingWindow
	}

	makeSelfWaiting := func(n *Node) WaitingWindow {
		return WaitingWindow{
			NodeID:      n.ID,
			TmuxSession: n.TmuxSession,
			WindowIndex: n.TmuxWindowIndex,
			WindowName:  n.TmuxWindow,
			TmuxTarget:  n.TmuxTarget,
			WaitingFor:  n.WaitingFor,
			Label:       n.Label,
			Priority:    StatusPriority(n.Status, n.WaitingFor),
		}
	}

	var dfs func(n *Node) stats
	dfs = func(n *Node) stats {
		if visited[n.ID] {
			return stats{status: n.Status, priority: n.Priority, waitingWindows: n.WaitingWindows}
		}
		visited[n.ID] = true

		kids := children[n.ID]
		n.ChildCount = len(kids)

		if len(kids) == 0 {
			n.Priority = StatusPriority(n.Status, n.WaitingFor)
			st := stats{status: n.Status, priority: n.Priority}
			if n.Status == StatusWaiting {
				st.waiting = 1
				st.waitingWindows = []WaitingWindow{makeSelfWaiting(n)}
			} else if n.Status == StatusActive {
				st.active = 1
			}
			return st
		}

		var waitSum, actSum int
		var waitWins []WaitingWindow
		bestStatus := StatusUnknown
		bestPriority := PriorityUnknown
		for _, ch := range kids {
			cs := dfs(ch)
			waitSum += cs.waiting
			actSum += cs.active
			if len(cs.waitingWindows) > 0 {
				waitWins = append(waitWins, cs.waitingWindows...)
			}
			if cs.priority > bestPriority {
				bestPriority = cs.priority
				bestStatus = cs.status
			}
		}

		if len(waitWins) > 1 {
			sort.SliceStable(waitWins, func(i, j int) bool {
				if waitWins[i].Priority != waitWins[j].Priority {
					return waitWins[i].Priority > waitWins[j].Priority
				}
				if waitWins[i].TmuxSession != waitWins[j].TmuxSession {
					return waitWins[i].TmuxSession < waitWins[j].TmuxSession
				}
				if waitWins[i].WindowIndex != waitWins[j].WindowIndex {
					return waitWins[i].WindowIndex < waitWins[j].WindowIndex
				}
				if waitWins[i].TmuxTarget != waitWins[j].TmuxTarget {
					return waitWins[i].TmuxTarget < waitWins[j].TmuxTarget
				}
				return waitWins[i].NodeID < waitWins[j].NodeID
			})
		}

		n.WaitingChildren = waitSum
		n.ActiveChildren = actSum
		if len(waitWins) > 0 {
			const maxRollupWaiting = 32
			if len(waitWins) > maxRollupWaiting {
				n.WaitingWindows = append([]WaitingWindow(nil), waitWins[:maxRollupWaiting]...)
			} else {
				n.WaitingWindows = append([]WaitingWindow(nil), waitWins...)
			}
		}

		if n.Kind == KindNamespace || n.Kind == KindTmuxSession || n.Kind == KindTmuxWindow {
			n.Status = bestStatus
			n.Priority = bestPriority
		} else {
			// A parent yoke_session or agent keeps its own status and rolls up max priority across self + children.
			selfPrio := StatusPriority(n.Status, n.WaitingFor)
			if selfPrio >= bestPriority {
				bestPriority = selfPrio
				bestStatus = n.Status
			}
			n.Priority = bestPriority
			if n.Status == StatusWaiting {
				waitSum++
				waitWins = append([]WaitingWindow{makeSelfWaiting(n)}, waitWins...)
			} else if n.Status == StatusActive {
				actSum++
			}
		}
		return stats{waiting: waitSum, active: actSum, status: bestStatus, priority: bestPriority, waitingWindows: waitWins}
	}

	for _, r := range roots {
		dfs(r)
	}
	for _, n := range b.nodes {
		if !visited[n.ID] {
			dfs(n)
		}
	}
}

func (b *builder) sortedNodes() []Node {
	out := make([]Node, 0, len(b.nodes))
	for _, n := range b.nodes {
		out = append(out, *n)
	}
	SortNodesByPriority(out)
	return out
}

func (b *builder) sortedEdges() []Edge {
	out := make([]Edge, len(b.edges))
	copy(out, b.edges)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Confidence != out[j].Confidence {
			return out[i].Confidence < out[j].Confidence
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if out[i].From != out[j].From {
			return out[i].From < out[j].From
		}
		return out[i].To < out[j].To
	})
	return out
}

func computeSummary(nodes []Node, edges []Edge, hasExternal map[string]bool) Summary {
	var s Summary
	for _, n := range nodes {
		switch n.Kind {
		case KindNamespace:
			s.Namespaces++
		case KindTmuxSession:
			s.TmuxSessions++
		case KindTmuxWindow:
			s.TmuxWindows++
		case KindPane:
			s.Panes++
		case KindYokeSession:
			s.YokeSessions++
		}
		if n.Kind == KindAgent || n.AgentID != "" {
			s.Agents++
		}
		if hasExternal[n.ID] {
			s.ExternalSessions++
		}
		if n.Kind == KindPane || n.Kind == KindYokeSession || n.Kind == KindAgent {
			switch n.Status {
			case StatusWaiting:
				s.WaitingCount++
			case StatusActive:
				s.ActiveCount++
			case StatusIdle:
				s.IdleCount++
			}
		}
	}
	for _, e := range edges {
		if e.Confidence == ConfidenceInferred {
			s.InferredEdges++
		} else {
			s.ExactEdges++
		}
	}
	return s
}

func normalizeStatus(rawStatus, waitingFor string, blocked bool, blockedKind string) (string, string) {
	wf := strings.TrimSpace(waitingFor)
	if blocked {
		reason := firstNonEmpty(wf, strings.TrimSpace(blockedKind), "blocked")
		return StatusWaiting, reason
	}
	s := strings.ToLower(strings.TrimSpace(rawStatus))
	if rest, ok := strings.CutPrefix(s, "waiting:"); ok {
		reason := firstNonEmpty(wf, strings.TrimSpace(rest))
		return StatusWaiting, reason
	}
	if s == StatusWaiting || wf != "" {
		return StatusWaiting, wf
	}
	switch s {
	case "active", "running", "busy", "working":
		return StatusActive, ""
	case "paused":
		return StatusPaused, ""
	case "idle", "idle_warm", "sleeping":
		return StatusIdle, ""
	case "shell":
		return StatusShell, ""
	default:
		return StatusUnknown, ""
	}
}

func mergeStatus(curStatus, curWait, nextStatus, nextWait string) (string, string) {
	if StatusPriority(nextStatus, nextWait) > StatusPriority(curStatus, curWait) {
		return nextStatus, firstNonEmpty(nextWait, curWait)
	}
	if nextStatus == curStatus && curWait == "" && nextWait != "" {
		return curStatus, nextWait
	}
	return curStatus, curWait
}

func isShellCommand(cmd string) bool {
	c := strings.ToLower(strings.TrimSpace(cmd))
	c = strings.TrimPrefix(c, "-")
	c = filepath.Base(c)
	switch c {
	case "bash", "zsh", "sh", "fish", "dash", "csh", "tcsh", "ksh", "ash", "nu", "nushell", "login", "":
		return true
	default:
		return false
	}
}

func inferHarnessFromCommand(cmd string) string {
	c := strings.ToLower(strings.TrimSpace(filepath.Base(cmd)))
	switch {
	case c == "claude" || strings.HasPrefix(c, "claude-"):
		return "claude-code"
	case c == "codex":
		return "codex"
	case c == "opencode":
		return "opencode"
	case c == "agy" || c == "antigravity":
		return "agy"
	case c == "yoke":
		return "yoke"
	case c == "aider":
		return "aider"
	case c == "gemini":
		return "gemini"
	default:
		return ""
	}
}

func buildInitialPaneLabel(p TmuxPane, paneTarget, host string) string {
	title := strings.TrimSpace(p.Title)
	if title != "" && !strings.EqualFold(title, strings.TrimSpace(host)) {
		return title
	}
	if p.Command != "" {
		if p.Cwd != "" {
			base := filepath.Base(p.Cwd)
			if base != "" && base != "/" && base != "." {
				return p.Command + " · " + base
			}
		}
		return p.Command
	}
	return firstNonEmpty(paneTarget, p.WindowName, "pane")
}

// detectRole inspects generic role keywords across one or more candidate names.
// Returns canonical role, hub rank (3=coordinator/orchestrator/manager,
// 2=steward/exec-owner, 1=owner/lead/architect, 0=non-hub), and matched tag.
func detectRole(texts ...string) (string, int, string) {
	bestRole := ""
	bestRank := -1
	bestTag := ""

	consider := func(role string, rank int, tag string) {
		if rank > bestRank || (rank == bestRank && bestRole == "") {
			bestRole = role
			bestRank = rank
			bestTag = tag
		}
	}

	for _, raw := range texts {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" {
			continue
		}
		// Check compound exec-owner / exec_owner / exec owner first.
		normSpace := strings.NewReplacer("-", " ", "_", " ", "/", " ", ":", " ", ".", " ", "[", " ", "]", " ", "(", " ", ")", " ").Replace(s)
		fields := strings.Fields(normSpace)
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "exec" && fields[i+1] == "owner" {
				consider(RoleOwner, 2, "exec-owner")
			}
		}
		for _, tok := range fields {
			switch tok {
			case "coordinator":
				consider(RoleCoordinator, 3, "coordinator")
			case "orchestrator":
				consider(RoleCoordinator, 3, "orchestrator")
			case "manager":
				consider(RoleManager, 3, "manager")
			case "steward":
				consider(RoleSteward, 2, "steward")
			case "owner":
				consider(RoleOwner, 1, "owner")
			case "lead":
				consider(RoleOwner, 1, "lead")
			case "architect":
				consider(RoleOwner, 1, "architect")
			case "reviewer":
				consider(RoleReviewer, 0, "reviewer")
			case "worker":
				consider(RoleWorker, 0, "worker")
			}
		}
	}

	if bestRank < 0 {
		return "", 0, ""
	}
	return bestRole, bestRank, bestTag
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
