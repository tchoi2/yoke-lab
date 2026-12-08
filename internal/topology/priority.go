package topology

import (
	"sort"
	"strings"
)

// Canonical priority tiers (higher = more urgent).
const (
	PriorityWaitingPermission = 600
	PriorityWaitingInput      = 550
	PriorityWaitingOther      = 500
	PriorityActive            = 400
	PriorityIdle              = 300
	PriorityPaused            = 200
	PriorityShell             = 100
	PriorityUnknown           = 0
)

// StatusPriority computes the canonical urgency tier for a node's status and
// waiting reason. Higher values sort first across Jump, Tree, and Graph views.
//
// Tier order (higher = more urgent):
//  1. waiting + permission prompt (600)
//  2. waiting + input needed      (550)
//  3. waiting (other)             (500)
//  4. active / running            (400)
//  5. idle                        (300)
//  6. paused / shell / unknown    (200 / 100 / 0)
func StatusPriority(status, waitingFor string) int {
	s := strings.ToLower(strings.TrimSpace(status))
	wf := strings.ToLower(strings.TrimSpace(waitingFor))
	if rest, ok := strings.CutPrefix(s, "waiting:"); ok {
		s = StatusWaiting
		if wf == "" {
			wf = strings.TrimSpace(rest)
		}
	}
	if s == StatusWaiting || wf != "" {
		switch {
		case strings.Contains(wf, "permission"):
			return PriorityWaitingPermission
		case strings.Contains(wf, "input"):
			return PriorityWaitingInput
		default:
			return PriorityWaitingOther
		}
	}
	switch s {
	case StatusActive, "running", "busy", "working":
		return PriorityActive
	case StatusIdle, "idle_warm", "sleeping":
		return PriorityIdle
	case StatusPaused:
		return PriorityPaused
	case StatusShell:
		return PriorityShell
	default:
		return PriorityUnknown
	}
}

// CompareNodesByPriority returns <0 if a should appear before b, >0 if after, 0 if equal.
// Ordering: Priority desc -> WaitingChildren desc -> ActiveChildren desc ->
// UpdatedAt desc -> TmuxWindowIndex asc -> Label asc -> ID asc.
func CompareNodesByPriority(a, b Node) int {
	if a.Priority != b.Priority {
		if a.Priority > b.Priority {
			return -1
		}
		return 1
	}
	if a.WaitingChildren != b.WaitingChildren {
		if a.WaitingChildren > b.WaitingChildren {
			return -1
		}
		return 1
	}
	if a.ActiveChildren != b.ActiveChildren {
		if a.ActiveChildren > b.ActiveChildren {
			return -1
		}
		return 1
	}
	if a.UpdatedAt != b.UpdatedAt {
		if a.UpdatedAt == "" {
			return 1
		}
		if b.UpdatedAt == "" {
			return -1
		}
		if a.UpdatedAt > b.UpdatedAt {
			return -1
		}
		return 1
	}
	if a.TmuxWindowIndex != b.TmuxWindowIndex {
		if a.TmuxWindowIndex < b.TmuxWindowIndex {
			return -1
		}
		return 1
	}
	la, lb := strings.ToLower(a.Label), strings.ToLower(b.Label)
	if la != lb {
		if la < lb {
			return -1
		}
		return 1
	}
	if a.Label != b.Label {
		if a.Label < b.Label {
			return -1
		}
		return 1
	}
	if a.ID < b.ID {
		return -1
	}
	if a.ID > b.ID {
		return 1
	}
	return 0
}

// SortNodesByPriority deterministically sorts a slice of Nodes by urgency.
func SortNodesByPriority(nodes []Node) {
	sort.SliceStable(nodes, func(i, j int) bool {
		return CompareNodesByPriority(nodes[i], nodes[j]) < 0
	})
}
