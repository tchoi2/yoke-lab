package orchestrator

import (
	"errors"

	"github.com/tchoi2/tawl/internal/sandbox/remote"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/pkg/sandboxdriver"
)

// remoteDisposition classifies the single centralized lifecycle action for a remote
// sandbox across startup/leader-acquire reconciliation, turn ensure, graceful shutdown,
// and termination.
type remoteDisposition int

const (
	dispositionKeep remoteDisposition = iota
	dispositionSnapshotThenDestroy
	dispositionDestroy
	dispositionReapPending
)

func (d remoteDisposition) String() string {
	switch d {
	case dispositionKeep:
		return "keep"
	case dispositionSnapshotThenDestroy:
		return "snapshot_then_destroy"
	case dispositionDestroy:
		return "destroy"
	case dispositionReapPending:
		return "reap_pending"
	default:
		return "unknown"
	}
}

// isTypedSandboxNotFound returns true ONLY for typed not-found errors from the sandbox
// driver contract. A nil error is NEVER "not found", and untyped error strings (e.g.
// "not found", "403", "404") are NEVER matched by substring.
func isTypedSandboxNotFound(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, sandboxdriver.ErrNotFound) || errors.Is(err, remote.ErrSandboxNotFound) {
		return true
	}
	var rpcErr *sandboxdriver.RPCError
	return errors.As(err, &rpcErr) && rpcErr.Code == sandboxdriver.ErrCodeNotFound
}

// decideDisposition is the single authoritative decision function governing whether a
// remote sandbox should be kept, snapshotted before destroy, destroyed/cleared, or
// deferred to reap_pending.
//
// Invariants:
//   - Only typed not-found errors confirm a sandbox is already gone.
//   - pollErr == nil is NEVER treated as "gone".
//   - Missing driver (ErrRemoteDriverNotFound), auth failures, driver loss, and any other
//     non-not-found poll errors always return dispositionReapPending (never "gone").
//   - StateUnknown and StateSuspended (e.g., after a failed resume) are NOT dead.
//   - An alive degraded or unsnapshotted sandbox is NEVER destroyed without first
//     capturing and verifying a Zone 1 snapshot (dispositionSnapshotThenDestroy or keep).
func decideDisposition(
	env store.Environment,
	pollResult remote.StateEvent,
	pollErr error,
	snapshotVerified bool,
) remoteDisposition {
	if pollErr != nil {
		if isTypedSandboxNotFound(pollErr) {
			return dispositionDestroy
		}
		return dispositionReapPending
	}

	switch pollResult.State {
	case sandboxdriver.StateStopped, sandboxdriver.StateCrashed:
		return dispositionDestroy
	case sandboxdriver.StateRunning:
		if env.State == "degraded" || env.SnapshotPending || !snapshotVerified {
			return dispositionSnapshotThenDestroy
		}
		return dispositionDestroy
	case sandboxdriver.StateSuspended:
		// Suspended (including after a failed resume) is NOT dead.
		// Never destroy a degraded or unsnapshotted suspended sandbox.
		if env.State == "reap_pending" && snapshotVerified && !env.SnapshotPending {
			return dispositionDestroy
		}
		return dispositionKeep
	case sandboxdriver.StateUnknown:
		if env.State == "reap_pending" {
			return dispositionReapPending
		}
		return dispositionKeep
	default:
		if env.State == "reap_pending" {
			return dispositionReapPending
		}
		return dispositionKeep
	}
}
