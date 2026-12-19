package orchestrator

import (
	"errors"
	"strings"

	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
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

// reconcileSuspendedSleepCheck validates a sandbox that sandbox.status reports
// as StateSuspended during startup or driver-reconnect reconcile against Zone 1's
// active sleep generation and the driver's currently effective sleep tiers
// (proposal QS.5, invariant I6).
//
// It returns:
//   - "" when no active generation exists, pollResult is not StateSuspended, or
//     the recorded tier is still advertised and matches the driver's reported
//     tier and filesystem generation;
//   - FallbackAdvertLost when the recorded tier is no longer in effectiveTiers;
//   - FallbackMismatch when the driver reports a different sleep tier or
//     filesystem_generation_id than activeGen.
func reconcileSuspendedSleepCheck(
	activeGen *store.SleepGeneration,
	pollResult remote.StateEvent,
	effectiveTiers []string,
) string {
	if activeGen == nil || pollResult.State != sandboxdriver.StateSuspended {
		return ""
	}
	tierAdvertised := false
	for _, t := range effectiveTiers {
		if t == activeGen.Tier {
			tierAdvertised = true
			break
		}
	}
	if !tierAdvertised {
		return FallbackAdvertLost
	}
	if strings.TrimSpace(pollResult.SleepTier) != activeGen.Tier ||
		strings.TrimSpace(pollResult.FilesystemGenerationID) != activeGen.GenerationID {
		return FallbackMismatch
	}
	return ""
}
