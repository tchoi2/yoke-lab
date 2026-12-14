package workspace

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/store"
)

// LeaseFence binds a workspace mutation (Snapshot, ExportGit, Rewind) to an active
// single-writer session lease or orchestrator leader fence (D4.4).
type LeaseFence struct {
	SessionKey string `json:"session_key,omitempty"`
	HolderID   string `json:"holder_id,omitempty"`
	FenceToken int64  `json:"fence_token"`
}

// IsZero reports whether all fields of the LeaseFence are unset.
func (f LeaseFence) IsZero() bool {
	return strings.TrimSpace(f.SessionKey) == "" &&
		strings.TrimSpace(f.HolderID) == "" &&
		f.FenceToken == 0
}

// FromLeaderFence adapts a store.LeaderFence into a workspace LeaseFence.
func FromLeaderFence(lf store.LeaderFence) LeaseFence {
	key := strings.TrimSpace(lf.LeaseKey)
	if key == "" {
		key = store.LeaderLeaseKey
	}
	return LeaseFence{
		SessionKey: key,
		HolderID:   strings.TrimSpace(lf.HolderID),
		FenceToken: lf.FenceToken,
	}
}

// FenceValidator verifies that a LeaseFence is current, unexpired, and owned by the
// claimed holder before permitting fenced workspace writes.
type FenceValidator interface {
	ValidateFence(ctx context.Context, fence LeaseFence) error
}

// FenceValidatorFunc adapts a plain function to FenceValidator.
type FenceValidatorFunc func(ctx context.Context, fence LeaseFence) error

// ValidateFence invokes f.
func (f FenceValidatorFunc) ValidateFence(ctx context.Context, fence LeaseFence) error {
	return f(ctx, fence)
}

// StoreFenceValidator validates LeaseFence tokens fail-closed against store.Store's
// single-writer session_leases table (D4.4).
type StoreFenceValidator struct {
	Store store.Store
	Now   func() time.Time
}

// NewStoreFenceValidator returns a FenceValidator backed by st.
func NewStoreFenceValidator(st store.Store) *StoreFenceValidator {
	return &StoreFenceValidator{Store: st}
}

// ValidateFence checks that fence references an active, unexpired lease in Store whose
// fence_token (and holder_id, when supplied) matches the current row exactly.
// Any mismatch, expiry, or absent row fails closed with ErrStaleFence (wrapping store.ErrLeaseLost).
func (v *StoreFenceValidator) ValidateFence(ctx context.Context, fence LeaseFence) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if v == nil || v.Store == nil {
		return fmt.Errorf("%w: fence validator store is nil", ErrStaleFence)
	}
	if fence.FenceToken <= 0 {
		return fmt.Errorf("%w: fence_token must be positive (got %d)", ErrStaleFence, fence.FenceToken)
	}
	key := strings.TrimSpace(fence.SessionKey)
	if key == "" {
		return fmt.Errorf("%w: session_key is required", ErrStaleFence)
	}

	lease, err := v.Store.GetSessionLease(key)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: lease %q not found", ErrStaleFence, key)
		}
		return fmt.Errorf("validate lease %q: %w", key, err)
	}

	holder := strings.TrimSpace(fence.HolderID)
	if holder != "" && lease.HolderID != holder {
		return fmt.Errorf("%w: holder mismatch for %q (got %q, active %q)", ErrStaleFence, key, holder, lease.HolderID)
	}
	if lease.FenceToken != fence.FenceToken {
		return fmt.Errorf("%w: fence_token mismatch for %q (got %d, active %d)", ErrStaleFence, key, fence.FenceToken, lease.FenceToken)
	}

	nowFn := v.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn().UTC()
	exp, err := time.Parse(time.RFC3339Nano, lease.ExpiresAt)
	if err != nil {
		return fmt.Errorf("%w: invalid lease expiry %q for %q", ErrStaleFence, lease.ExpiresAt, key)
	}
	if now.After(exp) {
		return fmt.Errorf("%w: lease %q expired at %s", ErrStaleFence, key, lease.ExpiresAt)
	}
	return nil
}
