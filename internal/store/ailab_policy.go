package store

import (
	"errors"
	"fmt"
	"strings"
)

// ErrPolicyViolation is returned whenever a request violates a hard AI-Lab
// model, vault-binding, or enclave isolation invariant (mapped to HTTP 403).
var ErrPolicyViolation = errors.New("ailab policy violation")

const (
	EngineClassLocalOnlyAirlock = "local_only_airlock"
	EngineClassLocalDefault     = "local_default"
	EngineClassCloudAgy         = "cloud_agy"
)

// IsLocalModelID reports whether model targets the local Dual-R9700 scheduler (`local/*`).
func IsLocalModelID(model string) bool {
	m := strings.ToLower(strings.TrimSpace(model))
	return strings.HasPrefix(m, "local/")
}

// NormalizeVaultIDs trims, deduplicates, and preserves order of vault IDs.
func NormalizeVaultIDs(ids []string) []string {
	if len(ids) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(ids))
	out := make([]string, 0, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ValidateModelForEngineClass enforces hard local-only model locks on sensitive vault sessions
// and local-only daemons (such as Michael's instance).
func ValidateModelForEngineClass(engineClass, model string, daemonLocalOnly bool) error {
	m := strings.TrimSpace(model)
	if m == "" {
		return nil
	}
	ec := strings.ToLower(strings.TrimSpace(engineClass))
	if daemonLocalOnly && !IsLocalModelID(m) {
		return fmt.Errorf("%w: model %q is blocked — this account is restricted to local/* Dual-R9700 models only", ErrPolicyViolation, m)
	}
	if ec == EngineClassLocalOnlyAirlock && !IsLocalModelID(m) {
		return fmt.Errorf(
			"%w: model %q is blocked — cloud models are disabled while a sensitive local-only vault is attached; use ask_cloud_counsel (3-Gate Privacy Airlock) for scrubbed online lookups",
			ErrPolicyViolation, m,
		)
	}
	return nil
}

// ValidateImmutableVaultBinding ensures a session's engine_class and vault_ids cannot be
// mutated after creation (preventing mid-session transcript leaks between local and cloud engines).
func ValidateImmutableVaultBinding(existing, updated SessionConfig) error {
	exClass := strings.ToLower(strings.TrimSpace(existing.EngineClass))
	upClass := strings.ToLower(strings.TrimSpace(updated.EngineClass))
	if exClass != "" && upClass != "" && exClass != upClass {
		return fmt.Errorf(
			"%w: engine_class is immutable after session creation (locked to %q, cannot change to %q)",
			ErrPolicyViolation, exClass, upClass,
		)
	}
	exVaults := NormalizeVaultIDs(existing.VaultIDs)
	upVaults := NormalizeVaultIDs(updated.VaultIDs)
	if len(exVaults) > 0 && !sameStringSlice(exVaults, upVaults) {
		return fmt.Errorf(
			"%w: vault_ids are immutable after session creation (locked to %v, cannot change to %v)",
			ErrPolicyViolation, exVaults, upVaults,
		)
	}
	if len(exVaults) == 0 && len(upVaults) > 0 {
		return fmt.Errorf(
			"%w: cannot attach vaults %v to an already-created session; create a new vault-bound session instead",
			ErrPolicyViolation, upVaults,
		)
	}
	return nil
}

// EngineClassBadge returns a clear user-facing UI badge for a session's engine class.
func EngineClassBadge(engineClass string) string {
	switch strings.ToLower(strings.TrimSpace(engineClass)) {
	case EngineClassLocalOnlyAirlock:
		return "🔒 LOCAL + AIRLOCK"
	case EngineClassLocalDefault:
		return "🏠 LOCAL DEFAULT"
	case EngineClassCloudAgy:
		return "🌐 CLOUD AGY"
	default:
		return "⚡ LOCAL R9700"
	}
}

func sameStringSlice(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
