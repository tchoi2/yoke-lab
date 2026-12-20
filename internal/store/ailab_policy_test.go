package store

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestValidateModelForEngineClass(t *testing.T) {
	if err := ValidateModelForEngineClass(EngineClassLocalOnlyAirlock, "local/qwen3-moe", false); err != nil {
		t.Fatalf("expected local model allowed in local_only_airlock, got %v", err)
	}
	if err := ValidateModelForEngineClass(EngineClassLocalOnlyAirlock, "gemini-4-neon", false); !errors.Is(err, ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation for cloud model in local_only_airlock, got %v", err)
	}
	if err := ValidateModelForEngineClass(EngineClassLocalDefault, "gemini-4-neon", true); !errors.Is(err, ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation when daemonLocalOnly=true, got %v", err)
	}
	if err := ValidateModelForEngineClass(EngineClassCloudAgy, "gemini-4-neon", false); err != nil {
		t.Fatalf("expected cloud model allowed in cloud_agy, got %v", err)
	}
}

func TestValidateImmutableVaultBinding(t *testing.T) {
	base := SessionConfig{
		EngineClass: EngineClassLocalOnlyAirlock,
		VaultIDs:    []string{"tax_vault"},
	}
	if err := ValidateImmutableVaultBinding(base, base); err != nil {
		t.Fatalf("identical config should pass, got %v", err)
	}
	changedClass := base
	changedClass.EngineClass = EngineClassCloudAgy
	if err := ValidateImmutableVaultBinding(base, changedClass); !errors.Is(err, ErrPolicyViolation) {
		t.Fatalf("mutating engine_class must fail with ErrPolicyViolation, got %v", err)
	}
	changedVault := base
	changedVault.VaultIDs = []string{"research_datasets"}
	if err := ValidateImmutableVaultBinding(base, changedVault); !errors.Is(err, ErrPolicyViolation) {
		t.Fatalf("mutating vault_ids must fail with ErrPolicyViolation, got %v", err)
	}
	clearedVault := base
	clearedVault.VaultIDs = nil
	if err := ValidateImmutableVaultBinding(base, clearedVault); !errors.Is(err, ErrPolicyViolation) {
		t.Fatalf("clearing vault_ids must fail with ErrPolicyViolation, got %v", err)
	}
	emptyBase := SessionConfig{EngineClass: EngineClassCloudAgy}
	attachLater := SessionConfig{EngineClass: EngineClassCloudAgy, VaultIDs: []string{"tax_vault"}}
	if err := ValidateImmutableVaultBinding(emptyBase, attachLater); !errors.Is(err, ErrPolicyViolation) {
		t.Fatalf("attaching vault_ids after creation must fail with ErrPolicyViolation, got %v", err)
	}
}

func TestSessionConfigVaultPersistence(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "session.db")
	st, err := OpenSessionStore(dbPath)
	if err != nil {
		t.Fatalf("OpenSessionStore: %v", err)
	}
	defer st.Close()

	want := DefaultSessionConfig("local/qwen3-moe")
	want.EngineClass = EngineClassLocalOnlyAirlock
	want.VaultIDs = []string{"tax_vault", "tomas_finance", "tax_vault"}
	if err := st.SaveSessionConfig(want); err != nil {
		t.Fatalf("SaveSessionConfig: %v", err)
	}
	got, err := st.GetSessionConfig()
	if err != nil {
		t.Fatalf("GetSessionConfig: %v", err)
	}
	if got.EngineClass != EngineClassLocalOnlyAirlock {
		t.Fatalf("engine_class mismatch: got %q", got.EngineClass)
	}
	if len(got.VaultIDs) != 2 || got.VaultIDs[0] != "tax_vault" || got.VaultIDs[1] != "tomas_finance" {
		t.Fatalf("vault_ids mismatch: got %v", got.VaultIDs)
	}
}
