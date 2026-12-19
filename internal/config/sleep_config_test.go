package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestSandboxSleepDisabledByDefault: sleep tiers ship off. The default config, a
// zero SandboxConfig and a config file without [sandbox.sleep] all have no tiers,
// no resume timeout and validate.
func TestSandboxSleepDisabledByDefault(t *testing.T) {
	def := Default()
	if def.Sandbox.Sleep.Enabled() || len(def.Sandbox.Sleep.Tiers) != 0 {
		t.Fatalf("default sleep tiers = %v, want none", def.Sandbox.Sleep.Tiers)
	}
	if d, err := def.Sandbox.Sleep.ResumeTimeoutDuration(); err != nil || d != 0 {
		t.Fatalf("default resume timeout = (%v, %v), want (0, nil)", d, err)
	}
	if err := def.ValidateSandboxConfig(); err != nil {
		t.Fatalf("default sandbox config: %v", err)
	}
	var zero SandboxConfig
	if zero.Sleep.Enabled() || zero.Sleep.Validate() != nil {
		t.Fatalf("zero sleep config must be disabled and valid")
	}
	if got := (SandboxDriverConfig{SleepTiers: []string{"hot"}}).EffectiveSleepTiers(zero.Sleep); got != nil {
		t.Fatalf("driver tiers with sleep disabled = %v, want nil", got)
	}

	p := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(p, []byte("[sandbox]\nidle_timeout = \"20m\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Sandbox.Sleep.Enabled() {
		t.Fatalf("config without [sandbox.sleep] enabled tiers: %v", cfg.Sandbox.Sleep.Tiers)
	}
}

func TestSandboxSleepTOML(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.toml")
	raw := `
[sandbox]
default_driver = "cloud-vm"

[sandbox.sleep]
tiers = ["cold"]
resume_timeout = "45s"

[[sandbox.drivers]]
name = "cloud-vm"
bin = "/usr/local/bin/example-sandbox-driver"
sleep_tiers = ["cold"]

[[sandbox.drivers]]
name = "other"
bin = "/usr/local/bin/other-driver"
`
	if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := cfg.ValidateSandboxConfig(); err != nil {
		t.Fatalf("ValidateSandboxConfig: %v", err)
	}
	sl := cfg.Sandbox.Sleep
	if !sl.Enabled() || !reflect.DeepEqual(sl.Tiers, []string{"cold"}) {
		t.Fatalf("tiers = %v", sl.Tiers)
	}
	if d, err := sl.ResumeTimeoutDuration(); err != nil || d != 45*time.Second {
		t.Fatalf("resume timeout = (%v, %v)", d, err)
	}
	if got := cfg.Sandbox.Drivers[0].EffectiveSleepTiers(sl); !reflect.DeepEqual(got, []string{"cold"}) {
		t.Fatalf("driver 0 effective tiers = %v", got)
	}
	if got := cfg.Sandbox.Drivers[1].EffectiveSleepTiers(sl); !reflect.DeepEqual(got, []string{"cold"}) {
		t.Fatalf("driver 1 (no list) effective tiers = %v, want the global list", got)
	}
}

// TestSandboxSleepValidateFailsClosed: every malformed or unsupported setting is
// rejected rather than silently ignored or defaulted.
func TestSandboxSleepValidateFailsClosed(t *testing.T) {
	drv := func(tiers ...string) []SandboxDriverConfig {
		return []SandboxDriverConfig{{Name: "drv1", Bin: "/usr/bin/true", SleepTiers: tiers}}
	}
	cases := []struct {
		name    string
		sb      SandboxConfig
		wantErr string
	}{
		{"unknown_tier", SandboxConfig{Sleep: SandboxSleepConfig{Tiers: []string{"frozen"}, ResumeTimeout: "30s"}}, "unknown sleep tier"},
		{"warm_not_supported", SandboxConfig{Sleep: SandboxSleepConfig{Tiers: []string{"warm"}, ResumeTimeout: "30s"}}, "not supported by this release"},
		{"uppercase", SandboxConfig{Sleep: SandboxSleepConfig{Tiers: []string{"HOT"}, ResumeTimeout: "30s"}}, "unknown sleep tier"},
		{"surrounding_space", SandboxConfig{Sleep: SandboxSleepConfig{Tiers: []string{" hot"}, ResumeTimeout: "30s"}}, "without surrounding spaces"},
		{"blank", SandboxConfig{Sleep: SandboxSleepConfig{Tiers: []string{""}, ResumeTimeout: "30s"}}, "non-blank"},
		{"duplicate", SandboxConfig{Sleep: SandboxSleepConfig{Tiers: []string{"hot", "hot"}, ResumeTimeout: "30s"}}, "duplicate sleep tier"},
		{"missing_resume_timeout", SandboxConfig{Sleep: SandboxSleepConfig{Tiers: []string{"hot"}, HotMaxPerNode: 4}}, "resume_timeout is required"},
		{"bad_resume_timeout", SandboxConfig{Sleep: SandboxSleepConfig{Tiers: []string{"hot"}, HotMaxPerNode: 4, ResumeTimeout: "soon"}}, "resume_timeout"},
		{"zero_resume_timeout", SandboxConfig{Sleep: SandboxSleepConfig{Tiers: []string{"hot"}, HotMaxPerNode: 4, ResumeTimeout: "0s"}}, "positive duration"},
		{"negative_resume_timeout", SandboxConfig{Sleep: SandboxSleepConfig{Tiers: []string{"hot"}, HotMaxPerNode: 4, ResumeTimeout: "-1s"}}, "positive duration"},
		{"bad_resume_timeout_while_disabled", SandboxConfig{Sleep: SandboxSleepConfig{ResumeTimeout: "soon"}}, "resume_timeout"},
		{"driver_tier_not_global", SandboxConfig{Sleep: SandboxSleepConfig{Tiers: []string{"cold"}, ResumeTimeout: "30s"}, Drivers: drv("hot")}, "may only narrow"},
		{"driver_tier_with_sleep_disabled", SandboxConfig{Drivers: drv("hot")}, "may only narrow"},
		{"driver_tier_unknown", SandboxConfig{Sleep: SandboxSleepConfig{Tiers: []string{"hot"}, HotMaxPerNode: 4, ResumeTimeout: "30s"}, Drivers: drv("lukewarm")}, "unknown sleep tier"},
		{"driver_tier_duplicate", SandboxConfig{Sleep: SandboxSleepConfig{Tiers: []string{"hot"}, HotMaxPerNode: 4, ResumeTimeout: "30s"}, Drivers: drv("hot", "hot")}, "duplicate sleep tier"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.sb.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Validate() = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}

	ok := SandboxConfig{Sleep: SandboxSleepConfig{Tiers: []string{"hot"}, HotMaxPerNode: 4, ResumeTimeout: "30s"}, Drivers: drv("hot")}
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid hot config rejected: %v", err)
	}
}

func TestSandboxSleepAllowFSCKRecoveryDefaultAndTOML(t *testing.T) {
	// Unset (nil) defaults to true per proposal 4.4.
	var zero SandboxSleepConfig
	if zero.AllowFSCKRecovery != nil {
		t.Fatalf("zero AllowFSCKRecovery = %v, want nil", zero.AllowFSCKRecovery)
	}
	if !zero.AllowFSCKRecoveryEnabled() {
		t.Fatalf("zero AllowFSCKRecoveryEnabled() = false, want true")
	}
	def := Default()
	if !def.Sandbox.Sleep.AllowFSCKRecoveryEnabled() {
		t.Fatalf("Default().Sandbox.Sleep.AllowFSCKRecoveryEnabled() = false, want true")
	}

	bTrue, bFalse := true, false
	if !(SandboxSleepConfig{AllowFSCKRecovery: &bTrue}).AllowFSCKRecoveryEnabled() {
		t.Fatalf("explicit true returned false")
	}
	if (SandboxSleepConfig{AllowFSCKRecovery: &bFalse}).AllowFSCKRecoveryEnabled() {
		t.Fatalf("explicit false returned true")
	}

	for _, tc := range []struct {
		name     string
		body     string
		wantNil  bool
		wantBool bool
	}{
		{
			name:     "omitted_defaults_true",
			body:     "[sandbox.sleep]\ntiers = [\"cold\"]\nresume_timeout = \"30s\"\n",
			wantNil:  true,
			wantBool: true,
		},
		{
			name:     "explicit_false",
			body:     "[sandbox.sleep]\ntiers = [\"cold\"]\nresume_timeout = \"30s\"\nallow_fsck_recovery = false\n",
			wantNil:  false,
			wantBool: false,
		},
		{
			name:     "explicit_true",
			body:     "[sandbox.sleep]\ntiers = [\"cold\"]\nresume_timeout = \"30s\"\nallow_fsck_recovery = true\n",
			wantNil:  false,
			wantBool: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "config.toml")
			if err := os.WriteFile(p, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(p)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if err := cfg.ValidateSandboxConfig(); err != nil {
				t.Fatalf("ValidateSandboxConfig: %v", err)
			}
			if (cfg.Sandbox.Sleep.AllowFSCKRecovery == nil) != tc.wantNil {
				t.Fatalf("AllowFSCKRecovery nil=%v, want %v", cfg.Sandbox.Sleep.AllowFSCKRecovery == nil, tc.wantNil)
			}
			if got := cfg.Sandbox.Sleep.AllowFSCKRecoveryEnabled(); got != tc.wantBool {
				t.Fatalf("AllowFSCKRecoveryEnabled() = %v, want %v", got, tc.wantBool)
			}
		})
	}
}
