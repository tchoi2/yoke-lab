package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/testutil/testenv"
)

func TestLoadAndNormalize(t *testing.T) {
	testenv.ClearProviderAndYokeConfig(t)
	tmp := t.TempDir()
	cfgFile := filepath.Join(tmp, "config.toml")
	err := os.WriteFile(cfgFile, []byte(`
data_dir = "`+tmp+`/data"
listen_addr = "192.168.1.157:7070"
model = "gemini-2.5-flash"
model_limit = 4
api_model_share = 10
compact_tokens = 120000
trusted_cidrs = ["192.168.1.0/24", "192.168.9.0/24"]
`), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Model != "gemini-2.5-flash" {
		t.Fatalf("got model %q", cfg.Model)
	}
	// APIModelShare must clamp to ModelLimit - 1 so interactive sessions always keep >=1 slot
	if cfg.APIModelShare != 3 {
		t.Fatalf("expected APIModelShare=3, got %d", cfg.APIModelShare)
	}
	if cfg.CompactTokens != 120000 {
		t.Fatalf("expected CompactTokens=120000, got %d", cfg.CompactTokens)
	}
}

func TestRemoteServersAndYokeServerEnv(t *testing.T) {
	testenv.ClearProviderAndYokeConfig(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(p, []byte(`
[[remote_servers]]
name = "devbox"
url = "https://devbox.example.ts.net:7070"
token_env = "DEVBOX_YOKE_TOKEN"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("YOKE_SERVER", "https://other:7070")
	t.Setenv("DEVBOX_YOKE_TOKEN", "abc")
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server != "https://other:7070" {
		t.Fatalf("Server=%q", cfg.Server)
	}
	if len(cfg.RemoteServers) != 1 || cfg.RemoteServers[0].Token() != "abc" {
		t.Fatalf("RemoteServers=%+v", cfg.RemoteServers)
	}
}

func TestGeminiAuthConfig(t *testing.T) {
	testenv.ClearProviderAndYokeConfig(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(p, []byte(`
gemini_auth = "bearer"

[[providers]]
name = "gateway"
kind = "gemini"
base_url = "https://example.invalid/gemini/v1beta"
auth = "bearer"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GeminiAuth != "bearer" {
		t.Fatalf("GeminiAuth=%q want bearer", cfg.GeminiAuth)
	}
	if len(cfg.Providers) != 1 || cfg.Providers[0].Auth != "bearer" {
		t.Fatalf("Providers=%+v", cfg.Providers)
	}
}

func TestExternalHeartbeatTTLConfig(t *testing.T) {
	testenv.ClearProviderAndYokeConfig(t)
	def := Default()
	if def.ExternalHeartbeatTTL != "5m" || def.ExternalHeartbeatTTLDuration().Seconds() != 300 {
		t.Fatalf("default ExternalHeartbeatTTL=%q (%v), want 5m", def.ExternalHeartbeatTTL, def.ExternalHeartbeatTTLDuration())
	}

	dir := t.TempDir()
	p := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(p, []byte(`external_heartbeat_ttl = "3s"`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ExternalHeartbeatTTLDuration().Seconds() != 3 {
		t.Fatalf("parsed TTL=%v, want 3s", cfg.ExternalHeartbeatTTLDuration())
	}

	cfg.ExternalHeartbeatTTL = "0"
	if cfg.ExternalHeartbeatTTLDuration() != 0 {
		t.Fatalf("expected 0 when disabled, got %v", cfg.ExternalHeartbeatTTLDuration())
	}
	cfg.ExternalHeartbeatTTL = "not-a-duration"
	if cfg.ExternalHeartbeatTTLDuration().Seconds() != 300 {
		t.Fatalf("expected fallback 5m on invalid duration, got %v", cfg.ExternalHeartbeatTTLDuration())
	}
}

func TestProviderDiscoverModelsConfig(t *testing.T) {
	testenv.ClearProviderAndYokeConfig(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(p, []byte(`
[[providers]]
name = "default-openai"
kind = "openai"
base_url = "https://gateway.example.invalid/v1"

[[providers]]
name = "implicit-openai"
base_url = "https://implicit.example.invalid/v1"

[[providers]]
name = "optout-openai"
kind = "openai"
base_url = "https://optout.example.invalid/v1"
discover_models = false

[[providers]]
name = "explicit-true"
kind = "openai"
base_url = "https://explicit.example.invalid/v1"
discover_models = true

[[providers]]
name = "custom-gemini"
kind = "gemini"
base_url = "https://gemini.example.invalid/v1beta"
discover_models = true
`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Providers) != 5 {
		t.Fatalf("expected 5 providers, got %d", len(cfg.Providers))
	}

	want := []struct {
		name      string
		nilPtr    bool
		ptrVal    bool
		shouldRun bool
	}{
		{"default-openai", true, false, true},
		{"implicit-openai", true, false, true},
		{"optout-openai", false, false, false},
		{"explicit-true", false, true, true},
		{"custom-gemini", false, true, false},
	}
	for i, w := range want {
		got := cfg.Providers[i]
		if got.Name != w.name {
			t.Fatalf("provider[%d].Name=%q want %q", i, got.Name, w.name)
		}
		if w.nilPtr {
			if got.DiscoverModels != nil {
				t.Fatalf("provider %s: expected nil DiscoverModels, got %v", w.name, *got.DiscoverModels)
			}
		} else {
			if got.DiscoverModels == nil || *got.DiscoverModels != w.ptrVal {
				t.Fatalf("provider %s: expected DiscoverModels=%v, got %v", w.name, w.ptrVal, got.DiscoverModels)
			}
		}
		if got.ShouldDiscoverModels() != w.shouldRun {
			t.Fatalf("provider %s: ShouldDiscoverModels()=%v want %v", w.name, got.ShouldDiscoverModels(), w.shouldRun)
		}
	}
}

func TestViewProfilesDirConfig(t *testing.T) {
	testenv.ClearProviderAndYokeConfig(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(p, []byte("model = \"gemini-4-neon\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Default resolves to <configDir>/views when unset in config.toml.
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	wantDefault := filepath.Join(dir, "views")
	if cfg.ViewProfilesDir != wantDefault {
		t.Fatalf("ViewProfilesDir=%q, want %q", cfg.ViewProfilesDir, wantDefault)
	}

	// Explicit config.toml value overrides default.
	customDir := filepath.Join(dir, "custom-views")
	if err := os.WriteFile(p, []byte("view_profiles_dir = "+`"`+customDir+`"`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg2, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg2.ViewProfilesDir != customDir {
		t.Fatalf("ViewProfilesDir=%q, want %q", cfg2.ViewProfilesDir, customDir)
	}

	// Env var overrides config.toml.
	envDir := filepath.Join(dir, "env-views")
	t.Setenv("YOKE_VIEW_PROFILES_DIR", envDir)
	cfg3, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg3.ViewProfilesDir != envDir {
		t.Fatalf("ViewProfilesDir=%q, want %q", cfg3.ViewProfilesDir, envDir)
	}
}

func TestSandboxConfigTOMLAndDefaults(t *testing.T) {
	testenv.ClearProviderAndYokeConfig(t)
	def := Default()
	if def.Sandbox.IdleTimeout != "15m" {
		t.Fatalf("default Sandbox.IdleTimeout=%q, want 15m", def.Sandbox.IdleTimeout)
	}
	d, err := def.Sandbox.IdleTimeoutDuration()
	if err != nil || d != 15*time.Minute {
		t.Fatalf("default IdleTimeoutDuration=(%v, %v), want 15m", d, err)
	}
	if err := def.ValidateSandboxConfig(); err != nil {
		t.Fatalf("default ValidateSandboxConfig failed: %v", err)
	}

	// Zero-value SandboxConfig also defaults to 15m.
	var zero SandboxConfig
	if zd, zerr := zero.IdleTimeoutDuration(); zerr != nil || zd != 15*time.Minute {
		t.Fatalf("zero IdleTimeoutDuration=(%v, %v), want 15m", zd, zerr)
	}

	dir := t.TempDir()
	p := filepath.Join(dir, "config.toml")
	raw := `
[sandbox]
default_driver = "cloud-vm"
idle_timeout = "20m"

[[sandbox.drivers]]
name = "cloud-vm"
bin = "/usr/local/bin/example-sandbox-driver"
args = ["--profile", "dev"]
dir = "/var/tmp/driver"
env = { REGION = "us-west-2", LOG_LEVEL = "info" }
env_from = ["BACKEND_API_KEY", "CLOUD_PROJECT"]
min_isolation = "I4"
require_attestation_source = "control_plane"
allow_delegated_egress_credentials = true
egress_profile = "pkg-registry"
keepalive_interval = "90s"
keepalive_timeout = "15s"
max_missed_keepalives = 3
poll_interval = "5s"
status_timeout = "4s"
reject_secret_env = true

[[sandbox.drivers]]
name = "container-fallback"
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
	if cfg.Sandbox.DefaultDriver != "cloud-vm" {
		t.Fatalf("DefaultDriver=%q, want cloud-vm", cfg.Sandbox.DefaultDriver)
	}
	idleDur, err := cfg.Sandbox.IdleTimeoutDuration()
	if err != nil || idleDur != 20*time.Minute {
		t.Fatalf("IdleTimeoutDuration=(%v, %v), want 20m", idleDur, err)
	}
	if len(cfg.Sandbox.Drivers) != 2 {
		t.Fatalf("expected 2 drivers, got %d", len(cfg.Sandbox.Drivers))
	}

	d0 := cfg.Sandbox.Drivers[0]
	if d0.Name != "cloud-vm" || d0.Bin != "/usr/local/bin/example-sandbox-driver" ||
		!reflect.DeepEqual(d0.Args, []string{"--profile", "dev"}) ||
		d0.Dir != "/var/tmp/driver" ||
		d0.Env["REGION"] != "us-west-2" ||
		!reflect.DeepEqual(d0.EnvFrom, []string{"BACKEND_API_KEY", "CLOUD_PROJECT"}) ||
		d0.EffectiveMinIsolation() != "I4" ||
		d0.RequireAttestationSource != "control_plane" ||
		!d0.AllowDelegatedEgressCredentials ||
		d0.EgressProfile != "pkg-registry" ||
		d0.KeepaliveInterval != "90s" ||
		d0.KeepaliveTimeout != "15s" ||
		d0.MaxMissedKeepalives != 3 ||
		d0.PollInterval != "5s" ||
		d0.StatusTimeout != "4s" ||
		!d0.RejectSecretEnv {
		t.Fatalf("unexpected driver[0]: %+v", d0)
	}
	d1 := cfg.Sandbox.Drivers[1]
	if d1.EffectiveMinIsolation() != "I3" {
		t.Fatalf("driver[1] EffectiveMinIsolation=%q, want I3", d1.EffectiveMinIsolation())
	}

	// Disabled idle_timeout variants parse cleanly to 0.
	for _, off := range []string{"0", "0s", "off", "false", "disabled"} {
		sc := SandboxConfig{IdleTimeout: off}
		if got, err := sc.IdleTimeoutDuration(); err != nil || got != 0 {
			t.Fatalf("IdleTimeout=%q => (%v, %v), want (0, nil)", off, got, err)
		}
	}
}

func TestValidateSandboxConfigRejectsInvalid(t *testing.T) {
	baseDrv := SandboxDriverConfig{
		Name: "drv1",
		Bin:  "/usr/bin/true",
	}

	cases := []struct {
		name    string
		sb      SandboxConfig
		wantErr string
	}{
		{
			name:    "invalid_idle_timeout",
			sb:      SandboxConfig{IdleTimeout: "not-a-dur"},
			wantErr: "idle_timeout",
		},
		{
			name:    "negative_idle_timeout",
			sb:      SandboxConfig{IdleTimeout: "-5m"},
			wantErr: "negative",
		},
		{
			name:    "empty_driver_name",
			sb:      SandboxConfig{Drivers: []SandboxDriverConfig{{Bin: "/bin/true"}}},
			wantErr: "name is required",
		},
		{
			name: "duplicate_driver_name",
			sb: SandboxConfig{Drivers: []SandboxDriverConfig{
				baseDrv,
				{Name: "drv1", Bin: "/usr/bin/false"},
			}},
			wantErr: "duplicate driver name",
		},
		{
			name:    "empty_bin",
			sb:      SandboxConfig{Drivers: []SandboxDriverConfig{{Name: "drv1"}}},
			wantErr: "bin is required",
		},
		{
			name: "unknown_default_driver",
			sb: SandboxConfig{
				DefaultDriver: "missing",
				Drivers:       []SandboxDriverConfig{baseDrv},
			},
			wantErr: "default_driver",
		},
		{
			name: "min_isolation_below_i3",
			sb: SandboxConfig{Drivers: []SandboxDriverConfig{
				{Name: "drv1", Bin: "/bin/true", MinIsolation: "I2"},
			}},
			wantErr: "min_isolation",
		},
		{
			name: "min_isolation_unknown",
			sb: SandboxConfig{Drivers: []SandboxDriverConfig{
				{Name: "drv1", Bin: "/bin/true", MinIsolation: "I9"},
			}},
			wantErr: "min_isolation",
		},
		{
			name: "invalid_attestation_source",
			sb: SandboxConfig{Drivers: []SandboxDriverConfig{
				{Name: "drv1", Bin: "/bin/true", RequireAttestationSource: "self_claimed"},
			}},
			wantErr: "require_attestation_source",
		},
		{
			name: "keepalive_interval_too_short",
			sb: SandboxConfig{Drivers: []SandboxDriverConfig{
				{Name: "drv1", Bin: "/bin/true", KeepaliveInterval: "10s"},
			}},
			wantErr: "keepalive_interval",
		},
		{
			name: "keepalive_interval_bad_syntax",
			sb: SandboxConfig{Drivers: []SandboxDriverConfig{
				{Name: "drv1", Bin: "/bin/true", KeepaliveInterval: "soon"},
			}},
			wantErr: "keepalive_interval",
		},
		{
			name: "keepalive_timeout_non_positive",
			sb: SandboxConfig{Drivers: []SandboxDriverConfig{
				{Name: "drv1", Bin: "/bin/true", KeepaliveTimeout: "0s"},
			}},
			wantErr: "keepalive_timeout",
		},
		{
			name: "negative_max_missed_keepalives",
			sb: SandboxConfig{Drivers: []SandboxDriverConfig{
				{Name: "drv1", Bin: "/bin/true", MaxMissedKeepalives: -1},
			}},
			wantErr: "max_missed_keepalives",
		},
		{
			name: "invalid_poll_interval",
			sb: SandboxConfig{Drivers: []SandboxDriverConfig{
				{Name: "drv1", Bin: "/bin/true", PollInterval: "bogus"},
			}},
			wantErr: "poll_interval",
		},
		{
			name: "invalid_status_timeout",
			sb: SandboxConfig{Drivers: []SandboxDriverConfig{
				{Name: "drv1", Bin: "/bin/true", StatusTimeout: "-1s"},
			}},
			wantErr: "status_timeout",
		},
		{
			name: "invalid_env_from_name",
			sb: SandboxConfig{Drivers: []SandboxDriverConfig{
				{Name: "drv1", Bin: "/bin/true", EnvFrom: []string{"GOOD_VAR", "BAD=VAR"}},
			}},
			wantErr: "env_from",
		},
		{
			name: "invalid_env_from_leading_digit",
			sb: SandboxConfig{Drivers: []SandboxDriverConfig{
				{Name: "drv1", Bin: "/bin/true", EnvFrom: []string{"1INVALID"}},
			}},
			wantErr: "env_from",
		},
		{
			name: "invalid_env_key",
			sb: SandboxConfig{Drivers: []SandboxDriverConfig{
				{Name: "drv1", Bin: "/bin/true", Env: map[string]string{"BAD KEY": "val"}},
			}},
			wantErr: "invalid env key",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			cfg.Sandbox = tc.sb
			err := cfg.ValidateSandboxConfig()
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestValidateDriverBinary(t *testing.T) {
	dir := t.TempDir()

	// Missing path
	if err := ValidateDriverBinary(filepath.Join(dir, "does-not-exist")); err == nil {
		t.Fatal("expected error for missing binary")
	}

	// Empty path
	if err := ValidateDriverBinary("   "); err == nil {
		t.Fatal("expected error for empty binary path")
	}

	// Directory
	subDir := filepath.Join(dir, "a-dir")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ValidateDriverBinary(subDir); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Fatalf("expected directory error, got %v", err)
	}

	// Non-executable regular file
	nonExec := filepath.Join(dir, "not-exec")
	if err := os.WriteFile(nonExec, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ValidateDriverBinary(nonExec); err == nil || !strings.Contains(err.Error(), "not executable") {
		t.Fatalf("expected not-executable error, got %v", err)
	}

	// Executable regular file
	execFile := filepath.Join(dir, "good-driver")
	if err := os.WriteFile(execFile, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ValidateDriverBinary(execFile); err != nil {
		t.Fatalf("expected executable binary to pass, got %v", err)
	}

	// PATH lookup for bare executable name
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := ValidateDriverBinary("good-driver"); err != nil {
		t.Fatalf("expected PATH lookup to succeed, got %v", err)
	}
	if err := ValidateDriverBinary("definitely-missing-driver-xyz"); err == nil {
		t.Fatal("expected PATH lookup failure for missing binary")
	}
}

func TestResolveDriverEnv(t *testing.T) {
	hostEnv := map[string]string{
		"BACKEND_TOKEN":   "tok-123",
		"CLOUD_PROJECT":   "proj-a",
		"UNRELATED_HOST":  "must-not-leak",
		"YOKE_AUTH_TOKEN": "daemon-secret-must-strip",
		"YOKE_SOCKET":     "/run/yoke/api.sock",
		"OVERRIDE_ME":     "from-host",
	}
	lookup := func(k string) (string, bool) {
		v, ok := hostEnv[k]
		return v, ok
	}

	drv := SandboxDriverConfig{
		Name: "cloud",
		Bin:  "/bin/true",
		Env: map[string]string{
			"STATIC_KEY":      "static-val",
			"OVERRIDE_ME":     "from-config",
			"YOKE_AUTH_TOKEN": "still-must-strip",
		},
		EnvFrom: []string{
			"BACKEND_TOKEN",
			"CLOUD_PROJECT",
			"MISSING_VAR",
			"YOKE_AUTH_TOKEN",
			"YOKE_SOCKET",
			"OVERRIDE_ME",
		},
	}

	got := ResolveDriverEnv(drv, lookup)
	want := []string{
		"BACKEND_TOKEN=tok-123",
		"CLOUD_PROJECT=proj-a",
		"OVERRIDE_ME=from-config",
		"STATIC_KEY=static-val",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ResolveDriverEnv got %v, want %v", got, want)
	}

	// Verify nil lookup falls back to process env + ~/.config/yoke/env cleanly.
	cfgDir := t.TempDir()
	t.Setenv("YOKE_CONFIG", filepath.Join(cfgDir, "config.toml"))
	if err := os.WriteFile(filepath.Join(cfgDir, "env"), []byte("FROM_ENV_FILE=file-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FROM_PROC_ENV", "proc-val")
	t.Setenv("ARBITRARY_SECRET", "do-not-leak")

	gotDefault := ResolveDriverEnv(SandboxDriverConfig{
		EnvFrom: []string{"FROM_ENV_FILE", "FROM_PROC_ENV"},
	}, nil)
	wantDefault := []string{
		"FROM_ENV_FILE=file-secret",
		"FROM_PROC_ENV=proc-val",
	}
	if !reflect.DeepEqual(gotDefault, wantDefault) {
		t.Fatalf("ResolveDriverEnv(nil lookup) got %v, want %v", gotDefault, wantDefault)
	}
}

func TestSandboxDriverAllowUnenforcedDeniedPathsTOML(t *testing.T) {
	testenv.ClearProviderAndYokeConfig(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	raw := `
[sandbox]
default_driver = "optin"

[[sandbox.drivers]]
name = "strict"
bin = "/bin/true"

[[sandbox.drivers]]
name = "optin"
bin = "/bin/true"
allow_unenforced_denied_paths = true
`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := cfg.ValidateSandboxConfig(); err != nil {
		t.Fatalf("ValidateSandboxConfig: %v", err)
	}
	if len(cfg.Sandbox.Drivers) != 2 {
		t.Fatalf("expected 2 drivers, got %d", len(cfg.Sandbox.Drivers))
	}
	if cfg.Sandbox.Drivers[0].AllowUnenforcedDeniedPaths {
		t.Fatalf("expected strict driver allow_unenforced_denied_paths=false by default")
	}
	if !cfg.Sandbox.Drivers[1].AllowUnenforcedDeniedPaths {
		t.Fatalf("expected optin driver allow_unenforced_denied_paths=true")
	}
}

func TestReadAuthTokenFileAndLoadFromEnv(t *testing.T) {
	testenv.ClearProviderAndYokeConfig(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(cfgPath, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Valid 0600 file trims whitespace and loads via YOKE_AUTH_TOKEN_FILE.
	tokPath := filepath.Join(dir, "token.secret")
	if err := os.WriteFile(tokPath, []byte("  tok-from-file-123  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("YOKE_AUTH_TOKEN", "stale-env-token")
	t.Setenv("YOKE_AUTH_TOKEN_FILE", tokPath)

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load(0600 YOKE_AUTH_TOKEN_FILE): %v", err)
	}
	if cfg.AuthToken != "tok-from-file-123" {
		t.Fatalf("cfg.AuthToken = %q, want %q", cfg.AuthToken, "tok-from-file-123")
	}

	// 2. Group/world readable files (0644, 0640, 0604) MUST fail closed!
	for _, badPerm := range []os.FileMode{0o644, 0o640, 0o604} {
		if err := os.Chmod(tokPath, badPerm); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadAuthTokenFile(tokPath); err == nil {
			t.Fatalf("expected ReadAuthTokenFile to reject mode %04o", badPerm)
		}
		if _, err := Load(cfgPath); err == nil {
			t.Fatalf("expected config.Load to fail closed on mode %04o YOKE_AUTH_TOKEN_FILE", badPerm)
		}
	}

	// 3. Empty/whitespace-only 0600 file fails closed.
	if err := os.Chmod(tokPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokPath, []byte("  \n\t "), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadAuthTokenFile(tokPath); err == nil {
		t.Fatal("expected empty token file to fail closed")
	}

	// 4. Directory and missing path fail closed.
	if _, err := ReadAuthTokenFile(dir); err == nil {
		t.Fatal("expected directory path to fail closed")
	}
	if _, err := ReadAuthTokenFile(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("expected missing path to fail closed")
	}
}

func TestDefaultSocketPathIsolatedPerDataDir(t *testing.T) {
	testenv.ClearProviderAndYokeConfig(t)
	xdgRun := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", xdgRun)

	homeA := t.TempDir()
	homeB := t.TempDir()

	t.Setenv("HOME", homeA)
	t.Setenv("XDG_DATA_HOME", filepath.Join(homeA, ".local", "share"))
	t.Setenv("YOKE_HOME", "")
	cfgA := Default()

	t.Setenv("HOME", homeB)
	t.Setenv("XDG_DATA_HOME", filepath.Join(homeB, ".local", "share"))
	cfgB := Default()

	if cfgA.SocketPath == cfgB.SocketPath {
		t.Fatalf("isolated HOME daemons collided on same SocketPath %q", cfgA.SocketPath)
	}
	defaultShared := filepath.Join(xdgRun, "yoke", "api.sock")
	if cfgA.SocketPath == defaultShared || cfgB.SocketPath == defaultShared {
		t.Fatalf("isolated HOME daemon used shared primary socket %q (A=%q B=%q)", defaultShared, cfgA.SocketPath, cfgB.SocketPath)
	}
	if len(cfgA.SocketPath) >= 100 || len(cfgB.SocketPath) >= 100 {
		t.Fatalf("isolated SocketPath too long for Unix sun_path: A=%d B=%d", len(cfgA.SocketPath), len(cfgB.SocketPath))
	}
}

func TestLoadIsolatesSocketFromEffectiveConfigDataDir(t *testing.T) {
	testenv.ClearProviderAndYokeConfig(t)
	xdgRun := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", xdgRun)

	// 1. config.toml setting data_dir without socket_path MUST isolate SocketPath & IngestSocketPath
	// into an inst-* subdir based on the effective DataDir after config loads.
	dir := t.TempDir()
	customDataDir := filepath.Join(dir, "isolated-data")
	cfgPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(cfgPath, []byte("data_dir = "+`"`+customDataDir+`"`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defaultShared := filepath.Join(xdgRun, "yoke", "api.sock")
	if cfg.SocketPath == defaultShared {
		t.Fatalf("config.toml data_dir=%q collided with primary shared socket %q", customDataDir, defaultShared)
	}
	if !strings.HasPrefix(filepath.Base(filepath.Dir(cfg.SocketPath)), "inst-") {
		t.Fatalf("expected isolated inst-* subdir for config.toml data_dir, got %q", cfg.SocketPath)
	}
	wantIngest := filepath.Join(filepath.Dir(cfg.SocketPath), "ingest.sock")
	if cfg.IngestSocketPath != wantIngest {
		t.Fatalf("IngestSocketPath=%q, want %q", cfg.IngestSocketPath, wantIngest)
	}

	// 2. Explicit socket_path in config.toml is preserved verbatim.
	explicitSock := filepath.Join(dir, "explicit.sock")
	if err := os.WriteFile(cfgPath, []byte("data_dir = "+`"`+customDataDir+`"`+"\nsocket_path = "+`"`+explicitSock+`"`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgExplicit, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load(explicit): %v", err)
	}
	if cfgExplicit.SocketPath != explicitSock {
		t.Fatalf("explicit socket_path=%q, want %q", cfgExplicit.SocketPath, explicitSock)
	}

	// 3. YOKE_HOME overrides config.toml data_dir and drives the isolated socket hash.
	otherDataDir := filepath.Join(dir, "env-override-data")
	if err := os.WriteFile(cfgPath, []byte("data_dir = "+`"`+customDataDir+`"`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("YOKE_HOME", otherDataDir)
	cfgEnvHome, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load(YOKE_HOME): %v", err)
	}
	if cfgEnvHome.SocketPath == cfg.SocketPath {
		t.Fatalf("expected YOKE_HOME=%q to derive distinct isolated socket from %q, both got %q", otherDataDir, customDataDir, cfgEnvHome.SocketPath)
	}
}

func TestLoadAbsolutizesRelativeDataDirAndYokeHome(t *testing.T) {
	testenv.ClearProviderAndYokeConfig(t)
	xdgRun := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", xdgRun)

	workDir := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(workDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	// 1. Relative data_dir in config.toml is absolutized and produces the same inst-<hash>
	// as the equivalent absolute data_dir, unaffected by subsequent cwd changes.
	cfgRelPath := filepath.Join(workDir, "rel.toml")
	if err := os.WriteFile(cfgRelPath, []byte("data_dir = \"./rel-data\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantAbs := filepath.Join(workDir, "rel-data")
	cfgAbsPath := filepath.Join(workDir, "abs.toml")
	if err := os.WriteFile(cfgAbsPath, []byte("data_dir = "+`"`+wantAbs+`"`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgRel, err := Load(cfgRelPath)
	if err != nil {
		t.Fatalf("Load(rel): %v", err)
	}
	cfgAbs, err := Load(cfgAbsPath)
	if err != nil {
		t.Fatalf("Load(abs): %v", err)
	}
	if !filepath.IsAbs(cfgRel.DataDir) || cfgRel.DataDir != wantAbs {
		t.Fatalf("relative data_dir = %q, want absolute %q", cfgRel.DataDir, wantAbs)
	}
	if cfgRel.SocketPath != cfgAbs.SocketPath {
		t.Fatalf("relative data_dir socket %q != absolute data_dir socket %q", cfgRel.SocketPath, cfgAbs.SocketPath)
	}

	// Changing cwd after Load must not alter the already-absolutized DataDir or its derived socket hash.
	otherWD := t.TempDir()
	if err := os.Chdir(otherWD); err != nil {
		t.Fatal(err)
	}
	if got := defaultSocketPathForDataDir(cfgRel.DataDir); got != cfgAbs.SocketPath {
		t.Fatalf("socket path drifted after Chdir: got %q, want %q", got, cfgAbs.SocketPath)
	}

	// 2. Relative YOKE_HOME is also absolutized by Default() and Load().
	if err := os.Chdir(workDir); err != nil {
		t.Fatal(err)
	}
	t.Setenv("YOKE_HOME", "./env-rel-data")
	wantEnvAbs := filepath.Join(workDir, "env-rel-data")
	defCfg := Default()
	if !filepath.IsAbs(defCfg.DataDir) || defCfg.DataDir != wantEnvAbs {
		t.Fatalf("Default() with relative YOKE_HOME: DataDir=%q, want %q", defCfg.DataDir, wantEnvAbs)
	}
	loadedEnv, err := Load(filepath.Join(workDir, "missing.toml"))
	if err != nil {
		t.Fatalf("Load(relative YOKE_HOME): %v", err)
	}
	if !filepath.IsAbs(loadedEnv.DataDir) || loadedEnv.DataDir != wantEnvAbs {
		t.Fatalf("Load() with relative YOKE_HOME: DataDir=%q, want %q", loadedEnv.DataDir, wantEnvAbs)
	}
	if loadedEnv.SocketPath != defaultSocketPathForDataDir(wantEnvAbs) {
		t.Fatalf("Load() relative YOKE_HOME socket %q != want %q", loadedEnv.SocketPath, defaultSocketPathForDataDir(wantEnvAbs))
	}
}

func TestOrchestratorConfigDefaultsAndTOML(t *testing.T) {
	testenv.ClearProviderAndYokeConfig(t)
	def := Default()
	if err := def.Orchestrator.Validate(); err != nil {
		t.Fatalf("default Validate: %v", err)
	}
	o := def.Orchestrator
	if o.EffectiveMaxActive() != 8 || o.EffectiveColdBootsPerSec() != 4 || o.EffectiveColdBootBurst() != 8 {
		t.Fatalf("defaults = %d/%v/%d, want 8/4/8", o.EffectiveMaxActive(), o.EffectiveColdBootsPerSec(), o.EffectiveColdBootBurst())
	}

	cfgFile := filepath.Join(t.TempDir(), "config.toml")
	body := "[orchestrator]\nmax_active = 25\ncold_boots_per_sec = 10\n"
	if err := os.WriteFile(cfgFile, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Orchestrator.Validate(); err != nil {
		t.Fatal(err)
	}
	o = cfg.Orchestrator
	if o.EffectiveMaxActive() != 25 || o.EffectiveColdBootsPerSec() != 10 {
		t.Fatalf("got max_active=%d rate=%v", o.EffectiveMaxActive(), o.EffectiveColdBootsPerSec())
	}
	// Unset burst scales with max_active so the bucket does not throttle a full wave.
	if o.EffectiveColdBootBurst() != 25 {
		t.Fatalf("burst = %d, want 25", o.EffectiveColdBootBurst())
	}
	if (OrchestratorConfig{MaxActive: 25, ColdBootBurst: 3}).EffectiveColdBootBurst() != 3 {
		t.Fatal("explicit burst must win")
	}
	if (OrchestratorConfig{MaxActive: 2}).EffectiveColdBootBurst() != 6 {
		t.Fatal("small max_active keeps default burst 6")
	}
}

func TestOrchestratorConfigValidateBounds(t *testing.T) {
	ok := []OrchestratorConfig{
		{}, {MaxActive: 1}, {MaxActive: 256}, {ColdBootsPerSec: 0.5}, {ColdBootsPerSec: 1000}, {ColdBootBurst: 1024},
	}
	for _, o := range ok {
		if err := o.Validate(); err != nil {
			t.Errorf("Validate(%+v) = %v, want nil", o, err)
		}
	}
	bad := map[string]OrchestratorConfig{
		"orchestrator.max_active":          {MaxActive: -1},
		"orchestrator.max_active ":         {MaxActive: 257},
		"orchestrator.cold_boots_per_sec":  {ColdBootsPerSec: -1},
		"orchestrator.cold_boots_per_sec ": {ColdBootsPerSec: 1001},
		"orchestrator.cold_boot_burst":     {ColdBootBurst: -2},
		"orchestrator.cold_boot_burst ":    {ColdBootBurst: 1025},
	}
	for want, o := range bad {
		err := o.Validate()
		if err == nil || !strings.Contains(err.Error(), strings.TrimSpace(want)) {
			t.Errorf("Validate(%+v) = %v, want error containing %q", o, err, want)
		}
	}
}

func TestSandboxRequireModeDefaultsToAutoAndAcceptsKnownValues(t *testing.T) {
	if got, err := Default().Sandbox.SandboxRequireMode(); err != nil || got != SandboxRequireAuto {
		t.Fatalf("default require = (%q, %v), want auto", got, err)
	}
	for in, want := range map[string]string{
		"": "auto", "auto": "auto", "AUTO": "auto", " bwrap ": "bwrap", "Bwrap": "bwrap", "none": "none",
	} {
		got, err := SandboxConfig{Require: in}.SandboxRequireMode()
		if err != nil || got != want {
			t.Fatalf("require %q = (%q, %v), want %q", in, got, err, want)
		}
	}
}

func TestSandboxRequireModeRejectsUnknownValuesFailClosed(t *testing.T) {
	for _, bad := range []string{"off", "false", "required", "bubblewrap", "i1", "auto,bwrap", "0"} {
		cfg := Default()
		cfg.Sandbox.Require = bad
		err := cfg.ValidateSandboxConfig()
		if err == nil || !strings.Contains(err.Error(), "sandbox.require") {
			t.Fatalf("require %q: ValidateSandboxConfig = %v, want sandbox.require error", bad, err)
		}
		if _, merr := cfg.Sandbox.SandboxRequireMode(); merr == nil {
			t.Fatalf("require %q: SandboxRequireMode accepted an invalid value", bad)
		}
	}
}

func TestLoadSandboxRequireFromConfigTOML(t *testing.T) {
	testenv.ClearProviderAndYokeConfig(t)
	tmp := t.TempDir()
	p := filepath.Join(tmp, "config.toml")
	if err := os.WriteFile(p, []byte("data_dir = \""+tmp+"/data\"\n[sandbox]\nrequire = \"bwrap\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := cfg.Sandbox.SandboxRequireMode(); err != nil || got != "bwrap" {
		t.Fatalf("loaded require = (%q, %v), want bwrap", got, err)
	}
}
