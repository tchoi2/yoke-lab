package agentproc

import (
	"strings"
	"testing"
)

func envToMap(t *testing.T, env []string) map[string]string {
	t.Helper()
	m := make(map[string]string, len(env))
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			t.Fatalf("malformed env entry %q", kv)
		}
		m[k] = v
	}
	return m
}

func setSecretSource(t *testing.T, s DaemonSecrets) {
	t.Helper()
	SetDaemonSecretSource(func() DaemonSecrets { return s })
	t.Cleanup(func() { SetDaemonSecretSource(nil) })
}

func TestJailHarnessEnvOnlyAllowlistedHostVarsSurvive(t *testing.T) {
	host := []string{
		"PATH=/usr/bin", "LANG=en_US.UTF-8", "LC_ALL=C", "LC_CTYPE=C.UTF-8", "LC_MESSAGES=en",
		"TERM=xterm", "COLORTERM=truecolor", "TZ=UTC", "USER=u", "LOGNAME=u", "SHELL=/bin/sh", "NO_COLOR=1",
		// everything below must be dropped
		"FOO_SECRET=canary-foo", "BAR_TOKEN=canary-bar", "GATEWAY_API_KEY=canary-gw",
		"AWS_SECRET_ACCESS_KEY=canary-aws", "HOME=/real/home", "SSH_AUTH_SOCK=/tmp/agent",
		"LCX=notlocale", "XLC_ALL=nope", "TMUX=/tmp/tmux", "OPENAI_API_KEY=sk-canary",
	}
	got := envToMap(t, JailHarnessEnv(JailEnvSpec{HostEnv: host, AgentID: "agt", AgentToken: "tok"}))

	for _, k := range []string{"PATH", "LANG", "LC_ALL", "LC_CTYPE", "LC_MESSAGES", "TERM", "COLORTERM", "TZ", "USER", "LOGNAME", "SHELL", "NO_COLOR"} {
		if _, ok := got[k]; !ok {
			t.Errorf("allowlisted host var %s was dropped", k)
		}
	}
	for _, k := range []string{"FOO_SECRET", "BAR_TOKEN", "GATEWAY_API_KEY", "AWS_SECRET_ACCESS_KEY", "HOME", "SSH_AUTH_SOCK", "LCX", "XLC_ALL", "TMUX", "OPENAI_API_KEY"} {
		if _, ok := got[k]; ok {
			t.Errorf("non-allowlisted host var %s leaked into jail env", k)
		}
	}
	if got[EnvAgentProcess] != "1" || got[EnvAgentToken] != "tok" || got[EnvAgentID] != "agt" {
		t.Errorf("agent markers missing: %v", got)
	}
}

func TestJailHarnessEnvLayering(t *testing.T) {
	host := []string{"PATH=/host/bin", "LANG=host", "TZ=UTC"}
	got := envToMap(t, JailHarnessEnv(JailEnvSpec{
		HostEnv:    host,
		PolicyEnv:  map[string]string{"LANG": "policy", "CUSTOM": "intent", "HOME": "/policy/home"},
		SealedEnv:  map[string]string{"HOME": "/sealed/home", "ANTHROPIC_BASE_URL": "http://broker"},
		AgentID:    "agt",
		AgentToken: "tok",
	}))
	if got["PATH"] != "/host/bin" || got["TZ"] != "UTC" {
		t.Errorf("host allowlist layer wrong: %v", got)
	}
	if got["LANG"] != "policy" {
		t.Errorf("Policy.Env must override host allowlist, got LANG=%q", got["LANG"])
	}
	if got["CUSTOM"] != "intent" {
		t.Errorf("Policy.Env var missing: %v", got)
	}
	if got["HOME"] != "/sealed/home" {
		t.Errorf("sealed adapter env must beat Policy.Env, got HOME=%q", got["HOME"])
	}
	if got["ANTHROPIC_BASE_URL"] != "http://broker" {
		t.Errorf("sealed var missing: %v", got)
	}
	if got[EnvAgentProcess] != "1" {
		t.Errorf("marker spoofed: %v", got)
	}
}

func TestJailHarnessEnvPolicyCannotSpoofMarkers(t *testing.T) {
	got := envToMap(t, JailHarnessEnv(JailEnvSpec{
		PolicyEnv:  map[string]string{EnvAgentProcess: "0", EnvAgentToken: "forged", EnvAgentID: "forged"},
		AgentID:    "real",
		AgentToken: "realtok",
	}))
	if got[EnvAgentProcess] != "1" || got[EnvAgentToken] != "realtok" || got[EnvAgentID] != "real" {
		t.Fatalf("Policy.Env spoofed agent markers: %v", got)
	}
}

func TestJailHarnessEnvBlockedKeys(t *testing.T) {
	setSecretSource(t, DaemonSecrets{EnvNames: []string{"GATEWAY_API_KEY"}})
	got := envToMap(t, JailHarnessEnv(JailEnvSpec{
		HostEnv:         []string{"PATH=/bin", "PASSTHRU_KEY=host-val", "BLOCKED_PASSTHRU=host-val"},
		HostPassthrough: []string{"PASSTHRU_KEY", "BLOCKED_PASSTHRU"},
		PolicyEnv: map[string]string{
			"YOKE_TOKEN": "t", "TMUX": "x", "GATEWAY_API_KEY": "policy-gw", "EXTRA_BLOCKED": "v", "OK": "yes",
		},
		ExtraBlocked: []string{"EXTRA_BLOCKED", "BLOCKED_PASSTHRU"},
	}))
	for _, k := range []string{"YOKE_TOKEN", "TMUX", "GATEWAY_API_KEY", "EXTRA_BLOCKED", "BLOCKED_PASSTHRU"} {
		if _, ok := got[k]; ok {
			t.Errorf("blocked key %s present", k)
		}
	}
	if got["OK"] != "yes" || got["PASSTHRU_KEY"] != "host-val" {
		t.Errorf("expected policy var and unblocked passthrough, got %v", got)
	}
}

func TestJailHarnessEnvNeverInheritsWholesale(t *testing.T) {
	host := []string{"PATH=/bin"}
	for i := 0; i < 50; i++ {
		host = append(host, "VAR_"+strings.Repeat("X", i+1)+"=v")
	}
	got := JailHarnessEnv(JailEnvSpec{HostEnv: host})
	// PATH + YOKE_AGENT_PROCESS only.
	if len(got) != 2 {
		t.Fatalf("expected only PATH and the process marker, got %v", got)
	}
}

func TestSanitizeHarnessEnvBlocksConfiguredProviderKeyEnv(t *testing.T) {
	setSecretSource(t, DaemonSecrets{EnvNames: []string{"GATEWAY_API_KEY"}})
	out := envToMap(t, SanitizeHarnessEnv(
		[]string{"PATH=/bin", "GATEWAY_API_KEY=canary", "KEEP=1"},
		map[string]string{"GATEWAY_API_KEY": "canary2", "ALSO": "2"},
		nil, "a", "t"))
	if _, ok := out["GATEWAY_API_KEY"]; ok {
		t.Fatalf("configured provider api_key_env leaked: %v", out)
	}
	if out["KEEP"] != "1" || out["ALSO"] != "2" {
		t.Fatalf("unrelated vars dropped: %v", out)
	}
}

func TestJailHarnessEnvLocaleIsFixedSetNotPrefix(t *testing.T) {
	allowed := []string{"LC_ALL", "LC_CTYPE", "LC_MESSAGES", "LC_COLLATE", "LC_NUMERIC", "LC_TIME", "LC_MONETARY"}
	denied := []string{"LC_SECRET", "LC_API_KEY", "LC_TOKEN", "LC_PAPER", "LC_"}
	var host []string
	for _, k := range allowed {
		host = append(host, k+"=C")
	}
	for _, k := range denied {
		host = append(host, k+"=canary-"+k)
	}
	got := envToMap(t, JailHarnessEnv(JailEnvSpec{HostEnv: host}))
	for _, k := range allowed {
		if got[k] != "C" {
			t.Errorf("standard locale var %s must be inherited", k)
		}
	}
	for _, k := range denied {
		if _, ok := got[k]; ok {
			t.Errorf("%s must not be inherited (fixed locale set, not an LC_ prefix match)", k)
		}
	}
}
