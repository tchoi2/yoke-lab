package opencode

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/testutil/testenv"
)

const (
	canaryProviderKey = "canary-provider-key-7f3a91c2d8e04b65"
	canaryFooSecret   = "canary-foo-secret-1b2c3d4e5f607182"
	canaryBarToken    = "canary-bar-token-9a8b7c6d5e4f3021"
)

var errRecordedLaunch = errors.New("recorded launch, not started")

// recordingJail is an I2 provider that captures the LaunchSpec and refuses to start.
// bwrap launches the child with --clearenv plus exactly LaunchSpec.Env, so the
// recorded Env is the complete child environment.
type recordingJail struct{ spec *sandbox.LaunchSpec }

func (recordingJail) Name() string           { return "recording" }
func (recordingJail) IsolationLevel() string { return "I2" }
func (recordingJail) Prerequisites(context.Context) sandbox.PrereqReport {
	return sandbox.PrereqReport{Supported: true}
}
func (r recordingJail) Launch(_ context.Context, s sandbox.LaunchSpec, _ []string) (sandbox.Handle, error) {
	*r.spec = s
	return nil, errRecordedLaunch
}

func setCanaryDaemonEnv(t *testing.T, secrets ...string) {
	t.Helper()
	t.Setenv("CUSTOM_PROVIDER_KEY", canaryProviderKey)
	t.Setenv("FOO_SECRET", canaryFooSecret)
	t.Setenv("BAR_TOKEN", canaryBarToken)
	agentproc.SetDaemonSecretSource(func() agentproc.DaemonSecrets {
		return agentproc.DaemonSecrets{EnvNames: []string{"CUSTOM_PROVIDER_KEY"}, Values: append([]string{canaryProviderKey}, secrets...)}
	})
	t.Cleanup(func() { agentproc.SetDaemonSecretSource(nil) })
}

func launchJailed(t *testing.T, extra map[string]string) (sandbox.LaunchSpec, error) {
	t.Helper()
	var got sandbox.LaunchSpec
	_, err := startManagedServer(context.Background(), serverSpawnSpec{
		Binary:       "/bin/sh",
		AgentID:      "agt_1",
		ExtraEnv:     extra,
		IsolatedRoot: t.TempDir(),
		WorkDir:      t.TempDir(),
		Sandbox:      recordingJail{spec: &got},
	})
	return got, err
}

func TestJailedLaunchDropsDaemonCanaries(t *testing.T) {
	testenv.ClearOpenCodeHost(t)
	setCanaryDaemonEnv(t)
	spec, err := launchJailed(t, map[string]string{"KEEP_ME": "explicit-intent"})
	if !errors.Is(err, errRecordedLaunch) {
		t.Fatalf("expected the recorded launch error, got %v", err)
	}
	var sb strings.Builder
	for k, v := range spec.Env {
		sb.WriteString(k + "=" + v + "\n")
	}
	for _, c := range []string{canaryProviderKey, canaryFooSecret, canaryBarToken, "CUSTOM_PROVIDER_KEY", "FOO_SECRET", "BAR_TOKEN"} {
		if strings.Contains(sb.String(), c) {
			t.Errorf("canary %q reached the jail env", c)
		}
	}
	if spec.Env["KEEP_ME"] != "explicit-intent" {
		t.Errorf("Policy.Env must still layer in: %v", spec.Env)
	}
	if spec.Env["OPENCODE_SERVER_PASSWORD"] == "" || spec.Env["OPENCODE_DISABLE_PROJECT_CONFIG"] != "true" {
		t.Errorf("adapter-sealed vars missing: %v", spec.Env)
	}
}

// OPENAI_API_KEY et al. are the documented remaining Zone 1 gap for jailed opencode:
// forwarded from the daemon env, but only in their own variable.
func TestJailedLaunchOpencodeForwardsDocumentedProviderKeyOnly(t *testing.T) {
	const openaiKey = "sk-openai-real-0123456789abcdef"
	testenv.ClearOpenCodeHost(t)
	setCanaryDaemonEnv(t, openaiKey)
	t.Setenv("OPENAI_API_KEY", openaiKey)

	spec, err := launchJailed(t, nil)
	if !errors.Is(err, errRecordedLaunch) {
		t.Fatalf("documented passthrough key refused: %v", err)
	}
	if spec.Env["OPENAI_API_KEY"] != openaiKey {
		t.Errorf("documented provider key passthrough missing")
	}
	if _, ok := spec.Env["CUSTOM_PROVIDER_KEY"]; ok {
		t.Errorf("configured provider api_key_env must stay blocked")
	}

	// The same key hidden under any other name is refused, without echoing it.
	_, err = launchJailed(t, map[string]string{"FOO_MISC": "x-" + openaiKey})
	if err == nil || errors.Is(err, errRecordedLaunch) {
		t.Fatalf("expected fail-closed refusal, got %v", err)
	}
	if strings.Contains(err.Error(), openaiKey) || !strings.Contains(err.Error(), "FOO_MISC") {
		t.Fatalf("error must name the var and never the value: %v", err)
	}
}

// A different daemon secret stuffed into a passthrough variable (via Policy.Env) is
// not the host's expected value for that variable, so it fails closed.
func TestJailedLaunchOpencodeRefusesDifferentSecretInPassthroughVar(t *testing.T) {
	const openaiKey = "sk-openai-real-0123456789abcdef"
	testenv.ClearOpenCodeHost(t)
	setCanaryDaemonEnv(t, openaiKey)
	t.Setenv("OPENAI_API_KEY", openaiKey)

	_, err := launchJailed(t, map[string]string{"OPENAI_API_KEY": canaryProviderKey})
	if err == nil || errors.Is(err, errRecordedLaunch) {
		t.Fatalf("expected fail-closed refusal, got %v", err)
	}
	if strings.Contains(err.Error(), canaryProviderKey) || !strings.Contains(err.Error(), "OPENAI_API_KEY") {
		t.Fatalf("error must name the var and never the value: %v", err)
	}
}

func TestJailedOpencodeKeyExemptionsComeFromHostEnvOnly(t *testing.T) {
	if got := jailedOpencodeKeyExemptions([]string{"FOO_SECRET=abcdefghijkl", "OPENAI_API_KEY="}); len(got) != 0 {
		t.Errorf("non-passthrough or empty host vars must not be exempt: %v", got)
	}
	got := jailedOpencodeKeyExemptions([]string{"OPENAI_API_KEY=sk-host-0123456789"})
	if len(got) != 1 || got["OPENAI_API_KEY"] != "sk-host-0123456789" {
		t.Errorf("unexpected exemptions %v", got)
	}
}

func TestJailedLaunchRefusesNonPassthroughDaemonSecret(t *testing.T) {
	testenv.ClearOpenCodeHost(t)
	setCanaryDaemonEnv(t)
	_, err := launchJailed(t, map[string]string{"FOO_MISC": canaryProviderKey})
	if err == nil || errors.Is(err, errRecordedLaunch) {
		t.Fatalf("expected fail-closed refusal, got %v", err)
	}
	if strings.Contains(err.Error(), canaryProviderKey) {
		t.Fatalf("error leaks the secret: %v", err)
	}
}

func TestNonJailedHeadlessEnvBlocksConfiguredProviderKeyEnv(t *testing.T) {
	testenv.ClearOpenCodeHost(t)
	setCanaryDaemonEnv(t)
	env, _, err := buildHeadlessEnv(nil, nil, t.TempDir(), "pw", "agt", "tok", false)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "CUSTOM_PROVIDER_KEY") || strings.Contains(joined, canaryProviderKey) {
		t.Fatalf("configured provider api_key_env leaked into a headless launch")
	}
}
