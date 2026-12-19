package claudecode

import (
	"context"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/sandbox/bwrap"
	"github.com/tchoi2/yoke/internal/testutil/testenv"
)

const (
	canaryProviderKey = "canary-provider-key-7f3a91c2d8e04b65"
	canaryFooSecret   = "canary-foo-secret-1b2c3d4e5f607182"
	canaryBarToken    = "canary-bar-token-9a8b7c6d5e4f3021"
)

// setCanaryDaemonEnv plants the three canaries in the daemon environment: a configured
// [[providers]].api_key_env variable, FOO_SECRET and BAR_TOKEN.
func setCanaryDaemonEnv(t *testing.T) {
	t.Helper()
	t.Setenv("CUSTOM_PROVIDER_KEY", canaryProviderKey)
	t.Setenv("FOO_SECRET", canaryFooSecret)
	t.Setenv("BAR_TOKEN", canaryBarToken)
	agentproc.SetDaemonSecretSource(func() agentproc.DaemonSecrets {
		return agentproc.DaemonSecrets{EnvNames: []string{"CUSTOM_PROVIDER_KEY"}, Values: []string{canaryProviderKey}}
	})
	t.Cleanup(func() { agentproc.SetDaemonSecretSource(nil) })
}

func assertNoCanary(t *testing.T, where, dump string) {
	t.Helper()
	for _, c := range []string{canaryProviderKey, canaryFooSecret, canaryBarToken, "CUSTOM_PROVIDER_KEY", "FOO_SECRET", "BAR_TOKEN"} {
		if strings.Contains(dump, c) {
			t.Errorf("%s: canary %q reached the jail", where, c)
		}
	}
}

func TestJailedLaunchDropsDaemonCanaries(t *testing.T) {
	testenv.ClearClaudeGateway(t)
	setCanaryDaemonEnv(t)
	adp := newJailTestAdapter(t, testRealKey, nil, nil)

	pj, err := adp.prepareJailedLaunch(t.TempDir(), "{}", map[string]string{"KEEP_ME": "explicit-intent"}, nil, "agt_1", "tok_1")
	if err != nil {
		t.Fatalf("prepareJailedLaunch: %v", err)
	}
	defer pj.cleanup()

	var sb strings.Builder
	for k, v := range pj.spec.Env {
		sb.WriteString(k + "=" + v + "\n")
	}
	assertNoCanary(t, "launch spec env", sb.String())
	if pj.spec.Env["KEEP_ME"] != "explicit-intent" {
		t.Errorf("Policy.Env must still layer in: %v", pj.spec.Env)
	}
	if pj.spec.Env["ANTHROPIC_API_KEY"] != testPH {
		t.Errorf("jail must hold only the placeholder")
	}

	// Real I2 jail: dump every /proc/<pid>/environ inside the bwrap child.
	if pr := bwrap.NewProvider().Prerequisites(context.Background()); !pr.Supported {
		t.Skipf("host lacks Linux I2 bwrap prerequisites: %s", pr.Detail)
	}
	// Every /proc/<pid>/environ must either be unreadable (the probe prints an explicit
	// UNREADABLE marker with the reason, never swallowed) or readable and canary-free.
	// PID 1 is the in-jail init: it is the process the launcher environment lands in,
	// so it is reported on its own line and asserted explicitly.
	dump := runJailProbe(t, adp, pj, `for f in /proc/[0-9]*/environ; do
  if out=$({ tr '\0' '\n' < "$f"; } 2>&1); then
    printf '%s\n' "$out"
    case "$f" in /proc/1/environ) echo "PID1_ENVIRON=READABLE";; esac
  else
    case "$f" in /proc/1/environ) echo "PID1_ENVIRON=UNREADABLE: $out";; esac
    echo "UNREADABLE $f: $out"
  fi
done`)
	if !strings.Contains(dump, "ANTHROPIC_API_KEY="+testPH) {
		t.Fatalf("probe did not read the jail environ: %q", dump)
	}
	switch {
	case strings.Contains(dump, "PID1_ENVIRON=READABLE"):
		// Readable: the canary-free assertion below covers its content.
	case strings.Contains(dump, "PID1_ENVIRON=UNREADABLE:"):
		line := dump[strings.Index(dump, "PID1_ENVIRON=UNREADABLE:"):]
		if i := strings.IndexByte(line, '\n'); i >= 0 {
			line = line[:i]
		}
		low := strings.ToLower(line)
		if !strings.Contains(low, "permission denied") && !strings.Contains(low, "operation not permitted") && !strings.Contains(low, "no such file") {
			t.Fatalf("/proc/1/environ unreadable for an unexpected reason (want EACCES/EPERM/ENOENT): %s", line)
		}
	default:
		t.Fatalf("probe printed no /proc/1/environ verdict; the PID 1 check was skipped: %q", dump)
	}
	assertNoCanary(t, "jail /proc/<pid>/environ", dump)
}

func TestJailedLaunchRefusesDaemonSecretUnderAnyVarName(t *testing.T) {
	testenv.ClearClaudeGateway(t)
	setCanaryDaemonEnv(t)
	adp := newJailTestAdapter(t, testRealKey, nil, nil)

	// Spec Policy.Env is explicit intent, but it may never smuggle a daemon secret.
	_, err := adp.prepareJailedLaunch(t.TempDir(), "{}", map[string]string{"FOO_MISC": "x-" + canaryProviderKey + "-y"}, nil, "agt_1", "tok_1")
	if err == nil {
		t.Fatal("expected fail-closed refusal")
	}
	if strings.Contains(err.Error(), canaryProviderKey) {
		t.Fatalf("error leaks the secret: %v", err)
	}
	if !strings.Contains(err.Error(), "FOO_MISC") {
		t.Fatalf("error should name the variable: %v", err)
	}
}

func TestNonJailedHeadlessEnvBlocksConfiguredProviderKeyEnv(t *testing.T) {
	testenv.ClearClaudeGateway(t)
	setCanaryDaemonEnv(t)
	env := strings.Join(buildHeadlessEnv(nil, nil, "agt", "tok"), "\n")
	if strings.Contains(env, "CUSTOM_PROVIDER_KEY") || strings.Contains(env, canaryProviderKey) {
		t.Fatalf("configured provider api_key_env leaked into a headless launch")
	}
}
