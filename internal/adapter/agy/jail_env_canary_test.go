package agy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/sandbox/bwrap"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

const (
	canaryProviderKey = "canary-provider-key-7f3a91c2d8e04b65"
	canaryFooSecret   = "canary-foo-secret-1b2c3d4e5f607182"
	canaryBarToken    = "canary-bar-token-9a8b7c6d5e4f3021"
)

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

func newCanaryAdapter(t *testing.T) *Adapter {
	t.Helper()
	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })
	ledger, err := workspace.OpenPlaceholderLedger(filepath.Join(t.TempDir(), "ledger.json"))
	if err != nil {
		t.Fatalf("ledger: %v", err)
	}
	adp, err := New(Config{
		Binary:            "/bin/sh",
		Store:             ds,
		Sandbox:           bwrap.NewProvider(),
		HomeRootDir:       filepath.Join(t.TempDir(), "homes"),
		PlaceholderLedger: ledger,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = adp.Close() })
	return adp
}

func TestJailedLaunchDropsDaemonCanaries(t *testing.T) {
	setCanaryDaemonEnv(t)
	adp := newCanaryAdapter(t)

	pj, err := adp.prepareJailedLaunch(t.TempDir(), "{}", nil, map[string]string{"KEEP_ME": "explicit-intent"}, nil, "agt_1", "tok_1", false)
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

	if pr := bwrap.NewProvider().Prerequisites(context.Background()); !pr.Supported {
		t.Skipf("host lacks Linux I2 bwrap prerequisites: %s", pr.Detail)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	devnull, _ := os.Open(os.DevNull)
	defer func() { _ = devnull.Close() }()
	spec := pj.spec
	spec.Stdin, spec.Stdout, spec.Stderr = devnull, w, w
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	h, err := adp.cfg.Sandbox.Launch(ctx, spec, []string{"/bin/sh", "-c", `for f in /proc/[0-9]*/environ; do tr '\0' '\n' < "$f" 2>/dev/null; done`})
	if err != nil {
		_ = r.Close()
		_ = w.Close()
		t.Fatalf("launch jail probe: %v", err)
	}
	// The provider copies the jail's stderr into w from its own goroutine until the
	// jail exits, so w must stay open until Wait returns; closing it early made the
	// next stderr line (the probe's "cannot open /proc/1/environ") raise SIGPIPE in
	// the jail under load. Drain concurrently so the pipe never fills.
	var (
		buf     = new(strings.Builder)
		drained = make(chan struct{})
	)
	go func() {
		defer close(drained)
		b := make([]byte, 4096)
		for {
			n, rerr := r.Read(b)
			buf.Write(b[:n])
			if rerr != nil {
				return
			}
		}
	}()
	res, werr := h.Wait(ctx)
	_ = h.Terminate(context.Background())
	_ = w.Close()
	<-drained
	_ = r.Close()
	dump := buf.String()
	if !strings.Contains(dump, "AGY_CLI_DISABLE_AUTO_UPDATE=true") {
		t.Fatalf("probe did not read the jail environ: %q (exit=%d signal=%q wait_err=%v stderr=%q)", dump, res.ExitCode, res.Signal, werr, res.Stderr)
	}
	assertNoCanary(t, "jail /proc/<pid>/environ", dump)
}

func TestJailedLaunchRefusesDaemonSecretUnderAnyVarName(t *testing.T) {
	setCanaryDaemonEnv(t)
	adp := newCanaryAdapter(t)

	_, err := adp.prepareJailedLaunch(t.TempDir(), "{}", nil, map[string]string{"FOO_MISC": "x-" + canaryProviderKey}, nil, "agt_1", "tok_1", false)
	if err == nil {
		t.Fatal("expected fail-closed refusal")
	}
	if strings.Contains(err.Error(), canaryProviderKey) || !strings.Contains(err.Error(), "FOO_MISC") {
		t.Fatalf("error must name the var and never the value: %v", err)
	}
}

// AGY_LLM_GATEWAY_API_KEY is a documented remaining Zone 1 gap: the one variable that
// may carry the operator-supplied gateway key into the jail. Exactly the host's key in
// exactly that variable is allowed; the same key anywhere else is still refused, and a
// DIFFERENT daemon secret stuffed into that variable (via Policy.Env) is refused too.
func TestJailedLaunchAgyGatewayKeyExemptionIsExact(t *testing.T) {
	const gwKey = "host-gateway-key-0123456789"
	setCanaryDaemonEnv(t)
	t.Setenv("AGY_LLM_GATEWAY_API_KEY", gwKey)
	agentproc.SetDaemonSecretSource(func() agentproc.DaemonSecrets {
		return agentproc.DaemonSecrets{EnvNames: []string{"CUSTOM_PROVIDER_KEY"}, Values: []string{canaryProviderKey, gwKey}}
	})
	adp := newCanaryAdapter(t)

	pj, err := adp.prepareJailedLaunch(t.TempDir(), "{}", nil, nil, nil, "agt_1", "tok_1", false)
	if err != nil {
		t.Fatalf("documented gateway key passthrough refused: %v", err)
	}
	if pj.spec.Env["AGY_LLM_GATEWAY_API_KEY"] != gwKey {
		t.Errorf("gateway key not forwarded")
	}
	pj.cleanup()

	_, err = adp.prepareJailedLaunch(t.TempDir(), "{}", nil, map[string]string{"FOO_MISC": gwKey}, nil, "agt_1", "tok_1", false)
	if err == nil {
		t.Fatal("the gateway key duplicated in another var must be refused")
	}

	// A different daemon secret in the exempt variable is not the expected value.
	_, err = adp.prepareJailedLaunch(t.TempDir(), "{}", nil, map[string]string{"AGY_LLM_GATEWAY_API_KEY": canaryProviderKey}, nil, "agt_1", "tok_1", false)
	if err == nil {
		t.Fatal("a different daemon secret in the exempt var must be refused")
	}
	if strings.Contains(err.Error(), canaryProviderKey) || !strings.Contains(err.Error(), "AGY_LLM_GATEWAY_API_KEY") {
		t.Fatalf("error must name the var and never the value: %v", err)
	}
}

func TestJailedAgyKeyExemptionsComeFromHostEnvOnly(t *testing.T) {
	if got := jailedAgyKeyExemptions([]string{"PATH=/bin"}); len(got) != 0 {
		t.Errorf("no host key must mean no exemption, got %v", got)
	}
	got := jailedAgyKeyExemptions([]string{"AGY_LLM_GATEWAY_API_KEY=k-host-0123456789", "OTHER=x"})
	if len(got) != 1 || got["AGY_LLM_GATEWAY_API_KEY"] != "k-host-0123456789" {
		t.Errorf("unexpected exemptions %v", got)
	}
}

// Host-env fallback: a daemon AGY_LLM_GATEWAY_API_KEY is forwarded (documented gap),
// every other daemon variable is not.
func TestJailedLaunchAgyForwardsOnlyDocumentedHostGatewayVars(t *testing.T) {
	setCanaryDaemonEnv(t)
	t.Setenv("AGY_LLM_GATEWAY_API_KEY", "host-gateway-key-0123456789")
	adp := newCanaryAdapter(t)

	pj, err := adp.prepareJailedLaunch(t.TempDir(), "{}", nil, nil, nil, "agt_1", "tok_1", false)
	if err != nil {
		t.Fatalf("prepareJailedLaunch: %v", err)
	}
	defer pj.cleanup()
	if pj.spec.Env["AGY_LLM_GATEWAY_API_KEY"] != "host-gateway-key-0123456789" {
		t.Errorf("documented host gateway key passthrough missing")
	}
	var sb strings.Builder
	for k, v := range pj.spec.Env {
		sb.WriteString(k + "=" + v + "\n")
	}
	assertNoCanary(t, "launch spec env", sb.String())
}

func TestNonJailedHeadlessEnvBlocksConfiguredProviderKeyEnv(t *testing.T) {
	setCanaryDaemonEnv(t)
	env := strings.Join(buildHeadlessEnv(nil, nil, "agt", "tok"), "\n")
	if strings.Contains(env, "CUSTOM_PROVIDER_KEY") || strings.Contains(env, canaryProviderKey) {
		t.Fatalf("configured provider api_key_env leaked into a headless launch")
	}
}
