package agentproc

import (
	"strings"
	"testing"
)

const (
	testSecretA = "sk-test-secret-aaaaaaaaaaaa"
	testSecretB = "gw-test-secret-bbbbbbbbbbbb"
)

func TestVerifyZeroSecretEnvCatchesAnyVarName(t *testing.T) {
	env := map[string]string{"HOME": "/h", "FOO_MISC": testSecretA}
	err := VerifyZeroSecretEnv("claude", env, []string{testSecretA}, nil)
	if err == nil {
		t.Fatal("secret under an arbitrary var name must be refused")
	}
	if !strings.Contains(err.Error(), "FOO_MISC") {
		t.Errorf("error should name the variable: %v", err)
	}
}

func TestVerifyZeroSecretEnvCatchesSubstring(t *testing.T) {
	cases := map[string]string{
		"url":    "https://host/path?key=" + testSecretA + "&x=1",
		"json":   `{"auth":"` + testSecretA + `"}`,
		"prefix": "Bearer " + testSecretA,
		"suffix": testSecretA + "-extra",
	}
	for name, v := range cases {
		if err := VerifyZeroSecretEnv("agy", map[string]string{"X": v}, []string{testSecretA}, nil); err == nil {
			t.Errorf("%s: embedded secret not caught", name)
		}
	}
}

func TestVerifyZeroSecretEnvNeverLeaksValue(t *testing.T) {
	env := map[string]string{"K": "prefix-" + testSecretA}
	err := VerifyZeroSecretEnv("opencode", env, []string{testSecretA, testSecretB}, nil)
	if err == nil {
		t.Fatal("expected refusal")
	}
	for _, s := range []string{testSecretA, testSecretB, "prefix-"} {
		if strings.Contains(err.Error(), s) {
			t.Fatalf("error leaks %q: %v", s, err)
		}
	}
}

func TestVerifyZeroSecretEnvChecksEverySecret(t *testing.T) {
	for _, s := range []string{testSecretA, testSecretB} {
		env := map[string]string{"Z": "x" + s}
		if err := VerifyZeroSecretEnv("claude", env, []string{testSecretA, testSecretB}, nil); err == nil {
			t.Errorf("secret %d not checked", len(s))
		}
	}
}

func TestVerifyZeroSecretEnvIgnoresTrivialAndEmptySecrets(t *testing.T) {
	env := map[string]string{"A": "abc", "B": "local-ai-lab is just text", "LANG": "C.UTF-8"}
	// Empty, short (< MinSecretLen) secrets must never match ordinary values.
	if err := VerifyZeroSecretEnv("claude", env, []string{"", "a", "abc", "C.UTF"}, nil); err != nil {
		t.Fatalf("trivial secrets caused a false positive: %v", err)
	}
	if err := VerifyZeroSecretEnv("claude", env, nil, nil); err != nil {
		t.Fatalf("no secrets must pass: %v", err)
	}
}

func TestVerifyZeroSecretEnvExemptionIsExact(t *testing.T) {
	exempt := map[string]string{"AGY_LLM_GATEWAY_API_KEY": testSecretA}
	secrets := []string{testSecretA, testSecretB}

	ok := map[string]string{"AGY_LLM_GATEWAY_API_KEY": testSecretA}
	if err := VerifyZeroSecretEnv("agy", ok, secrets, exempt); err != nil {
		t.Fatalf("exempt var carrying its own key refused: %v", err)
	}
	// The exempt secret is still forbidden in any other variable.
	if err := VerifyZeroSecretEnv("agy", map[string]string{"AGY_LLM_GATEWAY_API_KEY": testSecretA, "FOO": testSecretA}, secrets, exempt); err == nil {
		t.Error("exempt secret in another var must be refused")
	}
	// Other secrets are still forbidden inside the exempt variable.
	if err := VerifyZeroSecretEnv("agy", map[string]string{"AGY_LLM_GATEWAY_API_KEY": testSecretA + testSecretB}, secrets, exempt); err == nil {
		t.Error("a different secret inside the exempt var must be refused")
	}
}

func TestVerifyZeroSecretEnvExemptVarCarryingDifferentSecretIsRefused(t *testing.T) {
	exempt := map[string]string{"AGY_LLM_GATEWAY_API_KEY": testSecretA}
	secrets := []string{testSecretA, testSecretB}

	// The exempt variable holds a DIFFERENT daemon secret than the one it may carry.
	err := VerifyZeroSecretEnv("agy", map[string]string{"AGY_LLM_GATEWAY_API_KEY": testSecretB}, secrets, exempt)
	if err == nil {
		t.Fatal("exempt var carrying a different daemon secret must be refused")
	}
	if !strings.Contains(err.Error(), "AGY_LLM_GATEWAY_API_KEY") || strings.Contains(err.Error(), testSecretB) {
		t.Fatalf("error must name the var and never the secret: %v", err)
	}
	// Its expected value with extra material around it is not the exempt value.
	if err := VerifyZeroSecretEnv("agy", map[string]string{"AGY_LLM_GATEWAY_API_KEY": "x-" + testSecretA}, secrets, exempt); err == nil {
		t.Error("exempt secret embedded in a larger value must be refused")
	}
}

func TestDaemonSecretSourceDefaultsEmpty(t *testing.T) {
	SetDaemonSecretSource(nil)
	if got := CurrentDaemonSecrets(); len(got.EnvNames) != 0 || len(got.Values) != 0 {
		t.Fatalf("expected zero value, got %+v", got)
	}
	setSecretSource(t, DaemonSecrets{EnvNames: []string{"X"}, Values: []string{"y"}})
	if got := CurrentDaemonSecrets(); len(got.EnvNames) != 1 || got.Values[0] != "y" {
		t.Fatalf("source not honored: %+v", got)
	}
}
