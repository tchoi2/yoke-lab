package tawldriver

import (
	"errors"
	"strings"
	"testing"

	"github.com/tchoi2/tawl/pkg/sandboxdriver"
)

func TestScrubSandboxEnv_KeysAndValues(t *testing.T) {
	input := map[string]string{
		// Benign runtime & user vars that MUST survive
		"PATH":                  "/usr/local/bin:/usr/bin:/bin",
		"HOME":                  "/root",
		"TMPDIR":                "/tmp",
		"PWD":                   "/workspace",
		"OLDPWD":                "/",
		"LANG":                  "C.UTF-8",
		"LC_ALL":                "C.UTF-8",
		"TOKENIZER_PARALLELISM": "false",
		"TAWL_WSD_MODE":         "sandbox",
		"TAWL_CONFORMANCE_OK":   "yes",
		"APP_ENV":               "staging",

		// Forbidden keys
		"ANTHROPIC_API_KEY":     "plain-val",
		"OPENAI_API_KEY":        "plain-val",
		"GEMINI_API_KEY":        "plain-val",
		"GOOGLE_API_KEY":        "plain-val",
		"GITHUB_TOKEN":          "plain-val",
		"GH_TOKEN":              "plain-val",
		"TAWL_AUTH_TOKEN":       "plain-val",
		"TAWL_AUTH_EXTRA":       "plain-val",
		"TAWL_TOKEN":            "plain-val",
		"AWS_ACCESS_KEY_ID":     "plain-val",
		"AWS_SECRET_ACCESS_KEY": "plain-val",
		"SANDBOX_API_TOKEN":     "plain-val",
		"SANDBOX_ACCOUNT_ID":    "acct-123",
		"KUBECONFIG":            "/etc/kubeconfig",
		"SSH_AUTH_SOCK":         "/tmp/agent.sock",
		"DB_PASSWORD":           "plain-val",
		"SERVICE_PWD":           "plain-val",
		"MYSECRET":              "plain-val",
		"MYTOKEN2":              "plain-val",
		"CUSTOM_APIKEY1":        "plain-val",
		"TLS_PRIVATE_KEY":       "plain-val",
		"SIGNING_PASSPHRASE":    "plain-val",
		"AUTHORIZATION":         "plain-val",

		// Benign key names carrying synthetic secret VALUE patterns (split via
		// concatenation so static secret scanners never flag test fixtures).
		"BENIGN_OPENAI":     "sk-" + "proj-" + "1234567890abcdef",
		"BENIGN_ANTHROPIC":  "sk-" + "ant-" + "api03-abcdefghijkl",
		"BENIGN_GH_CLASSIC": "ghp" + "_" + "1234567890abcdef1234",
		"BENIGN_GH_PAT":     "github_" + "pat_" + "11ABCDEF1234567890",
		"BENIGN_GITLAB":     "glpat" + "-" + "abcdef1234567890",
		"BENIGN_AWS_AKIA":   "AKIA" + "IOSFODNN7EXAMPLE",
		"BENIGN_AWS_ASIA":   "ASIA" + "IOSFODNN7EXAMPLE",
		"BENIGN_GOOGLE":     "AIza" + "SyD-1234567890abcdefghijk",
		"BENIGN_SLACK":      "xoxb" + "-" + "1234567890-abcdef",
		"BENIGN_PEM":        "-----BEGIN " + "RSA PRIVATE " + "KEY-----\nabc\n-----END " + "RSA PRIVATE " + "KEY-----",
		"BENIGN_BEARER":     "Bearer " + "eyJhbGciOiJIUzI1NiJ9" + ".payload.sig",
		"BENIGN_URI":        "postgres://" + "admin:" + "supersecret@db.internal:5432/app",
	}

	clean, stripped := ScrubSandboxEnv(input)

	wantKept := []string{
		"PATH", "HOME", "TMPDIR", "PWD", "OLDPWD", "LANG", "LC_ALL",
		"TOKENIZER_PARALLELISM", "TAWL_WSD_MODE", "TAWL_CONFORMANCE_OK", "APP_ENV",
	}
	for _, k := range wantKept {
		if _, ok := clean[k]; !ok {
			t.Errorf("benign env key %q was unexpectedly scrubbed", k)
		}
	}
	if len(clean) != len(wantKept) {
		t.Errorf("clean map has %d entries, want %d; got %v", len(clean), len(wantKept), clean)
	}
	if len(stripped) != len(input)-len(wantKept) {
		t.Errorf("stripped count = %d, want %d", len(stripped), len(input)-len(wantKept))
	}
}

func TestPrepareSandboxEnv_StrictRejectDoesNotEchoSecretValue(t *testing.T) {
	secretVal := "sk-" + "ant-" + "never-echo-this-secret-value-999"
	_, err := PrepareSandboxEnv(map[string]string{
		"SAFE_VAR": "ok",
		"NOTES":    secretVal,
	}, true)
	if !errors.Is(err, sandboxdriver.ErrSecretRejected) {
		t.Fatalf("want ErrSecretRejected, got %v", err)
	}
	if strings.Contains(err.Error(), secretVal) {
		t.Fatalf("error message leaked secret value: %s", err.Error())
	}
	rpcErr := sandboxdriver.ErrorToRPC(err)
	if rpcErr.Code != sandboxdriver.ErrCodeSecretRejected {
		t.Fatalf("RPC error code = %d, want %d", rpcErr.Code, sandboxdriver.ErrCodeSecretRejected)
	}
}

func TestIsForbiddenEnvKey_TokenizerDoesNotBypassSecrets(t *testing.T) {
	allowed := []string{
		"TOKENIZER_PARALLELISM",
		"TOKENIZER_MODE",
	}
	for _, k := range allowed {
		if IsForbiddenEnvKey(k) {
			t.Errorf("benign tokenizer key %q was unexpectedly rejected", k)
		}
	}

	forbidden := []string{
		"TOKENIZER_API_KEY",
		"TOKENIZER_SECRET",
		"TOKENIZER_AUTH_TOKEN",
		"TOKENIZER_PASSWORD",
		"MY_TOKENIZER_TOKEN",
	}
	for _, k := range forbidden {
		if !IsForbiddenEnvKey(k) {
			t.Errorf("sensitive key %q MUST be forbidden", k)
		}
	}
}
