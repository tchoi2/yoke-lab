package testenv

import (
	"os"
	"strings"
	"testing"
)

func TestUnsetRemovesFromLookupAndEnvironAndRestores(t *testing.T) {
	const (
		keySet   = "YOKE_TESTENV_ORIG_SET"
		keyEmpty = "YOKE_TESTENV_ORIG_EMPTY"
		keyUnset = "YOKE_TESTENV_ORIG_UNSET"
	)

	t.Setenv(keySet, "original-value")
	t.Setenv(keyEmpty, "")
	t.Setenv(keyUnset, "")
	if err := os.Unsetenv(keyUnset); err != nil {
		t.Fatalf("setup unsetenv: %v", err)
	}

	t.Run("unset_and_override", func(t *testing.T) {
		Unset(t, keySet, keyEmpty, keyUnset)

		for _, k := range []string{keySet, keyEmpty, keyUnset} {
			if v, ok := os.LookupEnv(k); ok {
				t.Fatalf("%s still present after Unset: %q", k, v)
			}
			prefix := k + "="
			for _, kv := range os.Environ() {
				if strings.HasPrefix(kv, prefix) {
					t.Fatalf("%s still present in os.Environ(): %q", k, kv)
				}
			}
		}

		// Subsequent t.Setenv inside the test still restores cleanly to pre-test values.
		t.Setenv(keySet, "override-inside-test")
		t.Setenv(keyUnset, "temporary-value")
	})

	if v, ok := os.LookupEnv(keySet); !ok || v != "original-value" {
		t.Fatalf("%s after cleanup = (%q, %v), want (\"original-value\", true)", keySet, v, ok)
	}
	if v, ok := os.LookupEnv(keyEmpty); !ok || v != "" {
		t.Fatalf("%s after cleanup = (%q, %v), want (\"\", true)", keyEmpty, v, ok)
	}
	if v, ok := os.LookupEnv(keyUnset); ok {
		t.Fatalf("%s after cleanup = (%q, true), want unset", keyUnset, v)
	}
}
