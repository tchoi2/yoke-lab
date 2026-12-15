package orchestrator

import (
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/redact"
)

type streamRedactorFuzzCase struct {
	name   string
	text   string
	secret string
}

const fuzzSecretSample = "hunter2Xk7PlmQz"

func streamRedactorFuzzCases() []streamRedactorFuzzCase {
	return []streamRedactorFuzzCase{
		{"bearer", "Authorization: Bearer " + fuzzSecretSample + " ok", fuzzSecretSample},
		{"bearer-nl", "Authorization: Bearer\n" + fuzzSecretSample + "\nok", fuzzSecretSample},
		{"BEARER-case", "authorization: BEARER " + fuzzSecretSample + " ok", fuzzSecretSample},
		{"sk-ant", "use sk-ant-" + fuzzSecretSample + " now", "sk-ant-" + fuzzSecretSample},
		{"sk", "use sk-" + fuzzSecretSample + " now", "sk-" + fuzzSecretSample},
		{"akia", "id AKIAABCDEFGHIJKLMNOP now", "AKIAABCDEFGHIJKLMNOP"},
		{"ghp", "tok ghp_" + fuzzSecretSample + " x", "ghp_" + fuzzSecretSample},
		{"json", `{"token":"sk-ant-` + fuzzSecretSample + `"} x`, "sk-ant-" + fuzzSecretSample},
		{"json-key", `{"api_key":"` + fuzzSecretSample + `"} x`, fuzzSecretSample},
		{"json-key-spaced", `{"password": "` + fuzzSecretSample + `", "input_tokens": 12} x`, fuzzSecretSample},
		{"json-dq-esc", `{"password": "foo\"bar ` + fuzzSecretSample + `"} x`, fuzzSecretSample},
		{"json-hyphen-key", `{"access-token": "` + fuzzSecretSample + `"} x`, fuzzSecretSample},
		{"json-x-api-key", `{"x-api-key": "` + fuzzSecretSample + `"} x`, fuzzSecretSample},
		{"json-private-key-camel", `{"privateKey": "` + fuzzSecretSample + `"} x`, fuzzSecretSample},
		{"json-private-key-kebab", `{"private-key": "` + fuzzSecretSample + `"} x`, fuzzSecretSample},
		{"json-auth-basic", `{"Authorization": "Basic ` + fuzzSecretSample + `"} x`, fuzzSecretSample},
		{"json-passphrase", `{"passphrase": "` + fuzzSecretSample + `"} x`, fuzzSecretSample},
		{"yaml-api-key", "api_key: " + fuzzSecretSample + "\nx", fuzzSecretSample},
		{"yaml-api-key-quoted", `api_key: "` + fuzzSecretSample + "\"\nx", fuzzSecretSample},
		{"yaml-password", "password: correct horse " + fuzzSecretSample + "\nx", fuzzSecretSample},
		{"yaml-passphrase", "passphrase: battery staple " + fuzzSecretSample + "\nx", fuzzSecretSample},
		{"yaml-list-password", "  - password: " + fuzzSecretSample + "\nx", fuzzSecretSample},
		{"yaml-x-api-key", "x-api-key: " + fuzzSecretSample + "\nx", fuzzSecretSample},
		{"yaml-privatekey-upper", "PRIVATEKEY: " + fuzzSecretSample + "\nx", fuzzSecretSample},
		{"yaml-auth-basic", "Authorization: Basic " + fuzzSecretSample + "\nx", fuzzSecretSample},
		{"yaml-auth-sigv4", "Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/2024, Signature=" + fuzzSecretSample + "\nx", fuzzSecretSample},
		{"yaml-proxy-auth-digest", `Proxy-Authorization: Digest username="bob", response="` + fuzzSecretSample + "\"\nx", fuzzSecretSample},
		{"env", "export API_KEY=" + fuzzSecretSample + " x", fuzzSecretSample},
		{"env-sp", "API_KEY = " + fuzzSecretSample + " x", fuzzSecretSample},
		{"env-nl", "DB_PASSWORD\n=\n" + fuzzSecretSample + " x", fuzzSecretSample},
		{"env-quoted-key", `"API_KEY"=` + fuzzSecretSample + " x", fuzzSecretSample},
		{"env-quoted-key-val", `"API_KEY"="` + fuzzSecretSample + `" x`, fuzzSecretSample},
		{"env-sq-key", `'SECRET_TOKEN'=` + fuzzSecretSample + " x", fuzzSecretSample},
		{"env-dq-esc", `API_KEY="foo\"bar ` + fuzzSecretSample + `" x`, fuzzSecretSample},
		{"quoted-colon-key", `"PASSWORD": "` + fuzzSecretSample + `" x`, fuzzSecretSample},
		{"flag-token", "run --token " + fuzzSecretSample + " x", fuzzSecretSample},
		{"flag-eq", "run --token=" + fuzzSecretSample + " x", fuzzSecretSample},
		{"flag-pw-quoted", "run --password 'ab " + fuzzSecretSample + "' x", fuzzSecretSample},
		{"flag-pw-dq-esc", `run --password "ab\"c ` + fuzzSecretSample + `" x`, fuzzSecretSample},
		{"flag-pw-mixq", `run --password 'ab"c ` + fuzzSecretSample + `' x`, fuzzSecretSample},
		{"md-api-key", "Run `cli --api-key` x `--api-key " + fuzzSecretSample + "` now", fuzzSecretSample},
		{"md-private-key", "Use `--private-key " + fuzzSecretSample + "` now", fuzzSecretSample},
		{"md-auth", "Use `--auth " + fuzzSecretSample + "` now", fuzzSecretSample},
		{"dq-api-key", `cmd "--api-key ` + fuzzSecretSample + `" now`, fuzzSecretSample},
		{"md-pw-quoted", "Use `--password 'ab " + fuzzSecretSample + "'` now", fuzzSecretSample},
		{"user-flag", "curl -u bob:" + fuzzSecretSample + " x", fuzzSecretSample},
		{"user-flag-q", "curl --user 'bob:ab " + fuzzSecretSample + "' x", fuzzSecretSample},
		{"url-userinfo", "clone https://bob:" + fuzzSecretSample + "@git.example.com/r x", fuzzSecretSample},
		{"nbsp-env", "PASSWORD=abc\u00a0" + fuzzSecretSample + " x", fuzzSecretSample},
		{"ident-bearer", "xBearer " + fuzzSecretSample + " x", fuzzSecretSample},
		{"pem", "key:\n-----BEGIN RSA PRIVATE KEY-----\nMIIE" + fuzzSecretSample + "\nAAAA\n-----END RSA PRIVATE KEY-----\nok", "MIIE" + fuzzSecretSample},
		{"bearer-longws", "Authorization: Bearer" + strings.Repeat(" ", 200) + fuzzSecretSample + " x", fuzzSecretSample},
		{"flag-longws", "run --token" + strings.Repeat(" ", 200) + fuzzSecretSample + " x", fuzzSecretSample},
		{"env-longws", "API_KEY =" + strings.Repeat(" ", 200) + fuzzSecretSample + " x", fuzzSecretSample},
		{"pw-quoted-long", "run --password '" + strings.Repeat("word ", 40) + fuzzSecretSample + "' x", fuzzSecretSample},
		{"nbsp-env-long", strings.Repeat("filler text ", 20) + "PASSWORD=abc\u00a0" + fuzzSecretSample + " x", fuzzSecretSample},
		{"pem-long", "key:\n-----BEGIN RSA PRIVATE KEY-----\n" + strings.Repeat("QUFB QUFB\n", 40) + "MIIE" + fuzzSecretSample + "\n-----END RSA PRIVATE KEY-----\nok", "MIIE" + fuzzSecretSample},
		{"flag-comma", "run --token abc," + fuzzSecretSample + " x", fuzzSecretSample},
		{"user-comma", "curl -u bob:p," + fuzzSecretSample + " x", fuzzSecretSample},
		{"bearer-tab", "Bearer\t\t" + fuzzSecretSample + " x", fuzzSecretSample},
	}
}

func runStreamRedactorChunks(chunks []string, endWithRunEnd bool) string {
	r := newStreamSecretRedactor()
	var b strings.Builder
	for i, c := range chunks {
		for _, ev := range r.Process(AgentStreamEvent{
			Seq:     int64(i + 1),
			Type:    StreamEventTextDelta,
			AgentID: "agt_fuzz",
			Text:    c,
		}) {
			b.WriteString(ev.Text)
		}
	}
	if endWithRunEnd {
		for _, ev := range r.Process(AgentStreamEvent{
			Seq:     9999,
			Type:    StreamEventRunEnd,
			AgentID: "agt_fuzz",
		}) {
			b.WriteString(ev.Text)
		}
	} else {
		for _, ev := range r.Flush() {
			b.WriteString(ev.Text)
		}
	}
	return b.String()
}

func findLeakedSecretSubstring(out, secret string) string {
	for n := len(secret); n >= 8; n-- {
		for i := 0; i+n <= len(secret); i++ {
			if strings.Contains(out, secret[i:i+n]) {
				return secret[i : i+n]
			}
		}
	}
	return ""
}

func chunkStreamText(rng *rand.Rand, s string, mode int) []string {
	var out []string
	if mode == 0 {
		for i := 0; i < len(s); i++ {
			out = append(out, s[i:i+1])
		}
		return out
	}
	maxChunk := 12
	if mode == 2 {
		maxChunk = 600
	}
	for len(s) > 0 {
		n := 1 + rng.Intn(maxChunk)
		if n > len(s) {
			n = len(s)
		}
		out = append(out, s[:n])
		s = s[n:]
	}
	return out
}

func TestStreamSecretRedactor_FuzzChunkingZeroSecretLeaks(t *testing.T) {
	cases := streamRedactorFuzzCases()
	if len(cases) < 38 {
		t.Fatalf("expected >= 38 fuzz cases, got %d", len(cases))
	}

	padding := strings.Repeat("lorem ipsum dolor ", 20) // 360B so carry window actively flushes mid-stream

	for idx, c := range cases {
		c := c
		seed := int64(idx + 1)
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			rng := rand.New(rand.NewSource(seed))
			whole := redact.ScrubLogSecrets(c.text)
			if findLeakedSecretSubstring(whole, c.secret) != "" {
				t.Fatalf("whole-string ScrubLogSecrets did not redact %q (got %q)", c.text, whole)
			}

			paddedText := padding + c.text + " " + padding
			if strings.HasPrefix(c.name, "yaml-") {
				paddedText = padding + "\n" + c.text + "\n" + padding
			}
			inputs := []struct {
				label       string
				text        string
				randomIters int
			}{
				{label: "base", text: c.text, randomIters: 400},
				{label: "pad", text: paddedText, randomIters: 200},
			}
			for _, inp := range inputs {
				oneByte := chunkStreamText(rng, inp.text, 0)
				for _, endWithRunEnd := range []bool{true, false} {
					out := runStreamRedactorChunks(oneByte, endWithRunEnd)
					if leaked := findLeakedSecretSubstring(out, c.secret); leaked != "" {
						t.Fatalf("[%s] 1-byte-per-delta (run_end=%v) leaked %q\nout=%q",
							inp.label, endWithRunEnd, leaked, out)
					}
				}
				for it := 0; it < inp.randomIters; it++ {
					mode := 1 + (it % 2) // alternate small (1..12B) and large (1..600B) random chunks
					chunks := chunkStreamText(rng, inp.text, mode)
					out := runStreamRedactorChunks(chunks, it%2 == 0)
					if leaked := findLeakedSecretSubstring(out, c.secret); leaked != "" {
						t.Fatalf("[%s] iter=%d mode=%d leaked %q (nchunks=%d)\nout=%q",
							inp.label, it, mode, leaked, len(chunks), out)
					}
				}
			}
		})
	}
}

func TestStreamSecretRedactor_LongGapMultiTokenConstructs(t *testing.T) {
	longSpaces := strings.Repeat(" ", 200)
	longQuoteBody := strings.Repeat("word ", 50) + fuzzSecretSample + " " + strings.Repeat("more ", 30)

	cases := []streamRedactorFuzzCase{
		{"bearer_200_spaces", "prefix Authorization: Bearer" + longSpaces + fuzzSecretSample + " suffix", fuzzSecretSample},
		{"flag_token_200_spaces", "prefix run --token" + longSpaces + fuzzSecretSample + " suffix", fuzzSecretSample},
		{"env_api_key_200_spaces", "prefix API_KEY =" + longSpaces + fuzzSecretSample + " suffix", fuzzSecretSample},
		{"long_quoted_password", "prefix cmd --password '" + longQuoteBody + "' suffix", fuzzSecretSample},
	}

	rng := rand.New(rand.NewSource(42))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Verify 1-byte-per-delta, single-delta, and random chunkings all scrub cleanly.
			chunkSets := [][]string{
				{tc.text},
				chunkStreamText(rng, tc.text, 0),
			}
			for i := 0; i < 40; i++ {
				chunkSets = append(chunkSets, chunkStreamText(rng, tc.text, 1))
			}
			for ci, chunks := range chunkSets {
				out := runStreamRedactorChunks(chunks, ci%2 == 0)
				if leaked := findLeakedSecretSubstring(out, tc.secret); leaked != "" {
					t.Fatalf("chunkSet[%d] leaked %q in %q", ci, leaked, out)
				}
				if !strings.Contains(out, "[redacted]") {
					t.Fatalf("chunkSet[%d] missing [redacted] in %q", ci, out)
				}
				if !strings.Contains(out, "prefix") || !strings.Contains(out, "suffix") {
					t.Fatalf("chunkSet[%d] lost surrounding text in %q", ci, out)
				}
			}
		})
	}
}

func TestStreamSecretRedactor_FailClosed16KiBCap(t *testing.T) {
	secret := "SUPERSECRET_CAP_VALUE_99887766"
	filler := strings.Repeat("x ", 9000) // 18 KiB > 16 KiB streamMaxBufferedBytes

	t.Run("unclosed_quoted_password_exceeds_cap", func(t *testing.T) {
		chunks := []string{
			"before ",
			"--password '",
			secret + " ",
			filler,
			secret,
		}
		out := runStreamRedactorChunks(chunks, true)
		if leaked := findLeakedSecretSubstring(out, secret); leaked != "" {
			t.Fatalf("fail-closed cap leaked %q in %q", leaked, out)
		}
		if !strings.Contains(out, "[redacted]") || !strings.Contains(out, "before ") {
			t.Fatalf("expected 'before ' + [redacted], got %q", out)
		}
	})

	t.Run("closed_quoted_password_exceeds_cap_then_recovers", func(t *testing.T) {
		chunks := []string{
			"before ",
			"--password '",
			secret + " ",
			filler,
			"' after_tail",
		}
		out := runStreamRedactorChunks(chunks, true)
		if leaked := findLeakedSecretSubstring(out, secret); leaked != "" {
			t.Fatalf("fail-closed cap leaked %q in %q", leaked, out)
		}
		if !strings.Contains(out, "[redacted]") || !strings.Contains(out, "before ") || !strings.Contains(out, "after_tail") {
			t.Fatalf("expected 'before ', [redacted], and 'after_tail', got %q", out)
		}
	})

	t.Run("token_flag_huge_whitespace_gap_exceeds_cap", func(t *testing.T) {
		chunks := []string{
			"before --token ",
			strings.Repeat(" ", 17000),
			secret + " ",
			"after_tail",
		}
		out := runStreamRedactorChunks(chunks, true)
		if leaked := findLeakedSecretSubstring(out, secret); leaked != "" {
			t.Fatalf("fail-closed whitespace cap leaked %q in %q", leaked, out)
		}
		if !strings.Contains(out, "[redacted]") || !strings.Contains(out, "after_tail") {
			t.Fatalf("expected [redacted] and 'after_tail', got %q", out)
		}
	})

	t.Run("unclosed_pem_exceeds_cap", func(t *testing.T) {
		chunks := []string{
			"before\n-----BEGIN RSA PRIVATE KEY-----\n",
			secret + "\n",
			filler,
			secret,
		}
		out := runStreamRedactorChunks(chunks, false)
		if leaked := findLeakedSecretSubstring(out, secret); leaked != "" {
			t.Fatalf("fail-closed PEM cap leaked %q in %q", leaked, out)
		}
		if !strings.Contains(out, "[redacted]") || !strings.Contains(out, "before") {
			t.Fatalf("expected 'before' and [redacted], got %q", out)
		}
	})
}

func TestStreamSecretRedactor_Adversarial16KiBPerfUnder50ms(t *testing.T) {
	// Single ~16 KiB adversarial delta with ~8000 whitespace boundaries inside a quoted
	// --password value must process in strictly linear time (target < 50ms; hard bound
	// 2s non-race / 5s race catches quadratic/cubic blowups without flaking on busy hosts).
	body := "--password '" + strings.Repeat("w ", 8000) + "'"
	r := newStreamSecretRedactor()
	start := time.Now()
	var out strings.Builder
	for _, ev := range r.Process(AgentStreamEvent{
		Seq:     1,
		Type:    StreamEventTextDelta,
		AgentID: "agt_perf",
		Text:    body,
	}) {
		out.WriteString(ev.Text)
	}
	for k := 0; k < 50; k++ {
		for _, ev := range r.Process(AgentStreamEvent{
			Seq:     int64(2 + k),
			Type:    StreamEventTextDelta,
			AgentID: "agt_perf",
			Text:    " tail",
		}) {
			out.WriteString(ev.Text)
		}
	}
	for _, ev := range r.Flush() {
		out.WriteString(ev.Text)
	}
	elapsed := time.Since(start)
	const target = 50 * time.Millisecond
	limit := 2 * time.Second
	if raceDetectorEnabled {
		limit = 5 * time.Second
	}
	t.Logf("adversarial 16KiB single-delta redaction elapsed=%v target=%v limit=%v race=%v bytes=%d",
		elapsed, target, limit, raceDetectorEnabled, len(body))

	if elapsed >= limit {
		t.Fatalf("adversarial 16KiB delta took %v, want < %v (target=%v race=%v)", elapsed, limit, target, raceDetectorEnabled)
	}
	if !strings.Contains(out.String(), "[redacted]") {
		t.Fatalf("expected [redacted] in perf test output, got %q", out.String())
	}
	if strings.Contains(out.String(), "w w w w w") {
		t.Fatalf("adversarial quoted password body leaked in %q", out.String())
	}
}

func TestStreamSecretRedactor_1MiBSingleDeltaPerfUnder200ms(t *testing.T) {
	// A 1 MiB single delta containing thousands of repeated closed holds must process
	// in strictly linear O(N) time (target < 200ms non-race; hard bound 2s non-race /
	// 10s race catches quadratic buffer splicing or ReDoS without flaking under host load).
	const targetBytes = 1024 * 1024
	patterns := []struct {
		name      string
		unit      string
		forbidden string
	}{
		{
			name:      "repeated_quoted_password_1MiB",
			unit:      "--password 'w ' ",
			forbidden: "'w '",
		},
		{
			name:      "repeated_token_flag_1MiB",
			unit:      "--token secret12345678 ",
			forbidden: "secret12345678",
		},
	}

	const target = 200 * time.Millisecond
	limit := 2 * time.Second
	if raceDetectorEnabled {
		limit = 10 * time.Second
	}

	for _, tc := range patterns {
		t.Run(tc.name, func(t *testing.T) {
			reps := (targetBytes + len(tc.unit) - 1) / len(tc.unit)
			payload := strings.Repeat(tc.unit, reps)

			r := newStreamSecretRedactor()
			start := time.Now()
			var out strings.Builder
			for _, ev := range r.Process(AgentStreamEvent{
				Seq:     1,
				Type:    StreamEventTextDelta,
				AgentID: "agt_perf_1m",
				Text:    payload,
			}) {
				out.WriteString(ev.Text)
			}
			for _, ev := range r.Flush() {
				out.WriteString(ev.Text)
			}
			elapsed := time.Since(start)
			t.Logf("%s: bytes=%d elapsed=%v target=%v limit=%v race=%v",
				tc.name, len(payload), elapsed, target, limit, raceDetectorEnabled)

			if elapsed >= limit {
				t.Fatalf("%s took %v, want < %v (target=%v race=%v)", tc.name, elapsed, limit, target, raceDetectorEnabled)
			}
			got := out.String()
			if !strings.Contains(got, "[redacted]") {
				t.Fatalf("%s output missing [redacted]", tc.name)
			}
			if strings.Contains(got, tc.forbidden) {
				t.Fatalf("%s leaked %q", tc.name, tc.forbidden)
			}
		})
	}
}

func TestStreamSecretRedactor_WhitespaceFree1MiBPerfUnder200ms(t *testing.T) {
	// 1 MiB of whitespace-free text (base64 / minified JSON) must process in strictly
	// O(N) time (target < 200ms non-race; hard bound 2s non-race catches O(16KiB)-per-byte
	// regressions without flaking on a busy shared host) both as a single delta and
	// 1-byte-per-delta, with zero byte loss or corruption.
	const targetBytes = 1 << 20
	b64Unit := "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5"
	b64Payload := strings.Repeat(b64Unit, (targetBytes+len(b64Unit)-1)/len(b64Unit))[:targetBytes]
	jsonUnit := `{"id":123,"status":"ok","items":["alpha","beta"]},`
	jsonPayload := "[" + strings.Repeat(jsonUnit, (targetBytes+len(jsonUnit)-1)/len(jsonUnit))[:targetBytes-2] + "]"

	const target = 200 * time.Millisecond
	singleLimit := 2 * time.Second
	bytewiseLimit := 2 * time.Second
	if raceDetectorEnabled {
		singleLimit = 6 * time.Second
		bytewiseLimit = 10 * time.Second
	}

	t.Run("base64_single_delta_1MiB", func(t *testing.T) {
		r := newStreamSecretRedactor()
		start := time.Now()
		var out strings.Builder
		for _, ev := range r.Process(AgentStreamEvent{
			Seq:     1,
			Type:    StreamEventToolChunk,
			CallID:  "c_b64",
			AgentID: "agt_perf",
			Text:    b64Payload,
		}) {
			out.WriteString(ev.Text)
		}
		for _, ev := range r.Flush() {
			out.WriteString(ev.Text)
		}
		elapsed := time.Since(start)
		t.Logf("base64_single_delta_1MiB: bytes=%d elapsed=%v target=%v limit=%v race=%v",
			len(b64Payload), elapsed, target, singleLimit, raceDetectorEnabled)
		if elapsed >= singleLimit {
			t.Fatalf("base64_single_delta_1MiB took %v, want < %v (target=%v race=%v)", elapsed, singleLimit, target, raceDetectorEnabled)
		}
		if out.String() != b64Payload {
			t.Fatalf("base64_single_delta_1MiB corrupted output (len=%d want=%d)", out.Len(), len(b64Payload))
		}
	})

	t.Run("minified_json_single_delta_1MiB", func(t *testing.T) {
		r := newStreamSecretRedactor()
		start := time.Now()
		var out strings.Builder
		for _, ev := range r.Process(AgentStreamEvent{
			Seq:     1,
			Type:    StreamEventToolChunk,
			CallID:  "c_json",
			AgentID: "agt_perf",
			Text:    jsonPayload,
		}) {
			out.WriteString(ev.Text)
		}
		for _, ev := range r.Flush() {
			out.WriteString(ev.Text)
		}
		elapsed := time.Since(start)
		t.Logf("minified_json_single_delta_1MiB: bytes=%d elapsed=%v target=%v limit=%v race=%v",
			len(jsonPayload), elapsed, target, singleLimit, raceDetectorEnabled)
		if elapsed >= singleLimit {
			t.Fatalf("minified_json_single_delta_1MiB took %v, want < %v (target=%v race=%v)", elapsed, singleLimit, target, raceDetectorEnabled)
		}
		if out.String() != jsonPayload {
			t.Fatalf("minified_json_single_delta_1MiB corrupted output (len=%d want=%d)", out.Len(), len(jsonPayload))
		}
	})

	t.Run("base64_1byte_per_delta_1MiB", func(t *testing.T) {
		r := newStreamSecretRedactor()
		start := time.Now()
		var out strings.Builder
		for i := 0; i < len(b64Payload); i++ {
			for _, ev := range r.Process(AgentStreamEvent{
				Seq:     int64(i + 1),
				Type:    StreamEventToolChunk,
				CallID:  "c_b64_1b",
				AgentID: "agt_perf",
				Text:    b64Payload[i : i+1],
			}) {
				out.WriteString(ev.Text)
			}
		}
		for _, ev := range r.Flush() {
			out.WriteString(ev.Text)
		}
		elapsed := time.Since(start)
		t.Logf("base64_1byte_per_delta_1MiB: bytes=%d elapsed=%v target=%v limit=%v race=%v",
			len(b64Payload), elapsed, target, bytewiseLimit, raceDetectorEnabled)
		if elapsed >= bytewiseLimit {
			t.Fatalf("base64_1byte_per_delta_1MiB took %v, want < %v (target=%v race=%v)", elapsed, bytewiseLimit, target, raceDetectorEnabled)
		}
		if out.String() != b64Payload {
			t.Fatalf("base64_1byte_per_delta_1MiB corrupted output (len=%d want=%d)", out.Len(), len(b64Payload))
		}
	})
}

func trimToRuneBoundary(s string, maxBytes int) string {
	if maxBytes >= len(s) {
		return s
	}
	b := []byte(s)[:maxBytes]
	for len(b) > 0 && (b[len(b)-1]&0xC0) == 0x80 {
		b = b[:len(b)-1]
	}
	for len(b) > 0 && b[len(b)-1] >= 0xC0 {
		b = b[:len(b)-1]
	}
	return string(b)
}

func TestStreamSecretRedactor_UTF8BoundaryAndIntegrity(t *testing.T) {
	secrets := []struct {
		name string
		raw  string
		sec  string
	}{
		{"sk-ant", "sk-ant-" + fuzzSecretSample, fuzzSecretSample},
		{"bearer", "Authorization: Bearer " + fuzzSecretSample, fuzzSecretSample},
		{"flag", "--token " + fuzzSecretSample, fuzzSecretSample},
		{"flagq", "--password 'ab " + fuzzSecretSample + "'", fuzzSecretSample},
		{"env", "API_KEY=" + fuzzSecretSample, fuzzSecretSample},
		{"user", "-u bob:p," + fuzzSecretSample, fuzzSecretSample},
		{"pem", "-----BEGIN RSA PRIVATE KEY-----\nMIIE" + fuzzSecretSample + "\n-----END RSA PRIVATE KEY-----", fuzzSecretSample},
	}
	fillers := []struct {
		name string
		text string
	}{
		{"ascii", "lorem ipsum dolor "},
		{"cjk", "中文测试文本 "},
		{"mixed", "naïve café 中 "},
	}

	// 1. Secrets placed across 4 KiB / 8 KiB / 12 KiB batch boundaries with ASCII, CJK, and mixed UTF-8 fillers.
	t.Run("secret_at_4KiB_multiples", func(t *testing.T) {
		t.Parallel()
		for _, f := range fillers {
			for _, sc := range secrets {
				for _, boundary := range []int{4096, 8192, 12288} {
					for off := boundary - 40; off <= boundary+10; off += 5 {
						pre := trimToRuneBoundary(strings.Repeat(f.text, off/len(f.text)+2), off)
						txt := pre + " " + sc.raw + " " + strings.Repeat(f.text, 200)
						want := redact.ScrubLogSecrets(txt)
						if findLeakedSecretSubstring(want, sc.sec) != "" {
							continue
						}
						got := runStreamRedactorChunks([]string{txt}, false)
						if got != want {
							t.Fatalf("filler=%s secret=%s boundary=%d off=%d mismatch (len got=%d want=%d)",
								f.name, sc.name, boundary, off, len(got), len(want))
						}
					}
				}
			}
		}
	})

	// 2. Non-secret UTF-8 integrity across random 1..9000 byte chunkings (intentionally splitting multi-byte runes).
	t.Run("utf8_non_secret_integrity", func(t *testing.T) {
		t.Parallel()
		rng := rand.New(rand.NewSource(3))
		for _, f := range fillers {
			for it := 0; it < 300; it++ {
				txt := strings.Repeat(f.text, 600+rng.Intn(200))
				var chunks []string
				for s := txt; len(s) > 0; {
					n := 1 + rng.Intn(9000)
					if n > len(s) {
						n = len(s)
					}
					chunks = append(chunks, s[:n])
					s = s[n:]
				}
				got := runStreamRedactorChunks(chunks, it%2 == 0)
				if got != txt {
					i := 0
					for i < len(got) && i < len(txt) && got[i] == txt[i] {
						i++
					}
					t.Fatalf("filler=%s iter=%d corrupted at byte %d: in=%q out=%q",
						f.name, it, i,
						txt[max(0, i-8):min(len(txt), i+12)],
						got[max(0, i-8):min(len(got), i+12)])
				}
			}
		}
	})

	// 3. Explicit mid-rune split at byte 4095 followed by another 3-byte rune and a secret straddling byte 8192.
	t.Run("mid_rune_4095_and_secret_at_8192", func(t *testing.T) {
		han := "中" // e4 b8 ad
		var b strings.Builder
		b.WriteString(strings.Repeat("a", 4095))
		b.WriteString(han)        // lead at 4095, continuations at 4096, 4097
		b.WriteString("12345678") // 4098..4105
		b.WriteString(han)        // 4106..4108
		pre := 8192 - b.Len() - len(" key sk-ant-abcdef")
		b.WriteString(strings.Repeat("b", pre-1) + " ")
		b.WriteString(" key sk-ant-abcdef")
		b.WriteString(fuzzSecretSample + " tail text here")
		txt := b.String()
		want := redact.ScrubLogSecrets(txt)

		// Verify single-delta, 4096-byte chunks (splitting inside han), and 1-byte chunks all match oracle exactly.
		for name, chunks := range map[string][]string{
			"single": {txt},
			"4096B":  {txt[:4096], txt[4096:8192], txt[8192:]},
			"1B":     chunkStreamText(rand.New(rand.NewSource(1)), txt, 0),
		} {
			got := runStreamRedactorChunks(chunks, false)
			if got != want {
				t.Fatalf("%s chunking mismatch vs oracle:\n got len=%d\nwant len=%d", name, len(got), len(want))
			}
		}
	})
}

func TestStreamSecretRedactor_OraclePropertyExactEquality(t *testing.T) {
	// Primary oracle property test: across thousands of deterministically seeded inputs
	// mixing ASCII, CJK, 2/3/4-byte UTF-8 (emoji, NBSP), minified JSON, and every secret
	// construct (including explicit 4096*k +- 40 placements), streaming output under
	// arbitrary chunkings (1B..9000B, intentionally splitting multi-byte UTF-8 runes) MUST
	// equal redact.ScrubLogSecrets(input) byte-for-byte.
	//
	// Note:
	//  - Over-redaction is expected (fail-closed) for pattern-like non-secrets glued
	//    into delimiter-free runs exceeding 16 KiB, so the oracle generator intentionally
	//    avoids emitting such non-secrets in those runs.
	//  - Similarly, a truncated secret-like trigger at EOF with no trailing space/delimiter
	//    (e.g. "Bearer abcde" at EOF) intentionally fails closed to "[redacted]" in streaming
	//    Flush() even when whole-string regex requires a longer value; the oracle appends
	//    a non-empty suffix so complete tokens are compared byte-for-byte.
	const totalIterations = 2000

	secretTemplates := []struct {
		raw string
		sec string
	}{
		{"sk-ant-" + fuzzSecretSample, "sk-ant-" + fuzzSecretSample},
		{"sk-proj-" + fuzzSecretSample, "sk-proj-" + fuzzSecretSample},
		{"AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOP"},
		{"ghp_" + fuzzSecretSample, "ghp_" + fuzzSecretSample},
		{"Authorization: Bearer " + fuzzSecretSample, fuzzSecretSample},
		{"Authorization: Basic dXNlcjpwYXNz", ""},
		{"Note: Token validation ok", ""},
		{"run --token " + fuzzSecretSample, fuzzSecretSample},
		{"run --token abc," + fuzzSecretSample, fuzzSecretSample},
		{"run --password 'ab " + fuzzSecretSample + "'", fuzzSecretSample},
		{`run --password "ab\"c ` + fuzzSecretSample + `"`, fuzzSecretSample},
		{"curl -u bob:p," + fuzzSecretSample, fuzzSecretSample},
		{"curl --user 'bob:ab " + fuzzSecretSample + "'", fuzzSecretSample},
		{`curl --user "bob:ab\"c ` + fuzzSecretSample + `"`, fuzzSecretSample},
		{"export API_KEY=" + fuzzSecretSample, fuzzSecretSample},
		{`API_KEY="foo\"bar ` + fuzzSecretSample + `"`, fuzzSecretSample},
		{`"API_KEY"="` + fuzzSecretSample + `"`, fuzzSecretSample},
		{`'SECRET_TOKEN'=` + fuzzSecretSample, fuzzSecretSample},
		{`"PASSWORD": "` + fuzzSecretSample + `"`, fuzzSecretSample},
		{`{"api_key": "` + fuzzSecretSample + `", "input_tokens": 42}`, fuzzSecretSample},
		{`{"password": "foo\"bar ` + fuzzSecretSample + `"}`, fuzzSecretSample},
		{`{"client_secret":"` + fuzzSecretSample + `"}`, fuzzSecretSample},
		{`{"x-api-key":"` + fuzzSecretSample + `","privateKey":"` + fuzzSecretSample + `"}`, fuzzSecretSample},
		{`{"Authorization":"Basic ` + fuzzSecretSample + `","passphrase":"` + fuzzSecretSample + `"}`, fuzzSecretSample},
		{"\napi_key: " + fuzzSecretSample + "\n", fuzzSecretSample},
		{"\napi_key: \"" + fuzzSecretSample + "\"\n", fuzzSecretSample},
		{"\npassword: multi word " + fuzzSecretSample + "\n", fuzzSecretSample},
		{"\n  - passphrase: horse staple " + fuzzSecretSample + "\n", fuzzSecretSample},
		{"\nx-api-key: " + fuzzSecretSample + "\n", fuzzSecretSample},
		{"\nAuthorization: AWS4-HMAC-SHA256 Credential=AKID/2024, Signature=" + fuzzSecretSample + "\n", fuzzSecretSample},
		{"\nProxy-Authorization: Digest username=\"bob\", response=\"" + fuzzSecretSample + "\"\n", fuzzSecretSample},
		{"The token: expired yesterday", ""},
		{"Note on the password: it's hashed with bcrypt.", ""},
		{`BYPASS=1 COMPASS=north PASSAGE="hello" {"input_tokens":123,"output_tokens":45,"cache_read_input_tokens":0}`, ""},
		{"\ninput_tokens: 42\nhas_password: true\n", ""},
		{"clone https://bob:" + fuzzSecretSample + "@git.example.com/r", fuzzSecretSample},
		{"-----BEGIN RSA PRIVATE KEY-----\nMIIE" + fuzzSecretSample + "\n-----END RSA PRIVATE KEY-----", "MIIE" + fuzzSecretSample},
	}

	fillerPool := []string{
		"lorem ipsum dolor sit amet ",
		"中文测试文本 ",
		"中文测试文本",
		"naïve café 中 🚀🔐\u00a0",
		`{"k":"v","msg":"hello中🚀"},`,
	}

	chunkArbitrary := func(rng *rand.Rand, s string) []string {
		mode := rng.Intn(4)
		var out []string
		switch mode {
		case 0: // tiny chunks (1..15B), splits almost every multi-byte UTF-8 rune
			for len(s) > 0 {
				n := 1 + rng.Intn(15)
				if n > len(s) {
					n = len(s)
				}
				out = append(out, s[:n])
				s = s[n:]
			}
		case 1: // medium chunks (1..600B)
			for len(s) > 0 {
				n := 1 + rng.Intn(600)
				if n > len(s) {
					n = len(s)
				}
				out = append(out, s[:n])
				s = s[n:]
			}
		case 2: // large chunks (1..9000B)
			for len(s) > 0 {
				n := 1 + rng.Intn(9000)
				if n > len(s) {
					n = len(s)
				}
				out = append(out, s[:n])
				s = s[n:]
			}
		default: // single delta or 2-3 arbitrary mid-byte splits
			cuts := 1 + rng.Intn(3)
			for c := 0; c < cuts && len(s) > 1; c++ {
				n := 1 + rng.Intn(len(s)-1)
				out = append(out, s[:n])
				s = s[n:]
			}
			if len(s) > 0 {
				out = append(out, s)
			}
		}
		return out
	}

	const shards = 8
	perShard := totalIterations / shards
	for shard := 0; shard < shards; shard++ {
		shard := shard
		t.Run("shard_"+string(rune('0'+shard)), func(t *testing.T) {
			t.Parallel()
			rng := rand.New(rand.NewSource(int64(2026 + shard*97)))
			for it := 0; it < perShard; it++ {
				filler := fillerPool[rng.Intn(len(fillerPool))]
				sc := secretTemplates[rng.Intn(len(secretTemplates))]

				var prefixLen int
				if it%2 == 0 {
					// Explicitly target 4096*k +- 40 batch boundaries.
					boundary := (1 + rng.Intn(3)) * streamFlushBatchBytes
					prefixLen = boundary - 40 + rng.Intn(81)
				} else {
					prefixLen = rng.Intn(10000)
				}
				pre := trimToRuneBoundary(strings.Repeat(filler, prefixLen/len(filler)+2), prefixLen)

				var b strings.Builder
				b.WriteString(pre)
				b.WriteByte(' ')
				b.WriteString(sc.raw)
				// Optionally place a second secret in the same stream.
				if it%3 == 0 {
					mid := fillerPool[rng.Intn(len(fillerPool))]
					sc2 := secretTemplates[rng.Intn(len(secretTemplates))]
					b.WriteByte(' ')
					b.WriteString(strings.Repeat(mid, 1+rng.Intn(20)))
					b.WriteByte(' ')
					b.WriteString(sc2.raw)
				}
				suffixReps := 1 + rng.Intn(60)
				b.WriteByte(' ')
				b.WriteString(strings.Repeat(filler, suffixReps))
				b.WriteString(" end.")

				input := b.String()
				want := redact.ScrubLogSecrets(input)
				chunks := chunkArbitrary(rng, input)
				got := runStreamRedactorChunks(chunks, it%2 == 0)
				if got != want {
					i := 0
					for i < len(got) && i < len(want) && got[i] == want[i] {
						i++
					}
					t.Fatalf("shard=%d iter=%d nchunks=%d oracle mismatch at byte %d (len got=%d want=%d)\n got=%q\nwant=%q",
						shard, it, len(chunks), i, len(got), len(want),
						got[max(0, i-30):min(len(got), i+40)],
						want[max(0, i-30):min(len(want), i+40)])
				}
				if sc.sec != "" && findLeakedSecretSubstring(want, sc.sec) == "" {
					if leaked := findLeakedSecretSubstring(got, sc.sec); leaked != "" {
						t.Fatalf("shard=%d iter=%d leaked %q", shard, it, leaked)
					}
				}
			}
		})
	}

	// Cap-exceeding open holds (>16 KiB) with arbitrary chunkings (1..9000B) must fail closed
	// with "[redacted]" and leak zero 8-byte substrings of the secret.
	t.Run("cap_exceeding_holds_fail_closed", func(t *testing.T) {
		t.Parallel()
		rng := rand.New(rand.NewSource(999))
		secret := "CAP_ORACLE_SECRET_VALUE_88776655"
		cjkFill := strings.Repeat("中文 ", 6000) // ~42 KiB > 16 KiB cap
		inputs := []string{
			"prefix 中文 --password '" + secret + " " + cjkFill + secret + "' tail",
			"prefix\n-----BEGIN RSA PRIVATE KEY-----\n" + secret + "\n" + cjkFill + secret + "\n-----END RSA PRIVATE KEY-----\ntail",
		}
		for idx, inp := range inputs {
			for it := 0; it < 20; it++ {
				chunks := chunkArbitrary(rng, inp)
				got := runStreamRedactorChunks(chunks, it%2 == 0)
				if leaked := findLeakedSecretSubstring(got, secret); leaked != "" {
					t.Fatalf("cap case[%d] iter=%d leaked %q", idx, it, leaked)
				}
				if !strings.Contains(got, "[redacted]") {
					t.Fatalf("cap case[%d] iter=%d missing [redacted]", idx, it)
				}
			}
		}
	})

	// No-delimiter runs exceeding the 16 KiB cap with single-token secrets placed at
	// 16384 +- 40 and 16256 +- 40 offsets under arbitrary chunkings (1B..9000B).
	t.Run("no_delimiter_cap_boundary_runs", func(t *testing.T) {
		t.Parallel()
		rng := rand.New(rand.NewSource(16384))
		fillers := []string{"a", "QUJDRA", "0"}
		tokenSecrets := []struct {
			raw string
			sec string
		}{
			{"sk-ant-" + fuzzSecretSample, fuzzSecretSample},
			{"AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOP"},
			{"ghp_" + fuzzSecretSample, fuzzSecretSample},
			{"https://bob:" + fuzzSecretSample + "@example.com/", fuzzSecretSample},
		}
		for it := 0; it < 120; it++ {
			fill := fillers[rng.Intn(len(fillers))]
			sc := tokenSecrets[rng.Intn(len(tokenSecrets))]
			base := streamMaxBufferedBytes
			if it%2 == 0 {
				base = streamMaxBufferedBytes - streamCarryWindowBytes
			}
			off := base - 40 + rng.Intn(81)
			pre := strings.Repeat(fill, off/len(fill)+2)[:off]
			// Bounded suffix (<16 KiB after secret) preserves exact oracle equality;
			// long suffix (>16 KiB) tests fail-safe non-leaking redaction across multiple caps.
			suffixLen := 200
			exactOracle := true
			if it%3 == 0 {
				suffixLen = 20000
				exactOracle = false
			}
			suf := strings.Repeat(fill, suffixLen/len(fill)+2)[:suffixLen]
			input := pre + sc.raw + suf + " tail end"
			want := redact.ScrubLogSecrets(input)
			if findLeakedSecretSubstring(want, sc.sec) != "" {
				continue
			}
			chunks := chunkArbitrary(rng, input)
			got := runStreamRedactorChunks(chunks, it%2 == 0)
			if leaked := findLeakedSecretSubstring(got, sc.sec); leaked != "" {
				t.Fatalf("iter=%d off=%d secret=%q leaked %q", it, off, sc.raw, leaked)
			}
			if exactOracle && got != want {
				t.Fatalf("iter=%d off=%d secret=%q oracle mismatch (len got=%d want=%d)",
					it, off, sc.raw, len(got), len(want))
			}
		}
	})
}

func splitByFixedSize(s string, size int) []string {
	if size <= 0 || size >= len(s) {
		return []string{s}
	}
	out := make([]string, 0, (len(s)+size-1)/size)
	for len(s) > 0 {
		n := size
		if n > len(s) {
			n = len(s)
		}
		out = append(out, s[:n])
		s = s[n:]
	}
	return out
}

func TestStreamSecretRedactor_NoDelimiter16KiBCapBoundaryCut(t *testing.T) {
	sec := "sk-ant-" + fuzzSecretSample

	// 1. No-delimiter runs across 16256 / 16384 / 32512 / 32640 cap cut boundaries: 0/612 leaks per filler.
	for _, fill := range []string{"a", "QUJDRA", "0"} {
		fill := fill
		t.Run("no_delim_fill_"+fill, func(t *testing.T) {
			t.Parallel()
			suffix := strings.Repeat(fill, 2000/len(fill)+1)[:2000] + " tail end"
			total := 0
			for _, base := range []int{16256, 16384, 32512, 32640} {
				for off := base - 40; off <= base+10; off++ {
					pre := strings.Repeat(fill, off/len(fill)+1)[:off]
					txt := pre + sec + suffix
					for _, cs := range []int{len(txt), 4096, 777} {
						total++
						got := runStreamRedactorChunks(splitByFixedSize(txt, cs), false)
						if leaked := findLeakedSecretSubstring(got, fuzzSecretSample); leaked != "" {
							t.Fatalf("fill=%q base=%d off=%d chunk=%d leaked %q", fill, base, off, cs, leaked)
						}
					}
				}
			}
			if total != 612 {
				t.Fatalf("fill=%q expected 612 cases, ran %d", fill, total)
			}
			t.Logf("fill=%q verified 0/%d leaks", fill, total)
		})
	}

	// 2. Minified JSON around the 16 KiB fallback window: exact oracle equality across 300 runs.
	t.Run("minified_json_cap_oracle", func(t *testing.T) {
		t.Parallel()
		rng := rand.New(rand.NewSource(5))
		for it := 0; it < 300; it++ {
			n := 15000 + rng.Intn(4000)
			blob := strings.Repeat(`{"k":"v"},`, n/10) + `{"x":"` + sec + `"},` + strings.Repeat(`{"k":"v"},`, 1700)
			want := redact.ScrubLogSecrets(blob)
			got := runStreamRedactorChunks(splitByFixedSize(blob, 1+rng.Intn(5000)), false)
			if got != want {
				t.Fatalf("iter=%d minified JSON mismatch vs oracle (len got=%d want=%d)", it, len(got), len(want))
			}
		}
	})

	// 3. Long no-delimiter token run with URL userinfo crossing/near the 16 KiB cut: 0 leaks & exact oracle equality.
	t.Run("url_userinfo_across_cap_cut", func(t *testing.T) {
		t.Parallel()
		for _, prefixLen := range []int{16250, 16255, 16300} {
			txt := strings.Repeat("x", prefixLen) + "https://bob:" + fuzzSecretSample + "@example.com/" + strings.Repeat("y", 200) + " end"
			want := redact.ScrubLogSecrets(txt)
			for _, cs := range []int{len(txt), 4096, 1} {
				got := runStreamRedactorChunks(splitByFixedSize(txt, cs), false)
				if leaked := findLeakedSecretSubstring(got, fuzzSecretSample); leaked != "" {
					t.Fatalf("prefixLen=%d chunk=%d leaked %q", prefixLen, cs, leaked)
				}
				if got != want {
					t.Fatalf("prefixLen=%d chunk=%d oracle mismatch (len got=%d want=%d)", prefixLen, cs, len(got), len(want))
				}
			}
		}
	})
}

func TestStreamSecretRedactor_LongSecretsAt16KiBCapCut(t *testing.T) {
	// Verify long single-token secrets (up to 300B: OpenAI 164B sk-proj-..., 300B sk-...,
	// 200B URL-userinfo password, and 230B host bundle path) placed across the 16 KiB
	// fallback cut window leak 0/402 cases per row under single, 4096B, and 777B chunkings.
	makeBody := func(n int) string {
		const al = "Ab3Cd5Ef7Gh9Jk2Lm4Np6Qr8St0Uv1Wx"
		var b strings.Builder
		for b.Len() < n {
			b.WriteString(al)
		}
		return b.String()[:n]
	}

	cases := []struct {
		name string
		sec  string
		fill string
	}{
		{"sk_proj_164", "sk-proj-" + makeBody(156), "a"},
		{"sk_ant_108", "sk-ant-api03-" + makeBody(95), "a"},
		{"sk_300", "sk-" + makeBody(297), "a"},
		{"ghpat_93", "github_pat_" + makeBody(82), "a"},
		{"sk_proj_164_b64", "sk-proj-" + makeBody(156), "QUJDRA"},
		{"url_long_200", "https://bob:" + makeBody(200) + "@h.example/x", "a"},
		{"path_long_230", "/home/u/remote-workspace-objects/" + makeBody(200), "a"},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if strings.Contains(redact.ScrubLogSecrets(","+tc.sec+","), tc.sec[len(tc.sec)-30:]) {
				t.Fatalf("whole-string ScrubLogSecrets did not redact %s", tc.name)
			}
			suffix := "," + strings.Repeat(tc.fill, 2000/len(tc.fill)+1)[:2000] + " tail end"
			total := 0
			for off := 16000; off <= 16400; off += 3 {
				pre := strings.Repeat(tc.fill, off/len(tc.fill)+1)[:off]
				txt := pre + "," + tc.sec + suffix
				for _, ch := range [][]string{{txt}, splitByFixedSize(txt, 4096), splitByFixedSize(txt, 777)} {
					total++
					got := runStreamRedactorChunks(ch, false)
					for i := 0; i+24 <= len(tc.sec); i += 4 {
						if strings.Contains(got, tc.sec[i:i+24]) {
							t.Fatalf("%s off=%d leaked 24B substring %q", tc.name, off, tc.sec[i:i+24])
						}
					}
				}
			}
			if total != 402 {
				t.Fatalf("%s expected 402 cases, ran %d", tc.name, total)
			}
			t.Logf("%s verified 0/%d leaks", tc.name, total)
		})
	}

	t.Run("glued_sk_proj_164", func(t *testing.T) {
		t.Parallel()
		sec := "sk-proj-" + makeBody(156)
		suffix := strings.Repeat("a", 2000) + " end"
		total := 0
		for off := 16000; off <= 16400; off += 3 {
			txt := strings.Repeat("a", off) + sec + suffix
			total++
			got := runStreamRedactorChunks([]string{txt}, false)
			for i := 0; i+24 <= len(sec); i += 4 {
				if strings.Contains(got, sec[i:i+24]) {
					t.Fatalf("glued_sk_proj_164 off=%d leaked 24B substring %q", off, sec[i:i+24])
				}
			}
		}
		if total != 134 {
			t.Fatalf("glued_sk_proj_164 expected 134 cases, ran %d", total)
		}
		t.Logf("glued_sk_proj_164 verified 0/%d leaks", total)
	})
}

func TestStreamSecretRedactor_HoldSpanCoversRegexSpanPerHoldKind(t *testing.T) {
	// Verify that for every hold kind, the recorded protected hold span is >= the
	// span redacted by ScrubLogSecrets (specifically including commas inside
	// --token and -u/--user values, and non-comma delimiters for env keys and auth tokens).
	cases := []struct {
		name        string
		text        string
		wantHoldSrc holdSource
		secret      string
		mustContain string // exact substring that must lie inside the held span
	}{
		{
			name:        "auth_bearer_with_special_chars",
			text:        "hdr Bearer tok.1_2~3+4/5=6-" + fuzzSecretSample + " end",
			wantHoldSrc: holdSrcAuth,
			secret:      fuzzSecretSample,
			mustContain: "Bearer tok.1_2~3+4/5=6-" + fuzzSecretSample,
		},
		{
			name:        "long_flag_with_comma",
			text:        "run --token abc," + fuzzSecretSample + " end",
			wantHoldSrc: holdSrcLongFlag,
			secret:      fuzzSecretSample,
			mustContain: "--token abc," + fuzzSecretSample,
		},
		{
			name:        "long_flag_eq_with_comma",
			text:        "run --api-key=foo," + fuzzSecretSample + " end",
			wantHoldSrc: holdSrcLongFlag,
			secret:      fuzzSecretSample,
			mustContain: "--api-key=foo," + fuzzSecretSample,
		},
		{
			name:        "long_flag_quoted_with_comma_and_space",
			text:        "run --password 'ab, cd " + fuzzSecretSample + "' end",
			wantHoldSrc: holdSrcLongFlag,
			secret:      fuzzSecretSample,
			mustContain: "--password 'ab, cd " + fuzzSecretSample + "'",
		},
		{
			name:        "user_flag_short_with_comma",
			text:        "curl -u bob:p," + fuzzSecretSample + " end",
			wantHoldSrc: holdSrcUserFlag,
			secret:      fuzzSecretSample,
			mustContain: "-u bob:p," + fuzzSecretSample,
		},
		{
			name:        "header_flag_auth_basic",
			text:        `curl -H "Authorization: Basic ` + fuzzSecretSample + `" https://x`,
			wantHoldSrc: holdSrcHeaderFlag,
			secret:      fuzzSecretSample,
			mustContain: `-H "Authorization: Basic ` + fuzzSecretSample + `"`,
		},
		{
			name:        "header_flag_x_api_key_sq",
			text:        `curl --header 'X-Api-Key: ` + fuzzSecretSample + `' https://x`,
			wantHoldSrc: holdSrcHeaderFlag,
			secret:      fuzzSecretSample,
			mustContain: `--header 'X-Api-Key: ` + fuzzSecretSample + `'`,
		},
		{
			name:        "user_flag_long_with_comma",
			text:        "curl --user=bob:p," + fuzzSecretSample + " end",
			wantHoldSrc: holdSrcUserFlag,
			secret:      fuzzSecretSample,
			mustContain: "--user=bob:p," + fuzzSecretSample,
		},
		{
			name:        "user_flag_quoted",
			text:        "curl --user 'bob:ab " + fuzzSecretSample + "' end",
			wantHoldSrc: holdSrcUserFlag,
			secret:      fuzzSecretSample,
			mustContain: "--user 'bob:ab " + fuzzSecretSample + "'",
		},
		{
			name:        "env_key_comma_delimited",
			text:        "export API_KEY=" + fuzzSecretSample + ",NEXT=ok end",
			wantHoldSrc: holdSrcEnvKey,
			secret:      fuzzSecretSample,
			mustContain: "API_KEY=" + fuzzSecretSample,
		},
		{
			name:        "env_key_quoted_with_escaped_dq_val",
			text:        `export "API_KEY"="foo\"bar ` + fuzzSecretSample + `" end`,
			wantHoldSrc: holdSrcEnvKey,
			secret:      fuzzSecretSample,
			mustContain: `"API_KEY"="foo\"bar ` + fuzzSecretSample + `"`,
		},
		{
			name:        "env_key_single_quoted",
			text:        `'SECRET_TOKEN'=` + fuzzSecretSample + " end",
			wantHoldSrc: holdSrcEnvKey,
			secret:      fuzzSecretSample,
			mustContain: `'SECRET_TOKEN'=` + fuzzSecretSample,
		},
		{
			name:        "json_quoted_key_with_escaped_dq_val",
			text:        `{"password": "foo\"bar ` + fuzzSecretSample + `"} end`,
			wantHoldSrc: holdSrcJSONKey,
			secret:      fuzzSecretSample,
			mustContain: `"password": "foo\"bar ` + fuzzSecretSample + `"`,
		},
		{
			name:        "json_camel_normalized_key",
			text:        `{"privateKey": "` + fuzzSecretSample + `"} end`,
			wantHoldSrc: holdSrcJSONKey,
			secret:      fuzzSecretSample,
			mustContain: `"privateKey": "` + fuzzSecretSample + `"`,
		},
		{
			name:        "json_authorization_key",
			text:        `{"Authorization": "Basic ` + fuzzSecretSample + `"} end`,
			wantHoldSrc: holdSrcJSONKey,
			secret:      fuzzSecretSample,
			mustContain: `"Authorization": "Basic ` + fuzzSecretSample + `"`,
		},
		{
			name:        "yaml_colon_space_key",
			text:        "api_key: " + fuzzSecretSample + " end",
			wantHoldSrc: holdSrcYAMLKey,
			secret:      fuzzSecretSample,
			mustContain: "api_key: " + fuzzSecretSample,
		},
		{
			name:        "yaml_kebab_normalized_key",
			text:        "x-api-key: " + fuzzSecretSample + " end",
			wantHoldSrc: holdSrcYAMLKey,
			secret:      fuzzSecretSample,
			mustContain: "x-api-key: " + fuzzSecretSample,
		},
		{
			name:        "line_eol_auth_sigv4",
			text:        "Authorization: AWS4-HMAC-SHA256 Credential=AKID/2024, Signature=" + fuzzSecretSample + "\nend",
			wantHoldSrc: holdSrcLineEOL,
			secret:      fuzzSecretSample,
			mustContain: "Authorization: AWS4-HMAC-SHA256 Credential=AKID/2024, Signature=" + fuzzSecretSample,
		},
		{
			name:        "line_eol_proxy_auth_digest",
			text:        `Proxy-Authorization: Digest username="bob", response="` + fuzzSecretSample + "\"\nend",
			wantHoldSrc: holdSrcLineEOL,
			secret:      fuzzSecretSample,
			mustContain: `Proxy-Authorization: Digest username="bob", response="` + fuzzSecretSample + `"`,
		},
		{
			name:        "line_eol_yaml_passphrase",
			text:        "  - passphrase: correct horse " + fuzzSecretSample + "\nend",
			wantHoldSrc: holdSrcLineEOL,
			secret:      fuzzSecretSample,
			mustContain: "passphrase: correct horse " + fuzzSecretSample,
		},
		{
			name:        "line_eol_yaml_password",
			text:        "db_password: multi word " + fuzzSecretSample + "\nend",
			wantHoldSrc: holdSrcLineEOL,
			secret:      fuzzSecretSample,
			mustContain: "db_password: multi word " + fuzzSecretSample,
		},
		{
			name:        "long_flag_dq_escaped",
			text:        `run --password "abc\"def ` + fuzzSecretSample + `" end`,
			wantHoldSrc: holdSrcLongFlag,
			secret:      fuzzSecretSample,
			mustContain: `--password "abc\"def ` + fuzzSecretSample + `"`,
		},
		{
			name:        "pem_block",
			text:        "k:\n-----BEGIN RSA PRIVATE KEY-----\nMIIE" + fuzzSecretSample + "\n-----END RSA PRIVATE KEY-----\nend",
			wantHoldSrc: holdSrcPEM,
			secret:      fuzzSecretSample,
			mustContain: "-----BEGIN RSA PRIVATE KEY-----\nMIIE" + fuzzSecretSample + "\n-----END RSA PRIVATE KEY-----",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// 1. Inspect the exact hold source and protected span recorded by the scanner.
			st := newStreamDeltaBuf()
			var out strings.Builder
			sawSrc := holdSrcNone
			for i := 0; i < len(tc.text); i++ {
				st.ingest(tc.text[i:i+1], &out)
				if st.hold != holdNone && sawSrc == holdSrcNone {
					sawSrc = st.holdSrc
				}
			}
			if sawSrc != tc.wantHoldSrc {
				t.Fatalf("expected holdSrc=%d, got %d", tc.wantHoldSrc, sawSrc)
			}
			if len(st.spans) == 0 {
				t.Fatalf("expected completed protected span for %q (hold=%d)", tc.text, st.hold)
			}
			sp := st.spans[0]
			heldText := string(st.buf[sp.start:sp.end])
			if !strings.Contains(heldText, tc.mustContain) {
				t.Fatalf("hold span %q does not cover required regex span %q", heldText, tc.mustContain)
			}
			// Verify ScrubLogSecrets on the held span alone redacts the secret completely.
			if leaked := findLeakedSecretSubstring(redact.ScrubLogSecrets(heldText), tc.secret); leaked != "" {
				t.Fatalf("ScrubLogSecrets on held span %q leaked %q", heldText, leaked)
			}

			// 2. Also verify end-to-end 1-byte-per-delta padded streaming leaks zero bytes.
			pad := strings.Repeat("padding prose text ", 15)
			padded := pad + tc.text + " " + pad
			if tc.wantHoldSrc == holdSrcYAMLKey || tc.wantHoldSrc == holdSrcLineEOL {
				padded = pad + "\n" + tc.text + "\n" + pad
			}
			rng := rand.New(rand.NewSource(7))
			streamOut := runStreamRedactorChunks(chunkStreamText(rng, padded, 0), true)
			if leaked := findLeakedSecretSubstring(streamOut, tc.secret); leaked != "" {
				t.Fatalf("1-byte padded stream leaked %q in %q", leaked, streamOut)
			}
		})
	}

	// Verify attached short value flags (-p / -u with comma) are covered by the 128B carry window.
	for _, attached := range []struct {
		name string
		text string
	}{
		{"attached_short_p_with_comma", "mysql -pabc," + fuzzSecretSample + " end"},
		{"attached_short_u_with_comma", "curl -ubob:p," + fuzzSecretSample + " end"},
	} {
		t.Run(attached.name, func(t *testing.T) {
			pad := strings.Repeat("padding prose text ", 15)
			padded := pad + attached.text + " " + pad
			rng := rand.New(rand.NewSource(9))
			streamOut := runStreamRedactorChunks(chunkStreamText(rng, padded, 0), true)
			if leaked := findLeakedSecretSubstring(streamOut, fuzzSecretSample); leaked != "" {
				t.Fatalf("%s leaked %q in %q", attached.name, leaked, streamOut)
			}
		})
	}
}

func TestStreamSecretRedactor_FailClosedOpenHoldAtFlush(t *testing.T) {
	secret := "TRUNCATED_SECRET_XYZ987654"
	cases := []struct {
		name       string
		chunks     []string
		wantPrefix string
		forbidden  string
	}{
		{
			name:       "truncated_pem_block",
			chunks:     []string{"before\n", "-----BEGIN RSA PRIVATE KEY-----\nMIIE", secret},
			wantPrefix: "before\n",
			forbidden:  secret,
		},
		{
			name:       "truncated_open_quoted_password",
			chunks:     []string{"before ", "--password 'abc ", secret},
			wantPrefix: "before ",
			forbidden:  secret,
		},
		{
			name:       "truncated_open_quoted_user_flag",
			chunks:     []string{"before curl ", "--user 'bob:", secret},
			wantPrefix: "before curl ",
			forbidden:  secret,
		},
		{
			name:       "truncated_in_val_short_bearer",
			chunks:     []string{"before ", "Bearer ", "abcde"},
			wantPrefix: "before ",
			forbidden:  "abcde",
		},
		{
			name:       "truncated_in_val_token_flag",
			chunks:     []string{"before ", "--token ", secret},
			wantPrefix: "before ",
			forbidden:  secret,
		},
		{
			name:       "truncated_in_val_env_colon",
			chunks:     []string{"before\n", "MY_SECRET: ", secret},
			wantPrefix: "before\n",
			forbidden:  secret,
		},
	}

	for _, tc := range cases {
		for _, endWithRunEnd := range []bool{false, true} {
			mode := "Flush"
			if endWithRunEnd {
				mode = "run_end"
			}
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				out := runStreamRedactorChunks(tc.chunks, endWithRunEnd)
				if strings.Contains(out, tc.forbidden) {
					t.Fatalf("%s (%s) leaked %q in %q", tc.name, mode, tc.forbidden, out)
				}
				if !strings.Contains(out, "[redacted]") {
					t.Fatalf("%s (%s) expected fail-closed [redacted], got %q", tc.name, mode, out)
				}
				if !strings.HasPrefix(out, tc.wantPrefix) {
					t.Fatalf("%s (%s) lost safe prefix %q in %q", tc.name, mode, tc.wantPrefix, out)
				}
			})
		}
	}

	// When zero value bytes arrived (holdAwaitSep / holdAwaitVal), Flush should not falsely redact safe text.
	for _, safe := range []struct {
		name string
		text string
	}{
		{"await_sep_no_value", "check API_KEY   "},
		{"await_val_no_value", "run --token   "},
	} {
		t.Run(safe.name, func(t *testing.T) {
			out := runStreamRedactorChunks([]string{safe.text}, false)
			if out != safe.text {
				t.Fatalf("expected untouched %q when no value bytes arrived, got %q", safe.text, out)
			}
		})
	}
}

func TestStreamSecretRedactor_EverySharedRedactFlagAndKeyOpensHold(t *testing.T) {
	// Verify every sensitive long flag in redact.SensitiveLongFlags opens a hold rule.
	for _, f := range redact.SensitiveLongFlags {
		for _, delim := range []string{" ", "="} {
			r := newStreamSecretRedactor()
			text := "cmd --" + f + delim + strings.Repeat(" ", 200)
			r.Process(AgentStreamEvent{
				Seq:     1,
				Type:    StreamEventTextDelta,
				AgentID: "agt_hold",
				Text:    text,
			})
			st := r.pending[streamDeltaKey{evType: StreamEventTextDelta}]
			if st == nil || st.hold == holdNone {
				t.Fatalf("long flag --%s%q failed to open hold rule", f, delim)
			}
		}
	}

	// Verify every sensitive user flag in redact.SensitiveUserFlags opens a hold rule.
	for _, f := range redact.SensitiveUserFlags {
		r := newStreamSecretRedactor()
		r.Process(AgentStreamEvent{
			Seq:     1,
			Type:    StreamEventTextDelta,
			AgentID: "agt_hold",
			Text:    "curl " + f + strings.Repeat(" ", 200),
		})
		st := r.pending[streamDeltaKey{evType: StreamEventTextDelta}]
		if st == nil || st.hold == holdNone {
			t.Fatalf("user flag %s failed to open hold rule", f)
		}
	}

	// Verify every sensitive env key substring in redact.SensitiveEnvKeySubstrings opens a hold rule.
	for _, sub := range redact.SensitiveEnvKeySubstrings {
		r := newStreamSecretRedactor()
		r.Process(AgentStreamEvent{
			Seq:     1,
			Type:    StreamEventTextDelta,
			AgentID: "agt_hold",
			Text:    "MY_" + sub + " =" + strings.Repeat(" ", 200),
		})
		st := r.pending[streamDeltaKey{evType: StreamEventTextDelta}]
		if st == nil || st.hold == holdNone {
			t.Fatalf("env key substring %s failed to open hold rule", sub)
		}
	}

	// Verify every auth keyword in redact.SensitiveAuthKeywords opens a hold rule.
	for _, kw := range redact.SensitiveAuthKeywords {
		r := newStreamSecretRedactor()
		r.Process(AgentStreamEvent{
			Seq:     1,
			Type:    StreamEventTextDelta,
			AgentID: "agt_hold",
			Text:    "Authorization: " + kw + strings.Repeat(" ", 200),
		})
		st := r.pending[streamDeltaKey{evType: StreamEventTextDelta}]
		if st == nil || st.hold == holdNone {
			t.Fatalf("auth keyword %s failed to open hold rule", kw)
		}
	}
}

func TestStreamSecretRedactor_CarryWindowCoversSingleTokenSecretsAndStreamsBeyondWindow(t *testing.T) {
	// The 128B fixed carry window covers realistic single-token secrets (multi-token
	// constructs with unbounded gaps/quotes/PEM bodies are covered by the hold rules).
	singleTokenConstructs := []struct {
		name string
		raw  string
	}{
		{"anthropic_key", "sk-ant-api03-" + strings.Repeat("A", 95)},
		{"openai_proj_key", "sk-proj-" + strings.Repeat("B", 48)},
		{"google_aiza_key", "AIza" + strings.Repeat("C", 35)},
		{"github_classic_pat", "ghp_" + strings.Repeat("D", 36)},
		{"github_fine_pat", "github_pat_" + strings.Repeat("E", 82)},
		{"aws_akia", "AKIAIOSFODNN7EXAMPLE"},
		{"slack_token", "xoxb-" + strings.Repeat("1", 50)},
		{"url_userinfo", "https://deploy:" + strings.Repeat("H", 40) + "@git.example.com/repo.git"},
		{"attached_short_pass", "-p" + strings.Repeat("L", 40)},
		{"attached_short_user", "-uadmin:" + strings.Repeat("M", 40)},
		{"hold_id", "hld_12345678-1234-1234-1234-1234567890ab"},
		{"host_bundle_path", "/home/u/.local/share/yoke/remote-workspace-objects/ws_1/snap_1.bundle"},
	}

	for _, tc := range singleTokenConstructs {
		if len(tc.raw) > streamCarryWindowBytes {
			t.Fatalf("single-token construct %s length %d exceeds streamCarryWindowBytes (%d)", tc.name, len(tc.raw), streamCarryWindowBytes)
		}
		scrubbed := redact.ScrubLogSecrets(tc.raw)
		if scrubbed == tc.raw {
			t.Fatalf("single-token construct %s was not matched by ScrubLogSecrets: %q", tc.name, tc.raw)
		}
	}

	// Short text (<128B) stays buffered until Flush/run_end; real output (>128B) streams incrementally before run_end.
	red := newStreamSecretRedactor()
	shortOut := red.Process(AgentStreamEvent{
		Seq:     1,
		Type:    StreamEventTextDelta,
		AgentID: "agt_win",
		Text:    "short reply ",
	})
	if len(shortOut) != 0 {
		t.Fatalf("expected short reply (<%dB) to remain held in carry window, got %+v", streamCarryWindowBytes, shortOut)
	}

	var preRunEnd strings.Builder
	for i := 2; i <= 12; i++ {
		evs := red.Process(AgentStreamEvent{
			Seq:     int64(i),
			Type:    StreamEventTextDelta,
			AgentID: "agt_win",
			Text:    "streaming chunk words ",
		})
		for _, ev := range evs {
			preRunEnd.WriteString(ev.Text)
		}
	}
	if preRunEnd.Len() == 0 {
		t.Fatalf("expected output exceeding %dB carry window to stream before run_end", streamCarryWindowBytes)
	}
	for _, ev := range red.Flush() {
		preRunEnd.WriteString(ev.Text)
	}
	if !strings.HasPrefix(preRunEnd.String(), "short reply ") {
		t.Fatalf("flushed stream missing prefix: %q", preRunEnd.String())
	}
}

func TestStreamSecretRedactor_InterleavedStreamsZeroLeaks(t *testing.T) {
	// Regression test for independent per-stream buffers: interleaving text_delta,
	// thought_delta, tool_chunk (across distinct call IDs), and concurrent metadata
	// events must NEVER prematurely flush another stream's held tail unscrubbed,
	// must flush a tool's chunk stream on its own tool_end without flushing other
	// streams, and must preserve monotonic non-decreasing SSE Seq ordering.
	t.Run("exact_api_key_interleaved_with_thought", func(t *testing.T) {
		r := newStreamSecretRedactor()
		events := []AgentStreamEvent{
			{Epoch: "ep1", Seq: 1, Type: StreamEventTextDelta, AgentID: "agt_1", Text: "API_KEY="},
			{Epoch: "ep1", Seq: 2, Type: StreamEventThoughtDelta, AgentID: "agt_1", Text: "thinking..."},
			{Epoch: "ep1", Seq: 3, Type: StreamEventTextDelta, AgentID: "agt_1", Text: "hunter2secret"},
			{Epoch: "ep1", Seq: 4, Type: StreamEventRunEnd, AgentID: "agt_1"},
		}
		var emitted []AgentStreamEvent
		for _, ev := range events {
			emitted = append(emitted, r.Process(ev)...)
		}
		emitted = append(emitted, r.Flush()...)

		var lastSeq int64
		var textOut, thoughtOut strings.Builder
		for _, ev := range emitted {
			if ev.Seq < lastSeq {
				t.Fatalf("non-monotonic Seq: got %d after %d (events=%+v)", ev.Seq, lastSeq, emitted)
			}
			lastSeq = ev.Seq
			if strings.Contains(ev.Text, "hunter2secret") {
				t.Fatalf("leaked secret in frame %+v", ev)
			}
			switch ev.Type {
			case StreamEventTextDelta:
				textOut.WriteString(ev.Text)
			case StreamEventThoughtDelta:
				thoughtOut.WriteString(ev.Text)
			}
		}
		if textOut.String() != "API_KEY=[redacted]" {
			t.Fatalf("text_delta=%q, want %q", textOut.String(), "API_KEY=[redacted]")
		}
		if thoughtOut.String() != "thinking..." {
			t.Fatalf("thought_delta=%q, want %q", thoughtOut.String(), "thinking...")
		}
	})

	t.Run("all_secret_constructs_across_interleaved_streams_and_tool_end", func(t *testing.T) {
		sec1 := "Hunter2TextSec111"
		sec2 := "Hunter2ThoughtSec222"
		sec3 := "Hunter2ToolOneSec333"
		sec4 := "Hunter2ToolTwoSec444"
		sec5 := "Hunter2PemSec555"
		allSecrets := []string{sec1, sec2, sec3, sec4, sec5}

		r := newStreamSecretRedactor()
		seq := int64(0)
		nextSeq := func() int64 {
			seq++
			return seq
		}
		var emitted []AgentStreamEvent
		send := func(ev AgentStreamEvent) {
			ev.Epoch = "ep1"
			ev.Seq = nextSeq()
			ev.AgentID = "agt_multi"
			emitted = append(emitted, r.Process(ev)...)
		}

		// Open secrets simultaneously across 4 independent streams (text, thought, call_1, call_2).
		send(AgentStreamEvent{Type: StreamEventTextDelta, Text: "Authorization: Bearer "})
		send(AgentStreamEvent{Type: StreamEventThoughtDelta, Text: `cmd --password 'abc `})
		send(AgentStreamEvent{Type: StreamEventToolStart, CallID: "call_1", ToolName: "bash"})
		send(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "call_1", Text: `{"api_key": "sk-ant-`})
		send(AgentStreamEvent{Type: StreamEventToolStart, CallID: "call_2", ToolName: "bash"})
		send(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "call_2", Text: "-----BEGIN RSA PRIVATE KEY-----\nMIIE"})
		// Concurrent metadata events must NOT prematurely flush any open stream.
		send(AgentStreamEvent{Type: StreamEventLifecycle, Phase: PhaseActive})
		send(AgentStreamEvent{Type: StreamEventAudit, Text: "heartbeat"})
		send(AgentStreamEvent{Type: StreamEventSubmission, Text: "steer"})
		// Complete call_1 secret and emit tool_end(call_1): call_1 must flush BEFORE tool_end(call_1),
		// while text_delta, thought_delta, and call_2 remain buffered!
		send(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "call_1", Text: sec3 + `"}`})
		send(AgentStreamEvent{Type: StreamEventToolEnd, CallID: "call_1", ToolName: "bash", Text: "done"})

		// Verify call_1 chunk was flushed before tool_end(call_1) and other streams are still buffered.
		sawCall1Chunk := false
		sawCall1End := false
		for _, ev := range emitted {
			if ev.Type == StreamEventToolChunk && ev.CallID == "call_1" {
				if sawCall1End {
					t.Fatalf("call_1 tool_chunk emitted AFTER tool_end(call_1)")
				}
				sawCall1Chunk = true
			}
			if ev.Type == StreamEventToolEnd && ev.CallID == "call_1" {
				sawCall1End = true
			}
		}
		if !sawCall1Chunk || !sawCall1End {
			t.Fatalf("expected call_1 chunk before tool_end(call_1), sawChunk=%v sawEnd=%v", sawCall1Chunk, sawCall1End)
		}

		// Now finish the remaining streams (including long prose on thought_delta to force a mid-stream flush
		// with higher Seq than buffered text_delta, testing monotonic Seq clamping!).
		send(AgentStreamEvent{Type: StreamEventTextDelta, Text: sec1 + ` and --password "x\"` + sec4 + `" done`})
		send(AgentStreamEvent{Type: StreamEventThoughtDelta, Text: sec2 + "' " + strings.Repeat("safe thought words ", 15)})
		send(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "call_2", Text: sec5 + "\n-----END RSA PRIVATE KEY-----\nok"})
		send(AgentStreamEvent{Type: StreamEventToolEnd, CallID: "call_2", ToolName: "bash", Text: "ok"})
		send(AgentStreamEvent{Type: StreamEventRunEnd})
		emitted = append(emitted, r.Flush()...)

		var lastSeq int64
		byKey := make(map[streamDeltaKey]*strings.Builder)
		for _, ev := range emitted {
			if ev.Seq < lastSeq {
				t.Fatalf("non-monotonic Seq: got %d after %d", ev.Seq, lastSeq)
			}
			lastSeq = ev.Seq
			for _, sec := range allSecrets {
				if leaked := findLeakedSecretSubstring(ev.Text, sec); leaked != "" {
					t.Fatalf("leaked %q in frame %+v", leaked, ev)
				}
			}
			if isDeltaStreamEvent(ev.Type) {
				k := streamDeltaKey{evType: ev.Type, callID: ev.CallID}
				if byKey[k] == nil {
					byKey[k] = &strings.Builder{}
				}
				byKey[k].WriteString(ev.Text)
			}
		}

		// Verify exact oracle equality on independent tool_chunk streams, and zero secret
		// leaks + [redacted] on mid-turn flushed text_delta / thought_delta streams.
		exactExpected := map[streamDeltaKey]string{
			{evType: StreamEventToolChunk, callID: "call_1"}: `{"api_key": "sk-ant-` + sec3 + `"}`,
			{evType: StreamEventToolChunk, callID: "call_2"}: "-----BEGIN RSA PRIVATE KEY-----\nMIIE" + sec5 + "\n-----END RSA PRIVATE KEY-----\nok",
		}
		for k, rawIn := range exactExpected {
			got := ""
			if b := byKey[k]; b != nil {
				got = b.String()
			}
			want := redact.ScrubLogSecrets(rawIn)
			if got != want {
				t.Fatalf("stream %+v mismatch:\n got=%q\nwant=%q", k, got, want)
			}
		}
		for _, k := range []streamDeltaKey{
			{evType: StreamEventTextDelta},
			{evType: StreamEventThoughtDelta},
		} {
			got := ""
			if b := byKey[k]; b != nil {
				got = b.String()
			}
			if !strings.Contains(got, "[redacted]") {
				t.Fatalf("stream %+v missing [redacted] in %q", k, got)
			}
			for _, sec := range allSecrets {
				if leaked := findLeakedSecretSubstring(got, sec); leaked != "" {
					t.Fatalf("stream %+v leaked %q in %q", k, leaked, got)
				}
			}
		}
	})

	t.Run("chronological_ordering_and_thought_text_interleave", func(t *testing.T) {
		// text(1) -> tool_start(2) -> tool_chunk(3) -> tool_end(4) -> text(5) -> run_end(6)
		// must emit strictly in chronological order.
		r := newStreamSecretRedactor()
		evs := []AgentStreamEvent{
			{Epoch: "ep1", Seq: 1, Type: StreamEventTextDelta, AgentID: "agt_ord", Text: "Let me run the tests."},
			{Epoch: "ep1", Seq: 2, Type: StreamEventToolStart, AgentID: "agt_ord", CallID: "c1", ToolName: "bash"},
			{Epoch: "ep1", Seq: 3, Type: StreamEventToolChunk, AgentID: "agt_ord", CallID: "c1", Text: "PASS\n"},
			{Epoch: "ep1", Seq: 4, Type: StreamEventToolEnd, AgentID: "agt_ord", CallID: "c1", ToolName: "bash"},
			{Epoch: "ep1", Seq: 5, Type: StreamEventTextDelta, AgentID: "agt_ord", Text: " All green."},
			{Epoch: "ep1", Seq: 6, Type: StreamEventRunEnd, AgentID: "agt_ord"},
		}
		var out []AgentStreamEvent
		for _, ev := range evs {
			out = append(out, r.Process(ev)...)
		}
		out = append(out, r.Flush()...)

		wantTypes := []AgentStreamEventType{
			StreamEventTextDelta,
			StreamEventToolStart,
			StreamEventToolChunk,
			StreamEventToolEnd,
			StreamEventTextDelta,
			StreamEventRunEnd,
		}
		if len(out) != len(wantTypes) {
			t.Fatalf("got %d events (%+v), want %d", len(out), out, len(wantTypes))
		}
		for i, wt := range wantTypes {
			if out[i].Type != wt || out[i].Seq != int64(i+1) {
				t.Fatalf("event[%d] = (%d, %s, %q), want (%d, %s)", i, out[i].Seq, out[i].Type, out[i].Text, i+1, wt)
			}
		}
		if out[0].Text != "Let me run the tests." || out[2].Text != "PASS\n" || out[4].Text != " All green." {
			t.Fatalf("unexpected texts: %q, %q, %q", out[0].Text, out[2].Text, out[4].Text)
		}

		// thought(1) -> text(2) -> thought(3) -> run_end(4) must preserve chronological order.
		r2 := newStreamSecretRedactor()
		evs2 := []AgentStreamEvent{
			{Epoch: "ep1", Seq: 1, Type: StreamEventThoughtDelta, AgentID: "agt_ord", Text: "thinking A"},
			{Epoch: "ep1", Seq: 2, Type: StreamEventTextDelta, AgentID: "agt_ord", Text: "answer B"},
			{Epoch: "ep1", Seq: 3, Type: StreamEventThoughtDelta, AgentID: "agt_ord", Text: " thinking C"},
			{Epoch: "ep1", Seq: 4, Type: StreamEventRunEnd, AgentID: "agt_ord"},
		}
		var out2 []AgentStreamEvent
		for _, ev := range evs2 {
			out2 = append(out2, r2.Process(ev)...)
		}
		out2 = append(out2, r2.Flush()...)
		wantTypes2 := []AgentStreamEventType{
			StreamEventThoughtDelta,
			StreamEventTextDelta,
			StreamEventThoughtDelta,
			StreamEventRunEnd,
		}
		if len(out2) != len(wantTypes2) {
			t.Fatalf("thought/text interleave got %d events (%+v), want %d", len(out2), out2, len(wantTypes2))
		}
		for i, wt := range wantTypes2 {
			if out2[i].Type != wt || out2[i].Seq != int64(i+1) {
				t.Fatalf("interleave[%d] = (%d, %s, %q), want (%d, %s)", i, out2[i].Seq, out2[i].Type, out2[i].Text, i+1, wt)
			}
		}
	})

	t.Run("hub_assigns_unique_monotonic_seqs_on_flush", func(t *testing.T) {
		hub := newAgentEventHub(64, 128)
		defer hub.closeAll()
		ch, unsub := hub.subscribe("agt_seq", "", 0, 64)
		defer unsub()

		_, _ = hub.publish(AgentStreamEvent{Type: StreamEventTextDelta, AgentID: "agt_seq", Text: "short text"})
		_, _ = hub.publish(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c1", AgentID: "agt_seq", Text: strings.Repeat("tool prose ", 20)})
		_, _ = hub.publish(AgentStreamEvent{Type: StreamEventRunEnd, AgentID: "agt_seq"})

		var got []AgentStreamEvent
		for len(got) < 4 {
			select {
			case ev := <-ch:
				got = append(got, ev)
				if ev.Type == StreamEventRunEnd {
					goto done
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("timed out waiting for hub events (got %d)", len(got))
			}
		}
	done:
		var prev int64
		for _, ev := range got {
			if ev.Seq != prev+1 {
				t.Fatalf("non-contiguous hub seq: got %d after %d in %+v", ev.Seq, prev, got)
			}
			prev = ev.Seq
		}
	})
}

func TestStreamSecretRedactor_UsageJSONNoNewlineOracle(t *testing.T) {
	// Usage JSON / YAML numeric metadata at EOF with NO trailing newline must NEVER
	// trigger fail-closed over-redaction under either single-delta or 1-byte-per-delta chunking.
	samples := []string{
		`{"input_tokens":123}`,
		`{"input_tokens":123,"output_tokens":45,"cache_read_input_tokens":0}`,
		`"max_tokens": 4096, "x": 1`,
		`{"has_password": true, "secret": null, "api_key": ""}`,
		`input_tokens: 42`,
		`BYPASS=1 COMPASS=north PASSAGE="hello"`,
	}
	rng := rand.New(rand.NewSource(93))
	for _, s := range samples {
		want := redact.ScrubLogSecrets(s)
		if want != s {
			t.Fatalf("whole-string ScrubLogSecrets altered safe sample %q -> %q", s, want)
		}
		for _, endWithRunEnd := range []bool{false, true} {
			gotSingle := runStreamRedactorChunks([]string{s}, endWithRunEnd)
			if gotSingle != want {
				t.Fatalf("single-delta (run_end=%v) mismatch for %q:\n got=%q\nwant=%q", endWithRunEnd, s, gotSingle, want)
			}
			gotBytewise := runStreamRedactorChunks(chunkStreamText(rng, s, 0), endWithRunEnd)
			if gotBytewise != want {
				t.Fatalf("1-byte-per-delta (run_end=%v) mismatch for %q:\n got=%q\nwant=%q", endWithRunEnd, s, gotBytewise, want)
			}
		}
	}
}

func TestStreamSecretRedactor_MaxOpenBuffersCap64(t *testing.T) {
	// Opening 250 distinct tool_chunk call IDs without tool_end must cap active
	// buffers at maxOpenStreamBuffers (64) and evict oldest holds fail-closed with 0 leaks.
	secret := "CAP64_SECRET_TOKEN_99887766"
	r := newStreamSecretRedactor()
	var emitted []AgentStreamEvent
	for i := 0; i < 250; i++ {
		callID := "call_" + strings.Repeat("0", 3) + string(rune('a'+(i%26))) + "_" + string(rune('0'+(i/26)))
		evs := r.Process(AgentStreamEvent{
			Epoch:   "ep_cap",
			Seq:     int64(i + 1),
			Type:    StreamEventToolChunk,
			CallID:  callID,
			AgentID: "agt_cap",
			Text:    "prefix --password '" + secret + " " + strings.Repeat("x", 512),
		})
		emitted = append(emitted, evs...)
		if len(r.pending) > maxOpenStreamBuffers {
			t.Fatalf("iter=%d active buffers=%d exceeds cap %d", i, len(r.pending), maxOpenStreamBuffers)
		}
	}
	emitted = append(emitted, r.Flush()...)
	if len(r.pending) != 0 {
		t.Fatalf("after Flush active buffers=%d, want 0", len(r.pending))
	}
	redactedCount := 0
	for _, ev := range emitted {
		if leaked := findLeakedSecretSubstring(ev.Text, secret); leaked != "" {
			t.Fatalf("buffer cap eviction leaked %q in %q", leaked, ev.Text)
		}
		if strings.Contains(ev.Text, "[redacted]") {
			redactedCount++
		}
	}
	if redactedCount < 250 {
		t.Fatalf("expected >= 250 fail-closed [redacted] emissions, got %d", redactedCount)
	}
}

func TestStreamSecretRedactor_EvictionTombstonesZeroTailLeaks(t *testing.T) {
	// Permanent regression tests for B1:
	//  1. Evict holdNone buffers first before any active-hold buffer.
	//  2. When all 64 buffers hold active secrets and an active-hold buffer IS evicted,
	//     retain a fixed-size tombstone so subsequent deltas on that stream absorb/redact
	//     the secret tail with zero leaks.
	//  3. Cap tombstones at maxStreamTombstones (4096) and fail closed on overflow.
	secret := "hunter2Xk7PlmQzSECRETTAIL"

	run := func(evs []AgentStreamEvent) []AgentStreamEvent {
		r := newStreamSecretRedactor()
		var out []AgentStreamEvent
		for _, ev := range evs {
			out = append(out, r.Process(ev)...)
		}
		return append(out, r.Flush()...)
	}

	t.Run("tool_chunk_eviction_by_64_holdNone_and_64_active_holds", func(t *testing.T) {
		for _, fillWithHold := range []bool{false, true} {
			name := "holdNone_fillers"
			if fillWithHold {
				name = "active_hold_fillers"
			}
			t.Run(name, func(t *testing.T) {
				var evs []AgentStreamEvent
				evs = append(evs, AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c0", Text: "export API_TOKEN=" + secret[:7]})
				for i := 1; i <= 64; i++ {
					txt := "x"
					if fillWithHold {
						txt = "--password 'hold_filler_"
					}
					evs = append(evs, AgentStreamEvent{Type: StreamEventToolChunk, CallID: fmt.Sprintf("c%d", i), Text: txt})
				}
				evs = append(evs, AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c0", Text: secret[7:] + " done\n"})
				evs = append(evs, AgentStreamEvent{Type: StreamEventToolEnd, CallID: "c0"})
				out := run(evs)
				var c0 strings.Builder
				for _, e := range out {
					if e.CallID == "c0" {
						c0.WriteString(e.Text)
					}
				}
				if leaked := findLeakedSecretSubstring(c0.String(), secret); leaked != "" {
					t.Fatalf("leaked %q in c0=%q", leaked, c0.String())
				}
				if !strings.Contains(c0.String(), "[redacted]") || !strings.Contains(c0.String(), "done\n") {
					t.Fatalf("unexpected c0 output: %q", c0.String())
				}
			})
		}
	})

	t.Run("text_stream_bearer_evicted_by_64_tool_chunks", func(t *testing.T) {
		for _, fillWithHold := range []bool{false, true} {
			var evs []AgentStreamEvent
			evs = append(evs, AgentStreamEvent{Type: StreamEventTextDelta, Text: "Use Authorization: Bearer " + secret[:7]})
			for i := 1; i <= 64; i++ {
				txt := "x"
				if fillWithHold {
					txt = "--token open_"
				}
				evs = append(evs, AgentStreamEvent{Type: StreamEventToolChunk, CallID: fmt.Sprintf("c%d", i), Text: txt})
			}
			evs = append(evs, AgentStreamEvent{Type: StreamEventTextDelta, Text: secret[7:] + " ok"})
			evs = append(evs, AgentStreamEvent{Type: StreamEventRunEnd})
			out := run(evs)
			var tx strings.Builder
			for _, e := range out {
				if e.Type == StreamEventTextDelta {
					tx.WriteString(e.Text)
				}
			}
			if leaked := findLeakedSecretSubstring(tx.String(), secret); leaked != "" {
				t.Fatalf("fillWithHold=%v leaked %q in %q", fillWithHold, leaked, tx.String())
			}
			if !strings.Contains(tx.String(), "[redacted]") || !strings.Contains(tx.String(), " ok") {
				t.Fatalf("fillWithHold=%v unexpected text=%q", fillWithHold, tx.String())
			}
		}
	})

	t.Run("flushMidTurn_continuation_evicted_by_64_tool_starts_and_chunks", func(t *testing.T) {
		var evs []AgentStreamEvent
		evs = append(evs, AgentStreamEvent{Type: StreamEventTextDelta, Text: "API_KEY=" + secret[:6]})
		for i := 1; i <= 64; i++ {
			cid := fmt.Sprintf("c%d", i)
			evs = append(evs, AgentStreamEvent{Type: StreamEventToolStart, CallID: cid})
			evs = append(evs, AgentStreamEvent{Type: StreamEventToolChunk, CallID: cid, Text: "--token open_"})
		}
		evs = append(evs, AgentStreamEvent{Type: StreamEventTextDelta, Text: secret[6:] + " ok"})
		evs = append(evs, AgentStreamEvent{Type: StreamEventRunEnd})
		out := run(evs)
		var tx strings.Builder
		for _, e := range out {
			if e.Type == StreamEventTextDelta {
				tx.WriteString(e.Text)
			}
		}
		if leaked := findLeakedSecretSubstring(tx.String(), secret); leaked != "" {
			t.Fatalf("evicted continuation leaked %q in %q", leaked, tx.String())
		}
		if !strings.Contains(tx.String(), "[redacted]") || !strings.Contains(tx.String(), " ok") {
			t.Fatalf("unexpected continuation text=%q", tx.String())
		}
	})

	t.Run("tombstone_cap_4096_overflow_fails_closed", func(t *testing.T) {
		r := newStreamSecretRedactor()
		r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c_first", Text: "API_KEY=" + secret[:6]})
		// Trigger > maxStreamTombstones active-hold evictions.
		total := maxOpenStreamBuffers + maxStreamTombstones + 10
		for i := 0; i < total; i++ {
			r.Process(AgentStreamEvent{
				Type:   StreamEventToolChunk,
				CallID: fmt.Sprintf("c_ovf_%d", i),
				Text:   "API_KEY=fill",
			})
			if len(r.pending) > maxOpenStreamBuffers {
				t.Fatalf("active buffers %d > %d", len(r.pending), maxOpenStreamBuffers)
			}
			if len(r.tombstones) > maxStreamTombstones {
				t.Fatalf("tombstones %d > %d", len(r.tombstones), maxStreamTombstones)
			}
		}
		if !r.tombstoneOverflowed {
			t.Fatalf("expected tombstoneOverflowed=true after %d active-hold streams", total)
		}
		// Now send the tail of c_first (whose tombstone was evicted) -> must STILL fail closed to EOL!
		var tailOut strings.Builder
		for _, ev := range r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c_first", Text: secret[6:] + " tail_words\nsafe_next_line"}) {
			if ev.CallID == "c_first" {
				tailOut.WriteString(ev.Text)
			}
		}
		for _, ev := range r.Flush() {
			if ev.CallID == "c_first" {
				tailOut.WriteString(ev.Text)
			}
		}
		if leaked := findLeakedSecretSubstring(tailOut.String(), secret); leaked != "" {
			t.Fatalf("overflowed tombstone leaked %q in %q", leaked, tailOut.String())
		}
		if !strings.Contains(tailOut.String(), "[redacted]") || !strings.Contains(tailOut.String(), "safe_next_line") {
			t.Fatalf("expected fail-closed [redacted] + safe_next_line, got %q", tailOut.String())
		}
	})
}

func TestStreamSecretRedactor_LineStartYAMLAndMidLineProse(t *testing.T) {
	// S3: mid-line prose with colon-space MUST NOT be redacted (even when a mid-line
	// flush lands immediately before the word!), while line-start YAML keys (including
	// leading spaces / list bullets split across \n chunks) MUST be redacted.
	proseCases := []string{
		"The token: expired yesterday",
		"Note on the password: it's hashed with bcrypt.",
		"See the secret: later",
		"Check authorization: ok",
		strings.Repeat("lorem ipsum dolor ", 15) + "The token: expired yesterday and more text",
		strings.Repeat("lorem ipsum dolor ", 15) + "Note on the password: it's hashed with bcrypt. Done.",
	}
	rng := rand.New(rand.NewSource(333))
	for _, p := range proseCases {
		want := redact.ScrubLogSecrets(p)
		if want != p {
			t.Fatalf("whole-string ScrubLogSecrets falsely redacted prose %q -> %q", p, want)
		}
		for _, chunks := range [][]string{{p}, chunkStreamText(rng, p, 0), chunkStreamText(rng, p, 1)} {
			got := runStreamRedactorChunks(chunks, true)
			if got != want {
				t.Fatalf("streaming falsely redacted prose:\n in =%q\n got=%q\nwant=%q", p, got, want)
			}
		}
	}

	yamlCases := []struct {
		text   string
		secret string
	}{
		{"api_key: " + fuzzSecretSample + "\nnext: ok", fuzzSecretSample},
		{"header line\n  - password: " + fuzzSecretSample + "\nnext: ok", fuzzSecretSample},
		{"header line\n  x-api-key: \"" + fuzzSecretSample + "\"\nnext: ok", fuzzSecretSample},
		{strings.Repeat("prose ", 40) + "\napi_key: " + fuzzSecretSample + "\n" + strings.Repeat("tail ", 40), fuzzSecretSample},
	}
	for _, tc := range yamlCases {
		want := redact.ScrubLogSecrets(tc.text)
		if strings.Contains(want, tc.secret) {
			t.Fatalf("whole-string ScrubLogSecrets did not redact YAML %q -> %q", tc.text, want)
		}
		for _, chunks := range [][]string{{tc.text}, chunkStreamText(rng, tc.text, 0), chunkStreamText(rng, tc.text, 1)} {
			got := runStreamRedactorChunks(chunks, true)
			if got != want {
				t.Fatalf("streaming YAML mismatch:\n got=%q\nwant=%q", got, want)
			}
		}
	}
}

func TestStreamSecretRedactor_EOLAuthHeadersAndYAMLPasswords(t *testing.T) {
	// S4: line-start Authorization / Proxy-Authorization headers and line-start YAML
	// *PASSWORD* / *PASSPHRASE* keys redact unquoted multi-word values to end-of-line,
	// while safe numeric/boolean/null scalars remain intact.
	sec := "hunter2SigV4Tail99"
	cases := []struct {
		name      string
		in        string
		forbidden []string
		wantSub   []string
	}{
		{
			name:      "auth_apikey_multiword",
			in:        "Authorization: ApiKey abc " + sec + "\nnext: ok",
			forbidden: []string{"ApiKey", "abc", sec},
			wantSub:   []string{"Authorization: [redacted]\nnext: ok"},
		},
		{
			name:      "auth_aws_sigv4",
			in:        "Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/2024, SignedHeaders=host, Signature=" + sec + "\nHost: s3.example.com",
			forbidden: []string{"AWS4-HMAC-SHA256", "AKIAIOSFODNN7EXAMPLE", sec},
			wantSub:   []string{"Authorization: [redacted]\nHost: s3.example.com"},
		},
		{
			name:      "proxy_auth_digest",
			in:        `Proxy-Authorization: Digest username="bob", response="` + sec + "\"\nHost: proxy.local",
			forbidden: []string{"Digest", "bob", sec},
			wantSub:   []string{"Proxy-Authorization: [redacted]\nHost: proxy.local"},
		},
		{
			name:      "yaml_passphrase_multiword",
			in:        "config:\n  passphrase: correct horse battery " + sec + "\n  mode: strict",
			forbidden: []string{"correct", "horse", "battery", sec},
			wantSub:   []string{"  passphrase: [redacted]\n  mode: strict"},
		},
		{
			name:      "yaml_db_password_multiword",
			in:        "  - db_password: my multi word " + sec + "\n  - host: localhost",
			forbidden: []string{"my multi", "multi word", sec},
			wantSub:   []string{"  - db_password: [redacted]\n  - host: localhost"},
		},
		{
			name:      "yaml_safe_password_booleans_and_numbers",
			in:        "has_password: true\npassword: null\npassword_min_length: 12\ncredentials: {}",
			forbidden: []string{"[redacted]"},
			wantSub:   []string{"has_password: true", "password: null", "password_min_length: 12", "credentials: {}"},
		},
	}

	rng := rand.New(rand.NewSource(444))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := redact.ScrubLogSecrets(tc.in)
			for _, bad := range tc.forbidden {
				if strings.Contains(want, bad) {
					t.Fatalf("whole-string leaked %q in %q", bad, want)
				}
			}
			for _, sub := range tc.wantSub {
				if !strings.Contains(want, sub) {
					t.Fatalf("whole-string missing %q in %q", sub, want)
				}
			}
			chunkSets := [][]string{
				{tc.in},
				chunkStreamText(rng, tc.in, 0),
			}
			for i := 0; i < 20; i++ {
				chunkSets = append(chunkSets, chunkStreamText(rng, tc.in, 1))
			}
			for ci, ch := range chunkSets {
				got := runStreamRedactorChunks(ch, ci%2 == 0)
				if got != want {
					t.Fatalf("chunkSet[%d] mismatch:\n got=%q\nwant=%q", ci, got, want)
				}
			}
		})
	}
}

func TestAgentEventHub_ReconnectSimulatorZeroLeaksZeroLossesZeroDuplicates(t *testing.T) {
	// Permanent reconnect simulator: publish a realistic turn with secrets split across
	// text_delta, thought_delta, tool_start, tool_chunk, tool_end, and run_end into
	// agentEventHub (redacting ONCE at publish with unique ch.seq per emitted frame),
	// then simulate reconnecting at EVERY frame boundary cut using Last-Event-ID +
	// plain monotonic seq-only client dedup.
	// Invariants:
	//  - ZERO secret leaks in any delivered frame OR in agentEventHub's in-memory history.
	//  - ZERO lost frames and ZERO duplicate frames across every single reconnect cut.
	//  - Reconnected stream renders byte-for-byte identically to a single uninterrupted connection.
	rng := rand.New(rand.NewSource(7))
	secret := "hunter2Xk7PlmQzRECON"
	secretsrc := []string{
		"API_KEY=" + secret + " ",
		"Authorization: Bearer " + secret + " ",
		"--password '" + secret + "' ",
		`{"api_key":"` + secret + `"} `,
		"\npassword: multi word " + secret + "\n",
	}
	prose := []string{"Checking the build now. ", "All green. ", "Let me look. ", "\ntokens: 42\n", "ok\n"}

	streamConcat := func(es []AgentStreamEvent, ty AgentStreamEventType, call string) string {
		var b strings.Builder
		for _, e := range es {
			if e.Type == ty && e.CallID == call {
				b.WriteString(e.Text)
			}
		}
		return b.String()
	}

	totalCuts := 0
	for trial := 0; trial < 300; trial++ {
		var rawEvs []AgentStreamEvent
		nTools := 0
		for step := 0; step < 3+rng.Intn(6); step++ {
			switch rng.Intn(4) {
			case 0, 1:
				ty := StreamEventTextDelta
				if rng.Intn(3) == 0 {
					ty = StreamEventThoughtDelta
				}
				s := prose[rng.Intn(len(prose))]
				if rng.Intn(2) == 0 {
					s += secretsrc[rng.Intn(len(secretsrc))]
				}
				for len(s) > 0 {
					n := 1 + rng.Intn(12)
					if n > len(s) {
						n = len(s)
					}
					rawEvs = append(rawEvs, AgentStreamEvent{Type: ty, AgentID: "agt_sim", Text: s[:n]})
					s = s[n:]
				}
			default:
				nTools++
				cid := fmt.Sprintf("c%d", nTools)
				rawEvs = append(rawEvs, AgentStreamEvent{Type: StreamEventToolStart, AgentID: "agt_sim", CallID: cid})
				s := strings.Repeat("log line output ", 1+rng.Intn(16))
				if rng.Intn(2) == 0 {
					s += secretsrc[rng.Intn(len(secretsrc))]
				}
				s += "\n"
				for len(s) > 0 {
					n := 1 + rng.Intn(64)
					if n > len(s) {
						n = len(s)
					}
					rawEvs = append(rawEvs, AgentStreamEvent{Type: StreamEventToolChunk, AgentID: "agt_sim", CallID: cid, Text: s[:n]})
					s = s[n:]
				}
				rawEvs = append(rawEvs, AgentStreamEvent{Type: StreamEventToolEnd, AgentID: "agt_sim", CallID: cid})
			}
		}
		rawEvs = append(rawEvs, AgentStreamEvent{Type: StreamEventRunEnd, AgentID: "agt_sim"})

		hub := newAgentEventHub(512, 1024)
		refCh, refUnsub := hub.subscribe("agt_sim", "", 0, 512)
		for _, ev := range rawEvs {
			if _, err := hub.publish(ev); err != nil {
				t.Fatalf("trial=%d publish: %v", trial, err)
			}
		}
		var ref []AgentStreamEvent
		for {
			ev := <-refCh
			ref = append(ref, ev)
			if ev.Type == StreamEventRunEnd {
				break
			}
		}
		refUnsub()

		// Verify hub in-memory history contains ZERO raw secret fragments!
		hub.mu.Lock()
		histCopy := append([]AgentStreamEvent(nil), hub.channels["agt_sim"].history...)
		hub.mu.Unlock()
		for _, hev := range histCopy {
			if leaked := findLeakedSecretSubstring(hev.Text, secret); leaked != "" {
				hub.closeAll()
				t.Fatalf("trial=%d raw secret %q found in hub history: %+v", trial, leaked, hev)
			}
		}

		// Verify reconnecting at EVERY frame boundary produces exact single-connection output.
		for cut := 1; cut < len(ref); cut++ {
			totalCuts++
			var shown []AgentStreamEvent
			var cursor int64
			var lastRenderedSeq int64
			for _, o := range ref[:cut] {
				cursor = o.Seq
				if o.Seq > lastRenderedSeq {
					lastRenderedSeq = o.Seq
					shown = append(shown, o)
				}
			}

			reconnCh, reconnUnsub := hub.subscribe("agt_sim", hub.Epoch(), cursor, 512)
			for {
				ev := <-reconnCh
				if ev.Seq <= lastRenderedSeq {
					reconnUnsub()
					hub.closeAll()
					t.Fatalf("trial=%d cut=%d duplicate seq=%d <= lastRenderedSeq=%d", trial, cut, ev.Seq, lastRenderedSeq)
				}
				lastRenderedSeq = ev.Seq
				shown = append(shown, ev)
				if ev.Type == StreamEventRunEnd {
					break
				}
			}
			reconnUnsub()

			if len(shown) != len(ref) {
				hub.closeAll()
				t.Fatalf("trial=%d cut=%d len(shown)=%d != len(ref)=%d", trial, cut, len(shown), len(ref))
			}
			for i := range ref {
				if shown[i].Seq != ref[i].Seq || shown[i].Type != ref[i].Type || shown[i].CallID != ref[i].CallID || shown[i].Text != ref[i].Text {
					hub.closeAll()
					t.Fatalf("trial=%d cut=%d frame[%d] mismatch:\n got=%+v\nwant=%+v", trial, cut, i, shown[i], ref[i])
				}
				if leaked := findLeakedSecretSubstring(shown[i].Text, secret); leaked != "" {
					hub.closeAll()
					t.Fatalf("trial=%d cut=%d leaked %q", trial, cut, leaked)
				}
			}
			if streamConcat(shown, StreamEventTextDelta, "") != streamConcat(ref, StreamEventTextDelta, "") {
				hub.closeAll()
				t.Fatalf("trial=%d cut=%d text_delta concat mismatch", trial, cut)
			}
		}
		hub.closeAll()
	}
	t.Logf("reconnect simulator verified %d cuts across 300 turns: 0 leaks, 0 losses, 0 duplicates", totalCuts)
}

func TestAgentEventHub_ConcurrentPublishLinearizableAndNonBlocking(t *testing.T) {
	// Verify strict lock discipline (ch.redactMu -> h.mu -> sub.mu):
	//  - N goroutines publishing concurrently to ONE contended agent produce strictly
	//    monotonic gap-free seqs (1, 2, 3, ...) with zero secret leaks and zero races.
	//  - M goroutines publishing concurrently to OTHER agents run redaction in parallel
	//    without blocking each other, while concurrent subscribe + deleteAgent run cleanly.
	hub := newAgentEventHub(2048, 2048)
	defer hub.closeAll()

	secret := "CONCURRENT_RACE_SECRET_9988"
	contendedSub, unsubContended := hub.subscribe("agt_contended", "", 0, 2048)
	defer unsubContended()

	const contendedWorkers = 6
	const contendedIters = 25
	const otherAgents = 6
	const otherIters = 20

	otherSubs := make([]<-chan AgentStreamEvent, otherAgents)
	for a := 0; a < otherAgents; a++ {
		ch, unsub := hub.subscribe(fmt.Sprintf("agt_par_%d", a), "", 0, 1024)
		defer unsub()
		otherSubs[a] = ch
	}

	var wg sync.WaitGroup
	// 1. Contended single-agent publishers.
	for w := 0; w < contendedWorkers; w++ {
		wg.Add(1)
		w := w
		go func() {
			defer wg.Done()
			for i := 0; i < contendedIters; i++ {
				_, _ = hub.publish(AgentStreamEvent{
					Type:    StreamEventToolChunk,
					CallID:  fmt.Sprintf("cw_%d_%d", w, i),
					AgentID: "agt_contended",
					Text:    "API_KEY=" + secret + " " + strings.Repeat("ok ", 50),
				})
				_, _ = hub.publish(AgentStreamEvent{
					Type:    StreamEventToolEnd,
					CallID:  fmt.Sprintf("cw_%d_%d", w, i),
					AgentID: "agt_contended",
				})
			}
		}()
	}

	// 2. Parallel independent-agent publishers.
	for a := 0; a < otherAgents; a++ {
		wg.Add(1)
		aid := fmt.Sprintf("agt_par_%d", a)
		go func() {
			defer wg.Done()
			for i := 0; i < otherIters; i++ {
				_, _ = hub.publish(AgentStreamEvent{
					Type:    StreamEventTextDelta,
					AgentID: aid,
					Text:    "Bearer " + secret + " " + strings.Repeat("safe ", 40),
				})
			}
			_, _ = hub.publish(AgentStreamEvent{Type: StreamEventRunEnd, AgentID: aid})
		}()
	}

	// 3. Concurrent ephemeral agent publish + deleteAgent (tests deleteAgent lock order!).
	for e := 0; e < 4; e++ {
		wg.Add(1)
		eid := fmt.Sprintf("agt_ephemeral_%d", e)
		go func() {
			defer wg.Done()
			sub, unsub := hub.subscribe(eid, "", 0, 64)
			defer unsub()
			go func() {
				for range sub {
				}
			}()
			_, _ = hub.publish(AgentStreamEvent{Type: StreamEventTextDelta, AgentID: eid, Text: "--password '" + secret})
			hub.deleteAgent(eid)
			_, _ = hub.publish(AgentStreamEvent{Type: StreamEventTextDelta, AgentID: eid, Text: "after delete"})
		}()
	}

	wg.Wait()
	_, _ = hub.publish(AgentStreamEvent{Type: StreamEventRunEnd, AgentID: "agt_contended"})

	// Verify strictly contiguous monotonic seqs and 0 secret leaks on contended agent.
	var prev int64
	for {
		select {
		case ev := <-contendedSub:
			if ev.Seq != prev+1 {
				t.Fatalf("agt_contended non-contiguous seq: got %d after %d", ev.Seq, prev)
			}
			if leaked := findLeakedSecretSubstring(ev.Text, secret); leaked != "" {
				t.Fatalf("agt_contended leaked %q in %q", leaked, ev.Text)
			}
			prev = ev.Seq
			if ev.Type == StreamEventRunEnd {
				goto checkOthers
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out draining agt_contended at seq=%d", prev)
		}
	}

checkOthers:
	for a := 0; a < otherAgents; a++ {
		var p int64
		for {
			select {
			case ev := <-otherSubs[a]:
				if ev.Seq != p+1 {
					t.Fatalf("agt_par_%d non-contiguous seq: got %d after %d", a, ev.Seq, p)
				}
				if leaked := findLeakedSecretSubstring(ev.Text, secret); leaked != "" {
					t.Fatalf("agt_par_%d leaked %q in %q", a, leaked, ev.Text)
				}
				p = ev.Seq
				if ev.Type == StreamEventRunEnd {
					goto nextAgent
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("timed out draining agt_par_%d at seq=%d", a, p)
			}
		}
	nextAgent:
	}
}

func TestStreamSecretRedactor_InterleavedStreamsOracleProperty(t *testing.T) {
	// Property test: across 200 deterministically seeded interleaved multi-stream
	// runs (text_delta + concurrent tool_chunk(call_a) + tool_chunk(call_b), plus
	// tool_end(call_a)), concatenating each independent stream's emitted deltas MUST
	// equal redact.ScrubLogSecrets(logicalStreamInput) byte-for-byte, leak zero secret
	// substrings, and maintain monotonic non-decreasing SSE Seq ordering.
	secretTemplates := []struct {
		raw string
		sec string
	}{
		{"API_KEY=" + fuzzSecretSample, fuzzSecretSample},
		{`"API_KEY"="` + fuzzSecretSample + `"`, fuzzSecretSample},
		{`'SECRET_TOKEN'=` + fuzzSecretSample, fuzzSecretSample},
		{`API_KEY="foo\"bar ` + fuzzSecretSample + `"`, fuzzSecretSample},
		{`{"api_key": "` + fuzzSecretSample + `", "input_tokens": 17}`, fuzzSecretSample},
		{`{"password": "abc\"def ` + fuzzSecretSample + `"}`, fuzzSecretSample},
		{`{"x-api-key":"` + fuzzSecretSample + `","privateKey":"` + fuzzSecretSample + `"}`, fuzzSecretSample},
		{"\napi_key: " + fuzzSecretSample + "\n", fuzzSecretSample},
		{"\nAuthorization: AWS4-HMAC-SHA256 Credential=AKID/2024, Signature=" + fuzzSecretSample + "\n", fuzzSecretSample},
		{"Authorization: Bearer " + fuzzSecretSample, fuzzSecretSample},
		{"sk-ant-" + fuzzSecretSample, "sk-ant-" + fuzzSecretSample},
		{`cmd --password 'ab ` + fuzzSecretSample + `'`, fuzzSecretSample},
		{`cmd --password "ab\"c ` + fuzzSecretSample + `"`, fuzzSecretSample},
		{"-----BEGIN RSA PRIVATE KEY-----\nMIIE" + fuzzSecretSample + "\n-----END RSA PRIVATE KEY-----", "MIIE" + fuzzSecretSample},
	}
	fillers := []string{
		"lorem ipsum dolor ",
		"中文测试文本 ",
		"naïve café 🚀 ",
		`{"id":1,"status":"ok"},`,
	}

	keys := []streamDeltaKey{
		{evType: StreamEventTextDelta},
		{evType: StreamEventToolChunk, callID: "call_a"},
		{evType: StreamEventToolChunk, callID: "call_b"},
	}

	rng := rand.New(rand.NewSource(20261215))
	for it := 0; it < 200; it++ {
		logicalInput := make(map[streamDeltaKey]string, len(keys))
		queues := make(map[streamDeltaKey][]string, len(keys))
		secrets := make(map[streamDeltaKey][]string, len(keys))

		for _, k := range keys {
			var b strings.Builder
			nSegs := 1 + rng.Intn(3)
			for s := 0; s < nSegs; s++ {
				f := fillers[rng.Intn(len(fillers))]
				b.WriteString(strings.Repeat(f, 1+rng.Intn(12)))
				sc := secretTemplates[rng.Intn(len(secretTemplates))]
				b.WriteByte(' ')
				b.WriteString(sc.raw)
				b.WriteByte(' ')
				secrets[k] = append(secrets[k], sc.sec)
			}
			b.WriteString(strings.Repeat(fillers[rng.Intn(len(fillers))], 1+rng.Intn(8)))
			full := b.String()
			logicalInput[k] = full
			// Split into small chunks (1..19B) intentionally crossing UTF-8 and secret boundaries.
			var chunks []string
			for rem := full; len(rem) > 0; {
				n := 1 + rng.Intn(19)
				if n > len(rem) {
					n = len(rem)
				}
				chunks = append(chunks, rem[:n])
				rem = rem[n:]
			}
			queues[k] = chunks
		}

		hub := newAgentEventHub(2048, 2048)
		subCh, unsub := hub.subscribe("agt_interleaved", "", 0, 2048)
		active := append([]streamDeltaKey(nil), keys...)
		for len(active) > 0 {
			pick := rng.Intn(len(active))
			k := active[pick]
			chunk := queues[k][0]
			queues[k] = queues[k][1:]
			_, _ = hub.publish(AgentStreamEvent{
				Type:    k.evType,
				CallID:  k.callID,
				AgentID: "agt_interleaved",
				Text:    chunk,
			})

			if len(queues[k]) == 0 {
				active = append(active[:pick], active[pick+1:]...)
			}
		}

		// Close call_a with tool_end before closing the turn so tool_end flushes call_a
		// independently without disturbing call_b until run_end.
		_, _ = hub.publish(AgentStreamEvent{
			Type:     StreamEventToolEnd,
			CallID:   "call_a",
			ToolName: "bash",
			AgentID:  "agt_interleaved",
		})
		_, _ = hub.publish(AgentStreamEvent{
			Type:    StreamEventRunEnd,
			AgentID: "agt_interleaved",
		})

		var emitted []AgentStreamEvent
		for {
			ev := <-subCh
			emitted = append(emitted, ev)
			if ev.Type == StreamEventRunEnd {
				break
			}
		}
		unsub()
		hub.closeAll()

		var lastSeq int64
		gotByKey := make(map[streamDeltaKey]*strings.Builder, len(keys))
		for _, ev := range emitted {
			if ev.Seq != lastSeq+1 {
				t.Fatalf("iter=%d non-contiguous hub Seq: got %d after %d", it, ev.Seq, lastSeq)
			}
			lastSeq = ev.Seq
			if isDeltaStreamEvent(ev.Type) {
				k := streamDeltaKey{evType: ev.Type, callID: ev.CallID}
				if gotByKey[k] == nil {
					gotByKey[k] = &strings.Builder{}
				}
				gotByKey[k].WriteString(ev.Text)
			}
		}

		for _, k := range keys {
			want := redact.ScrubLogSecrets(logicalInput[k])
			got := ""
			if b := gotByKey[k]; b != nil {
				got = b.String()
			}
			if got != want {
				t.Fatalf("iter=%d key=%+v oracle mismatch:\n got=%q\nwant=%q", it, k, got, want)
			}
			for _, sec := range secrets[k] {
				if leaked := findLeakedSecretSubstring(got, sec); leaked != "" {
					t.Fatalf("iter=%d key=%+v leaked %q in %q", it, k, leaked, got)
				}
			}
		}
	}
}

func TestStreamSecretRedactor_EvictHoldNoneFailClosedZeroLeaks(t *testing.T) {
	// Evicting a holdNone buffer with trailing non-whitespace carry bytes or a pending
	// header/quote fragment must redact the carry fail-closed and retain an EOL tombstone
	// so the arriving secret tail never leaks.
	cases := []struct {
		name   string
		head   string
		tail   string
		secret string
	}{
		{
			name:   "env_key_split_before_equals",
			head:   "export API_KEY",
			tail:   "=hunter2Xk7PlmQzEVH done\n",
			secret: "hunter2Xk7PlmQzEVH",
		},
		{
			name:   "env_key_split_mid_identifier",
			head:   "export API_KE",
			tail:   "Y=hunter2Xk7PlmQzEVH done\n",
			secret: "hunter2Xk7PlmQzEVH",
		},
		{
			name:   "curl_header_auth_split_mid_bearer",
			head:   "curl -H 'Authorization: Bea",
			tail:   "rer hunter2Xk7PlmQzEVH' x\n",
			secret: "hunter2Xk7PlmQzEVH",
		},
		{
			name:   "curl_header_split_mid_header_name",
			head:   "curl -H 'Authoriz",
			tail:   "ation: Basic hunter2Xk7PlmQzEVH' x\n",
			secret: "hunter2Xk7PlmQzEVH",
		},
		{
			name:   "github_pat_split_mid_token",
			head:   "ghp_AbCdEfGh",
			tail:   "IjKlMnOpQrStUvWxYz012345 x\n",
			secret: "AbCdEfGhIjKlMnOpQrStUvWxYz012345",
		},
		{
			name:   "anthropic_key_split_mid_token",
			head:   "token is sk-ant-api03-AbCd",
			tail:   "EfGhIjKlMnOpQrStUv done\n",
			secret: "AbCdEfGhIjKlMnOpQrStUv",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newStreamSecretRedactor()
			var out []AgentStreamEvent
			out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c0", Text: tc.head})...)
			for i := 1; i <= maxOpenStreamBuffers; i++ {
				out = append(out, r.Process(AgentStreamEvent{
					Type:   StreamEventToolChunk,
					CallID: fmt.Sprintf("c%d", i),
					Text:   "x",
				})...)
			}
			out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c0", Text: tc.tail})...)
			out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolEnd, CallID: "c0"})...)
			out = append(out, r.Flush()...)

			var c0 strings.Builder
			for _, ev := range out {
				if ev.Type == StreamEventToolChunk && ev.CallID == "c0" {
					c0.WriteString(ev.Text)
				}
			}
			got := c0.String()
			want := redact.ScrubLogSecrets(tc.head + tc.tail)
			if leaked := findLeakedSecretSubstring(got, tc.secret); leaked != "" {
				t.Fatalf("evicted holdNone stream leaked %q in %q", leaked, got)
			}
			if got != want {
				t.Fatalf("carry-tombstone eviction mismatch:\n got=%q\nwant=%q", got, want)
			}
		})
	}
}

func TestStreamSecretRedactor_PEMEvictionAllCutsAndOverflow(t *testing.T) {
	pemSecret := "MIIEhunter2Xk7PlmQzPEM"
	pemBody := "-----BEGIN RSA PRIVATE KEY-----\n" + pemSecret + "\n-----END RSA PRIVATE KEY-----\nafter\n"

	// 1. Normal carry-tombstone eviction at every cut 1..10 (with and without prefix).
	for _, prefix := range []string{"", "key follows:\n"} {
		full := prefix + pemBody
		want := redact.ScrubLogSecrets(full)
		for cut := 1; cut <= 10; cut++ {
			split := len(prefix) + cut
			head := full[:split]
			tail := full[split:]
			r := newStreamSecretRedactor()
			var out []AgentStreamEvent
			out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c_pem", Text: head})...)
			for i := 1; i <= maxOpenStreamBuffers; i++ {
				out = append(out, r.Process(AgentStreamEvent{
					Type:   StreamEventToolChunk,
					CallID: fmt.Sprintf("c_fill_%d", i),
					Text:   "ok\n",
				})...)
			}
			out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c_pem", Text: tail})...)
			out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolEnd, CallID: "c_pem"})...)
			out = append(out, r.Flush()...)

			var got strings.Builder
			for _, ev := range out {
				if ev.Type == StreamEventToolChunk && ev.CallID == "c_pem" {
					got.WriteString(ev.Text)
				}
			}
			if got.String() != want {
				t.Fatalf("prefix=%q cut=%d mismatch:\n got=%q\nwant=%q", prefix, cut, got.String(), want)
			}
			if leaked := findLeakedSecretSubstring(got.String(), pemSecret); leaked != "" {
				t.Fatalf("prefix=%q cut=%d leaked %q in %q", prefix, cut, leaked, got.String())
			}
		}
	}

	// 2. 256 KiB byte-budget overflow fallback: force carry tombstones over 256 KiB so
	//    c_pem's carry tombstone is fail-closed via failCloseCarry -> must switch into
	//    holdInPEM and swallow until -----END RSA PRIVATE KEY----- with 0 leaks.
	for _, prefix := range []string{"", "key follows:\n"} {
		full := prefix + pemBody
		want := redact.ScrubLogSecrets(full)
		for _, cut := range []int{1, 5, 10} {
			split := len(prefix) + cut
			head := full[:split]
			tail := full[split:]
			r := newStreamSecretRedactor()
			var out []AgentStreamEvent
			out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c_pem", Text: head})...)
			// Fill > 256 KiB of carry tombstones (~800 streams x 400B = 320 KiB > 256 KiB).
			filler := strings.Repeat("z", 400)
			for i := 0; i < 800; i++ {
				out = append(out, r.Process(AgentStreamEvent{
					Type:   StreamEventToolChunk,
					CallID: fmt.Sprintf("c_ovf_bytes_%d", i),
					Text:   filler,
				})...)
				if held := r.totalHeldBytes(); held > maxAgentHeldBytes {
					t.Fatalf("budget overflow exceeded cap: held=%d > %d", held, maxAgentHeldBytes)
				}
			}
			out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c_pem", Text: tail})...)
			out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolEnd, CallID: "c_pem"})...)
			out = append(out, r.Flush()...)

			var got strings.Builder
			for _, ev := range out {
				if ev.Type == StreamEventToolChunk && ev.CallID == "c_pem" {
					got.WriteString(ev.Text)
				}
			}
			if leaked := findLeakedSecretSubstring(got.String(), pemSecret); leaked != "" {
				t.Fatalf("256KiB-overflow prefix=%q cut=%d leaked %q in %q", prefix, cut, leaked, got.String())
			}
			if got.String() != want {
				t.Fatalf("256KiB-overflow prefix=%q cut=%d mismatch:\n got=%q\nwant=%q", prefix, cut, got.String(), want)
			}
		}
	}

	// 3. 4096-key tombstone overflow fallback: evict c_pem out of the 4096-key tombstone
	//    map completely, then send the PEM tail -> overflow fallback must upgrade on
	//    PRIVATE KEY----- and swallow until -----END RSA PRIVATE KEY----- with 0 leaks.
	{
		r := newStreamSecretRedactor()
		var out []AgentStreamEvent
		out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c_pem", Text: "key follows:\n-----"})...)
		for i := 0; i < maxOpenStreamBuffers+maxStreamTombstones+10; i++ {
			out = append(out, r.Process(AgentStreamEvent{
				Type:   StreamEventToolChunk,
				CallID: fmt.Sprintf("c_ovf_keys_%d", i),
				Text:   "x",
			})...)
		}
		if !r.tombstoneOverflowed {
			t.Fatalf("expected tombstoneOverflowed=true")
		}
		out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c_pem", Text: pemBody[5:]})...)
		out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolEnd, CallID: "c_pem"})...)
		out = append(out, r.Flush()...)

		var got strings.Builder
		for _, ev := range out {
			if ev.Type == StreamEventToolChunk && ev.CallID == "c_pem" {
				got.WriteString(ev.Text)
			}
		}
		if leaked := findLeakedSecretSubstring(got.String(), pemSecret); leaked != "" {
			t.Fatalf("4096-key overflow leaked %q in %q", leaked, got.String())
		}
		if !strings.Contains(got.String(), "after\n") {
			t.Fatalf("4096-key overflow lost trailing prose in %q", got.String())
		}
	}
}

func TestStreamSecretRedactor_SplitEvictionSweepExactParityAndZeroOverRedaction(t *testing.T) {
	sec := "hunter2Xk7PlmQzSWP"
	inputs := []struct {
		name      string
		full      string
		secret    string
		noRedacts bool
	}{
		{"benign_go_test", "ok  github.com/tchoi2/yoke/internal/redact 0.02s\n", "", true},
		{"benign_json_log", `{"status":"ok","input_tokens":123,"output_tokens":45}` + "\n", "", true},
		{"benign_ls_l", "-rw-r--r-- 1 user group 4096 Dec 15 README.md\n", "", true},
		{"benign_plan_colon", "Plan: run checks and ship\n", "", true},
		{"secret_env", "export API_KEY=" + sec + " done\n", sec, false},
		{"secret_bearer", "Authorization: Bearer " + sec + "\nHost: x\n", sec, false},
		{"secret_curl_H", `curl -H 'Authorization: Basic ` + sec + `' https://x` + "\n", sec, false},
		{"secret_json", `{"api_key":"` + sec + `"}` + "\n", sec, false},
		{"secret_yaml", "password: " + sec + " extra words\nnext: 1\n", sec, false},
		{"secret_sk_ant", "token sk-ant-api03-" + sec + " ok\n", sec, false},
		{"secret_ghp", "pat ghp_" + sec + " ok\n", sec, false},
		{"secret_url", "https://bob:" + sec + "@example.com/repo\n", sec, false},
	}

	for _, tc := range inputs {
		want := redact.ScrubLogSecrets(tc.full)
		for cut := 1; cut < len(tc.full); cut++ {
			r := newStreamSecretRedactor()
			var out []AgentStreamEvent
			out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c0", Text: tc.full[:cut]})...)
			for i := 1; i <= maxOpenStreamBuffers; i++ {
				out = append(out, r.Process(AgentStreamEvent{
					Type:   StreamEventToolChunk,
					CallID: fmt.Sprintf("cf_%d", i),
					Text:   "ok\n",
				})...)
			}
			out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c0", Text: tc.full[cut:]})...)
			out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolEnd, CallID: "c0"})...)
			out = append(out, r.Flush()...)

			var got strings.Builder
			for _, ev := range out {
				if ev.Type == StreamEventToolChunk && ev.CallID == "c0" {
					got.WriteString(ev.Text)
				}
			}
			if tc.secret != "" {
				if leaked := findLeakedSecretSubstring(got.String(), tc.secret); leaked != "" {
					t.Fatalf("%s cut=%d leaked %q in %q", tc.name, cut, leaked, got.String())
				}
			}
			if tc.noRedacts && strings.Contains(got.String(), "[redacted]") {
				t.Fatalf("%s cut=%d over-redacted benign output: %q", tc.name, cut, got.String())
			}
			// For holdNone evictions (carry tombstones), output must match whole-string exactly.
			if tc.noRedacts && got.String() != want {
				t.Fatalf("%s cut=%d mismatch:\n got=%q\nwant=%q", tc.name, cut, got.String(), want)
			}
		}
	}
}

func TestStreamSecretRedactor_LineStartPreservedAcrossCleanEviction(t *testing.T) {
	// Mid-line carry evicted cleanly must preserve bufAtLineStart/lineState so a
	// subsequent delta starting with "password: y" is NOT treated as line-start YAML.
	cases := []struct {
		name string
		head string
		tail string
	}{
		{
			name: "short_mid_line_eviction_not_redacted",
			head: "x ",
			tail: "password: y\n",
		},
		{
			name: "post_flush_mid_line_eviction_not_redacted",
			head: strings.Repeat("a ", 90) + "x ",
			tail: "password: y\n",
		},
		{
			name: "newline_terminated_eviction_still_redacts_line_start_yaml",
			head: "x\n",
			tail: "password: hunter2secret\n",
		},
		{
			name: "post_flush_newline_terminated_eviction_still_redacts_line_start_yaml",
			head: strings.Repeat("a ", 90) + "x\n",
			tail: "password: hunter2secret\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newStreamSecretRedactor()
			var out []AgentStreamEvent
			out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c0", Text: tc.head})...)
			for i := 1; i <= maxOpenStreamBuffers; i++ {
				out = append(out, r.Process(AgentStreamEvent{
					Type:   StreamEventToolChunk,
					CallID: fmt.Sprintf("cf_%d", i),
					Text:   "ok\n",
				})...)
			}
			out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c0", Text: tc.tail})...)
			out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolEnd, CallID: "c0"})...)
			out = append(out, r.Flush()...)

			var got strings.Builder
			for _, ev := range out {
				if ev.Type == StreamEventToolChunk && ev.CallID == "c0" {
					got.WriteString(ev.Text)
				}
			}
			want := redact.ScrubLogSecrets(tc.head + tc.tail)
			if got.String() != want {
				t.Fatalf("mismatch:\n got=%q\nwant=%q", got.String(), want)
			}
		})
	}
}

func TestAgentEventHub_DeleteAgentNoResurrectionAndRetireOrder(t *testing.T) {
	secret := "hunter2Xk7PlmQzDEL"
	hub := newAgentEventHub(128, 256)
	defer hub.closeAll()

	live, unsub := hub.subscribe("agt_del", "", 0, 128)
	defer unsub()

	// Held delta returns zero event (Seq == 0, empty Text — never leaks raw secret in return value).
	heldRet, err := hub.publish(AgentStreamEvent{
		AgentID: "agt_del",
		Type:    StreamEventTextDelta,
		Text:    "short held text",
	})
	if err != nil {
		t.Fatalf("publish held text: %v", err)
	}
	if heldRet.Seq != 0 || heldRet.Text != "" {
		t.Fatalf("held publish must return zero event (Seq==0, Text==\"\"), got %+v", heldRet)
	}

	_, _ = hub.publish(AgentStreamEvent{AgentID: "agt_del", Type: StreamEventToolStart, CallID: "c"})
	chunkRet, err := hub.publish(AgentStreamEvent{
		AgentID: "agt_del",
		Type:    StreamEventToolChunk,
		CallID:  "c",
		Text:    "export API_KEY=" + secret[:6],
	})
	if err != nil {
		t.Fatalf("publish held tool_chunk: %v", err)
	}
	if chunkRet.Seq != 0 || chunkRet.Text != "" {
		t.Fatalf("held tool_chunk must return zero event, got %+v", chunkRet)
	}

	// PhaseRetired must flush open tool_chunk BEFORE emitting PhaseRetired.
	retEv, err := hub.publish(AgentStreamEvent{
		AgentID: "agt_del",
		Type:    StreamEventLifecycle,
		Phase:   PhaseRetired,
		Text:    "agent retired",
	})
	if err != nil {
		t.Fatalf("publish PhaseRetired: %v", err)
	}
	hub.deleteAgent("agt_del")

	var delivered []AgentStreamEvent
	for ev := range live {
		delivered = append(delivered, ev)
	}
	if len(delivered) == 0 {
		t.Fatalf("expected events delivered before deleteAgent close")
	}
	lastEv := delivered[len(delivered)-1]
	if lastEv.Type != StreamEventLifecycle || lastEv.Phase != PhaseRetired || lastEv.Seq != retEv.Seq {
		t.Fatalf("PhaseRetired must be the final delivered event (after open tool_chunk flush), got last=%+v all=%+v", lastEv, delivered)
	}
	for _, ev := range delivered {
		if leaked := findLeakedSecretSubstring(ev.Text, secret); leaked != "" {
			t.Fatalf("delivered event leaked %q: %+v", leaked, ev)
		}
	}

	// Late publish after deleteAgent MUST be dropped (no channel resurrection, 0 history rows, 0 leaks).
	lateRet, err := hub.publish(AgentStreamEvent{
		AgentID: "agt_del",
		Type:    StreamEventToolChunk,
		CallID:  "c",
		Text:    secret[6:] + " tail\n",
	})
	if err != nil {
		t.Fatalf("late publish error: %v", err)
	}
	if lateRet.Seq != 0 || lateRet.Text != "" {
		t.Fatalf("late publish after deleteAgent must return zero event, got %+v", lateRet)
	}
	_, _ = hub.publish(AgentStreamEvent{AgentID: "agt_del", Type: StreamEventToolEnd, CallID: "c"})

	if hub.hasChannel("agt_del") {
		t.Fatalf("late publish resurrected deleted agent channel in hub")
	}
	// Subscribe to deleted agent must return closed channel without resurrecting channel.
	deadCh, deadUnsub := hub.subscribe("agt_del", "", 0, 16)
	deadUnsub()
	select {
	case _, open := <-deadCh:
		if open {
			t.Fatalf("expected closed channel for deleted agent")
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for closed channel on deleted agent")
	}
	if hub.hasChannel("agt_del") {
		t.Fatalf("subscribe resurrected deleted agent channel in hub")
	}
}

func TestStreamSecretRedactor_MetadataFieldsScrubbedOnDeltaAndNonDelta(t *testing.T) {
	secTA := "hunter2Xk7PlmQzTA"
	secSRC := "hunter2Xk7PlmQzSRC"
	secRSN := "hunter2Xk7PlmQzRSN"
	secTN := "hunter2Xk7PlmQzTN"

	hub := newAgentEventHub(128, 256)
	defer hub.closeAll()
	live, unsub := hub.subscribe("agt_meta", "", 0, 128)
	defer unsub()

	_, _ = hub.publish(AgentStreamEvent{
		AgentID:  "agt_meta",
		Type:     StreamEventToolStart,
		CallID:   "c1",
		ToolName: "API_KEY=" + secTN,
		ToolArgs: `{"api_key":"` + secTA + `"}`,
		Source:   "API_KEY=" + secSRC,
		Reason:   "password: " + secRSN,
	})
	_, _ = hub.publish(AgentStreamEvent{
		AgentID:  "agt_meta",
		Type:     StreamEventToolChunk,
		CallID:   "c1",
		Text:     strings.Repeat("a ", 3000),
		ToolName: "API_KEY=" + secTN,
		ToolArgs: `{"api_key":"` + secTA + `"}`,
		Source:   "API_KEY=" + secSRC,
		Reason:   "password: " + secRSN,
	})
	_, _ = hub.publish(AgentStreamEvent{
		AgentID: "agt_meta",
		Type:    StreamEventLifecycle,
		Phase:   PhaseError,
		Reason:  "password: " + secRSN,
		Source:  "API_KEY=" + secSRC,
	})
	_, _ = hub.publish(AgentStreamEvent{AgentID: "agt_meta", Type: StreamEventRunEnd})

	var delivered []AgentStreamEvent
	for {
		ev := <-live
		delivered = append(delivered, ev)
		if ev.Type == StreamEventRunEnd {
			break
		}
	}

	hub.mu.Lock()
	hist := append([]AgentStreamEvent(nil), hub.channels["agt_meta"].history...)
	hub.mu.Unlock()

	checkEvents := func(label string, evs []AgentStreamEvent) {
		if len(evs) < 4 {
			t.Fatalf("%s: expected >= 4 events, got %d", label, len(evs))
		}
		for _, ev := range evs {
			for _, pair := range []struct {
				field  string
				val    string
				secret string
			}{
				{"ToolArgs", ev.ToolArgs, secTA},
				{"Source", ev.Source, secSRC},
				{"Reason", ev.Reason, secRSN},
				{"ToolName", ev.ToolName, secTN},
				{"Text", ev.Text, secTA},
			} {
				if strings.Contains(pair.val, pair.secret) {
					t.Fatalf("%s leaked %s secret in %s event: %+v", label, pair.field, ev.Type, ev)
				}
			}
		}
	}
	checkEvents("live_sse", delivered)
	checkEvents("hub_history", hist)
}

func TestStreamSecretRedactor_HeaderFlagAndCurlVerboseHeaders(t *testing.T) {
	sec := "hunter2Xk7PlmQzHDR"
	cases := []struct {
		name      string
		in        string
		forbidden []string
		wantSub   []string
	}{
		{
			name:      "curl_dash_H_dq_basic",
			in:        `curl -H "Authorization: Basic ` + sec + `" https://example.com` + "\n",
			forbidden: []string{sec},
			wantSub:   []string{`-H "Authorization: [redacted]" https://example.com`},
		},
		{
			name:      "curl_dash_H_sq_token",
			in:        `curl -H 'Authorization: Token ` + sec + `' https://example.com` + "\n",
			forbidden: []string{sec},
			wantSub:   []string{`-H 'Authorization: [redacted]' https://example.com`},
		},
		{
			name:      "curl_dash_H_dq_x_api_key",
			in:        `curl -H "X-Api-Key: ` + sec + `" https://example.com` + "\n",
			forbidden: []string{sec},
			wantSub:   []string{`-H "X-Api-Key: [redacted]" https://example.com`},
		},
		{
			name:      "curl_long_header_proxy_auth_digest",
			in:        `curl --header "Proxy-Authorization: Digest username=\"bob\", response=\"` + sec + `\"" https://example.com` + "\n",
			forbidden: []string{sec},
			wantSub:   []string{`--header "Proxy-Authorization: [redacted]" https://example.com`},
		},
		{
			name:      "curl_long_header_eq_x_api_key",
			in:        `curl --header='X-Api-Key: ` + sec + `' https://example.com` + "\n",
			forbidden: []string{sec},
			wantSub:   []string{`--header='X-Api-Key: [redacted]' https://example.com`},
		},
		{
			name:      "curl_dash_H_non_secret_untouched",
			in:        `curl -H "Content-Type: application/json" https://example.com` + "\n",
			forbidden: []string{"[redacted]"},
			wantSub:   []string{`-H "Content-Type: application/json" https://example.com`},
		},
		{
			name:      "curl_verbose_out_auth_basic",
			in:        "log\n> Authorization: Basic " + sec + "\n> Host: example.com\n",
			forbidden: []string{sec},
			wantSub:   []string{"> Authorization: [redacted]\n> Host: example.com"},
		},
		{
			name:      "curl_verbose_in_auth_and_x_api_key",
			in:        "< Authorization: Basic " + sec + "\n> X-Api-Key: " + sec + "\n< X-Api-Key: " + sec + "\n",
			forbidden: []string{sec},
			wantSub:   []string{"< Authorization: [redacted]\n> X-Api-Key: [redacted]\n< X-Api-Key: [redacted]\n"},
		},
	}

	run := func(chunks []string) string {
		r := newStreamSecretRedactor()
		var b strings.Builder
		for _, c := range chunks {
			for _, ev := range r.Process(AgentStreamEvent{Type: StreamEventTextDelta, Text: c}) {
				b.WriteString(ev.Text)
			}
		}
		for _, ev := range r.Process(AgentStreamEvent{Type: StreamEventRunEnd}) {
			if ev.Type == StreamEventTextDelta {
				b.WriteString(ev.Text)
			}
		}
		return b.String()
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := redact.ScrubLogSecrets(tc.in)
			bw := make([]string, len(tc.in))
			for i := range tc.in {
				bw[i] = tc.in[i : i+1]
			}
			for _, mode := range []struct {
				name   string
				chunks []string
			}{
				{"single", []string{tc.in}},
				{"bytewise", bw},
			} {
				got := run(mode.chunks)
				if got != want {
					t.Fatalf("%s mismatch:\n got=%q\nwant=%q", mode.name, got, want)
				}
				for _, bad := range tc.forbidden {
					if strings.Contains(got, bad) {
						t.Fatalf("%s leaked %q in %q", mode.name, bad, got)
					}
				}
				for _, sub := range tc.wantSub {
					if !strings.Contains(got, sub) {
						t.Fatalf("%s missing %q in %q", mode.name, sub, got)
					}
				}
			}
		})
	}
}

func TestStreamSecretRedactor_MaxAgentHeldBytes256KiB(t *testing.T) {
	// Opening 64 concurrent active-hold tool_chunk streams each holding ~15 KiB
	// (~960 KiB uncapped) must stay strictly <= maxAgentHeldBytes (256 KiB) after
	// every Process call, while retaining tombstones so evicted streams leak 0 bytes.
	secret := "CAP256K_SECRET_TAIL_99887766"
	r := newStreamSecretRedactor()
	var emitted []AgentStreamEvent
	payload := "--password '" + strings.Repeat("x", 15000)

	for i := 0; i < maxOpenStreamBuffers; i++ {
		cid := fmt.Sprintf("c%d", i)
		evs := r.Process(AgentStreamEvent{
			Type:   StreamEventToolChunk,
			CallID: cid,
			Text:   payload,
		})
		emitted = append(emitted, evs...)
		if held := r.totalHeldBytes(); held > maxAgentHeldBytes {
			t.Fatalf("after stream %d: totalHeldBytes=%d exceeds cap %d", i, held, maxAgentHeldBytes)
		}
	}

	// Send secret tails on all 64 streams (including the evicted ones whose byte buffers
	// were dropped under the 256 KiB budget) -> zero tail bytes may leak!
	for i := 0; i < maxOpenStreamBuffers; i++ {
		cid := fmt.Sprintf("c%d", i)
		emitted = append(emitted, r.Process(AgentStreamEvent{
			Type:   StreamEventToolChunk,
			CallID: cid,
			Text:   secret + "' safe_after\n",
		})...)
		if held := r.totalHeldBytes(); held > maxAgentHeldBytes {
			t.Fatalf("after tail %d: totalHeldBytes=%d exceeds cap %d", i, held, maxAgentHeldBytes)
		}
	}
	emitted = append(emitted, r.Flush()...)

	for _, ev := range emitted {
		if leaked := findLeakedSecretSubstring(ev.Text, secret); leaked != "" {
			t.Fatalf("256 KiB budget eviction leaked %q in %q", leaked, ev.Text)
		}
	}
}

func overflowFillEvents(mode string, active bool) []AgentStreamEvent {
	switch mode {
	case "carry":
		evs := make([]AgentStreamEvent, 0, maxOpenStreamBuffers)
		for i := 1; i <= maxOpenStreamBuffers; i++ {
			evs = append(evs, AgentStreamEvent{
				Type:   StreamEventToolChunk,
				CallID: fmt.Sprintf("fill_%d", i),
				Text:   "x",
			})
		}
		return evs
	case "tomb":
		txt := "x"
		if active {
			txt = "export API_KEY="
		}
		total := maxStreamTombstones + 200
		evs := make([]AgentStreamEvent, 0, total)
		for i := 1; i <= total; i++ {
			evs = append(evs, AgentStreamEvent{
				Type:   StreamEventToolChunk,
				CallID: fmt.Sprintf("fill_%d", i),
				Text:   txt,
			})
		}
		return evs
	case "bytes":
		evs := make([]AgentStreamEvent, 0, 641)
		pad500 := strings.Repeat("a", 500)
		for i := 1; i <= 640; i++ {
			evs = append(evs, AgentStreamEvent{
				Type:   StreamEventToolChunk,
				CallID: fmt.Sprintf("fill_%d", i),
				Text:   pad500,
			})
		}
		evs = append(evs, AgentStreamEvent{
			Type:   StreamEventToolChunk,
			CallID: "fill_big",
			Text:   strings.Repeat("b", 15000),
		})
		return evs
	default:
		panic("unknown overflow fill mode: " + mode)
	}
}

func runStreamOverflowCutSweep(t *testing.T, in string, cuts []int, mode string, fill []AgentStreamEvent) map[int]string {
	t.Helper()
	// Batch cuts into groups of <= 48 distinct CallIDs (strictly < maxOpenStreamBuffers)
	// so every cut starts un-evicted, then ONE overflow flood evicts/fail-closes the whole
	// batch identically while keeping runtime fast even under -race.
	results := make(map[int]string, len(cuts))
	const batchSize = 48
	for start := 0; start < len(cuts); start += batchSize {
		end := start + batchSize
		if end > len(cuts) {
			end = len(cuts)
		}
		batch := cuts[start:end]
		r := newStreamSecretRedactor()
		var out []AgentStreamEvent
		for _, cut := range batch {
			out = append(out, r.Process(AgentStreamEvent{
				Type:   StreamEventToolChunk,
				CallID: fmt.Sprintf("cut_%d", cut),
				Text:   in[:cut],
			})...)
		}
		for _, ev := range fill {
			out = append(out, r.Process(ev)...)
		}
		if mode == "tomb" && !r.tombstoneOverflowed {
			t.Fatalf("mode=tomb expected tombstoneOverflowed=true after fill")
		}
		if mode == "bytes" {
			if held := r.totalHeldBytes(); held > maxAgentHeldBytes {
				t.Fatalf("mode=bytes exceeded maxAgentHeldBytes: %d > %d", held, maxAgentHeldBytes)
			}
			for _, cut := range batch {
				k := streamDeltaKey{evType: StreamEventToolChunk, callID: fmt.Sprintf("cut_%d", cut)}
				if ts, ok := r.tombstones[k]; ok && ts.hold == holdNone && len(ts.carry) > 0 {
					t.Fatalf("mode=bytes cut=%d carry tombstone was not fail-closed", cut)
				}
			}
		}
		for _, cut := range batch {
			cid := fmt.Sprintf("cut_%d", cut)
			out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: cid, Text: in[cut:]})...)
			out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolEnd, CallID: cid})...)
		}
		out = append(out, r.Process(AgentStreamEvent{Type: StreamEventRunEnd})...)
		out = append(out, r.Flush()...)

		builders := make(map[string]*strings.Builder, len(batch))
		for _, ev := range out {
			if ev.Type == StreamEventToolChunk && strings.HasPrefix(ev.CallID, "cut_") {
				b := builders[ev.CallID]
				if b == nil {
					b = &strings.Builder{}
					builders[ev.CallID] = b
				}
				b.WriteString(ev.Text)
			}
		}
		for _, cut := range batch {
			cid := fmt.Sprintf("cut_%d", cut)
			if b := builders[cid]; b != nil {
				results[cut] = b.String()
			} else {
				results[cut] = ""
			}
		}
	}
	return results
}

func TestStreamSecretRedactor_OverflowFailCloseCarryAndAuthNewline(t *testing.T) {
	const sec = "hunter2Xk7PlmQzR5"

	t.Run("failCloseCarry_never_emits_last_line", func(t *testing.T) {
		cases := []struct {
			name     string
			carry    string
			wantText string
			wantHold holdKind
		}{
			{
				name:     "single_quoted_multiword_no_newline",
				carry:    "run --password '" + sec + " with space'",
				wantText: "[redacted]",
				wantHold: holdInVal,
			},
			{
				name:     "double_quoted_multiword_no_newline",
				carry:    `run --password "` + sec + ` sp"`,
				wantText: "[redacted]",
				wantHold: holdInVal,
			},
			{
				name:     "json_quoted_multiword_no_newline",
				carry:    `{"api_key":"` + sec + ` with sp"}`,
				wantText: "[redacted]",
				wantHold: holdInVal,
			},
			{
				name:     "multiline_emits_only_complete_prior_lines",
				carry:    "safe prior line\nrun --password '" + sec + " with space'",
				wantText: "safe prior line\n[redacted]",
				wantHold: holdInVal,
			},
			{
				name:     "pem_prefix_with_prior_line",
				carry:    "key follows:\n-----",
				wantText: "key follows:\n[redacted]",
				wantHold: holdInPEM,
			},
			{
				name:     "pem_prefix_same_line_emits_only_redacted",
				carry:    "prefix --password '" + sec + " with -----",
				wantText: "[redacted]",
				wantHold: holdInPEM,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ev, emit, nextTS := failCloseCarry([]byte(tc.carry), true, AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c0"})
				if !emit {
					t.Fatalf("expected emitted event for %q", tc.carry)
				}
				if ev.Text != tc.wantText {
					t.Fatalf("got %q, want %q", ev.Text, tc.wantText)
				}
				if nextTS.hold != tc.wantHold {
					t.Fatalf("got hold=%d, want %d", nextTS.hold, tc.wantHold)
				}
				if leaked := findLeakedSecretSubstring(ev.Text, sec); leaked != "" {
					t.Fatalf("leaked %q in %q", leaked, ev.Text)
				}
			})
		}
	})

	t.Run("all_secret_classes_tomb_and_bytes_overflow", func(t *testing.T) {
		inputs := []string{
			"run --password '" + sec + " with space' tail\n",
			`run --password "` + sec + ` sp" tail` + "\n",
			"curl -H 'Authorization: Bearer " + sec + "' x\n",
			"Authorization: Bearer " + sec + " more\n",
			"Authorization: Bearer\n" + sec + "\n",
			`{"api_key": "` + sec + `"} tail` + "\n",
			`{"api_key":"` + sec + ` with sp"} tail` + "\n",
			"export API_KEY=" + sec + " done\n",
			"  password: " + sec + " tail\n",
			"-u bob:" + sec + " x\n",
			"https://user:" + sec + "@host/x y\n",
			"PASSWORD = " + sec + " tail\n",
		}
		modes := []struct {
			name   string
			mode   string
			active bool
		}{
			{"tomb_carry", "tomb", false},
			{"tomb_active", "tomb", true},
			{"bytes", "bytes", false},
		}
		for _, m := range modes {
			fill := overflowFillEvents(m.mode, m.active)
			for _, in := range inputs {
				cuts := make([]int, 0, len(in)-1)
				for cut := 1; cut < len(in); cut++ {
					cuts = append(cuts, cut)
				}
				gotByCut := runStreamOverflowCutSweep(t, in, cuts, m.mode, fill)
				for _, cut := range cuts {
					got := gotByCut[cut]
					if strings.Contains(got, sec[:10]) || strings.Contains(got, sec[6:]) || findLeakedSecretSubstring(got, sec) != "" {
						t.Fatalf("mode=%s input=%q cut=%d first=%q leaked secret in %q", m.name, in, cut, in[:cut], got)
					}
				}
			}
		}
	})

	t.Run("single_key_512B_carry_cap_with_closed_quotes", func(t *testing.T) {
		fillCarry := overflowFillEvents("carry", false)
		pads := []string{
			strings.Repeat("a", 600),
			strings.Repeat("a", 480),
			strings.Repeat("a", 300) + " " + strings.Repeat("b", 300),
		}
		vals := []string{
			"--password='" + sec + " with space'",
			" --password '" + sec + " with space'",
			` {"api_key":"` + sec + ` with sp"}`,
			" --password '" + sec + " " + strings.Repeat("w ", 280) + "end'",
		}
		for _, pad := range pads {
			for _, val := range vals {
				in := pad + val + " tail\n"
				if strings.Contains(redact.ScrubLogSecrets(in), sec[:10]) {
					t.Fatalf("whole-string ScrubLogSecrets did not redact %q", val)
				}
				step := 1
				if len(val) > 200 {
					step = 7
				}
				var cuts []int
				for cut := len(pad); cut < len(in); cut += step {
					cuts = append(cuts, cut)
				}
				gotByCut := runStreamOverflowCutSweep(t, in, cuts, "carry", fillCarry)
				for _, cut := range cuts {
					got := gotByCut[cut]
					if leaked := findLeakedSecretSubstring(got, sec); leaked != "" {
						t.Fatalf("padLen=%d valLen=%d cut=%d leaked %q in tail %q", len(pad), len(val), cut, leaked, got[max(0, len(got)-100):])
					}
				}
			}
		}
	})

	t.Run("multiline_and_auth_newline_overflow_all_modes", func(t *testing.T) {
		inputs := []string{
			"Authorization: Bearer\n" + sec + "\nnext_safe_line\n",
			"Authorization: Bearer   \r\n  " + sec + " extra_on_tok_line\nnext_safe_line\n",
			"Authorization:\n  Bearer " + sec + "\n",
			"curl -H 'Authorization: Bearer " + sec + "'\n",
			"foo Bearer\n" + sec + "\n",
		}
		modes := []struct {
			name   string
			mode   string
			active bool
		}{
			{"carry", "carry", false},
			{"tomb_carry", "tomb", false},
			{"tomb_active", "tomb", true},
			{"bytes", "bytes", false},
		}
		for _, m := range modes {
			fill := overflowFillEvents(m.mode, m.active)
			for _, in := range inputs {
				if strings.Contains(redact.ScrubLogSecrets(in), sec[:10]) {
					t.Fatalf("whole-string ScrubLogSecrets did not redact %q", in)
				}
				cuts := make([]int, 0, len(in)-1)
				for cut := 1; cut < len(in); cut++ {
					cuts = append(cuts, cut)
				}
				gotByCut := runStreamOverflowCutSweep(t, in, cuts, m.mode, fill)
				for _, cut := range cuts {
					got := gotByCut[cut]
					if leaked := findLeakedSecretSubstring(got, sec); leaked != "" {
						t.Fatalf("mode=%s input=%q cut=%d first=%q leaked %q in %q", m.name, in, cut, in[:cut], leaked, got)
					}
				}
			}
		}
	})
}

func runStreamOverflowScenario(first string, fill []AgentStreamEvent, rest []string) ([]AgentStreamEvent, string) {
	r := newStreamSecretRedactor()
	var out []AgentStreamEvent
	out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c0", Text: first})...)
	for _, ev := range fill {
		out = append(out, r.Process(ev)...)
	}
	for _, chunk := range rest {
		out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c0", Text: chunk})...)
	}
	out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolEnd, CallID: "c0"})...)
	out = append(out, r.Process(AgentStreamEvent{Type: StreamEventRunEnd})...)
	out = append(out, r.Flush()...)

	var c0 strings.Builder
	for _, ev := range out {
		if ev.Type == StreamEventToolChunk && ev.CallID == "c0" {
			c0.WriteString(ev.Text)
		}
	}
	return out, c0.String()
}

func TestStreamSecretRedactor_PEMSurvivalUnderActiveHoldTombstoneOverflow(t *testing.T) {
	const sec = "hunter2Xk7PlmQzR5"
	body := "MIIE" + sec + "\nline2" + sec + "B\nline3" + sec + "C\n-----END RSA PRIVATE KEY-----\nafter\n"
	in := "-----BEGIN RSA PRIVATE KEY-----\n" + body
	const pre = "key follows:\n"

	t.Run("pem_cuts_1_to_40_carry_tomb_bytes", func(t *testing.T) {
		for _, mode := range []string{"carry", "tomb", "bytes"} {
			fill := overflowFillEvents(mode, false)
			for _, p := range []string{"", pre} {
				full := p + in
				want := redact.ScrubLogSecrets(full)
				cuts := make([]int, 0, 40)
				for cut := 1; cut <= 40; cut++ {
					cuts = append(cuts, len(p)+cut)
				}
				gotByCut := runStreamOverflowCutSweep(t, full, cuts, mode, fill)
				for idx, c := range cuts {
					cut := idx + 1
					got := gotByCut[c]
					if leaked := findLeakedSecretSubstring(got, sec); leaked != "" {
						t.Fatalf("mode=%s prefix=%v cut=%d leaked %q in %q", mode, p != "", cut, leaked, got)
					}
					if mode == "carry" && got != want {
						t.Fatalf("carry mode prefix=%v cut=%d mismatch:\n got=%q\nwant=%q", p != "", cut, got, want)
					}
					if !strings.Contains(got, "after\n") {
						t.Fatalf("mode=%s prefix=%v cut=%d lost trailing prose in %q", mode, p != "", cut, got)
					}
				}
			}
		}
	})

	t.Run("active_hold_pem_survives_4296_active_hold_tombstones", func(t *testing.T) {
		fillActive := overflowFillEvents("tomb", true)
		fillCarry := overflowFillEvents("tomb", false)

		for _, cut := range []int{33, 37, 45} {
			_, got := runStreamOverflowScenario(in[:cut], fillActive, []string{in[cut:]})
			if leaked := findLeakedSecretSubstring(got, sec); leaked != "" {
				t.Fatalf("active-tomb cut=%d first=%q leaked %q in %q", cut, in[:cut], leaked, got)
			}
			if !strings.Contains(got, "[redacted]") || !strings.Contains(got, "after\n") {
				t.Fatalf("active-tomb cut=%d unexpected output %q", cut, got)
			}
		}

		// Split continuation across multiple deltas after overflow.
		for _, cut := range []int{5, 33} {
			parts := []string{in[cut:40], in[40:60], in[60:]}
			for _, tc := range []struct {
				name string
				fill []AgentStreamEvent
			}{
				{"tomb_carry_multi", fillCarry},
				{"tomb_active_multi", fillActive},
			} {
				_, got := runStreamOverflowScenario(in[:cut], tc.fill, parts)
				if leaked := findLeakedSecretSubstring(got, sec); leaked != "" {
					t.Fatalf("%s cut=%d leaked %q in %q", tc.name, cut, leaked, got)
				}
				if !strings.Contains(got, "after\n") {
					t.Fatalf("%s cut=%d lost trailing prose in %q", tc.name, cut, got)
				}
			}
		}
	})

	t.Run("all_pem_tombstone_flood_escalates_fail_closed", func(t *testing.T) {
		r := newStreamSecretRedactor()
		var out []AgentStreamEvent
		out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c_pem", Text: in[:33]})...)
		total := maxStreamTombstones + maxOpenStreamBuffers + 64
		for i := 0; i < total; i++ {
			out = append(out, r.Process(AgentStreamEvent{
				Type:   StreamEventToolChunk,
				CallID: fmt.Sprintf("pem_fill_%d", i),
				Text:   "-----BEGIN RSA PRIVATE KEY-----\nM",
			})...)
			if len(r.tombstones) > maxStreamTombstones {
				t.Fatalf("tombstones %d exceeded cap %d", len(r.tombstones), maxStreamTombstones)
			}
		}
		if !r.multiLineHoldOverflowed {
			t.Fatalf("expected multiLineHoldOverflowed=true after %d concurrent PEM streams", total)
		}
		out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c_pem", Text: in[33:]})...)
		out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolEnd, CallID: "c_pem"})...)
		out = append(out, r.Process(AgentStreamEvent{Type: StreamEventRunEnd})...)
		out = append(out, r.Flush()...)

		var got strings.Builder
		for _, ev := range out {
			if ev.Type == StreamEventToolChunk && ev.CallID == "c_pem" {
				got.WriteString(ev.Text)
			}
		}
		if leaked := findLeakedSecretSubstring(got.String(), sec); leaked != "" {
			t.Fatalf("all-PEM flood leaked %q in %q", leaked, got.String())
		}
		if !strings.Contains(got.String(), "[redacted]") || !strings.Contains(got.String(), "after\n") {
			t.Fatalf("all-PEM flood unexpected output %q", got.String())
		}
	})

	t.Run("tombstone_eviction_priority_tiers", func(t *testing.T) {
		r := newStreamSecretRedactor()
		kPEM := streamDeltaKey{evType: StreamEventToolChunk, callID: "pem"}
		kAuth := streamDeltaKey{evType: StreamEventToolChunk, callID: "auth"}
		kEnv := streamDeltaKey{evType: StreamEventToolChunk, callID: "env"}
		kCarry := streamDeltaKey{evType: StreamEventToolChunk, callID: "carry"}
		kLine := streamDeltaKey{evType: StreamEventToolChunk, callID: "line"}

		r.putTombstone(kPEM, holdTombstone{hold: holdInPEM, holdSrc: holdSrcPEM, holdRedacted: true})
		r.putTombstone(kAuth, holdTombstone{hold: holdInVal, holdSrc: holdSrcLineEOL, holdIsAuthHeader: true, holdRedacted: true})
		r.putTombstone(kEnv, holdTombstone{hold: holdAwaitVal, holdSrc: holdSrcEnvKey, holdForceRedact: true})
		r.putTombstone(kCarry, holdTombstone{hold: holdNone, carry: []byte("abc"), last: AgentStreamEvent{Type: StreamEventToolChunk, CallID: "carry"}})
		r.putTombstone(kLine, holdTombstone{hold: holdNone, bufAtLineStart: false, lineState: lineMid})

		// Fill remaining slots up to maxStreamTombstones with single-line active holds.
		for i := len(r.tombstones); i < maxStreamTombstones; i++ {
			r.putTombstone(streamDeltaKey{evType: StreamEventToolChunk, callID: fmt.Sprintf("s_%d", i)}, holdTombstone{
				hold:            holdAwaitVal,
				holdSrc:         holdSrcEnvKey,
				holdForceRedact: true,
			})
		}

		// First overflow must evict Tier 0 (pure line-state) first.
		r.putTombstone(streamDeltaKey{evType: StreamEventToolChunk, callID: "ovf_1"}, holdTombstone{
			hold:            holdAwaitVal,
			holdSrc:         holdSrcEnvKey,
			holdForceRedact: true,
		})
		if _, ok := r.tombstones[kLine]; ok {
			t.Fatalf("expected Tier 0 pure line-state tombstone to be evicted first")
		}
		if _, ok := r.tombstones[kCarry]; !ok {
			t.Fatalf("expected Tier 1 carry tombstone to remain after first overflow")
		}

		// Second overflow must evict Tier 1 (carry-only) before any active hold.
		evictedOut := r.putTombstone(streamDeltaKey{evType: StreamEventToolChunk, callID: "ovf_2"}, holdTombstone{
			hold:            holdAwaitVal,
			holdSrc:         holdSrcEnvKey,
			holdForceRedact: true,
		})
		if _, ok := r.tombstones[kCarry]; ok {
			t.Fatalf("expected Tier 1 carry tombstone to be evicted second")
		}
		if len(evictedOut) != 1 || evictedOut[0].Text != "[redacted]" {
			t.Fatalf("expected fail-closed [redacted] on evicted carry, got %+v", evictedOut)
		}
		if _, ok := r.tombstones[kEnv]; !ok {
			t.Fatalf("expected Tier 2 active hold to remain before Tier 2 eviction")
		}

		// Third overflow must evict Tier 2 (single-line active hold) while keeping Tier 3 (auth) and Tier 4 (PEM).
		r.putTombstone(streamDeltaKey{evType: StreamEventToolChunk, callID: "ovf_3"}, holdTombstone{
			hold:            holdAwaitVal,
			holdSrc:         holdSrcEnvKey,
			holdForceRedact: true,
		})
		if _, ok := r.tombstones[kEnv]; ok {
			t.Fatalf("expected oldest Tier 2 single-line active hold to be evicted third")
		}
		if _, ok := r.tombstones[kAuth]; !ok {
			t.Fatalf("expected Tier 3 multi-line auth tombstone to survive single-line overflow")
		}
		if _, ok := r.tombstones[kPEM]; !ok {
			t.Fatalf("expected Tier 4 PEM tombstone to survive single-line overflow")
		}
		if r.multiLineHoldOverflowed {
			t.Fatalf("expected multiLineHoldOverflowed=false when only Tiers 0..2 were evicted")
		}
	})
}

func TestStreamSecretRedactor_FlushForToolEndOrdersTextBeforeToolCarry(t *testing.T) {
	t.Run("named_call_id_evicted_tool_carry_after_pending_text", func(t *testing.T) {
		r := newStreamSecretRedactor()
		var out []AgentStreamEvent
		out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c0", Text: "tool carry"})...)
		for i := 1; i <= maxOpenStreamBuffers; i++ {
			out = append(out, r.Process(AgentStreamEvent{
				Type:   StreamEventToolChunk,
				CallID: fmt.Sprintf("fill_%d", i),
				Text:   "x",
			})...)
		}
		// c0 is now in a carry tombstone; add buffered text_delta before tool_end(c0).
		out = append(out, r.Process(AgentStreamEvent{Type: StreamEventTextDelta, Text: "assistant commentary"})...)
		endOut := r.Process(AgentStreamEvent{Type: StreamEventToolEnd, CallID: "c0"})
		out = append(out, endOut...)

		textIdx, toolIdx, endIdx := -1, -1, -1
		for i, ev := range endOut {
			switch {
			case ev.Type == StreamEventTextDelta && ev.Text == "assistant commentary":
				textIdx = i
			case ev.Type == StreamEventToolChunk && ev.CallID == "c0" && ev.Text == "tool carry":
				toolIdx = i
			case ev.Type == StreamEventToolEnd && ev.CallID == "c0":
				endIdx = i
			}
		}
		if textIdx < 0 || toolIdx < 0 || endIdx < 0 {
			t.Fatalf("missing expected events in tool_end flush: %+v", endOut)
		}
		if !(textIdx < toolIdx && toolIdx < endIdx) {
			t.Fatalf("expected text_delta (%d) < evicted tool_chunk (%d) < tool_end (%d), got %+v", textIdx, toolIdx, endIdx, endOut)
		}
	})

	t.Run("empty_call_id_evicted_tool_carry_after_pending_thought", func(t *testing.T) {
		r := newStreamSecretRedactor()
		r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c0", Text: "tool carry"})
		for i := 1; i <= maxOpenStreamBuffers; i++ {
			r.Process(AgentStreamEvent{
				Type:   StreamEventToolChunk,
				CallID: fmt.Sprintf("fill_%d", i),
				Text:   "x",
			})
		}
		r.Process(AgentStreamEvent{Type: StreamEventThoughtDelta, Text: "thought note"})
		endOut := r.Process(AgentStreamEvent{Type: StreamEventToolEnd})

		thoughtIdx, toolIdx, endIdx := -1, -1, -1
		for i, ev := range endOut {
			switch {
			case ev.Type == StreamEventThoughtDelta && ev.Text == "thought note":
				thoughtIdx = i
			case ev.Type == StreamEventToolChunk && ev.CallID == "c0" && ev.Text == "tool carry":
				toolIdx = i
			case ev.Type == StreamEventToolEnd:
				endIdx = i
			}
		}
		if thoughtIdx < 0 || toolIdx < 0 || endIdx < 0 {
			t.Fatalf("missing expected events in empty-callID tool_end flush: %+v", endOut)
		}
		if !(thoughtIdx < toolIdx && toolIdx < endIdx) {
			t.Fatalf("expected thought_delta (%d) < evicted tool_chunk (%d) < tool_end (%d), got %+v", thoughtIdx, toolIdx, endIdx, endOut)
		}
	})
}

func TestStreamSecretRedactor_MultiStreamEvictionParityFuzz(t *testing.T) {
	frags := []string{
		"export API_KEY=", "hunter2Xk7PlmQzFZ", " ", "\n", "password: ", "  ", "'", "\"",
		"Authorization: Bearer ", "-H ", "--password ", `{"token": "`, `"}`, "ok ", "PASS ",
		"ghp_AbCdEfGhIjKlMnOpQrStUvWxYz012345", "https://u:", "@h/",
		"-----BEGIN RSA PRIVATE KEY-----\n", "-----END RSA PRIVATE KEY-----\n",
		"- ", "> ", "x=", "Plan:", "abc", "\u00e9", "\u65e5\u672c",
	}
	rng := rand.New(rand.NewSource(7))
	runEvs := func(evs []AgentStreamEvent) []AgentStreamEvent {
		r := newStreamSecretRedactor()
		var out []AgentStreamEvent
		for _, ev := range evs {
			out = append(out, r.Process(ev)...)
		}
		out = append(out, r.Flush()...)
		return out
	}
	collectStream := func(evs []AgentStreamEvent, callID string) string {
		var b strings.Builder
		for _, ev := range evs {
			if ev.Type == StreamEventToolChunk && ev.CallID == callID {
				b.WriteString(ev.Text)
			}
		}
		return b.String()
	}

	const iters = 60
	for it := 0; it < iters; it++ {
		nS := 70 + rng.Intn(20)
		texts := make([]string, nS)
		for s := range texts {
			var b strings.Builder
			for k := 0; k < 2+rng.Intn(8); k++ {
				b.WriteString(frags[rng.Intn(len(frags))])
			}
			texts[s] = b.String()
		}
		type chunk struct {
			s    int
			text string
		}
		var chunks []chunk
		pos := make([]int, nS)
		for {
			var live []int
			for s := range texts {
				if pos[s] < len(texts[s]) {
					live = append(live, s)
				}
			}
			if len(live) == 0 {
				break
			}
			s := live[rng.Intn(len(live))]
			n := 1 + rng.Intn(12)
			if pos[s]+n > len(texts[s]) {
				n = len(texts[s]) - pos[s]
			}
			chunks = append(chunks, chunk{s, texts[s][pos[s] : pos[s]+n]})
			pos[s] += n
		}
		var evs []AgentStreamEvent
		single := make([][]AgentStreamEvent, nS)
		for _, c := range chunks {
			e := AgentStreamEvent{Type: StreamEventToolChunk, CallID: fmt.Sprintf("s%d", c.s), Text: c.text}
			evs = append(evs, e)
			single[c.s] = append(single[c.s], e)
		}
		for _, s := range rng.Perm(nS) {
			e := AgentStreamEvent{Type: StreamEventToolEnd, CallID: fmt.Sprintf("s%d", s)}
			evs = append(evs, e)
			single[s] = append(single[s], e)
		}
		out := runEvs(evs)
		for s := range texts {
			id := fmt.Sprintf("s%d", s)
			got := collectStream(out, id)
			base := collectStream(runEvs(single[s]), id)
			whole := redact.ScrubLogSecrets(texts[s])
			if got != base {
				t.Fatalf("iter=%d stream=%s mismatch vs single-stream baseline:\n  in=%q\n got=%q\nbase=%q", it, id, texts[s], got, base)
			}
			if strings.Contains(got, "hunter2Xk7Pl") && !strings.Contains(whole, "hunter2Xk7Pl") {
				t.Fatalf("iter=%d stream=%s leaked secret:\n   in=%q\n  got=%q\nwhole=%q", it, id, texts[s], got, whole)
			}
		}
	}
}

func TestStreamSecretRedactor_AuthKeywordTailTrailingWhitespaceAndProbes(t *testing.T) {
	const sec = "hunter2Xk7PlmQzR6"

	runEvs := func(evs []AgentStreamEvent) []AgentStreamEvent {
		r := newStreamSecretRedactor()
		var out []AgentStreamEvent
		for _, ev := range evs {
			out = append(out, r.Process(ev)...)
		}
		out = append(out, r.Flush()...)
		return out
	}
	collectStream := func(evs []AgentStreamEvent, callID string) string {
		var b strings.Builder
		for _, ev := range evs {
			if ev.Type == StreamEventToolChunk && ev.CallID == callID {
				b.WriteString(ev.Text)
			}
		}
		return b.String()
	}

	t.Run("direct_endsWithAuthKeywordWithTail_trailing_spaces_and_tabs", func(t *testing.T) {
		tail, tailLen := captureAuthTail(nil, []byte("Authorization: Bear"))
		for _, ws := range []string{" ", "\t"} {
			for n := 0; n <= 40; n++ {
				cur := []byte("er" + strings.Repeat(ws, n))
				if !endsWithAuthKeywordWithTail(tail[:tailLen], cur) {
					t.Fatalf("expected true for tail=%q cur=%q (n=%d ws=%q)", string(tail[:tailLen]), string(cur), n, ws)
				}
			}
		}
	})

	t.Run("single_chunk_parity_with_whole_string", func(t *testing.T) {
		cases := []string{
			"x Authorization: Basic   \n" + sec + "\n",
			strings.Repeat("y", 40) + " Authorization: Bearer" + strings.Repeat(" ", 20) + "\n" + sec + "\n",
			"Authorization:" + strings.Repeat(" ", 30) + "Bearer" + strings.Repeat(" ", 20) + "\n" + sec + "\n",
			"Authorization: Bearer" + strings.Repeat(" ", 20) + "\n" + sec + "\n",
			"Authorization: Bearer\n" + sec + "\n",
		}
		for _, in := range cases {
			want := redact.ScrubLogSecrets(in)
			got := collectStream(runEvs([]AgentStreamEvent{
				{Type: StreamEventToolChunk, CallID: "c0", Text: in},
				{Type: StreamEventToolEnd, CallID: "c0"},
			}), "c0")
			if got != want {
				t.Fatalf("single-chunk parity mismatch for %q:\n got=%q\nwant=%q", in, got, want)
			}
		}
	})

	t.Run("exact_repro_14_and_15_spaces", func(t *testing.T) {
		for _, mode := range []string{"carry", "tomb", "bytes"} {
			var fill []AgentStreamEvent
			if mode != "carry" {
				fill = overflowFillEvents(mode, false)
			}
			for _, n := range []int{14, 15, 40} {
				a := "Authorization: Bear"
				b := "er" + strings.Repeat(" ", n) + "\n" + sec + "\n"
				want := redact.ScrubLogSecrets(a + b)

				evs := append([]AgentStreamEvent(nil), fill...)
				evs = append(evs, AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c0", Text: a})
				for k := 0; k < maxOpenStreamBuffers; k++ {
					evs = append(evs, AgentStreamEvent{
						Type:   StreamEventToolChunk,
						CallID: fmt.Sprintf("z%d", k),
						Text:   "export API_KEY=",
					})
				}
				evs = append(evs,
					AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c0", Text: b},
					AgentStreamEvent{Type: StreamEventToolEnd, CallID: "c0"},
				)
				got := collectStream(runEvs(evs), "c0")
				if strings.Contains(got, sec[:10]) || findLeakedSecretSubstring(got, sec) != "" {
					t.Fatalf("mode=%s n=%d leaked token:\n  got=%q\n want=%q", mode, n, got, want)
				}
				if mode == "carry" && got != want {
					t.Fatalf("mode=carry n=%d parity mismatch:\n  got=%q\n want=%q", n, got, want)
				}
			}
		}
	})

	t.Run("split_keyword_every_offset_0_to_40_spaces_and_tabs", func(t *testing.T) {
		const prefix = "Authorization: Bearer"
		type pairCase struct {
			label string
			a, b  string
		}
		var cases []pairCase
		// 0..40 trailing spaces and tabs for the canonical split.
		for _, ws := range []string{" ", "\t"} {
			for n := 0; n <= 40; n++ {
				cases = append(cases, pairCase{
					label: fmt.Sprintf("bear_er_ws=%q_n=%d", ws, n),
					a:     "Authorization: Bear",
					b:     "er" + strings.Repeat(ws, n) + "\n" + sec + "\n",
				})
			}
		}
		// Every split offset across the keyword and trailing whitespace boundary.
		for _, n := range []int{0, 1, 14, 15, 20, 40} {
			for _, ws := range []string{" ", "\t"} {
				full := prefix + strings.Repeat(ws, n) + "\n" + sec + "\n"
				nl := strings.IndexByte(full, '\n')
				for cut := 1; cut <= len(prefix); cut++ {
					cases = append(cases, pairCase{
						label: fmt.Sprintf("ws=%q_n=%d_cut=%d", ws, n, cut),
						a:     full[:cut],
						b:     full[cut:],
					})
				}
				if nl > len(prefix) {
					cases = append(cases, pairCase{
						label: fmt.Sprintf("ws=%q_n=%d_cut=%d", ws, n, nl),
						a:     full[:nl],
						b:     full[nl:],
					})
				}
			}
		}
		// Long prefixes exceeding the 16B tail and 32B combined buffer.
		for _, pre := range []string{
			strings.Repeat("y", 40) + " Authorization: Bear",
			"Authorization:" + strings.Repeat(" ", 30) + "Bear",
		} {
			cases = append(cases, pairCase{
				label: fmt.Sprintf("long_pre=%q", pre[:16]),
				a:     pre,
				b:     "er" + strings.Repeat(" ", 20) + "\n" + sec + "\n",
			})
		}

		// Batch up to 48 distinct CallIDs per overflowed redactor (< maxOpenStreamBuffers)
		// so every case runs under exact carry/tomb/bytes eviction semantics in milliseconds.
		const batchSize = 48
		for _, mode := range []string{"carry", "tomb", "bytes"} {
			var fill []AgentStreamEvent
			if mode != "carry" {
				fill = overflowFillEvents(mode, false)
			}
			for start := 0; start < len(cases); start += batchSize {
				end := start + batchSize
				if end > len(cases) {
					end = len(cases)
				}
				batch := cases[start:end]
				r := newStreamSecretRedactor()
				var out []AgentStreamEvent
				for _, ev := range fill {
					out = append(out, r.Process(ev)...)
				}
				for i, tc := range batch {
					out = append(out, r.Process(AgentStreamEvent{
						Type:   StreamEventToolChunk,
						CallID: fmt.Sprintf("c_%d", i),
						Text:   tc.a,
					})...)
				}
				for k := 0; k < maxOpenStreamBuffers; k++ {
					out = append(out, r.Process(AgentStreamEvent{
						Type:   StreamEventToolChunk,
						CallID: fmt.Sprintf("z_%d_%d", start, k),
						Text:   "export API_KEY=",
					})...)
				}
				for i, tc := range batch {
					cid := fmt.Sprintf("c_%d", i)
					out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: cid, Text: tc.b})...)
					out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolEnd, CallID: cid})...)
				}
				out = append(out, r.Flush()...)

				gotByID := make(map[string]*strings.Builder, len(batch))
				for _, ev := range out {
					if ev.Type == StreamEventToolChunk && strings.HasPrefix(ev.CallID, "c_") {
						b := gotByID[ev.CallID]
						if b == nil {
							b = &strings.Builder{}
							gotByID[ev.CallID] = b
						}
						b.WriteString(ev.Text)
					}
				}
				for i, tc := range batch {
					cid := fmt.Sprintf("c_%d", i)
					got := ""
					if b := gotByID[cid]; b != nil {
						got = b.String()
					}
					want := redact.ScrubLogSecrets(tc.a + tc.b)
					if strings.Contains(got, sec[:10]) || findLeakedSecretSubstring(got, sec) != "" {
						t.Fatalf("mode=%s %s leaked token:\n  a=%q\n  b=%q\n  got=%q\n want=%q",
							mode, tc.label, tc.a, tc.b, got, want)
					}
					if mode == "carry" && got != want {
						t.Fatalf("mode=carry %s parity mismatch:\n  got=%q\n want=%q", tc.label, got, want)
					}
				}
			}
		}
	})

	t.Run("three_way_auth_tail_split_under_overflow", func(t *testing.T) {
		inputs := []string{
			"Authorization: Bearer\n" + sec + "\nafter\n",
			"Authorization: Bearer \r\n" + sec + "\n",
			"Authorization: Bearer" + strings.Repeat(" ", 16) + "\n" + sec + "\n",
		}
		type tripleCase struct {
			p0, p1, p2 string
		}
		var cases []tripleCase
		for _, in := range inputs {
			nl := strings.IndexAny(in, "\r\n")
			for i := 1; i <= nl; i++ {
				for j := i + 1; j <= nl+1; j++ {
					if i > len("Authorization: Bearer") && j < nl {
						continue
					}
					cases = append(cases, tripleCase{in[:i], in[i:j], in[j:]})
				}
			}
		}

		const batchSize = 48
		for _, mode := range []string{"tomb", "bytes"} {
			fill := overflowFillEvents(mode, false)
			for start := 0; start < len(cases); start += batchSize {
				end := start + batchSize
				if end > len(cases) {
					end = len(cases)
				}
				batch := cases[start:end]
				r := newStreamSecretRedactor()
				var out []AgentStreamEvent
				for _, ev := range fill {
					out = append(out, r.Process(ev)...)
				}
				for i, tc := range batch {
					out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: fmt.Sprintf("t_%d", i), Text: tc.p0})...)
				}
				for k := 0; k < maxOpenStreamBuffers; k++ {
					out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: fmt.Sprintf("z0_%d_%d", start, k), Text: "export API_KEY="})...)
				}
				for i, tc := range batch {
					out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: fmt.Sprintf("t_%d", i), Text: tc.p1})...)
				}
				for k := 0; k < maxOpenStreamBuffers; k++ {
					out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: fmt.Sprintf("z1_%d_%d", start, k), Text: "export API_KEY="})...)
				}
				for i, tc := range batch {
					cid := fmt.Sprintf("t_%d", i)
					out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolChunk, CallID: cid, Text: tc.p2})...)
					out = append(out, r.Process(AgentStreamEvent{Type: StreamEventToolEnd, CallID: cid})...)
				}
				out = append(out, r.Process(AgentStreamEvent{Type: StreamEventRunEnd})...)
				out = append(out, r.Flush()...)

				gotByID := make(map[string]*strings.Builder, len(batch))
				for _, ev := range out {
					if ev.Type == StreamEventToolChunk && strings.HasPrefix(ev.CallID, "t_") {
						b := gotByID[ev.CallID]
						if b == nil {
							b = &strings.Builder{}
							gotByID[ev.CallID] = b
						}
						b.WriteString(ev.Text)
					}
				}
				for i, tc := range batch {
					cid := fmt.Sprintf("t_%d", i)
					got := ""
					if b := gotByID[cid]; b != nil {
						got = b.String()
					}
					if strings.Contains(got, sec[:10]) || findLeakedSecretSubstring(got, sec) != "" {
						t.Fatalf("mode=%s parts=[%q %q %q] leaked token in %q", mode, tc.p0, tc.p1, tc.p2, got)
					}
				}
			}
		}
	})

	t.Run("tier2_fallback_eol_under_all_tier3_tier4_saturation", func(t *testing.T) {
		variants := []struct{ first, rest string }{
			{"Authorization: Bearer", "\n" + sec + "\nafter\n"},
			{"Authorization: Bea", "rer\n" + sec + "\nafter\n"},
			{"Authorization: Bea", "rer" + strings.Repeat(" ", 20) + "\n" + sec + "\nafter\n"},
			{"x Authorization: Bearer", "\n" + sec + "\nafter\n"},
		}
		fills := []string{
			"run --password 'abc",
			"-----BEGIN RSA PRIVATE KEY-----\nMIIE",
		}
		for _, v := range variants {
			for _, fill := range fills {
				r := newStreamSecretRedactor()
				var out []AgentStreamEvent
				p := func(e AgentStreamEvent) { out = append(out, r.Process(e)...) }
				for i := 0; i < maxStreamTombstones+maxOpenStreamBuffers+5; i++ {
					p(AgentStreamEvent{Type: StreamEventToolChunk, CallID: fmt.Sprintf("x%d", i), Text: "x"})
				}
				for i := 0; i < maxStreamTombstones; i++ {
					p(AgentStreamEvent{Type: StreamEventToolChunk, CallID: fmt.Sprintf("q%d", i), Text: fill})
				}
				p(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c0", Text: v.first})
				for i := 0; i < maxOpenStreamBuffers; i++ {
					p(AgentStreamEvent{Type: StreamEventToolChunk, CallID: fmt.Sprintf("r%d", i), Text: fill})
				}
				p(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c0", Text: v.rest})
				p(AgentStreamEvent{Type: StreamEventToolEnd, CallID: "c0"})
				got := collectStream(out, "c0")
				if strings.Contains(got, sec[:10]) || findLeakedSecretSubstring(got, sec) != "" {
					t.Fatalf("first=%q rest=%q fill=%q leaked token in %q", v.first, v.rest, fill[:8], got)
				}
			}
		}
	})

	t.Run("multiline_quoted_secrets_under_tier3_tier4_saturation", func(t *testing.T) {
		inputs := []string{
			"run --password 'abc\n" + sec + " more' tail\n",
			"export API_KEY=\"abc\n" + sec + "\" tail\n",
			"{\"api_key\": \"abc\n" + sec + "\"}\n",
			"curl -H 'Authorization: Bearer abc\n" + sec + "' x\n",
		}
		fills := []string{
			"-----BEGIN RSA PRIVATE KEY-----\nMIIE",
			"run --password 'abc",
		}
		for _, in := range inputs {
			whole := redact.ScrubLogSecrets(in)
			if strings.Contains(whole, sec[:10]) {
				continue
			}
			nl := strings.IndexByte(in, '\n')
			for _, fill := range fills {
				r := newStreamSecretRedactor()
				var out []AgentStreamEvent
				p := func(e AgentStreamEvent) { out = append(out, r.Process(e)...) }
				p(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c0", Text: in[:nl-1]})
				for i := 0; i < maxStreamTombstones+maxOpenStreamBuffers+5; i++ {
					p(AgentStreamEvent{Type: StreamEventToolChunk, CallID: fmt.Sprintf("q%d", i), Text: fill})
				}
				p(AgentStreamEvent{Type: StreamEventToolChunk, CallID: "c0", Text: in[nl-1:]})
				p(AgentStreamEvent{Type: StreamEventToolEnd, CallID: "c0"})
				got := collectStream(out, "c0")
				if strings.Contains(got, sec[:10]) || findLeakedSecretSubstring(got, sec) != "" {
					t.Fatalf("in=%q fill=%q leaked token in %q", in, fill[:8], got)
				}
			}
		}
	})
}
