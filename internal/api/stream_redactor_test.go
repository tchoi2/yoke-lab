package api

import (
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/orchestrator"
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
		{"env", "export API_KEY=" + fuzzSecretSample + " x", fuzzSecretSample},
		{"env-sp", "API_KEY = " + fuzzSecretSample + " x", fuzzSecretSample},
		{"env-nl", "DB_PASSWORD\n=\n" + fuzzSecretSample + " x", fuzzSecretSample},
		{"env-quoted-key", `"API_KEY"=` + fuzzSecretSample + " x", fuzzSecretSample},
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
		for _, ev := range r.Process(orchestrator.AgentStreamEvent{
			Seq:     int64(i + 1),
			Type:    orchestrator.StreamEventTextDelta,
			AgentID: "agt_fuzz",
			Text:    c,
		}) {
			b.WriteString(ev.Text)
		}
	}
	if endWithRunEnd {
		for _, ev := range r.Process(orchestrator.AgentStreamEvent{
			Seq:     9999,
			Type:    orchestrator.StreamEventRunEnd,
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
	if len(cases) != 38 {
		t.Fatalf("expected 38 fuzz cases, got %d", len(cases))
	}

	padding := strings.Repeat("lorem ipsum dolor ", 20) // 360B so carry window actively flushes mid-stream

	for idx, c := range cases {
		c := c
		seed := int64(idx + 1)
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			rng := rand.New(rand.NewSource(seed))
			whole := ScrubLogSecrets(c.text)
			if findLeakedSecretSubstring(whole, c.secret) != "" {
				t.Skipf("whole-string ScrubLogSecrets does not redact %q", c.text)
			}

			inputs := []struct {
				label       string
				text        string
				randomIters int
			}{
				{label: "base", text: c.text, randomIters: 400},
				{label: "pad", text: padding + c.text + " " + padding, randomIters: 200},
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
	// --password value must process in strictly linear time (< 50ms).
	body := "--password '" + strings.Repeat("w ", 8000) + "'"
	r := newStreamSecretRedactor()
	start := time.Now()
	var out strings.Builder
	for _, ev := range r.Process(orchestrator.AgentStreamEvent{
		Seq:     1,
		Type:    orchestrator.StreamEventTextDelta,
		AgentID: "agt_perf",
		Text:    body,
	}) {
		out.WriteString(ev.Text)
	}
	for k := 0; k < 50; k++ {
		for _, ev := range r.Process(orchestrator.AgentStreamEvent{
			Seq:     int64(2 + k),
			Type:    orchestrator.StreamEventTextDelta,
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
	limit := 50 * time.Millisecond
	if raceDetectorEnabled {
		limit = 500 * time.Millisecond
	}
	t.Logf("adversarial 16KiB single-delta redaction elapsed=%v limit=%v race=%v bytes=%d",
		elapsed, limit, raceDetectorEnabled, len(body))

	if elapsed >= limit {
		t.Fatalf("adversarial 16KiB delta took %v, want < %v (race=%v)", elapsed, limit, raceDetectorEnabled)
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
	// in strictly linear O(N) time (< 200ms non-race), with zero quadratic buffer splicing.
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

	limit := 200 * time.Millisecond
	if raceDetectorEnabled {
		limit = 5 * time.Second
	}

	for _, tc := range patterns {
		t.Run(tc.name, func(t *testing.T) {
			reps := (targetBytes + len(tc.unit) - 1) / len(tc.unit)
			payload := strings.Repeat(tc.unit, reps)

			r := newStreamSecretRedactor()
			start := time.Now()
			var out strings.Builder
			for _, ev := range r.Process(orchestrator.AgentStreamEvent{
				Seq:     1,
				Type:    orchestrator.StreamEventTextDelta,
				AgentID: "agt_perf_1m",
				Text:    payload,
			}) {
				out.WriteString(ev.Text)
			}
			for _, ev := range r.Flush() {
				out.WriteString(ev.Text)
			}
			elapsed := time.Since(start)
			t.Logf("%s: bytes=%d elapsed=%v limit=%v race=%v",
				tc.name, len(payload), elapsed, limit, raceDetectorEnabled)

			if elapsed >= limit {
				t.Fatalf("%s took %v, want < %v (race=%v)", tc.name, elapsed, limit, raceDetectorEnabled)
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
	// O(N) time (< 200ms non-race) both as a single delta and 1-byte-per-delta,
	// with zero byte loss or corruption.
	const targetBytes = 1 << 20
	b64Unit := "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5"
	b64Payload := strings.Repeat(b64Unit, (targetBytes+len(b64Unit)-1)/len(b64Unit))[:targetBytes]
	jsonUnit := `{"id":123,"status":"ok","items":["alpha","beta"]},`
	jsonPayload := "[" + strings.Repeat(jsonUnit, (targetBytes+len(jsonUnit)-1)/len(jsonUnit))[:targetBytes-2] + "]"

	singleLimit := 200 * time.Millisecond
	bytewiseLimit := 200 * time.Millisecond
	if raceDetectorEnabled {
		singleLimit = 3 * time.Second
		bytewiseLimit = 5 * time.Second
	}

	t.Run("base64_single_delta_1MiB", func(t *testing.T) {
		r := newStreamSecretRedactor()
		start := time.Now()
		var out strings.Builder
		for _, ev := range r.Process(orchestrator.AgentStreamEvent{
			Seq:     1,
			Type:    orchestrator.StreamEventToolChunk,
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
		t.Logf("base64_single_delta_1MiB: bytes=%d elapsed=%v limit=%v race=%v",
			len(b64Payload), elapsed, singleLimit, raceDetectorEnabled)
		if elapsed >= singleLimit {
			t.Fatalf("base64_single_delta_1MiB took %v, want < %v (race=%v)", elapsed, singleLimit, raceDetectorEnabled)
		}
		if out.String() != b64Payload {
			t.Fatalf("base64_single_delta_1MiB corrupted output (len=%d want=%d)", out.Len(), len(b64Payload))
		}
	})

	t.Run("minified_json_single_delta_1MiB", func(t *testing.T) {
		r := newStreamSecretRedactor()
		start := time.Now()
		var out strings.Builder
		for _, ev := range r.Process(orchestrator.AgentStreamEvent{
			Seq:     1,
			Type:    orchestrator.StreamEventToolChunk,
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
		t.Logf("minified_json_single_delta_1MiB: bytes=%d elapsed=%v limit=%v race=%v",
			len(jsonPayload), elapsed, singleLimit, raceDetectorEnabled)
		if elapsed >= singleLimit {
			t.Fatalf("minified_json_single_delta_1MiB took %v, want < %v (race=%v)", elapsed, singleLimit, raceDetectorEnabled)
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
			for _, ev := range r.Process(orchestrator.AgentStreamEvent{
				Seq:     int64(i + 1),
				Type:    orchestrator.StreamEventToolChunk,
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
		t.Logf("base64_1byte_per_delta_1MiB: bytes=%d elapsed=%v limit=%v race=%v",
			len(b64Payload), elapsed, bytewiseLimit, raceDetectorEnabled)
		if elapsed >= bytewiseLimit {
			t.Fatalf("base64_1byte_per_delta_1MiB took %v, want < %v (race=%v)", elapsed, bytewiseLimit, raceDetectorEnabled)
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
	// Note: over-redaction is expected (fail-closed) for pattern-like non-secrets glued
	// into delimiter-free runs exceeding 16 KiB, so the oracle generator intentionally
	// avoids emitting such non-secrets in those runs.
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
		{"curl -u bob:p," + fuzzSecretSample, fuzzSecretSample},
		{"curl --user 'bob:ab " + fuzzSecretSample + "'", fuzzSecretSample},
		{"export API_KEY=" + fuzzSecretSample, fuzzSecretSample},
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
			want := ScrubLogSecrets(blob)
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
			want := ScrubLogSecrets(txt)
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
			if strings.Contains(ScrubLogSecrets(","+tc.sec+","), tc.sec[len(tc.sec)-30:]) {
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
			st := &streamDeltaBuf{}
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
			if leaked := findLeakedSecretSubstring(ScrubLogSecrets(heldText), tc.secret); leaked != "" {
				t.Fatalf("ScrubLogSecrets on held span %q leaked %q", heldText, leaked)
			}

			// 2. Also verify end-to-end 1-byte-per-delta padded streaming leaks zero bytes.
			pad := strings.Repeat("padding prose text ", 15)
			padded := pad + tc.text + " " + pad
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
			chunks:     []string{"before ", "MY_SECRET: ", secret},
			wantPrefix: "before ",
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
			r.Process(orchestrator.AgentStreamEvent{
				Seq:     1,
				Type:    orchestrator.StreamEventTextDelta,
				AgentID: "agt_hold",
				Text:    text,
			})
			st := r.pending[streamDeltaKey{evType: orchestrator.StreamEventTextDelta}]
			if st == nil || st.hold == holdNone {
				t.Fatalf("long flag --%s%q failed to open hold rule", f, delim)
			}
		}
	}

	// Verify every sensitive user flag in redact.SensitiveUserFlags opens a hold rule.
	for _, f := range redact.SensitiveUserFlags {
		r := newStreamSecretRedactor()
		r.Process(orchestrator.AgentStreamEvent{
			Seq:     1,
			Type:    orchestrator.StreamEventTextDelta,
			AgentID: "agt_hold",
			Text:    "curl " + f + strings.Repeat(" ", 200),
		})
		st := r.pending[streamDeltaKey{evType: orchestrator.StreamEventTextDelta}]
		if st == nil || st.hold == holdNone {
			t.Fatalf("user flag %s failed to open hold rule", f)
		}
	}

	// Verify every sensitive env key substring in redact.SensitiveEnvKeySubstrings opens a hold rule.
	for _, sub := range redact.SensitiveEnvKeySubstrings {
		r := newStreamSecretRedactor()
		r.Process(orchestrator.AgentStreamEvent{
			Seq:     1,
			Type:    orchestrator.StreamEventTextDelta,
			AgentID: "agt_hold",
			Text:    "MY_" + sub + " =" + strings.Repeat(" ", 200),
		})
		st := r.pending[streamDeltaKey{evType: orchestrator.StreamEventTextDelta}]
		if st == nil || st.hold == holdNone {
			t.Fatalf("env key substring %s failed to open hold rule", sub)
		}
	}

	// Verify every auth keyword in redact.SensitiveAuthKeywords opens a hold rule.
	for _, kw := range redact.SensitiveAuthKeywords {
		r := newStreamSecretRedactor()
		r.Process(orchestrator.AgentStreamEvent{
			Seq:     1,
			Type:    orchestrator.StreamEventTextDelta,
			AgentID: "agt_hold",
			Text:    "Authorization: " + kw + strings.Repeat(" ", 200),
		})
		st := r.pending[streamDeltaKey{evType: orchestrator.StreamEventTextDelta}]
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
		scrubbed := ScrubLogSecrets(tc.raw)
		if scrubbed == tc.raw {
			t.Fatalf("single-token construct %s was not matched by ScrubLogSecrets: %q", tc.name, tc.raw)
		}
	}

	// Short text (<128B) stays buffered until Flush/run_end; real output (>128B) streams incrementally before run_end.
	red := newStreamSecretRedactor()
	shortOut := red.Process(orchestrator.AgentStreamEvent{
		Seq:     1,
		Type:    orchestrator.StreamEventTextDelta,
		AgentID: "agt_win",
		Text:    "short reply ",
	})
	if len(shortOut) != 0 {
		t.Fatalf("expected short reply (<%dB) to remain held in carry window, got %+v", streamCarryWindowBytes, shortOut)
	}

	var preRunEnd strings.Builder
	for i := 2; i <= 12; i++ {
		evs := red.Process(orchestrator.AgentStreamEvent{
			Seq:     int64(i),
			Type:    orchestrator.StreamEventTextDelta,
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
