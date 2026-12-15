package redact

import (
	"reflect"
	"strings"
	"testing"
)

func TestScrubLogSecrets_Patterns(t *testing.T) {
	cases := []struct {
		name      string
		in        string
		forbidden []string
		wantSub   []string
	}{
		{
			name:      "bearer and api key tokens",
			in:        "Authorization: Bearer tok_abcdef123456 key=sk-ant-secret987654",
			forbidden: []string{"tok_abcdef123456", "sk-ant-secret987654"},
			wantSub:   []string{"[redacted]"},
		},
		{
			name:      "url userinfo across schemes",
			in:        "git clone https://alice:s3cr3t@github.com/org/repo.git && psql postgres://admin:dbpass@db.internal:5432/app && redis-cli redis://:rpass@127.0.0.1:6379",
			forbidden: []string{"alice:s3cr3t", "admin:dbpass", ":rpass"},
			wantSub: []string{
				"https://[redacted]@github.com/org/repo.git",
				"postgres://[redacted]@db.internal:5432/app",
				"redis://[redacted]@127.0.0.1:6379",
			},
		},
		{
			name:      "url without userinfo untouched",
			in:        "curl https://example.com/@handle/path",
			forbidden: []string{"[redacted]"},
			wantSub:   []string{"https://example.com/@handle/path"},
		},
		{
			name:      "inline shell command flags",
			in:        "curl -u bob:hunter2 --token my_tok_999 --password=my_pw_111 -pSHORTPASS https://api.example.com",
			forbidden: []string{"bob:hunter2", "my_tok_999", "my_pw_111", "SHORTPASS"},
			wantSub:   []string{"-u [redacted]", "--token [redacted]", "--password=[redacted]", "-p[redacted]"},
		},
		{
			name:      "attached curl -u inline",
			in:        "curl -ualice:pass123 https://api.example.com",
			forbidden: []string{"alice:pass123"},
			wantSub:   []string{"-u[redacted]"},
		},
		{
			name:      "pem block, env assignment, hold id, bundle path",
			in:        "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY----- API_KEY=xyz123 hld_1234567890 /tmp/remote-workspace-objects/ws1/a.bundle",
			forbidden: []string{"xyz123", "hld_1234567890", "remote-workspace-objects"},
			wantSub:   []string{"API_KEY=[redacted]", "[redacted-path]"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ScrubLogSecrets(tc.in)
			for _, bad := range tc.forbidden {
				if strings.Contains(got, bad) {
					t.Fatalf("ScrubLogSecrets leaked %q in %q", bad, got)
				}
			}
			for _, sub := range tc.wantSub {
				if !strings.Contains(got, sub) {
					t.Fatalf("ScrubLogSecrets missing %q in %q", sub, got)
				}
			}
		})
	}
}

func TestScrubArgv_SeparateAndAttachedForms(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "separate flag value pairs",
			in:   []string{"tool", "--password", "pw1", "--passwd", "pw2", "--token", "tk1", "--api-key", "ak1", "--secret", "sc1", "--auth", "au1", "-p", "pw3"},
			want: []string{"tool", "--password", "[redacted]", "--passwd", "[redacted]", "--token", "[redacted]", "--api-key", "[redacted]", "--secret", "[redacted]", "--auth", "[redacted]", "-p", "[redacted]"},
		},
		{
			name: "attached long and short flags",
			in:   []string{"mysql", "-uadmin:pass", "-pMYSECRET", "--password=PW4", "--token=TK4", "--api-key=AK4"},
			want: []string{"mysql", "-u[redacted]", "-p[redacted]", "--password=[redacted]", "--token=[redacted]", "--api-key=[redacted]"},
		},
		{
			name: "curl -u separate and URL userinfo",
			in:   []string{"curl", "-u", "user:secretpass", "https://u:p@example.com/api"},
			want: []string{"curl", "-u", "[redacted]", "https://[redacted]@example.com/api"},
		},
		{
			name: "curl --user separate and attached",
			in:   []string{"curl", "--user", "u1:p1", "--user=u2:p2", "https://example.com"},
			want: []string{"curl", "--user", "[redacted]", "--user=[redacted]", "https://example.com"},
		},
		{
			name: "sh -c embedded secrets",
			in:   []string{"/bin/sh", "-c", "git clone git+https://me:pat99@git.example.com/r.git && curl -u a:b --token t123 https://example.com"},
			want: []string{"/bin/sh", "-c", "git clone git+https://[redacted]@git.example.com/r.git && curl -u [redacted] --token [redacted] https://example.com"},
		},
		{
			name: "safe argv preserved",
			in:   []string{"ls", "-la", "src/main.go"},
			want: []string{"ls", "-la", "src/main.go"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ScrubArgv(tc.in)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("ScrubArgv(%v)\n got: %v\nwant: %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestSharedSensitiveListsMatchRegexAlternatives(t *testing.T) {
	// Bidirectional sync enforcement: each compiled multi-token regex MUST equal
	// the exact pattern constructed from the exported shared lists, so adding a
	// flag, key, or keyword directly to a regex without updating the shared slice
	// (or vice versa) immediately fails this test.
	wantToken := `(?i)((?:` + joinRegexAlternation(SensitiveAuthKeywords) + `)\s+[A-Za-z0-9._~+/=-]{6,}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{6,}|AIza[A-Za-z0-9_-]{10,}|gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})`
	if got := logSecretTokenRE.String(); got != wantToken {
		t.Fatalf("logSecretTokenRE out of sync with SensitiveAuthKeywords:\n got: %s\nwant: %s", got, wantToken)
	}
	wantEnv := `(?i)\b([A-Z0-9_]*(?:` + joinRegexAlternation(SensitiveEnvKeySubstrings) + `)[A-Z0-9_]*)\s*=\s*([^\s"',;]+)`
	if got := logSecretEnvRE.String(); got != wantEnv {
		t.Fatalf("logSecretEnvRE out of sync with SensitiveEnvKeySubstrings:\n got: %s\nwant: %s", got, wantEnv)
	}
	wantLong := `(?i)(--(?:` + joinRegexAlternation(SensitiveLongFlags) + `))(=|\s+)(?:'[^']*'|"[^"]*"|[^\s"';]+)`
	if got := logSecretLongFlagRE.String(); got != wantLong {
		t.Fatalf("logSecretLongFlagRE out of sync with SensitiveLongFlags:\n got: %s\nwant: %s", got, wantLong)
	}
	wantUser := `(?i)(^|[\s;|&])(` + joinRegexAlternation(SensitiveUserFlags) + `)(=|\s+)(?:'[^']*:[^']*'|"[^"]*:[^"]*"|[^\s"';:]+:[^\s"';]+)`
	if got := logSecretUserFlagRE.String(); got != wantUser {
		t.Fatalf("logSecretUserFlagRE out of sync with SensitiveUserFlags:\n got: %s\nwant: %s", got, wantUser)
	}

	// Every auth keyword in SensitiveAuthKeywords must be redacted by ScrubLogSecrets.
	for _, kw := range SensitiveAuthKeywords {
		in := "Authorization: " + kw + " topsecret999"
		got := ScrubLogSecrets(in)
		if strings.Contains(got, "topsecret999") || !strings.Contains(got, "[redacted]") {
			t.Fatalf("ScrubLogSecrets(%q) = %q, expected redaction", in, got)
		}
	}

	// Every sensitive long flag alternative must appear in logSecretLongFlagRE and be redacted.
	longSrc := logSecretLongFlagRE.String()
	for _, f := range SensitiveLongFlags {
		if !strings.Contains(longSrc, f) {
			t.Fatalf("SensitiveLongFlags entry %q missing from logSecretLongFlagRE %q", f, longSrc)
		}
		if !IsSensitiveCLIFlag("--" + f) {
			t.Fatalf("IsSensitiveCLIFlag(--%s) = false, want true", f)
		}
		in := "cmd --" + f + " topsecret999"
		got := ScrubLogSecrets(in)
		if strings.Contains(got, "topsecret999") || !strings.Contains(got, "[redacted]") {
			t.Fatalf("ScrubLogSecrets(%q) = %q, expected redaction", in, got)
		}
	}

	// Every sensitive user flag must appear in logSecretUserFlagRE and be redacted.
	userSrc := logSecretUserFlagRE.String()
	for _, f := range SensitiveUserFlags {
		if !strings.Contains(userSrc, f) {
			t.Fatalf("SensitiveUserFlags entry %q missing from logSecretUserFlagRE %q", f, userSrc)
		}
		if !IsSensitiveCLIFlag(f) {
			t.Fatalf("IsSensitiveCLIFlag(%s) = false, want true", f)
		}
		in := "curl " + f + " alice:secret999"
		got := ScrubLogSecrets(in)
		if strings.Contains(got, "secret999") || !strings.Contains(got, "[redacted]") {
			t.Fatalf("ScrubLogSecrets(%q) = %q, expected redaction", in, got)
		}
	}

	// Every sensitive env key substring must appear in logSecretEnvRE and be redacted.
	envSrc := logSecretEnvRE.String()
	for _, sub := range SensitiveEnvKeySubstrings {
		if !strings.Contains(envSrc, sub) {
			t.Fatalf("SensitiveEnvKeySubstrings entry %q missing from logSecretEnvRE %q", sub, envSrc)
		}
		if !ContainsSensitiveEnvKey("MY_" + sub + "_VAL") {
			t.Fatalf("ContainsSensitiveEnvKey(MY_%s_VAL) = false, want true", sub)
		}
		in := "MY_" + sub + "=topsecret999"
		got := ScrubLogSecrets(in)
		if strings.Contains(got, "topsecret999") || !strings.Contains(got, "[redacted]") {
			t.Fatalf("ScrubLogSecrets(%q) = %q, expected redaction", in, got)
		}
	}
}

func scrubLogSecretsUnguarded(s string) string {
	if s == "" {
		return s
	}
	out := logSecretPEMRE.ReplaceAllString(s, "[redacted]")
	out = logSecretURLUserRE.ReplaceAllString(out, "$1[redacted]@")
	out = logSecretTokenRE.ReplaceAllString(out, "[redacted]")
	out = logSecretEnvRE.ReplaceAllString(out, "$1=[redacted]")
	out = logSecretLongFlagRE.ReplaceAllString(out, "$1$2[redacted]")
	out = logSecretUserFlagRE.ReplaceAllString(out, "$1$2$3[redacted]")
	out = logSecretUserAttRE.ReplaceAllString(out, "$1-u[redacted]")
	out = logSecretShortPasRE.ReplaceAllString(out, "$1-p[redacted]")
	out = logSecretHoldIDRE.ReplaceAllString(out, "[redacted]")
	out = logHostBundlePathRE.ReplaceAllString(out, "[redacted-path]")
	return out
}

func TestScrubLogSecrets_FastPathGuardsMatchUnguardedRegexes(t *testing.T) {
	samples := []string{
		"",
		"plain safe prose with no secrets at all",
		"Authorization: Bearer tok_abcdef123456",
		"authorization: BEARER tok_abcdef123456",
		"use sk-ant-abcdef123456",
		"use SK-PROJ-abcdef123456",
		"use sk-abcdef123456",
		"key AIzaSyA1234567890abcdef",
		"key aizaSyA1234567890abcdef",
		"ghp_1234567890abcdef",
		"GHO_1234567890abcdef",
		"ghu_1234567890abcdef",
		"ghs_1234567890abcdef",
		"ghr_1234567890abcdef",
		"github_pat_1234567890abcdef",
		"GITHUB_PAT_1234567890abcdef",
		"AKIAIOSFODNN7EXAMPLE",
		"A\u212aIAIOSFODNN7EXAMPLE",
		"\u017fk-abcdef123456",
		"xoxb-1234567890abcdef",
		"XOXA-1234567890abcdef",
		"https://alice:s3cr3t@github.com/org/repo.git",
		"API_KEY=secret123",
		"DB_PASSWORD = secret456",
		"run --token abc,secret123",
		"run --password 'ab cd'",
		"run --api-key=foo",
		"curl -u bob:p,secret123",
		"curl --user 'bob:ab cd'",
		"curl -U alice:pw",
		"curl -ualice:pw123",
		"-pSECRET",
		"mysql -pSECRET",
		"cmd;-pOTHER",
		"cmd|-pTHIRD",
		"cmd&-pFOURTH",
		"hld_12345678-1234-1234-1234-1234567890ab",
		"/tmp/remote-workspace-objects/ws1/a.bundle",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEabc\n-----END RSA PRIVATE KEY-----",
	}
	for _, s := range samples {
		got := ScrubLogSecrets(s)
		want := scrubLogSecretsUnguarded(s)
		if got != want {
			t.Fatalf("fast-path guard mismatch for %q:\n got: %q\nwant: %q", s, got, want)
		}
	}
}

func TestFindBoundaryCrossingSecretSpan(t *testing.T) {
	cases := []struct {
		name      string
		text      string
		cut       int
		wantFound bool
		wantStart int
	}{
		{
			name:      "no_secret_base64",
			text:      strings.Repeat("YWJjZGVm", 40),
			cut:       160,
			wantFound: false,
		},
		{
			name:      "sk_ant_crosses_cut",
			text:      strings.Repeat("a", 150) + "sk-ant-hunter2Xk7PlmQz" + strings.Repeat("a", 150),
			cut:       160,
			wantFound: true,
			wantStart: 150,
		},
		{
			name:      "akia_crosses_cut",
			text:      strings.Repeat("0", 155) + "AKIAIOSFODNN7EXAMPLE" + strings.Repeat("0", 150),
			cut:       160,
			wantFound: true,
			wantStart: 155,
		},
		{
			name:      "ghp_crosses_cut",
			text:      strings.Repeat("z", 152) + "ghp_hunter2Xk7PlmQz1234" + strings.Repeat("z", 150),
			cut:       160,
			wantFound: true,
			wantStart: 152,
		},
		{
			name:      "hold_id_crosses_cut",
			text:      strings.Repeat(" ", 155) + "hld_12345678-1234-1234-1234-1234567890ab" + strings.Repeat(" ", 100),
			cut:       165,
			wantFound: true,
			wantStart: 155,
		},
		{
			name:      "url_userinfo_crosses_cut",
			text:      strings.Repeat("x", 150) + "https://bob:hunter2Xk7PlmQz@example.com/path",
			cut:       160,
			wantFound: true,
			wantStart: 32, // winStart = 160 - 128
		},
		{
			name:      "host_bundle_path_crosses_cut",
			text:      strings.Repeat("a", 150) + "/tmp/remote-workspace-objects/ws_1/snap_1.bundle",
			cut:       165,
			wantFound: true,
			wantStart: 150,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start, end, found := FindBoundaryCrossingSecretSpan([]byte(tc.text), tc.cut, 128)
			if found != tc.wantFound {
				t.Fatalf("found=%v, want %v (start=%d end=%d)", found, tc.wantFound, start, end)
			}
			if tc.wantFound {
				if start != tc.wantStart {
					t.Fatalf("start=%d, want %d (end=%d)", start, tc.wantStart, end)
				}
				if !(start < tc.cut && end > tc.cut) {
					t.Fatalf("span [%d,%d) does not cross cut=%d", start, end, tc.cut)
				}
			}
		})
	}
}
