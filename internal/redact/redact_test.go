package redact

import (
	"encoding/json"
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
		{
			name:      "json quoted sensitive keys preserve valid json",
			in:        `{"api_key": "sk-secret123456", "password": "hunter2secret", "access_token": "tok_abc12345", "client_secret":"s3cr3tval", "access-token": "tok_hyphen99", "input_tokens": 123, "has_password": true, "secret": null}`,
			forbidden: []string{"sk-secret123456", "hunter2secret", "tok_abc12345", "s3cr3tval", "tok_hyphen99"},
			wantSub: []string{
				`"api_key": "[redacted]"`,
				`"password": "[redacted]"`,
				`"access_token": "[redacted]"`,
				`"client_secret":"[redacted]"`,
				`"access-token": "[redacted]"`,
				`"input_tokens": 123`,
				`"has_password": true`,
				`"secret": null`,
			},
		},
		{
			name:      "quoted env keys",
			in:        `"API_KEY"="hunter2secret" 'SECRET_TOKEN'=hunter2secret2 "PASSWORD": "hunter2secret3"`,
			forbidden: []string{"hunter2secret", "hunter2secret2", "hunter2secret3"},
			wantSub:   []string{`"API_KEY"=[redacted]`, `'SECRET_TOKEN'=[redacted]`, `"PASSWORD": "[redacted]"`},
		},
		{
			name:      "escaped quotes inside double quoted values",
			in:        `cmd --password "abc\"def\"ghi" API_KEY="foo\"bar" {"password": "baz\"qux", "ok": "yes"} curl --user "bob:pa\"ss"`,
			forbidden: []string{"abc", "def", "ghi", "foo", "bar", "baz", "qux", "pa\\\"ss"},
			wantSub:   []string{`--password [redacted]`, `API_KEY=[redacted]`, `{"password": "[redacted]", "ok": "yes"}`, `--user [redacted]`},
		},
		{
			name:      "escaped trailing backslash before closing quote",
			in:        `{"password": "secretTail\\"} {"keep": "visible"}`,
			forbidden: []string{"secretTail"},
			wantSub:   []string{`{"password": "[redacted]"}`, `{"keep": "visible"}`},
		},
		{
			name:      "yaml colon-space keys and normalized camelCase/kebab keys",
			in:        "api_key: secretVal1\napi_key: \"secretVal2\"\n  - password: secretVal3\nx-api-key: tok_123456\nprivate-key: privVal1\nprivateKey: privVal2\nPRIVATEKEY: privVal3\npassphrase: correct horse battery staple\ndb_password: my multi word pass\nAuthorization: Basic dXNlcjpwYXNz\nAuthorization: ApiKey abc def\nAuthorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/2024, SignedHeaders=host, Signature=deadbeef\nProxy-Authorization: Digest username=\"bob\", response=\"digestresp\"\ninput_tokens: 42\noutput_tokens: 10\nhas_password: true\npassword_min_length: 12\nsecret: null\ncredentials: {}\ncredentials:\n  user: alice",
			forbidden: []string{"secretVal1", "secretVal2", "secretVal3", "tok_123456", "privVal1", "privVal2", "privVal3", "correct horse", "battery staple", "multi word pass", "dXNlcjpwYXNz", "abc def", "deadbeef", "digestresp"},
			wantSub: []string{
				"api_key: [redacted]",
				"  - password: [redacted]",
				"x-api-key: [redacted]",
				"private-key: [redacted]",
				"privateKey: [redacted]",
				"PRIVATEKEY: [redacted]",
				"passphrase: [redacted]",
				"db_password: [redacted]",
				"Authorization: [redacted]",
				"Proxy-Authorization: [redacted]",
				"input_tokens: 42",
				"output_tokens: 10",
				"has_password: true",
				"password_min_length: 12",
				"secret: null",
				"credentials: {}",
				"credentials:\n  user: alice",
			},
		},
		{
			name:      "mid-line prose with colon-space untouched",
			in:        "The token: expired yesterday\nNote on the password: it's hashed with bcrypt.\nSee the secret: later\nCheck authorization: ok",
			forbidden: []string{"[redacted]"},
			wantSub: []string{
				"The token: expired yesterday",
				"Note on the password: it's hashed with bcrypt.",
				"See the secret: later",
				"Check authorization: ok",
			},
		},
		{
			name:      "json normalized kebab/camelCase and authorization/passphrase keys",
			in:        `{"x-api-key":"s1","private-key":"s2","privateKey":"s3","PRIVATEKEY":"s4","Authorization":"Basic s5","passphrase":"s6","apiKey":"s7"}`,
			forbidden: []string{"s1", "s2", "s3", "s4", "s5", "s6", "s7"},
			wantSub: []string{
				`"x-api-key":"[redacted]"`,
				`"private-key":"[redacted]"`,
				`"privateKey":"[redacted]"`,
				`"PRIVATEKEY":"[redacted]"`,
				`"Authorization":"[redacted]"`,
				`"passphrase":"[redacted]"`,
				`"apiKey":"[redacted]"`,
			},
		},
		{
			name: "curl -H --header and verbose >/< auth and x-api-key headers",
			in: strings.Join([]string{
				`curl -H "Authorization: Basic hunter2basic" https://example.com`,
				`curl -H 'Authorization: Token hunter2tok' https://example.com`,
				`curl -H "X-Api-Key: hunter2xak" https://example.com`,
				`curl --header "Proxy-Authorization: Digest username=\"bob\", response=\"hunter2dig\"" https://example.com`,
				`curl --header='X-Api-Key: hunter2xak2' https://example.com`,
				`curl -H "Content-Type: application/json" https://example.com`,
				"> Authorization: Basic hunter2v1",
				"< Authorization: Basic hunter2v2",
				"> X-Api-Key: hunter2v3",
				"< X-Api-Key: hunter2v4",
			}, "\n"),
			forbidden: []string{"hunter2basic", "hunter2tok", "hunter2xak", "hunter2dig", "hunter2xak2", "hunter2v1", "hunter2v2", "hunter2v3", "hunter2v4"},
			wantSub: []string{
				`-H "Authorization: [redacted]"`,
				`-H 'Authorization: [redacted]'`,
				`-H "X-Api-Key: [redacted]"`,
				`--header "Proxy-Authorization: [redacted]"`,
				`--header='X-Api-Key: [redacted]'`,
				`-H "Content-Type: application/json"`,
				"> Authorization: [redacted]",
				"< Authorization: [redacted]",
				"> X-Api-Key: [redacted]",
				"< X-Api-Key: [redacted]",
			},
		},
		{
			name:      "negative non-secret words and json usage metrics untouched",
			in:        `BYPASS=1 COMPASS=north PASSAGE="hello" {"bypass":"1","compass":"north","passage":"hello","input_tokens":123,"output_tokens":45,"cache_read_input_tokens":0}`,
			forbidden: []string{"[redacted]"},
			wantSub: []string{
				`BYPASS=1`,
				`COMPASS=north`,
				`PASSAGE="hello"`,
				`"input_tokens":123`,
				`"output_tokens":45`,
				`"cache_read_input_tokens":0`,
			},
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

	// Verify JSON-quoted key redaction preserves valid JSON structure.
	jsonInputs := []string{
		`{"api_key": "sk-secret123456"}`,
		`{"password": "hunter2secret"}`,
		`{"access_token": "tok_abc12345"}`,
		`{"client_secret":"s3cr3tval"}`,
		`{"password": "foo\"bar", "input_tokens": 42, "ok": true}`,
		`{"password": "foo\\"}`,
	}
	for _, raw := range jsonInputs {
		got := ScrubLogSecrets(raw)
		var parsed map[string]any
		if err := json.Unmarshal([]byte(got), &parsed); err != nil {
			t.Fatalf("ScrubLogSecrets(%q) produced invalid JSON %q: %v", raw, got, err)
		}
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
	envSubs := joinNormalizedEnvKeyAlternation(SensitiveEnvKeySubstrings)
	wantEnv := `(?i)\b([A-Z0-9_]*(?:` + envSubs + `)[A-Z0-9_]*)\s*=\s*(?:'[^']*'|"(?:\\[\s\S]|[^"\\])*"|[^\s"',;]+)`
	if got := logSecretEnvRE.String(); got != wantEnv {
		t.Fatalf("logSecretEnvRE out of sync with SensitiveEnvKeySubstrings:\n got: %s\nwant: %s", got, wantEnv)
	}
	wantEnvDQ := `(?i)("[A-Z0-9_-]*(?:` + envSubs + `)[A-Z0-9_-]*")\s*=\s*(?:'[^']*'|"(?:\\[\s\S]|[^"\\])*"|[^\s"',;]+)`
	if got := logSecretEnvDQRE.String(); got != wantEnvDQ {
		t.Fatalf("logSecretEnvDQRE out of sync with SensitiveEnvKeySubstrings:\n got: %s\nwant: %s", got, wantEnvDQ)
	}
	wantEnvSQ := `(?i)('[A-Z0-9_-]*(?:` + envSubs + `)[A-Z0-9_-]*')\s*=\s*(?:'[^']*'|"(?:\\[\s\S]|[^"\\])*"|[^\s"',;]+)`
	if got := logSecretEnvSQRE.String(); got != wantEnvSQ {
		t.Fatalf("logSecretEnvSQRE out of sync with SensitiveEnvKeySubstrings:\n got: %s\nwant: %s", got, wantEnvSQ)
	}
	wantJSONDQ := `(?i)("[A-Z0-9_-]*(?:` + envSubs + `)[A-Z0-9_-]*"\s*:\s*)(?:"(?:\\[\s\S]|[^"\\])+"|'[^']+')`
	if got := logSecretJSONKeyDQRE.String(); got != wantJSONDQ {
		t.Fatalf("logSecretJSONKeyDQRE out of sync with SensitiveEnvKeySubstrings:\n got: %s\nwant: %s", got, wantJSONDQ)
	}
	wantJSONSQ := `(?i)('[A-Z0-9_-]*(?:` + envSubs + `)[A-Z0-9_-]*'\s*:\s*)(?:"(?:\\[\s\S]|[^"\\])+"|'[^']+')`
	if got := logSecretJSONKeySQRE.String(); got != wantJSONSQ {
		t.Fatalf("logSecretJSONKeySQRE out of sync with SensitiveEnvKeySubstrings:\n got: %s\nwant: %s", got, wantJSONSQ)
	}
	wantAuthHdr := `(?im)^([ \t]*(?:(?:-[ \t]+)|(?:[><][ \t]+))?(?:proxy-)?authorization:[ \t]+)([^\r\n]+)`
	if got := logSecretAuthHeaderRE.String(); got != wantAuthHdr {
		t.Fatalf("logSecretAuthHeaderRE mismatch:\n got: %s\nwant: %s", got, wantAuthHdr)
	}
	wantYAMLEOL := `(?im)^([ \t]*(?:(?:-[ \t]+)|(?:[><][ \t]+))?[A-Z0-9_-]*(?:PASSWORD|PASSPHRASE)[A-Z0-9_-]*:[ \t]+)(?:'[^']*'|"(?:\\[\s\S]|[^"\\])*"|[^\r\n]+)`
	if got := logSecretYAMLEOLRE.String(); got != wantYAMLEOL {
		t.Fatalf("logSecretYAMLEOLRE mismatch:\n got: %s\nwant: %s", got, wantYAMLEOL)
	}
	wantYAML := `(?im)^([ \t]*(?:(?:-[ \t]+)|(?:[><][ \t]+))?[A-Z0-9_-]*(?:` + envSubs + `)[A-Z0-9_-]*:[ \t]+)(?:'[^']*'|"(?:\\[\s\S]|[^"\\])*"|(?:basic|digest|token)[ \t]+[^\s"',;{}\[\]]+|[^\s"',;{}\[\]]+)`
	if got := logSecretYAMLKeyRE.String(); got != wantYAML {
		t.Fatalf("logSecretYAMLKeyRE out of sync with SensitiveEnvKeySubstrings:\n got: %s\nwant: %s", got, wantYAML)
	}
	wantHdrDQ := `(?i)((?:^|[\s;|&])(?:(?-i:-H)|--header)(?:=|\s+)"(?:(?:proxy-)?authorization|x-api-key):[ \t]*)((?:\\[^\r\n]|[^"\\\r\n])+)(")`
	if got := logSecretHeaderFlagDQRE.String(); got != wantHdrDQ {
		t.Fatalf("logSecretHeaderFlagDQRE mismatch:\n got: %s\nwant: %s", got, wantHdrDQ)
	}
	wantHdrSQ := `(?i)((?:^|[\s;|&])(?:(?-i:-H)|--header)(?:=|\s+)'(?:(?:proxy-)?authorization|x-api-key):[ \t]*)([^'\r\n]+)(')`
	if got := logSecretHeaderFlagSQRE.String(); got != wantHdrSQ {
		t.Fatalf("logSecretHeaderFlagSQRE mismatch:\n got: %s\nwant: %s", got, wantHdrSQ)
	}
	wantLong := `(?i)(--(?:` + joinRegexAlternation(SensitiveLongFlags) + `))(=|\s+)(?:'[^']*'|"(?:\\[\s\S]|[^"\\])*"|[^\s"';]+)`
	if got := logSecretLongFlagRE.String(); got != wantLong {
		t.Fatalf("logSecretLongFlagRE out of sync with SensitiveLongFlags:\n got: %s\nwant: %s", got, wantLong)
	}
	wantUser := `(?i)(^|[\s;|&])(` + joinRegexAlternation(SensitiveUserFlags) + `)(=|\s+)(?:'[^']*:[^']*'|"(?:\\[\s\S]|[^"\\])*:(?:\\[\s\S]|[^"\\])*"|[^\s"';:]+:[^\s"';]+)`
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

	// Every sensitive env key substring must appear in env/JSON/YAML regexes and be redacted.
	envSrc := logSecretEnvRE.String()
	jsonDQSrc := logSecretJSONKeyDQRE.String()
	yamlSrc := logSecretYAMLKeyRE.String()
	for _, sub := range SensitiveEnvKeySubstrings {
		normPat := strings.ReplaceAll(sub, "_", "[_-]?")
		if !strings.Contains(envSrc, normPat) {
			t.Fatalf("SensitiveEnvKeySubstrings entry %q (%q) missing from logSecretEnvRE %q", sub, normPat, envSrc)
		}
		if !strings.Contains(jsonDQSrc, normPat) {
			t.Fatalf("SensitiveEnvKeySubstrings entry %q (%q) missing from logSecretJSONKeyDQRE %q", sub, normPat, jsonDQSrc)
		}
		if !strings.Contains(yamlSrc, normPat) {
			t.Fatalf("SensitiveEnvKeySubstrings entry %q (%q) missing from logSecretYAMLKeyRE %q", sub, normPat, yamlSrc)
		}
		if !ContainsSensitiveEnvKey("MY_" + sub + "_VAL") {
			t.Fatalf("ContainsSensitiveEnvKey(MY_%s_VAL) = false, want true", sub)
		}
		kebab := strings.ToLower(strings.ReplaceAll(sub, "_", "-"))
		noSep := strings.ToLower(strings.ReplaceAll(sub, "_", ""))
		if !ContainsSensitiveEnvKey("x-" + kebab) {
			t.Fatalf("ContainsSensitiveEnvKey(x-%s) = false, want true", kebab)
		}
		if !ContainsSensitiveEnvKey("my" + noSep) {
			t.Fatalf("ContainsSensitiveEnvKey(my%s) = false, want true", noSep)
		}
		for _, in := range []string{
			"MY_" + sub + "=topsecret999",
			`"MY_` + sub + `"="topsecret999"`,
			`'MY_` + sub + `'=topsecret999`,
			`{"my_` + strings.ToLower(sub) + `": "topsecret999"}`,
			`{"x-` + kebab + `": "topsecret999"}`,
			`{"my` + noSep + `": "topsecret999"}`,
			"x-" + kebab + ": topsecret999",
		} {
			got := ScrubLogSecrets(in)
			if strings.Contains(got, "topsecret999") || !strings.Contains(got, "[redacted]") {
				t.Fatalf("ScrubLogSecrets(%q) = %q, expected redaction", in, got)
			}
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
	out = logSecretLongFlagRE.ReplaceAllString(out, "$1$2[redacted]")
	out = logSecretEnvRE.ReplaceAllString(out, "$1=[redacted]")
	out = logSecretEnvDQRE.ReplaceAllString(out, "$1=[redacted]")
	out = logSecretEnvSQRE.ReplaceAllString(out, "$1=[redacted]")
	out = logSecretHeaderFlagDQRE.ReplaceAllString(out, "$1[redacted]$3")
	out = logSecretHeaderFlagSQRE.ReplaceAllString(out, "$1[redacted]$3")
	out = logSecretJSONKeyDQRE.ReplaceAllString(out, `$1"[redacted]"`)
	out = logSecretJSONKeySQRE.ReplaceAllString(out, `$1"[redacted]"`)
	out = replaceLogSecretAuthHeaders(out)
	out = replaceLogSecretYAMLEOL(out)
	out = replaceLogSecretYAMLKeys(out)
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
		`API_KEY="foo\"bar"`,
		`"API_KEY"="hunter2secret"`,
		`'SECRET_TOKEN'=hunter2secret`,
		`"PASSWORD": "hunter2secret"`,
		`{"api_key": "sk-secret123456"}`,
		`{"password": "foo\"bar"}`,
		`{"access_token": "tok_abc12345", "input_tokens": 99}`,
		`{"client_secret":"s3cr3tval"}`,
		`{"x-api-key":"s3cr3tval","privateKey":"pk123","Authorization":"Basic abc123","passphrase":"p123"}`,
		"api_key: secret123",
		`api_key: "secret123"`,
		"password: secret456",
		"x-api-key: tok_123",
		"input_tokens: 42",
		"Authorization: Basic dXNlcjpwYXNz",
		"Authorization: ApiKey abc def",
		"Authorization: AWS4-HMAC-SHA256 Credential=AKID/2024, Signature=deadbeef",
		`Proxy-Authorization: Digest username="bob", response="abc"`,
		"passphrase: correct horse battery staple",
		"db_password: my multi word pass",
		"  - password: secret value",
		"The token: expired yesterday",
		"Note on the password: it's hashed with bcrypt.",
		`curl -H "Authorization: Basic hunter2secret" https://x`,
		`curl -H 'Authorization: Token hunter2secret' https://x`,
		`curl -H "X-Api-Key: hunter2secret" https://x`,
		`curl --header "Proxy-Authorization: Digest username=\"bob\", response=\"hunter2\"" https://x`,
		`curl --header='X-Api-Key: hunter2secret' https://x`,
		`curl -H "Content-Type: application/json" https://x`,
		"> Authorization: Basic hunter2secret\n",
		"< Authorization: Basic hunter2secret\n",
		"> X-Api-Key: hunter2secret\n",
		"< X-Api-Key: hunter2secret\n",
		`BYPASS=1 COMPASS=north PASSAGE="hello"`,
		`{"api_\u212aey": "secret123"}`,
		"\"\u017fECRET\"=\"val123\"",
		"API_\u212aEY=secret123",
		`run --password "abc\"def\"ghi"`,
		`curl --user "bob:ab\"cd"`,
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
