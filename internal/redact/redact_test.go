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
