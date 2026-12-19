package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseAndValidateTrace(t *testing.T) {
	validJSONL := strings.Join([]string{
		`# comment line`,
		`{"phase":"PH3","op":"exec","argv":["git","clone","${CORPUS_MIRROR}/git/demo.git","${WORKDIR}/repo"],"cwd":"${WORKDIR}","expect":{"exit_code":0}}`,
		`{"phase":"PH6a","op":"read","path":"${WORKDIR}/repo/main.go","limit":1024}`,
		`{"phase":"PH6a","op":"edit","path":"${WORKDIR}/repo/main.go","edits":[{"old_text":"foo","new_text":"bar"}]}`,
		`{"phase":"PH9","op":"model_call","route":"gateway","fixture":"stream-64k-200ms","expect":{"status":200}}`,
	}, "\n")

	tr, err := ParseTrace(strings.NewReader(validJSONL), []byte(validJSONL))
	if err != nil {
		t.Fatalf("valid trace failed: %v", err)
	}
	if len(tr.Steps) != 4 {
		t.Fatalf("steps = %d, want 4", len(tr.Steps))
	}
	if len(tr.SHA256) != 64 {
		t.Fatalf("unexpected trace sha256 %q", tr.SHA256)
	}

	invalidCases := []struct {
		name string
		line string
		want string
	}{
		{
			name: "unknown JSON field",
			line: `{"phase":"PH3","op":"exec","argv":["true"],"bogus":1,"expect":{"exit_code":0}}`,
			want: "unknown field",
		},
		{
			name: "invalid phase",
			line: `{"phase":"PH99","op":"exec","argv":["true"],"expect":{"exit_code":0}}`,
			want: "invalid phase",
		},
		{
			name: "invalid op",
			line: `{"phase":"PH3","op":"shell","argv":["true"],"expect":{"exit_code":0}}`,
			want: "invalid op",
		},
		{
			name: "unknown placeholder",
			line: `{"phase":"PH3","op":"exec","argv":["echo","${HOST_SECRET}"],"expect":{"exit_code":0}}`,
			want: "unknown placeholder",
		},
		{
			name: "absolute host path forbidden in read",
			line: `{"phase":"PH6a","op":"read","path":"/etc/passwd"}`,
			want: "absolute host path",
		},
		{
			name: "workspace traversal forbidden in edit",
			line: `{"phase":"PH6a","op":"edit","path":"${WORKDIR}/../escape.txt","edits":[{"old_text":"a","new_text":"b"}]}`,
			want: "escapes workspace",
		},
		{
			name: "exec missing expect.exit_code",
			line: `{"phase":"PH5","op":"exec","argv":["go","build","./..."],"cwd":"${WORKDIR}/repo"}`,
			want: "expect.exit_code",
		},
		{
			name: "model_call non-gateway route",
			line: `{"phase":"PH9","op":"model_call","route":"direct","fixture":"stream-64k-200ms","expect":{"status":200}}`,
			want: "route must be",
		},
		{
			name: "model_call missing expect.status",
			line: `{"phase":"PH9","op":"model_call","route":"gateway","fixture":"stream-64k-200ms"}`,
			want: "expect.status",
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseTrace(strings.NewReader(tc.line+"\n"), nil)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}

func TestToWorkspaceRelativePathAndExpand(t *testing.T) {
	if got, err := ToWorkspaceRelativePath("${WORKDIR}"); err != nil || got != "." {
		t.Fatalf("got (%q, %v), want (\".\", nil)", got, err)
	}
	if got, err := ToWorkspaceRelativePath("${WORKDIR}/repo/command.go"); err != nil || got != "repo/command.go" {
		t.Fatalf("got (%q, %v), want (\"repo/command.go\", nil)", got, err)
	}
	if got, err := ToWorkspaceRelativePath("repo/sub/../main.go"); err != nil || got != "repo/main.go" {
		t.Fatalf("got (%q, %v), want (\"repo/main.go\", nil)", got, err)
	}
	if _, err := ToWorkspaceRelativePath("/tmp/outside"); err == nil {
		t.Fatalf("expected error for absolute host path")
	}
	if _, err := ToWorkspaceRelativePath("${HOME}/foo"); err == nil {
		t.Fatalf("expected error for ${HOME} in workspace path")
	}

	expanded := ExpandPlaceholders("${CORPUS_MIRROR}/git/${WORKDIR}/x:${HOME}", map[string]string{
		"CORPUS_MIRROR": "http://mirror.yoke.internal:18080",
		"WORKDIR":       "/work",
		"HOME":          "/home",
	})
	if expanded != "http://mirror.yoke.internal:18080/git//work/x:/home" {
		t.Fatalf("expanded = %q", expanded)
	}
}

func TestRealBenchCorpusAndTracesValid(t *testing.T) {
	corpusPath := filepath.Join("..", "..", "bench", "corpus.toml")
	m, err := LoadCorpusManifest(corpusPath)
	if err != nil {
		t.Fatalf("LoadCorpusManifest(%q): %v", corpusPath, err)
	}
	if len(m.Repos) != 13 {
		t.Fatalf("expected 13 frozen corpus repos, got %d", len(m.Repos))
	}
	if len(m.Changelog) < 4 {
		t.Fatalf("expected corpus freeze changelog entries, got %d", len(m.Changelog))
	}

	cobra, ok := m.FindRepo("go-small-cobra")
	if !ok || cobra.SHA != "e94f6d0dd9a5e5738dca6bce03c4b1207ffbc0ec" {
		t.Fatalf("missing or wrong pinned SHA for go-small-cobra: %+v", cobra)
	}
	click, ok := m.FindRepo("py-small-click")
	if !ok || click.SHA != "874ca2bc1c30d93a4ac6e36a15ed685eafe89097" {
		t.Fatalf("missing or wrong pinned SHA for py-small-click: %+v", click)
	}
	ra, ok := m.FindRepo("rust-large-rust-analyzer")
	if !ok || ra.SHA != "ff273878e4617eb21b16406673b1fa4faa5b6632" {
		t.Fatalf("missing or wrong replacement SHA for rust-large-rust-analyzer: %+v", ra)
	}

	for _, r := range m.Repos {
		tp := m.ResolveTracePath(r, "")
		tr, err := LoadTraceFile(tp)
		if err != nil {
			t.Fatalf("LoadTraceFile(%q) for %s: %v", tp, r.ID, err)
		}
		_, byPhase := tr.StepsByPhase()
		wantPhases := []string{"PH3", "PH4", "PH5", "PH6a", "PH6b", "PH7", "PH9"}
		if r.Ecosystem == "git" {
			wantPhases = []string{"PH3", "PH8", "PH9"}
		}
		for _, wantPhase := range wantPhases {
			if len(byPhase[wantPhase]) == 0 {
				t.Fatalf("repo %s trace missing phase %s", r.ID, wantPhase)
			}
		}
	}
}

func TestCorpusManifestRejectsNonPublicOrBadSHA(t *testing.T) {
	dir := t.TempDir()
	writeManifest := func(content string) string {
		p := filepath.Join(dir, "corpus.toml")
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Private/non-allowlisted host rejected.
	p1 := writeManifest(`
[[repo]]
id = "internal-repo"
url = "https://git.internal.corp/org/repo"
sha = "e94f6d0dd9a5e5738dca6bce03c4b1207ffbc0ec"
ecosystem = "go"
tier = "small"
`)
	if _, err := LoadCorpusManifest(p1); err == nil {
		t.Fatalf("expected non-public host to be rejected")
	}

	// Short SHA rejected.
	p2 := writeManifest(`
[[repo]]
id = "bad-sha"
url = "https://github.com/spf13/cobra"
sha = "e94f6d0"
ecosystem = "go"
tier = "small"
`)
	if _, err := LoadCorpusManifest(p2); err == nil {
		t.Fatalf("expected short SHA to be rejected")
	}

	// Lockfile SHA-256 mismatch rejected.
	lockPath := filepath.Join(dir, "lock.txt")
	if err := os.WriteFile(lockPath, []byte("pytest==7.4.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p3 := writeManifest(`
[[repo]]
id = "bad-lock"
url = "https://github.com/pallets/click"
sha = "874ca2bc1c30d93a4ac6e36a15ed685eafe89097"
ecosystem = "python"
tier = "small"
lockfile = "lock.txt"
lockfile_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
`)
	if _, err := LoadCorpusManifest(p3); err == nil {
		t.Fatalf("expected lockfile sha256 mismatch to be rejected")
	}
}
