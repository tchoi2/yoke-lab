package agy

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TestConversationSchemaFixturesMatchPins proves that the sqlite_master dump
// captured from every audited real agy binary (committed under testdata) is
// exactly the schema pinned by db_scrub.go: same tables, same user indexes,
// same autoindexes, byte-identical DDL, no triggers or views, and the same
// PRAGMA user_version. This is the evidence that justifies cross-version resume
// between the listed versions.
func TestConversationSchemaFixturesMatchPins(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "conversation_schema_*.txt"))
	if err != nil || len(files) < 2 {
		t.Fatalf("expected at least two conversation schema fixtures, got %v (err %v)", files, err)
	}
	var canonical []string
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		gotTables := map[string]string{}
		gotIndexes := map[string]string{}
		gotAuto := map[string]bool{}
		userVersion := ""
		var lines []string
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			lines = append(lines, line)
			if strings.HasPrefix(line, "pragma user_version=") {
				userVersion = strings.TrimPrefix(line, "pragma user_version=")
				continue
			}
			if strings.HasPrefix(line, "app_id=") {
				if line != "app_id=0" {
					t.Errorf("%s: unexpected %s", f, line)
				}
				continue
			}
			parts := strings.SplitN(line, "|", 4)
			if len(parts) != 4 {
				t.Fatalf("%s: malformed line %q", f, line)
			}
			typ, name, ddl := parts[0], parts[1], parts[3]
			switch typ {
			case "table":
				gotTables[name] = ddl
			case "index":
				if strings.HasPrefix(name, "sqlite_autoindex_") {
					if ddl != "<nil>" {
						t.Errorf("%s: autoindex %s has DDL %q", f, name, ddl)
					}
					gotAuto[name] = true
				} else {
					gotIndexes[name] = ddl
				}
			default:
				t.Errorf("%s: unexpected sqlite_master object type %q (%s)", f, typ, name)
			}
		}
		if userVersion != "1" {
			t.Errorf("%s: PRAGMA user_version = %q, want 1", f, userVersion)
		}
		if len(gotTables) != len(ExpectedConversationDBTableDDL) {
			t.Errorf("%s: %d tables, pinned %d", f, len(gotTables), len(ExpectedConversationDBTableDDL))
		}
		for name, want := range ExpectedConversationDBTableDDL {
			if gotTables[name] != want {
				t.Errorf("%s: table %s DDL drift:\n got  %q\n want %q", f, name, gotTables[name], want)
			}
		}
		if len(gotIndexes) != len(ExpectedConversationDBIndexDDL) {
			t.Errorf("%s: %d user indexes, pinned %d", f, len(gotIndexes), len(ExpectedConversationDBIndexDDL))
		}
		for name, want := range ExpectedConversationDBIndexDDL {
			if gotIndexes[name] != want {
				t.Errorf("%s: index %s DDL drift:\n got  %q\n want %q", f, name, gotIndexes[name], want)
			}
		}
		if len(gotAuto) != len(allowedConversationDBAutoIndexes) {
			t.Errorf("%s: %d autoindexes, pinned %d", f, len(gotAuto), len(allowedConversationDBAutoIndexes))
		}
		for name := range allowedConversationDBAutoIndexes {
			if !gotAuto[name] {
				t.Errorf("%s: missing pinned autoindex %s", f, name)
			}
		}
		sort.Strings(lines)
		canonical = append(canonical, strings.Join(lines, "\n"))
	}
	for i := 1; i < len(canonical); i++ {
		if canonical[i] != canonical[0] {
			t.Errorf("schema fixture %s differs from %s; cross-version resume is no longer justified", files[i], files[0])
		}
	}
}
