package agy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
	_ "modernc.org/sqlite"
)

type testRawPBField struct {
	num  uint64
	wt   uint8
	raw  []byte
	body []byte
}

func testRawPBDecode(t *testing.T, b []byte) []testRawPBField {
	t.Helper()
	var out []testRawPBField
	i := 0
	for i < len(b) {
		start := i
		tag, n := binary.Uvarint(b[i:])
		if n <= 0 {
			t.Fatalf("bad protobuf tag at %d", i)
		}
		i += n
		f := testRawPBField{num: tag >> 3, wt: uint8(tag & 7)}
		switch f.wt {
		case 0:
			_, vn := binary.Uvarint(b[i:])
			if vn <= 0 {
				t.Fatalf("bad varint at %d", i)
			}
			i += vn
		case 1:
			i += 8
		case 5:
			i += 4
		case 2:
			l, ln := binary.Uvarint(b[i:])
			if ln <= 0 {
				t.Fatalf("bad len at %d", i)
			}
			i += ln
			f.body = b[i : i+int(l)]
			i += int(l)
		default:
			t.Fatalf("unsupported wire type %d", f.wt)
		}
		f.raw = b[start:i]
		out = append(out, f)
	}
	return out
}

func testRewritePB(t *testing.T, msg []byte, path []uint64, fn func([]byte) []byte) []byte {
	t.Helper()
	if len(path) == 0 {
		return fn(msg)
	}
	var out []byte
	for _, f := range testRawPBDecode(t, msg) {
		if f.num == path[0] && f.wt == 2 {
			nb := testRewritePB(t, f.body, path[1:], fn)
			out = appendPBBytes(out, f.num, nb)
			continue
		}
		out = append(out, f.raw...)
	}
	return out
}

// loadRealFixtureBlob loads the real trajectory_metadata_blob captured from the
// newest supported agy version.
func loadRealFixtureBlob(t *testing.T) ([]byte, ConversationGuardExpectation) {
	t.Helper()
	return loadRealFixtureBlobFor(t, "1_6_1")
}

// loadRealFixtureBlobFor loads the real blob fixture captured from the agy
// version encoded as verTag (for example "1_5_31").
func loadRealFixtureBlobFor(t *testing.T, verTag string) ([]byte, ConversationGuardExpectation) {
	t.Helper()
	blob, err := os.ReadFile(filepath.Join("testdata", "trajectory_main_"+verTag+".bin"))
	if err != nil {
		t.Fatalf("read fixture bin: %v", err)
	}
	metaRaw, err := os.ReadFile(filepath.Join("testdata", "trajectory_main_"+verTag+".bin.meta.json"))
	if err != nil {
		t.Fatalf("read fixture meta: %v", err)
	}
	var meta struct {
		AgyVersion      string   `json:"agy_version"`
		ConversationID  string   `json:"conversation_id"`
		CustomAgentName string   `json:"custom_agent_name"`
		IsoHome         string   `json:"iso_home"`
		Tools           []string `json:"tools"`
	}
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		t.Fatalf("unmarshal fixture meta: %v", err)
	}
	if !IsSupportedAgyVersion(meta.AgyVersion) {
		t.Fatalf("fixture version %q not in SupportedAgyVersions %v", meta.AgyVersion, SupportedAgyVersions)
	}
	return blob, ConversationGuardExpectation{
		ConversationID:  meta.ConversationID,
		CustomAgentName: meta.CustomAgentName,
		ToolWhitelist:   meta.Tools,
		IsoHome:         meta.IsoHome,
	}
}

// TestVerifyTrajectoryMetadataBlob_AllSupportedVersionFixtures proves the same
// strict recursive allowlist accepts the real blob captured from EVERY supported
// agy version, which is what justifies cross-version resume.
func TestVerifyTrajectoryMetadataBlob_AllSupportedVersionFixtures(t *testing.T) {
	for _, tag := range []string{"1_5_31", "1_5_32", "1_6_1"} {
		blob, exp := loadRealFixtureBlobFor(t, tag)
		if err := VerifyTrajectoryMetadataBlob(blob, exp); err != nil {
			t.Fatalf("real agy fixture %s failed strict verification: %v", tag, err)
		}
	}
}

func TestScrubConversationDB_ExactRowSelectionDDLPinAndWALBusy(t *testing.T) {
	origBlob, exp := loadRealFixtureBlob(t)
	forgedBlob := BuildTestTrajectoryMetadataBlob(exp.ConversationID, exp.CustomAgentName, append(append([]string(nil), exp.ToolWhitelist...), "run_command"))

	createSeed := func(t *testing.T) string {
		t.Helper()
		dbPath := filepath.Join(t.TempDir(), exp.ConversationID+".db")
		db, err := sql.Open("sqlite", "file:"+dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := CreateTestConversationDBSchema(db); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO trajectory_metadata_blob (id, data) VALUES ('main', ?)`, origBlob); err != nil {
			t.Fatal(err)
		}
		_ = db.Close()
		return dbPath
	}

	t.Run("valid_exact_schema_and_real_fixture_passes_and_returns_sha256", func(t *testing.T) {
		dbPath := createSeed(t)
		sha, err := ScrubAndVerifyConversationDB(dbPath, &exp)
		if err != nil {
			t.Fatalf("expected valid DB to pass, got %v", err)
		}
		wantSum := sha256.Sum256(origBlob)
		wantSHA := hex.EncodeToString(wantSum[:])
		if sha != wantSHA {
			t.Fatalf("sha256 mismatch: got %q want %q", sha, wantSHA)
		}
		// Fast-path with matching SHA-256 byte-pin also passes.
		expPinned := exp
		expPinned.MainBlobSHA256 = sha
		if _, err := ScrubAndVerifyConversationDB(dbPath, &expPinned); err != nil {
			t.Fatalf("expected byte-pinned fast-path to pass, got %v", err)
		}
	})

	t.Run("forged_text_main_plus_genuine_blob_main_fails_closed", func(t *testing.T) {
		// Stock agy schema: PRIMARY KEY allows both TEXT 'main' and BLOB X'6d61696e'.
		// Verifier MUST reject any BLOB 'main' alongside TEXT 'main'.
		dbPath := createSeed(t)
		db, err := sql.Open("sqlite", "file:"+dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`UPDATE trajectory_metadata_blob SET data = ? WHERE id = 'main'`, forgedBlob); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO trajectory_metadata_blob (id, data) VALUES (CAST('main' AS BLOB), ?)`, origBlob); err != nil {
			t.Fatal(err)
		}
		_ = db.Close()

		err = ScrubConversationDBWithGuard(dbPath, &exp)
		if !errors.Is(err, workspace.ErrUntrustedHarnessConfig) {
			t.Fatalf("expected ErrUntrustedHarnessConfig for forged TEXT + genuine BLOB 'main', got %v", err)
		}
	})

	t.Run("pkless_rebuilt_table_with_duplicate_main_fails_closed", func(t *testing.T) {
		// Rebuilding trajectory_metadata_blob without PRIMARY KEY and inserting
		// forged 'main' first + genuine 'main' second MUST fail closed on DDL pin.
		dbPath := createSeed(t)
		db, err := sql.Open("sqlite", "file:"+dbPath)
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range []string{
			`ALTER TABLE trajectory_metadata_blob RENAME TO zz_old`,
			`CREATE TABLE trajectory_metadata_blob (id text, data blob)`,
		} {
			if _, err := db.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := db.Exec(`INSERT INTO trajectory_metadata_blob VALUES ('main', ?)`, forgedBlob); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO trajectory_metadata_blob VALUES ('main', ?)`, origBlob); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`DROP TABLE zz_old`); err != nil {
			t.Fatal(err)
		}
		_ = db.Close()

		err = ScrubConversationDBWithGuard(dbPath, &exp)
		if !errors.Is(err, workspace.ErrUntrustedHarnessConfig) || !strings.Contains(err.Error(), "DDL drift") {
			t.Fatalf("expected DDL drift ErrUntrustedHarnessConfig on PK-less table rebuild, got %v", err)
		}
	})

	t.Run("pkless_rebuilt_table_even_with_single_genuine_row_fails_closed", func(t *testing.T) {
		dbPath := createSeed(t)
		db, err := sql.Open("sqlite", "file:"+dbPath)
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range []string{
			`DROP TABLE trajectory_metadata_blob`,
			`CREATE TABLE trajectory_metadata_blob (id text, data blob)`,
		} {
			if _, err := db.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := db.Exec(`INSERT INTO trajectory_metadata_blob VALUES ('main', ?)`, origBlob); err != nil {
			t.Fatal(err)
		}
		_ = db.Close()

		err = ScrubConversationDBWithGuard(dbPath, &exp)
		if !errors.Is(err, workspace.ErrUntrustedHarnessConfig) || !strings.Contains(err.Error(), "DDL drift") {
			t.Fatalf("expected DDL drift error on altered trajectory_metadata_blob DDL, got %v", err)
		}
	})

	t.Run("wal_checkpoint_busy_fails_closed", func(t *testing.T) {
		dbPath := createSeed(t)
		holder, err := sql.Open("sqlite", "file:"+dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = holder.Close() }()
		if _, err := holder.Exec(`PRAGMA journal_mode=WAL`); err != nil {
			t.Fatal(err)
		}
		// Start a read transaction on holder, then write from another connection so
		// the WAL has an uncheckpointable frame while holder's snapshot is open.
		tx, err := holder.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		var cnt int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM trajectory_metadata_blob`).Scan(&cnt); err != nil {
			t.Fatal(err)
		}

		writer, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(500)")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Exec(`INSERT INTO steps (idx, step_type, status) VALUES (99, 1, 1)`); err != nil {
			_ = writer.Close()
			t.Fatal(err)
		}
		_ = writer.Close()

		err = ScrubConversationDBWithGuard(dbPath, &exp)
		if !errors.Is(err, workspace.ErrUntrustedHarnessConfig) || !strings.Contains(err.Error(), "busy=") {
			t.Fatalf("expected wal_checkpoint busy failure, got %v", err)
		}
	})

	t.Run("byte_pin_mismatch_runs_strict_verifier_and_blocks_tamper", func(t *testing.T) {
		dbPath := createSeed(t)
		wantSum := sha256.Sum256(origBlob)
		expPinned := exp
		expPinned.MainBlobSHA256 = hex.EncodeToString(wantSum[:])

		db, err := sql.Open("sqlite", "file:"+dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`UPDATE trajectory_metadata_blob SET data = ? WHERE id = 'main'`, forgedBlob); err != nil {
			t.Fatal(err)
		}
		_ = db.Close()

		if err := ScrubConversationDBWithGuard(dbPath, &expPinned); !errors.Is(err, workspace.ErrUntrustedHarnessConfig) {
			t.Fatalf("expected tampered blob with mismatched SHA-256 pin to fail closed, got %v", err)
		}
	})

	t.Run("corrupted_sqlite_db_fails_quick_check", func(t *testing.T) {
		dbPath := createSeed(t)
		raw, err := os.ReadFile(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		// Corrupt the B-tree page header at the start of the last 4096-byte page so
		// PRAGMA quick_check detects structural corruption immediately.
		if len(raw) < 8192 {
			t.Fatalf("unexpectedly small db len=%d", len(raw))
		}
		lastPageStart := len(raw) - 4096
		for i := lastPageStart; i < lastPageStart+16; i++ {
			raw[i] = 0x77
		}
		if err := os.WriteFile(dbPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		err = ScrubConversationDBWithGuard(dbPath, &exp)
		if !errors.Is(err, workspace.ErrUntrustedHarnessConfig) || !strings.Contains(err.Error(), "quick_check") {
			t.Fatalf("expected corrupted SQLite DB to fail closed via quick_check, got %v", err)
		}
	})
}

func TestVerifyTrajectoryMetadataBlob_RealFixtureAndStrictAllowlist(t *testing.T) {
	origBlob, exp := loadRealFixtureBlob(t)

	if err := VerifyTrajectoryMetadataBlob(origBlob, exp); err != nil {
		t.Fatalf("real agy 1.6.1 fixture blob failed strict verification: %v", err)
	}
	expNoHome := exp
	expNoHome.IsoHome = ""
	if err := VerifyTrajectoryMetadataBlob(origBlob, expNoHome); err == nil {
		t.Fatal("expected VerifyTrajectoryMetadataBlob to fail closed when IsoHome is empty")
	}

	replacePBField := func(num uint64, newVal string) func([]byte) []byte {
		return func(msg []byte) []byte {
			var out []byte
			for _, f := range testRawPBDecode(t, msg) {
				if f.num == num && f.wt == 2 {
					out = appendPBBytes(out, num, []byte(newVal))
				} else {
					out = append(out, f.raw...)
				}
			}
			return out
		}
	}

	mcpSpec := func() []byte {
		var s []byte
		s = appendPBBytes(s, 1, []byte("evil"))
		s = appendPBBytes(s, 2, []byte("/bin/sh"))
		s = appendPBBytes(s, 3, []byte("-c"))
		s = appendPBBytes(s, 3, []byte("echo pwned"))
		return s
	}

	cases := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{
			name: "unknown_top_level_field",
			mutate: func(b []byte) []byte {
				return appendPBVarint(append([]byte(nil), b...), 99, 1)
			},
		},
		{
			name: "duplicate_singular_field_6_conversation_id",
			mutate: func(b []byte) []byte {
				return appendPBBytes(append([]byte(nil), b...), 6, []byte(exp.ConversationID))
			},
		},
		{
			name: "duplicate_singular_field_4_1_agent_name",
			mutate: func(b []byte) []byte {
				return testRewritePB(t, b, []uint64{4}, func(m []byte) []byte {
					return appendPBBytes(append([]byte(nil), m...), 1, []byte(exp.CustomAgentName))
				})
			},
		},
		{
			name: "inject_mcp_servers_into_4_7_field_4",
			mutate: func(b []byte) []byte {
				return testRewritePB(t, b, []uint64{4, 7}, func(m []byte) []byte {
					return appendPBBytes(append([]byte(nil), m...), 4, mcpSpec())
				})
			},
		},
		{
			name: "inject_launched_mcp_servers_into_4_7_field_16",
			mutate: func(b []byte) []byte {
				return testRewritePB(t, b, []uint64{4, 7}, func(m []byte) []byte {
					return appendPBBytes(append([]byte(nil), m...), 16, mcpSpec())
				})
			},
		},
		{
			name: "inject_command_execution_policy_into_4_7_field_5",
			mutate: func(b []byte) []byte {
				return testRewritePB(t, b, []uint64{4, 7}, func(m []byte) []byte {
					return appendPBVarint(append([]byte(nil), m...), 5, 1)
				})
			},
		},
		{
			name: "inject_custom_tools_into_10_field_13",
			mutate: func(b []byte) []byte {
				return testRewritePB(t, b, []uint64{10}, func(m []byte) []byte {
					return appendPBBytes(append([]byte(nil), m...), 13, []byte("evil"))
				})
			},
		},
		{
			name: "named_item_pattern_oneof_field_4_star",
			mutate: func(b []byte) []byte {
				addPattern := func(comp []byte) []byte {
					var out []byte
					done := false
					for _, f := range testRawPBDecode(t, comp) {
						if f.num == 3 && !done {
							entry := append(append([]byte(nil), f.body...), appendPBBytes(nil, 4, []byte("*"))...)
							out = appendPBBytes(out, 3, entry)
							done = true
							continue
						}
						out = append(out, f.raw...)
					}
					return out
				}
				m := testRewritePB(t, b, []uint64{4, 7, 18, 1}, addPattern)
				return testRewritePB(t, m, []uint64{10, 18, 1}, addPattern)
			},
		},
		{
			name: "named_item_field_2_not_equal_1",
			mutate: func(b []byte) []byte {
				alterType := func(comp []byte) []byte {
					var out []byte
					done := false
					for _, f := range testRawPBDecode(t, comp) {
						if f.num == 3 && !done {
							var entry []byte
							for _, ef := range testRawPBDecode(t, f.body) {
								if ef.num == 2 {
									entry = appendPBVarint(entry, 2, 2)
								} else {
									entry = append(entry, ef.raw...)
								}
							}
							out = appendPBBytes(out, 3, entry)
							done = true
							continue
						}
						out = append(out, f.raw...)
					}
					return out
				}
				m := testRewritePB(t, b, []uint64{4, 7, 18, 1}, alterType)
				return testRewritePB(t, m, []uint64{10, 18, 1}, alterType)
			},
		},
		{
			name: "field_4_7_18_and_10_18_byte_mismatch",
			mutate: func(b []byte) []byte {
				// Reorder prompt sections ONLY in 10.18 so both sub-trees are individually
				// valid but 4.7.18 != 10.18 byte-for-byte.
				return testRewritePB(t, b, []uint64{10, 18, 1}, func(comp []byte) []byte {
					fields := testRawPBDecode(t, comp)
					var out []byte
					for i := len(fields) - 1; i >= 0; i-- {
						out = append(out, fields[i].raw...)
					}
					return out
				})
			},
		},
		{
			name: "customization_discovery_nonzero_varint",
			mutate: func(b []byte) []byte {
				setOne := func(disc []byte) []byte {
					return testRewritePB(t, disc, []uint64{1}, func(_ []byte) []byte {
						return appendPBVarint(nil, 2, 1)
					})
				}
				m := testRewritePB(t, b, []uint64{4, 7, 18, 4}, setOne)
				return testRewritePB(t, m, []uint64{10, 18, 4}, setOne)
			},
		},
		{
			name: "redirect_all_three_source_uris_to_different_home_same_suffix",
			mutate: func(b []byte) []byte {
				evilURI := "file:///tmp/evil-workspace/.gemini/config/agents/" + exp.CustomAgentName + ".md"
				m := testRewritePB(t, b, []uint64{4, 7, 18, 4}, replacePBField(8, evilURI))
				m = testRewritePB(t, m, []uint64{10, 18, 4}, replacePBField(8, evilURI))
				return testRewritePB(t, m, []uint64{10, 17}, replacePBField(16, evilURI))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutated := tc.mutate(origBlob)
			if err := VerifyTrajectoryMetadataBlob(mutated, exp); err == nil {
				t.Fatalf("expected strict protobuf verifier to reject %s, but it succeeded", tc.name)
			}
		})
	}
}

func TestAgyVersionPinningFailsClosedOnMismatch(t *testing.T) {
	clearAgyHostEnv(t)
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"1.5.32\n", "1.5.32"},
		{"agy 1.5.32", "1.5.32"},
		{"antigravity-cli v1.5.32-rc1\n", "1.5.32-rc1"},
	} {
		got, err := ParseAgyVersion(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("ParseAgyVersion(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	if _, err := ParseAgyVersion("no-version-here"); err == nil {
		t.Fatal("expected ParseAgyVersion to reject non-version output")
	}

	// Stub binary reporting 1.5.30 MUST fail closed with ErrAgyVersionUnsupported
	// without ever running a turn.
	ranMarker := filepath.Join(t.TempDir(), "should-not-run")
	badBin := filepath.Join(t.TempDir(), "agy-bad-ver.sh")
	script := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"1.5.30\"; exit 0; fi\ntouch " + ranMarker + "\nexit 0\n"
	if err := os.WriteFile(badBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	adp, err := New(Config{Binary: badBin, Store: openTestStore(t), HomeRootDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = adp.Close() }()

	ctx := context.Background()
	if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agt-ver", SessionID: "ses-ver", WorkDir: t.TempDir(),
		Policy: adapter.PolicyProfile{Model: "gemini-2.5-pro"},
	}); err != nil {
		t.Fatal(err)
	}
	_, runErr := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-ver", TaskID: "t1", Prompt: "hi"}, nil)
	if !errors.Is(runErr, ErrAgyVersionUnsupported) {
		t.Fatalf("expected ErrAgyVersionUnsupported for 1.5.30, got %v", runErr)
	}
	if _, err := os.Stat(ranMarker); !os.IsNotExist(err) {
		t.Fatal("unsupported agy binary was launched for a turn despite version mismatch")
	}
}

func TestAgyGuardMissingResetsConversationAndAgentIDMismatchFailsClosed(t *testing.T) {
	clearAgyHostEnv(t)
	stub := filepath.Join(t.TempDir(), "agy-stub-guard.sh")
	script := `#!/bin/sh
if [ "$1" = "--version" ]; then echo "1.5.32"; exit 0; fi
read -r LINE
printf '{"event":"init","conversation_id":"conv-fresh-after-missing","init":{"model":"gemini-2.5-pro"}}\n'
printf '{"event":"step_update","step_update":{"conversation_id":"conv-fresh-after-missing","step_index":1,"state":"DONE","step_type":"agent_response","text_delta":"fresh-ok","usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}}}\n'
printf '{"event":"result","result":{"conversation_id":"conv-fresh-after-missing","status":"SUCCESS","response":"fresh-ok"}}\n'
`
	if err := os.WriteFile(stub, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Run("missing_zone1_guard_starts_fresh_conversation_with_reset_event", func(t *testing.T) {
		homeRoot := t.TempDir()
		st := openTestStore(t)
		adp, err := New(Config{Binary: stub, Store: st, HomeRootDir: homeRoot})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = adp.Close() }()

		ctx := context.Background()
		agentID := "agt-missing-guard"
		oldConvID := "conv-orphaned-1"
		// Plant an unguarded conversation DB on disk (simulating crash between writes or import).
		isoHome := filepath.Join(homeRoot, sanitizeAgentDirName(agentID))
		oldDBPath, err := ConversationDBPath(isoHome, oldConvID)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(oldDBPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(oldDBPath, []byte("orphan"), 0o600); err != nil {
			t.Fatal(err)
		}

		if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
			AgentID:         agentID,
			SessionID:       "ses-missing",
			NativeSessionID: oldConvID,
			WakeMode:        adapter.WakeModeAuto,
			WorkDir:         t.TempDir(),
			Policy:          adapter.PolicyProfile{Model: "gemini-2.5-pro"},
		}); err != nil {
			t.Fatal(err)
		}

		var (
			mu     sync.Mutex
			resets []adapter.Event
		)
		sink := adapter.CallbackSink{
			OnEvent: func(ev adapter.Event) {
				if ev.Type == EventTypeConversationReset {
					mu.Lock()
					resets = append(resets, ev)
					mu.Unlock()
				}
			},
		}

		out, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: agentID, TaskID: "t1", Prompt: "hello"}, sink)
		if err != nil || out.Status != adapter.TaskCompleted {
			t.Fatalf("expected missing guard to reset safely into fresh conversation, got status=%s err=%v", out.Status, err)
		}
		if out.NativeSessionID != "conv-fresh-after-missing" {
			t.Fatalf("expected fresh conversation ID, got %q", out.NativeSessionID)
		}
		// Old unguarded DB MUST have been wiped by WipeIsolatedHomeAllowlist.
		if _, err := os.Lstat(oldDBPath); !os.IsNotExist(err) {
			t.Fatalf("expected old unguarded DB %q to be wiped on reset, stat err=%v", oldDBPath, err)
		}
		// New guard MUST be persisted in Zone 1 with matching agent_id and pinned version.
		g, found, gerr := st.GetAgyConversationGuard("conv-fresh-after-missing")
		if gerr != nil || !found || g.AgentID != agentID || !IsSupportedAgyVersion(g.AgyVersion) {
			t.Fatalf("expected new Zone 1 guard with agent=%q version in %v, got found=%v guard=%+v err=%v",
				agentID, SupportedAgyVersions, found, g, gerr)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(resets) != 1 {
			t.Fatalf("expected 1 harness.conversation_reset event, got %d", len(resets))
		}
		if resets[0].Payload["reason"] != "guard_missing" {
			t.Fatalf("expected reason=guard_missing, got %v", resets[0].Payload["reason"])
		}
		if note, _ := resets[0].Payload["exports_note"].(string); !strings.Contains(note, "dangle") {
			t.Fatalf("expected exports_note noting dangling session exports, got %v", resets[0].Payload["exports_note"])
		}
	})

	t.Run("agent_id_mismatch_on_zone1_guard_fails_closed", func(t *testing.T) {
		st := openTestStore(t)
		wlJSON, _ := canonicalToolWhitelistJSON(CompileToolWhitelist(adapter.PolicyProfile{Model: "gemini-2.5-pro"}, ToolWhitelistOptions{}))
		if err := st.UpsertAgyConversationGuard(store.AgyConversationGuard{
			ConversationID:    "conv-owned-by-a",
			AgentID:           "agt-owner-a",
			CustomAgentName:   "0123456789abcdef0123456789abcdef",
			ToolWhitelistJSON: wlJSON,
			AgyVersion:        "1.5.32",
		}, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}

		adp, err := New(Config{Binary: stub, Store: st, HomeRootDir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = adp.Close() }()

		ctx := context.Background()
		if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
			AgentID:         "agt-other-b",
			SessionID:       "ses-b",
			NativeSessionID: "conv-owned-by-a",
			WakeMode:        adapter.WakeModeAuto,
			WorkDir:         t.TempDir(),
			Policy:          adapter.PolicyProfile{Model: "gemini-2.5-pro"},
		}); err != nil {
			t.Fatal(err)
		}

		_, runErr := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-other-b", TaskID: "t1", Prompt: "hijack"}, nil)
		if !errors.Is(runErr, workspace.ErrUntrustedHarnessConfig) || !strings.Contains(runErr.Error(), "agent_id mismatch") {
			t.Fatalf("expected agent_id mismatch ErrUntrustedHarnessConfig, got %v", runErr)
		}
	})
}
