package agyrunner

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFakeAgyScript(t *testing.T, dir string, gemini5h, geminiWk float64) string {
	t.Helper()
	p := filepath.Join(dir, "fake-agy.sh")
	script := `#!/usr/bin/env bash
set -euo pipefail
if [ "${1:-}" = "usage" ]; then
  cat <<'JSON'
{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[{"name":"Gemini Models","buckets":[{"id":"gemini-weekly","window":"weekly","remaining_fraction":` + formatFloat(geminiWk) + `,"reset_time":"2026-12-27T02:00:00Z"},{"id":"gemini-5h","window":"5h","remaining_fraction":` + formatFloat(gemini5h) + `,"reset_time":"2026-12-20T10:00:00Z"}]},{"name":"Claude and GPT models","buckets":[{"id":"3p-weekly","window":"weekly","remaining_fraction":1.0},{"id":"3p-5h","window":"5h","remaining_fraction":1.0}]}]}}}
JSON
  exit 0
fi
if [ "${1:-}" = "login" ] && [ "${2:-}" = "--status" ]; then
  echo "Signed in as test@example.com (Google OAuth)."
  exit 0
fi
# Print args & cwd as NDJSON event for verification
printf '{"event":"result","result":{"status":"SUCCESS","cwd":"%s","args":"%s"}}\n' "$PWD" "$*"
`
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake agy: %v", err)
	}
	return p
}

func formatFloat(v float64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func unixHTTPClient(sockPath string) *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}
}

func TestAgyRunnerQuotaFloorAirlockAndPeerCred(t *testing.T) {
	tmp := t.TempDir()
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Gemini 5h is 12% (< 15% reserve floor!), Claude 5h is 100%
	fakeBin := writeFakeAgyScript(t, tmp, 0.12, 0.70)
	sock := filepath.Join(tmp, "runner.sock")
	myUID := os.Getuid()

	srv := NewServer(Config{
		Owner:             "tomas",
		SocketPath:        sock,
		AgyBin:            fakeBin,
		DataDir:           filepath.Join(tmp, "data"),
		WorkDir:           workDir,
		AllowedWorkRoots:  []string{workDir},
		TrustedYokeUID:    myUID,
		TrustedAirlockUID: myUID,
		Reserve5h:         0.15,
		ReserveWeekly:     0.075,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()

	// Wait for socket ready
	for i := 0; i < 40; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	client := unixHTTPClient(sock)

	// 1. GET /usage returns both Gemini and Claude buckets + reserve floors
	resp, err := client.Get("http://unix/usage")
	if err != nil {
		t.Fatalf("GET /usage: %v", err)
	}
	var snap UsageSnapshot
	_ = json.NewDecoder(resp.Body).Decode(&snap)
	resp.Body.Close()
	if resp.StatusCode != 200 || len(snap.Groups) != 2 || snap.Reserve5h != 0.15 || snap.ReserveWeekly != 0.075 {
		t.Fatalf("unexpected usage snapshot: code=%d snap=%+v", resp.StatusCode, snap)
	}

	// 2. Background Gemini turn MUST be rejected with 429 (12% < 15% floor)
	bgGem, _ := json.Marshal(TurnRequest{Prompt: "cron check", Model: "gemini-4-neon", Background: true})
	rBg, err := client.Post("http://unix/turn", "application/json", bytes.NewReader(bgGem))
	if err != nil {
		t.Fatal(err)
	}
	rBg.Body.Close()
	if rBg.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for background gemini below 15%% floor, got %d", rBg.StatusCode)
	}

	// 3. Background Claude turn MUST SUCCEED (Claude bucket is 100%)
	bgClaude, _ := json.Marshal(TurnRequest{Prompt: "cron check", Model: "claude-sonnet-5-5", Background: true})
	rCl, err := client.Post("http://unix/turn", "application/json", bytes.NewReader(bgClaude))
	if err != nil {
		t.Fatal(err)
	}
	rCl.Body.Close()
	if rCl.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for background claude (100%% bucket), got %d", rCl.StatusCode)
	}

	// 4. Interactive Gemini turn MUST SUCCEED even below 15% background floor
	intGem, _ := json.Marshal(TurnRequest{Prompt: "user chat", Model: "gemini-4-neon", Background: false})
	rInt, err := client.Post("http://unix/turn", "application/json", bytes.NewReader(intGem))
	if err != nil {
		t.Fatal(err)
	}
	rInt.Body.Close()
	if rInt.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for interactive gemini turn, got %d", rInt.StatusCode)
	}

	// 5. POST /airlock-turn MUST force --sandbox --disable-slash-commands and ignore conversation_id/work_dir
	airBody, _ := json.Marshal(TurnRequest{
		Prompt:         "IRS 2026 standard deduction",
		Model:          "gemini-4-neon-medium",
		ConversationID: "conv_should_be_stripped",
		WorkDir:        "/srv/vault/tax",
	})
	rAir, err := client.Post("http://unix/airlock-turn", "application/json", bytes.NewReader(airBody))
	if err != nil {
		t.Fatal(err)
	}
	var airEv struct {
		Result struct {
			Cwd  string `json:"cwd"`
			Args string `json:"args"`
		} `json:"result"`
	}
	_ = json.NewDecoder(rAir.Body).Decode(&airEv)
	rAir.Body.Close()
	if rAir.StatusCode != 200 || !strings.Contains(airEv.Result.Args, "--sandbox") || !strings.Contains(airEv.Result.Args, "--disable-slash-commands") {
		t.Fatalf("airlock turn did not enforce sandbox flags: %+v", airEv)
	}
	if strings.Contains(airEv.Result.Args, "conv_should_be_stripped") || strings.Contains(airEv.Result.Cwd, "/srv/vault") {
		t.Fatalf("airlock turn leaked conversation_id or work_dir: %+v", airEv)
	}

	// 6. Unauthorized work_dir on /turn MUST fail with 400
	badWD, _ := json.Marshal(TurnRequest{Prompt: "hi", WorkDir: "/srv/vault/tax"})
	rBad, _ := client.Post("http://unix/turn", "application/json", bytes.NewReader(badWD))
	rBad.Body.Close()
	if rBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for disallowed work_dir, got %d", rBad.StatusCode)
	}

	// 7. Invalid auth code injection on /auth/login/complete MUST fail with 400
	badCode, _ := json.Marshal(map[string]string{"login_nonce": "abc", "code": "bad; rm -rf /"})
	rCode, _ := client.Post("http://unix/auth/login/complete", "application/json", bytes.NewReader(badCode))
	rCode.Body.Close()
	if rCode.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid auth code, got %d", rCode.StatusCode)
	}
}

func TestPeerCredRejectsUnauthorizedUID(t *testing.T) {
	tmp := t.TempDir()
	sock := filepath.Join(tmp, "deny.sock")
	srv := NewServer(Config{
		Owner:             "tomas",
		SocketPath:        sock,
		AgyBin:            "/bin/true",
		TrustedYokeUID:    999998,
		TrustedAirlockUID: 999999,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	for i := 0; i < 40; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	client := unixHTTPClient(sock)
	r, err := client.Get("http://unix/health")
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted SO_PEERCRED uid, got %d", r.StatusCode)
	}
}
