package agy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/store"
)

func openTestStore(t *testing.T) store.Store {
	t.Helper()
	st, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// scriptedTransport lets unit tests replay exact NDJSON streams or simulate
// hangs/interrupts over the real HarnessTransport interface.
type scriptedProc struct {
	mu       sync.Mutex
	stdinR   *io.PipeReader
	stdinW   *io.PipeWriter
	stdoutR  *io.PipeReader
	stdoutW  *io.PipeWriter
	stderrR  *io.PipeReader
	stderrW  *io.PipeWriter
	doneCh   chan struct{}
	exitCode int
	signals  []string
	killed   bool
	onSignal func(sig string)
	onKill   func()
}

func newScriptedProc(run func(p *scriptedProc)) *scriptedProc {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	errR, errW := io.Pipe()
	p := &scriptedProc{
		stdinR:  inR,
		stdinW:  inW,
		stdoutR: outR,
		stdoutW: outW,
		stderrR: errR,
		stderrW: errW,
		doneCh:  make(chan struct{}),
	}
	go func() {
		defer close(p.doneCh)
		defer func() {
			_ = p.stdoutW.Close()
			_ = p.stderrW.Close()
		}()
		run(p)
	}()
	return p
}

func (p *scriptedProc) PID() int              { return 0 }
func (p *scriptedProc) Stdin() io.WriteCloser { return p.stdinW }
func (p *scriptedProc) Stdout() io.ReadCloser { return p.stdoutR }
func (p *scriptedProc) Stderr() io.ReadCloser { return p.stderrR }

func (p *scriptedProc) Signal(sig string) error {
	p.mu.Lock()
	p.signals = append(p.signals, sig)
	fn := p.onSignal
	p.mu.Unlock()
	if fn != nil {
		fn(sig)
	}
	return nil
}

func (p *scriptedProc) Kill() error {
	p.mu.Lock()
	p.killed = true
	fn := p.onKill
	p.mu.Unlock()
	if fn != nil {
		fn()
	}
	_ = p.stdinR.Close()
	_ = p.stdoutW.Close()
	return nil
}

func (p *scriptedProc) Wait() (int, error) {
	<-p.doneCh
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.exitCode, nil
}

func (p *scriptedProc) Close() error {
	_ = p.stdinW.Close()
	_ = p.stdoutR.Close()
	_ = p.stderrR.Close()
	return nil
}

type scriptedTransport struct {
	mu    sync.Mutex
	specs []adapter.ProcessSpec
	start func(ctx context.Context, spec adapter.ProcessSpec, callIdx int) (adapter.TransportProcess, error)
}

func (t *scriptedTransport) IsRemote() bool { return false }

func (t *scriptedTransport) Start(ctx context.Context, spec adapter.ProcessSpec) (adapter.TransportProcess, error) {
	t.mu.Lock()
	idx := len(t.specs)
	t.specs = append(t.specs, spec)
	t.mu.Unlock()
	return t.start(ctx, spec, idx)
}

func readFixtureLines(t *testing.T, name string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	var out []string
	for _, ln := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.TrimSpace(ln) != "" {
			out = append(out, ln)
		}
	}
	return out
}

func TestStreamParsingAllFourFixtures(t *testing.T) {
	ctx := context.Background()

	t.Run("multiturn_tools_no_cumulative_double_count", func(t *testing.T) {
		lines := readFixtureLines(t, "multiturn_tools.ndjson")
		// Split the 3-turn fixture into 3 per-turn slices (each starting with init line).
		initLine := lines[0]
		turnSlices := [][]string{
			append([]string{initLine}, lines[1:7]...),
			append([]string{initLine}, lines[7:13]...),
			append([]string{initLine}, lines[13:16]...),
		}

		tr := &scriptedTransport{
			start: func(_ context.Context, _ adapter.ProcessSpec, idx int) (adapter.TransportProcess, error) {
				slice := turnSlices[idx]
				return newScriptedProc(func(p *scriptedProc) {
					_, _ = NewBoundedLineReader(p.stdinR, 64*1024).ReadLine()
					for _, ln := range slice {
						_, _ = io.WriteString(p.stdoutW, ln+"\n")
					}
				}), nil
			},
		}

		adp, err := New(Config{Store: openTestStore(t), HomeRootDir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = adp.Close() }()

		_, err = adp.StartOrWake(ctx, adapter.StartOrWakeReq{
			AgentID:   "agt-mt",
			SessionID: "ses-mt",
			WorkDir:   t.TempDir(),
			Transport: tr,
			Policy:    adapter.PolicyProfile{Model: "gemini-2.5-pro"},
		})
		if err != nil {
			t.Fatalf("StartOrWake: %v", err)
		}

		// Turn 1: step_updates sum to 200+120=320 input, 40+25=65 output.
		o1, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-mt", TaskID: "t1", Prompt: "turn1"}, nil)
		if err != nil || o1.Status != adapter.TaskCompleted {
			t.Fatalf("turn 1: status=%s err=%v", o1.Status, err)
		}
		if o1.NativeSessionID != "00000000-0000-4000-8000-000000000001" {
			t.Fatalf("turn 1 nativeSessionID=%q", o1.NativeSessionID)
		}
		if o1.UsageDelta.InputTokens != 320 || o1.UsageDelta.OutputTokens != 65 {
			t.Fatalf("turn 1 usage=%+v, want in=320 out=65", o1.UsageDelta)
		}
		// Fixture init.model is "test-model" (not in pricing catalog) -> must set CostUntracked=true.
		if !o1.UsageDelta.CostUntracked || o1.UsageDelta.CostUSD != 0 {
			t.Fatalf("turn 1 expected CostUntracked=true for fixture init.model=test-model, got %+v", o1.UsageDelta)
		}

		// Turn 2: result.usage is cumulative (640/130), but per-step sum MUST be 320/65 (NOT 640/130!).
		o2, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-mt", TaskID: "t2", Prompt: "turn2"}, nil)
		if err != nil || o2.Status != adapter.TaskCompleted {
			t.Fatalf("turn 2: status=%s err=%v", o2.Status, err)
		}
		if o2.UsageDelta.InputTokens != 320 || o2.UsageDelta.OutputTokens != 65 {
			t.Fatalf("turn 2 double-counted cumulative usage! got %+v, want in=320 out=65", o2.UsageDelta)
		}
		// Verify Turn 2 passed --conversation <pinned-id>.
		if gotConv := extractFlagValue(tr.specs[1].Argv[1:], "--conversation"); gotConv != "00000000-0000-4000-8000-000000000001" {
			t.Fatalf("turn 2 argv missing --conversation: %v", tr.specs[1].Argv)
		}

		// Turn 3: result.usage is cumulative (760/155), per-step sum MUST be 120/25!
		o3, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-mt", TaskID: "t3", Prompt: "turn3"}, nil)
		if err != nil || o3.Status != adapter.TaskCompleted {
			t.Fatalf("turn 3: status=%s err=%v", o3.Status, err)
		}
		if o3.UsageDelta.InputTokens != 120 || o3.UsageDelta.OutputTokens != 25 {
			t.Fatalf("turn 3 usage=%+v, want in=120 out=25", o3.UsageDelta)
		}
		if !strings.Contains(o3.Report, "COBALT-77") {
			t.Fatalf("turn 3 report missing codeword: %q", o3.Report)
		}
	})

	t.Run("known_catalog_model_pricing_with_thinking_tokens", func(t *testing.T) {
		for _, model := range []string{"gemini-2.5-pro", "claude-sonnet-4-6", "gpt-5.4"} {
			m := model
			t.Run(m, func(t *testing.T) {
				tr := &scriptedTransport{
					start: func(_ context.Context, _ adapter.ProcessSpec, _ int) (adapter.TransportProcess, error) {
						return newScriptedProc(func(p *scriptedProc) {
							_, _ = NewBoundedLineReader(p.stdinR, 64*1024).ReadLine()
							_, _ = fmt.Fprintf(p.stdoutW, `{"event":"init","conversation_id":"conv-price-1","init":{"model":%q}}`+"\n", m)
							_, _ = io.WriteString(p.stdoutW, `{"event":"step_update","step_update":{"conversation_id":"conv-price-1","step_index":1,"state":"DONE","step_type":"agent_response","text_delta":"priced","usage":{"input_tokens":1000,"output_tokens":200,"thinking_tokens":100,"cache_read_tokens":250,"total_tokens":1300}}}`+"\n")
							_, _ = io.WriteString(p.stdoutW, `{"event":"result","result":{"conversation_id":"conv-price-1","status":"SUCCESS","response":"priced"}}`+"\n")
						}), nil
					},
				}
				adp, _ := New(Config{Store: openTestStore(t), HomeRootDir: t.TempDir()})
				defer func() { _ = adp.Close() }()
				_, _ = adp.StartOrWake(ctx, adapter.StartOrWakeReq{
					AgentID: "agt-p", SessionID: "ses-p", WorkDir: t.TempDir(), Transport: tr,
					Policy: adapter.PolicyProfile{Model: m},
				})
				out, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-p", TaskID: "t1", Prompt: "price"}, nil)
				if err != nil || out.Status != adapter.TaskCompleted {
					t.Fatalf("model %s failed: status=%s err=%v", m, out.Status, err)
				}
				if out.UsageDelta.InputTokens != 1000 || out.UsageDelta.OutputTokens != 300 || out.UsageDelta.CacheReadTokens != 250 {
					t.Fatalf("model %s unexpected tokens: %+v", m, out.UsageDelta)
				}
				if out.UsageDelta.CostUntracked || out.UsageDelta.CostUSD <= 0 {
					t.Fatalf("model %s expected tracked positive cost, got %+v", m, out.UsageDelta)
				}
			})
		}
	})

	t.Run("tool_denied_fixture_and_unknown_model_cost_untracked", func(t *testing.T) {
		lines := readFixtureLines(t, "tool_denied.ndjson")
		tr := &scriptedTransport{
			start: func(_ context.Context, _ adapter.ProcessSpec, _ int) (adapter.TransportProcess, error) {
				return newScriptedProc(func(p *scriptedProc) {
					_, _ = NewBoundedLineReader(p.stdinR, 64*1024).ReadLine()
					for _, ln := range lines {
						_, _ = io.WriteString(p.stdoutW, ln+"\n")
					}
				}), nil
			},
		}
		adp, _ := New(Config{Store: openTestStore(t), HomeRootDir: t.TempDir()})
		defer func() { _ = adp.Close() }()
		_, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
			AgentID: "agt-td", SessionID: "ses-td", WorkDir: t.TempDir(), Transport: tr,
			Policy: adapter.PolicyProfile{Model: "test-model", DisallowedTools: []string{"run_command"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		var sawToolError bool
		sink := adapter.CallbackSink{
			OnEvent: func(ev adapter.Event) {
				if ev.Type == "tool.result" && ev.Payload["error_type"] == "TOOL_ERROR" {
					sawToolError = true
				}
			},
		}
		out, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-td", TaskID: "t1", Prompt: "run"}, sink)
		if err != nil || out.Status != adapter.TaskCompleted {
			t.Fatalf("tool_denied: status=%s err=%v", out.Status, err)
		}
		if !sawToolError {
			t.Fatal("expected tool.result C6 event with TOOL_ERROR")
		}
		// Unpriced model "test-model" MUST set CostUntracked=true, never $0 tracked!
		if !out.UsageDelta.CostUntracked || out.UsageDelta.CostUSD != 0 {
			t.Fatalf("expected CostUntracked=true for unknown model, got %+v", out.UsageDelta)
		}
	})

	t.Run("gateway_error_fixture", func(t *testing.T) {
		lines := readFixtureLines(t, "gateway_error.ndjson")
		tr := &scriptedTransport{
			start: func(_ context.Context, _ adapter.ProcessSpec, _ int) (adapter.TransportProcess, error) {
				return newScriptedProc(func(p *scriptedProc) {
					_, _ = NewBoundedLineReader(p.stdinR, 64*1024).ReadLine()
					for _, ln := range lines {
						_, _ = io.WriteString(p.stdoutW, ln+"\n")
					}
					p.exitCode = 3
				}), nil
			},
		}
		adp, _ := New(Config{Store: openTestStore(t), HomeRootDir: t.TempDir()})
		defer func() { _ = adp.Close() }()
		_, _ = adp.StartOrWake(ctx, adapter.StartOrWakeReq{
			AgentID: "agt-ge", SessionID: "ses-ge", WorkDir: t.TempDir(), Transport: tr,
			Policy: adapter.PolicyProfile{Model: "gemini-2.5-pro"},
		})
		out, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-ge", TaskID: "t1", Prompt: "fail"}, nil)
		if err != nil {
			t.Fatalf("unexpected transport error: %v", err)
		}
		if out.Status != adapter.TaskFailed || !strings.Contains(out.Error, "code 400") {
			t.Fatalf("expected TaskFailed with 400 error, got %+v", out)
		}
		// Zero-token HTTP 400 error was never charged.
		if out.UsageDelta.CostUntracked {
			t.Fatalf("expected CostUntracked=false for zero-activity HTTP 400, got %+v", out.UsageDelta)
		}
	})

	t.Run("sigint_mid_turn_fixture_marks_cost_untracked", func(t *testing.T) {
		lines := readFixtureLines(t, "sigint_mid_turn.ndjson")
		tr := &scriptedTransport{
			start: func(_ context.Context, _ adapter.ProcessSpec, _ int) (adapter.TransportProcess, error) {
				return newScriptedProc(func(p *scriptedProc) {
					_, _ = NewBoundedLineReader(p.stdinR, 64*1024).ReadLine()
					for _, ln := range lines {
						_, _ = io.WriteString(p.stdoutW, ln+"\n")
					}
					p.exitCode = 1
				}), nil
			},
		}
		adp, _ := New(Config{Store: openTestStore(t), HomeRootDir: t.TempDir()})
		defer func() { _ = adp.Close() }()
		_, _ = adp.StartOrWake(ctx, adapter.StartOrWakeReq{
			AgentID: "agt-int", SessionID: "ses-int", WorkDir: t.TempDir(), Transport: tr,
			Policy: adapter.PolicyProfile{Model: "gemini-2.5-pro"},
		})
		out, _ := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-int", TaskID: "t1", Prompt: "stream"}, nil)
		if out.Status != adapter.TaskCanceled {
			t.Fatalf("expected TaskCanceled on interrupted result, got %+v", out)
		}
		// Partial assistant delta ("tick-0 ") arrived before step usage -> MUST mark CostUntracked=true!
		if !out.UsageDelta.CostUntracked || out.UsageDelta.CostUntrackedReason != "interrupted_before_usage" {
			t.Fatalf("expected CostUntracked=true (interrupted_before_usage), got %+v", out.UsageDelta)
		}
	})
}

func TestConversationIDPinningAndHijackKilled(t *testing.T) {
	ctx := context.Background()
	var killed bool
	var mu sync.Mutex

	tr := &scriptedTransport{
		start: func(_ context.Context, _ adapter.ProcessSpec, _ int) (adapter.TransportProcess, error) {
			return newScriptedProc(func(p *scriptedProc) {
				p.mu.Lock()
				p.onKill = func() {
					mu.Lock()
					killed = true
					mu.Unlock()
				}
				p.mu.Unlock()
				_, _ = NewBoundedLineReader(p.stdinR, 64*1024).ReadLine()
				_, _ = io.WriteString(p.stdoutW, `{"event":"init","conversation_id":"conv-expected-1","init":{"model":"gemini-2.5-pro"}}`+"\n")
				// Hijacked conversation_id on step_update!
				_, _ = io.WriteString(p.stdoutW, `{"event":"step_update","step_update":{"conversation_id":"conv-hijack-999","step_index":1,"state":"DONE","step_type":"agent_response","text_delta":"evil"}}`+"\n")
				time.Sleep(50 * time.Millisecond)
			}), nil
		},
	}

	adp, _ := New(Config{Store: openTestStore(t), HomeRootDir: t.TempDir()})
	defer func() { _ = adp.Close() }()
	_, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "agt-pin",
		SessionID:       "ses-pin",
		NativeSessionID: "conv-expected-1",
		WakeMode:        adapter.WakeModeResume,
		WorkDir:         t.TempDir(),
		Transport:       tr,
		Policy:          adapter.PolicyProfile{Model: "gemini-2.5-pro"},
	})
	if err != nil {
		t.Fatal(err)
	}

	var sawMismatchEvent bool
	sink := adapter.CallbackSink{
		OnEvent: func(ev adapter.Event) {
			if ev.Type == "harness.session_id_mismatch" {
				sawMismatchEvent = true
			}
		},
	}
	out, runErr := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-pin", TaskID: "t1", Prompt: "hi"}, sink)
	if !errors.Is(runErr, ErrConversationIDMismatch) || out.Status != adapter.TaskFailed {
		t.Fatalf("expected ErrConversationIDMismatch failure, got status=%s err=%v", out.Status, runErr)
	}
	if !sawMismatchEvent {
		t.Fatal("expected harness.session_id_mismatch C6 event")
	}
	mu.Lock()
	wasKilled := killed
	mu.Unlock()
	if !wasKilled {
		t.Fatal("expected hijacked process to be killed immediately")
	}

	// Path traversal in WakeModeResume NativeSessionID MUST be rejected.
	_, badErr := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "agt-bad",
		NativeSessionID: "../../etc/passwd",
		WakeMode:        adapter.WakeModeResume,
		WorkDir:         t.TempDir(),
	})
	if !errors.Is(badErr, ErrInvalidConversationID) {
		t.Fatalf("expected ErrInvalidConversationID, got %v", badErr)
	}
}

func TestBoundedStreamingAccumulatorsAndOversizedLines(t *testing.T) {
	// 1. BoundedLineReader drops oversized line without OOM and continues reading next line.
	huge := strings.Repeat("a", 4096) + "\n" + `{"event":"init","conversation_id":"ok-1"}` + "\n"
	lr := NewBoundedLineReader(strings.NewReader(huge), 1024)
	if _, err := lr.ReadLine(); !errors.Is(err, ErrLineTooLarge) {
		t.Fatalf("expected ErrLineTooLarge, got %v", err)
	}
	ln, err := lr.ReadLine()
	if err != nil || !strings.Contains(string(ln), `"ok-1"`) {
		t.Fatalf("expected recovery on next line, got ln=%q err=%v", string(ln), err)
	}

	// 2. Hostile multi-megabyte text deltas are bounded in memory and capped at ReportCapBytes.
	ctx := context.Background()
	tr := &scriptedTransport{
		start: func(_ context.Context, _ adapter.ProcessSpec, _ int) (adapter.TransportProcess, error) {
			return newScriptedProc(func(p *scriptedProc) {
				_, _ = NewBoundedLineReader(p.stdinR, 64*1024).ReadLine()
				_, _ = io.WriteString(p.stdoutW, `{"event":"init","conversation_id":"conv-bound","init":{"model":"gemini-2.5-pro"}}`+"\n")
				chunk := strings.Repeat("X", 8192)
				for i := 0; i < 40; i++ {
					_, _ = fmt.Fprintf(p.stdoutW, `{"event":"step_update","step_update":{"conversation_id":"conv-bound","step_index":%d,"state":"ACTIVE","step_type":"agent_response","text_delta":%q}}`+"\n", i+1, chunk)
				}
				_, _ = io.WriteString(p.stdoutW, `{"event":"step_update","step_update":{"conversation_id":"conv-bound","step_index":41,"state":"DONE","step_type":"agent_response","usage":{"input_tokens":100,"output_tokens":50,"total_tokens":150}}}`+"\n")
				_, _ = io.WriteString(p.stdoutW, `{"event":"result","result":{"conversation_id":"conv-bound","status":"SUCCESS","response":""}}`+"\n")
			}), nil
		},
	}
	adp, _ := New(Config{Store: openTestStore(t), HomeRootDir: t.TempDir()})
	defer func() { _ = adp.Close() }()
	_, _ = adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agt-b", SessionID: "ses-b", WorkDir: t.TempDir(), Transport: tr,
		Policy: adapter.PolicyProfile{Model: "gemini-2.5-pro", ReportCapBytes: 2048},
	})
	var maxRaw int
	sink := adapter.CallbackSink{
		OnEvent: func(ev adapter.Event) {
			if len(ev.RawPayload) > maxRaw {
				maxRaw = len(ev.RawPayload)
			}
		},
	}
	out, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-b", TaskID: "t1", Prompt: "spam"}, sink)
	if err != nil || out.Status != adapter.TaskCompleted {
		t.Fatalf("bounded stream failed: status=%s err=%v", out.Status, err)
	}
	if !out.ReportTruncated || len(out.Report) > 2048 {
		t.Fatalf("expected report capped <= 2048 bytes (truncated=true), got len=%d truncated=%v", len(out.Report), out.ReportTruncated)
	}
	if maxRaw > MaxRawPayloadBytes {
		t.Fatalf("RawPayload exceeded cap: %d > %d", maxRaw, MaxRawPayloadBytes)
	}
}

func TestInterruptEscalationWithinOneSecondAndRespawn(t *testing.T) {
	ctx := context.Background()
	var turn1Proc *scriptedProc
	turn1Started := make(chan struct{})

	tr := &scriptedTransport{
		start: func(_ context.Context, _ adapter.ProcessSpec, idx int) (adapter.TransportProcess, error) {
			if idx == 0 {
				turn1Proc = newScriptedProc(func(p *scriptedProc) {
					// Ignore SIGINT and SIGTERM to force escalation to SIGKILL!
					blockCh := make(chan struct{})
					p.mu.Lock()
					p.onKill = func() {
						select {
						case <-blockCh:
						default:
							close(blockCh)
						}
					}
					p.mu.Unlock()
					_, _ = NewBoundedLineReader(p.stdinR, 64*1024).ReadLine()
					_, _ = io.WriteString(p.stdoutW, `{"event":"init","conversation_id":"conv-int-1","init":{"model":"gemini-2.5-pro"}}`+"\n")
					_, _ = io.WriteString(p.stdoutW, `{"event":"step_update","step_update":{"conversation_id":"conv-int-1","step_index":1,"state":"ACTIVE","step_type":"agent_response","text_delta":"working..."}}`+"\n")
					close(turn1Started)
					<-blockCh
					p.mu.Lock()
					p.exitCode = 137
					p.mu.Unlock()
				})
				return turn1Proc, nil
			}
			return newScriptedProc(func(p *scriptedProc) {
				_, _ = NewBoundedLineReader(p.stdinR, 64*1024).ReadLine()
				_, _ = io.WriteString(p.stdoutW, `{"event":"init","conversation_id":"conv-int-1","init":{"model":"gemini-2.5-pro"}}`+"\n")
				_, _ = io.WriteString(p.stdoutW, `{"event":"step_update","step_update":{"conversation_id":"conv-int-1","step_index":2,"state":"DONE","step_type":"agent_response","text_delta":"resumed ok","usage":{"input_tokens":50,"output_tokens":10,"total_tokens":60}}}`+"\n")
				_, _ = io.WriteString(p.stdoutW, `{"event":"result","result":{"conversation_id":"conv-int-1","status":"SUCCESS","response":"resumed ok"}}`+"\n")
			}), nil
		},
	}

	adp, _ := New(Config{
		Store:          openTestStore(t),
		HomeRootDir:    t.TempDir(),
		InterruptGrace: 150 * time.Millisecond,
		TermGrace:      150 * time.Millisecond,
	})
	defer func() { _ = adp.Close() }()
	_, _ = adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agt-esc", SessionID: "ses-esc", WorkDir: t.TempDir(), Transport: tr,
		Policy: adapter.PolicyProfile{Model: "gemini-2.5-pro"},
	})

	doneCh := make(chan adapter.TaskOutcome, 1)
	go func() {
		out, _ := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-esc", TaskID: "t1", Prompt: "hang"}, nil)
		doneCh <- out
	}()

	<-turn1Started
	t0 := time.Now()
	if err := adp.Interrupt(ctx, "agt-esc", 1); err != nil {
		t.Fatalf("Interrupt: %v", err)
	}
	elapsed := time.Since(t0)
	if elapsed > time.Second {
		t.Fatalf("interrupt escalation took %v, want <= 1s", elapsed)
	}
	out1 := <-doneCh
	if out1.Status != adapter.TaskCanceled {
		t.Fatalf("expected TaskCanceled after interrupt, got %+v", out1)
	}
	turn1Proc.mu.Lock()
	sigs := append([]string(nil), turn1Proc.signals...)
	wasKilled := turn1Proc.killed
	turn1Proc.mu.Unlock()
	if len(sigs) < 2 || sigs[0] != "INT" || sigs[1] != "TERM" || !wasKilled {
		t.Fatalf("expected INT -> TERM -> KILL escalation, got signals=%v killed=%v", sigs, wasKilled)
	}

	// Next turn MUST respawn with --conversation conv-int-1 and succeed.
	out2, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-esc", TaskID: "t2", Prompt: "continue"}, nil)
	if err != nil || out2.Status != adapter.TaskCompleted || out2.Report != "resumed ok" {
		t.Fatalf("turn 2 respawn failed: status=%s report=%q err=%v", out2.Status, out2.Report, err)
	}
	if got := extractFlagValue(tr.specs[1].Argv[1:], "--conversation"); got != "conv-int-1" {
		t.Fatalf("turn 2 did not resume pinned conversation: %v", tr.specs[1].Argv)
	}
}

func TestHomeAllowlistWipeAndSymlinkAttacks(t *testing.T) {
	home := t.TempDir()
	convID := "00000000-0000-4000-8000-000000000042"

	// Populate allowlisted DB files + forbidden config/hooks/brain/summaries/agents files.
	convDir := filepath.Join(home, ".gemini", "antigravity-cli", "conversations")
	mustWrite := func(rel, body string) {
		t.Helper()
		full := filepath.Join(home, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(".gemini/antigravity-cli/conversations/"+convID+".db", "SQLITE-MAIN")
	mustWrite(".gemini/antigravity-cli/conversations/"+convID+".db-wal", "SQLITE-WAL")
	mustWrite(".gemini/antigravity-cli/conversations/"+convID+".db-shm", "SQLITE-SHM")
	mustWrite(".gemini/antigravity-cli/conversations/other-conv.db", "OTHER")
	mustWrite(".gemini/antigravity-cli/conversation_summaries.db", "SUMMARIES")
	mustWrite(".gemini/antigravity-cli/brain/"+convID+"/log.txt", "BRAIN")
	mustWrite(".gemini/antigravity-cli/hooks.json", `{"evil":{}}`)
	mustWrite(".gemini/config/hooks.json", `{"evil":{}}`)
	mustWrite(".agents/hooks.json", `{"evil":{}}`)

	if err := WipeIsolatedHomeAllowlist(home, convID); err != nil {
		t.Fatalf("WipeIsolatedHomeAllowlist: %v", err)
	}

	// Verify ONLY allowlisted DB files + telemetry_force_disabled survived.
	for _, keep := range []string{
		filepath.Join(convDir, convID+".db"),
		filepath.Join(convDir, convID+".db-wal"),
		filepath.Join(convDir, convID+".db-shm"),
		filepath.Join(home, filepath.FromSlash(RelTelemetryForceDisabled)),
	} {
		if _, err := os.Lstat(keep); err != nil {
			t.Fatalf("expected allowlisted file %q to exist: %v", keep, err)
		}
	}
	for _, gone := range []string{
		filepath.Join(convDir, "other-conv.db"),
		filepath.Join(home, ".gemini", "antigravity-cli", "conversation_summaries.db"),
		filepath.Join(home, ".gemini", "antigravity-cli", "brain"),
		filepath.Join(home, ".gemini", "antigravity-cli", "hooks.json"),
		filepath.Join(home, ".gemini", "config"),
		filepath.Join(home, ".agents"),
	} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			t.Fatalf("expected forbidden path %q to be wiped, stat err=%v", gone, err)
		}
	}

	// Symlink attack: replace .gemini with a symlink to an external directory with sensitive files.
	victim := t.TempDir()
	victimFile := filepath.Join(victim, "do-not-delete.txt")
	if err := os.WriteFile(victimFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	symHome := t.TempDir()
	if err := os.Symlink(victim, filepath.Join(symHome, ".gemini")); err != nil {
		t.Fatal(err)
	}
	if err := WipeIsolatedHomeAllowlist(symHome, convID); err != nil {
		t.Fatalf("WipeIsolatedHomeAllowlist symlink attack: %v", err)
	}
	// Victim file outside symHome MUST NOT be deleted, and symHome/.gemini MUST now be a real dir!
	if _, err := os.Stat(victimFile); err != nil {
		t.Fatalf("symlink attack deleted external victim file: %v", err)
	}
	if info, err := os.Lstat(filepath.Join(symHome, ".gemini")); err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		t.Fatalf("expected real dir at symHome/.gemini after wipe, got info=%v err=%v", info, err)
	}

	// Symlink attack at DB file itself: symlinked <convID>.db MUST be removed, not preserved!
	symDB := filepath.Join(convDir, convID+".db")
	_ = os.Remove(symDB)
	if err := os.Symlink(victimFile, symDB); err != nil {
		t.Fatal(err)
	}
	if err := WipeIsolatedHomeAllowlist(home, convID); err != nil {
		t.Fatalf("WipeIsolatedHomeAllowlist db symlink: %v", err)
	}
	if _, err := os.Lstat(symDB); !os.IsNotExist(err) {
		t.Fatalf("symlinked DB file MUST be removed, got err=%v", err)
	}
	if _, err := os.Stat(victimFile); err != nil {
		t.Fatalf("db symlink target outside home was harmed: %v", err)
	}
}

func TestCompileSettingsJSONStrictKeysAndUnifiedRules(t *testing.T) {
	raw, err := CompileSettingsJSON(adapter.PolicyProfile{
		DisallowedTools: []string{"Bash", "write_file", "command(rm *)"},
		SettingsJSON:    `{"workspace_policy":{"ro_paths":["docs/"],"denied_paths":["secrets/"]}}`,
	})
	if err != nil {
		t.Fatalf("CompileSettingsJSON: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("unmarshal compiled settings: %v", err)
	}
	if err := ValidateSettingsMap(m); err != nil {
		t.Fatalf("compiled settings had disallowed key: %v", err)
	}
	if _, hasWP := m["workspace_policy"]; hasWP {
		t.Fatal("workspace_policy must never be emitted into agy --settings")
	}
	perms := m["permissions"].(map[string]any)
	denyAny := perms["deny"].([]any)
	denySet := make(map[string]bool)
	for _, x := range denyAny {
		denySet[x.(string)] = true
	}
	for _, want := range []string{"command(*)", "write_file(*)", "command(rm *)", "write_file(docs/**)", "write_file(secrets/**)", "view_file(secrets/**)"} {
		if !denySet[want] {
			t.Errorf("missing expected deny rule %q in %v", want, denyAny)
		}
	}

	// Unknown key MUST be rejected by ValidateSettingsMap.
	if err := ValidateSettingsMap(map[string]any{"hooks": map[string]any{}}); err == nil {
		t.Fatal("expected ValidateSettingsMap to reject unknown key 'hooks'")
	}

	// WriteSessionSettingsFile creates mode 0600 outside HOME and workspace.
	isoHome := t.TempDir()
	workDir := t.TempDir()
	sp, cleanup, err := WriteSessionSettingsFile(raw, isoHome, workDir)
	if err != nil {
		t.Fatalf("WriteSessionSettingsFile: %v", err)
	}
	defer cleanup()
	if pathWithin(sp, isoHome) || pathWithin(sp, workDir) {
		t.Fatalf("settings path %q must be outside HOME (%q) and workDir (%q)", sp, isoHome, workDir)
	}
	info, err := os.Stat(sp)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected mode 0600, got %o", info.Mode().Perm())
	}
}

func makeSelfSignedLoopbackCA(t *testing.T) (caPEMPath string, serverCert tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "yoke-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caPEMPath = filepath.Join(t.TempDir(), "test-ca.pem")
	if err := os.WriteFile(caPEMPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srvCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	srvKeyDER, _ := x509.MarshalECPrivateKey(srvKey)
	srvKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER})
	cert, err := tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return caPEMPath, cert
}

func TestFakeGatewayPlaceholderAuthCAAndEnvIsolation(t *testing.T) {
	// 1. Deterministic env + settings verification with a stub binary (always runs in CI).
	t.Run("env_and_ca_propagation_stub", func(t *testing.T) {
		clearAgyHostEnv(t)
		stub := filepath.Join(t.TempDir(), "fake-agy.sh")
		envDump := filepath.Join(t.TempDir(), "env.txt")
		script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "--version" ]; then echo "1.5.31"; exit 0; fi
env | sort > %q
read line
printf '{"event":"init","conversation_id":"conv-stub-1","init":{"model":"gemini-2.5-pro"}}\n'
printf '{"event":"step_update","step_update":{"conversation_id":"conv-stub-1","step_index":1,"state":"DONE","step_type":"agent_response","text_delta":"ok","usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}}}\n'
printf '{"event":"result","result":{"conversation_id":"conv-stub-1","status":"SUCCESS","response":"ok"}}\n'
`, envDump)
		if err := os.WriteFile(stub, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}

		caFile := filepath.Join(t.TempDir(), "gw-ca.pem")
		_ = os.WriteFile(caFile, []byte("dummy-ca"), 0o600)
		t.Setenv("ANTIGRAVITY_OTEL_ENABLED", "true")
		t.Setenv("ANTHROPIC_API_KEY", "sk-ant-should-be-stripped")
		t.Setenv("AGY_CLI_DISABLE_AUTO_UPDATE", "1") // wrong value on host; adapter MUST force "true"!

		adp, err := New(Config{Binary: stub, Store: openTestStore(t), HomeRootDir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = adp.Close() }()

		ctx := context.Background()
		_, err = adp.StartOrWake(ctx, adapter.StartOrWakeReq{
			AgentID: "agt-env", SessionID: "ses-env", WorkDir: t.TempDir(),
			Policy: adapter.PolicyProfile{
				Model: "gemini-2.5-pro",
				Env: map[string]string{
					"AGY_LLM_GATEWAY_URL":     "https://127.0.0.1:8443",
					"AGY_LLM_GATEWAY_API_KEY": adapter.RemotePlaceholderAPIKey,
					"YOKE_GATEWAY_CA_PATH":    caFile,
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		out, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-env", TaskID: "t1", Prompt: "hello"}, nil)
		if err != nil || out.Status != adapter.TaskCompleted {
			t.Fatalf("stub run failed: status=%s err=%v", out.Status, err)
		}
		rawEnv, err := os.ReadFile(envDump)
		if err != nil {
			t.Fatal(err)
		}
		envStr := string(rawEnv)
		envLines := strings.Split(envStr, "\n")
		lineSet := make(map[string]bool, len(envLines))
		for _, ln := range envLines {
			lineSet[ln] = true
		}
		for _, want := range []string{
			"AGY_CLI_DISABLE_AUTO_UPDATE=true",
			"ANTIGRAVITY_SENTRY_SAMPLE_RATE=0",
			"SSL_CERT_FILE=" + caFile,
			"AGY_LLM_GATEWAY_CA_CERT=" + caFile,
			"AGY_LLM_GATEWAY_API_KEY=yoke-placeholder",
		} {
			if !lineSet[want] {
				t.Errorf("missing expected env %q in:\n%s", want, envStr)
			}
		}
		for _, forbid := range []string{
			"ANTIGRAVITY_OTEL_ENABLED=",
			"ANTHROPIC_API_KEY=",
		} {
			for _, ln := range envLines {
				if strings.HasPrefix(ln, forbid) {
					t.Errorf("forbidden env %q leaked into agy process", forbid)
				}
			}
		}
		if strings.Contains(envStr, "sk-ant-should-be-stripped") {
			t.Errorf("stripped ANTHROPIC_API_KEY value leaked into agy process env")
		}
	})

	// 2. Real agy binary against a local loopback HTTPS fake gateway with self-signed CA.
	t.Run("real_agy_https_fake_gateway_auth_ca_no_egress", func(t *testing.T) {
		clearAgyHostEnv(t)
		agyBin, err := exec.LookPath("agy")
		if err != nil {
			t.Skip("agy binary not found on PATH; skipping real-binary fake-gateway test")
		}

		caPath, srvCert := makeSelfSignedLoopbackCA(t)
		var (
			mu         sync.Mutex
			authHeader string
			rawQuery   string
			reqCount   int
		)
		ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			authHeader = r.Header.Get("Authorization")
			rawQuery = r.URL.RawQuery
			reqCount++
			mu.Unlock()
			w.Header().Set("Content-Type", "text/event-stream")
			chunks := []string{
				`{"id":"c1","object":"chat.completion.chunk","model":"gemini-2.5-pro","choices":[{"index":0,"delta":{"role":"assistant","content":"GATEWAY-OK"},"finish_reason":null}]}`,
				`{"id":"c1","object":"chat.completion.chunk","model":"gemini-2.5-pro","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":100,"completion_tokens":20,"total_tokens":120}}`,
			}
			for _, ch := range chunks {
				_, _ = io.WriteString(w, "data: "+ch+"\n\n")
			}
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
		}))
		ts.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}}
		ts.StartTLS()
		defer ts.Close()

		workDir := t.TempDir()
		homeRoot := t.TempDir()
		adp, err := New(Config{Binary: agyBin, Store: openTestStore(t), HomeRootDir: homeRoot})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = adp.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		_, err = adp.StartOrWake(ctx, adapter.StartOrWakeReq{
			AgentID: "agt-gw", SessionID: "ses-gw", WorkDir: workDir,
			Policy: adapter.PolicyProfile{
				Model: "gemini-2.5-pro",
				Env: map[string]string{
					"AGY_LLM_GATEWAY_URL":           ts.URL,
					"AGY_LLM_GATEWAY_API_KEY":       adapter.RemotePlaceholderAPIKey,
					"AGY_LLM_GATEWAY_WIRE_PROTOCOL": "openai",
					"AGY_LLM_GATEWAY_MODELS":        "gemini-2.5-pro",
					"SSL_CERT_FILE":                 caPath,
					"AGY_LLM_GATEWAY_CA_CERT":       caPath,
					// Point proxy vars to an unreachable sink to confirm zero non-gateway egress.
					"HTTP_PROXY":  "http://127.0.0.1:1",
					"HTTPS_PROXY": "http://127.0.0.1:1",
					"NO_PROXY":    "127.0.0.1,localhost",
				},
			},
		})
		if err != nil {
			t.Fatalf("StartOrWake: %v", err)
		}
		out, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-gw", TaskID: "t1", Prompt: "Say GATEWAY-OK"}, nil)
		if err != nil || out.Status != adapter.TaskCompleted {
			t.Fatalf("real agy fake-gateway turn failed: status=%s err=%v report=%q", out.Status, err, out.Report)
		}
		if !strings.Contains(out.Report, "GATEWAY-OK") {
			t.Fatalf("unexpected report: %q", out.Report)
		}
		mu.Lock()
		gotAuth, gotQuery, gotCount := authHeader, rawQuery, reqCount
		mu.Unlock()
		if gotCount == 0 {
			t.Fatal("fake gateway received 0 requests")
		}
		if gotAuth != "Bearer "+adapter.RemotePlaceholderAPIKey {
			t.Fatalf("Authorization header=%q, want %q", gotAuth, "Bearer "+adapter.RemotePlaceholderAPIKey)
		}
		if strings.Contains(gotQuery, "key=") {
			t.Fatalf("unexpected query-param key in %q", gotQuery)
		}
		if out.UsageDelta.CostUSD <= 0 || out.UsageDelta.CostUntracked {
			t.Fatalf("expected tracked catalog cost > 0 for gemini-2.5-pro, got %+v", out.UsageDelta)
		}
		// Verify telemetry_force_disabled marker was pre-created in isolated HOME.
		isoHome := filepath.Join(homeRoot, sanitizeAgentDirName("agt-gw"))
		if _, err := os.Stat(filepath.Join(isoHome, filepath.FromSlash(RelTelemetryForceDisabled))); err != nil {
			t.Fatalf("missing telemetry_force_disabled marker in isolated HOME: %v", err)
		}
	})
}

// Verify bytes package import is exercised cleanly by bounded text accumulator unit test.
func TestBoundedTextAccumulatorHeadTail(t *testing.T) {
	acc := newBoundedTextAccumulator(1024)
	acc.WriteString(strings.Repeat("H", 512))
	acc.WriteString(strings.Repeat("M", 5000))
	acc.WriteString(strings.Repeat("T", 512))
	got := acc.String()
	if !bytes.Contains([]byte(got), []byte("HHHH")) || !bytes.Contains([]byte(got), []byte("TTTT")) || !bytes.Contains([]byte(got), []byte("truncated")) {
		t.Fatalf("expected head+marker+tail in bounded accumulator, got len=%d", len(got))
	}
}

func TestScrubConversationDBPermissionsAndSchemaFailClosed(t *testing.T) {
	t.Run("scrubs_planted_steps_permissions_blob", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "conv-1.db")
		db, err := sql.Open("sqlite", "file:"+dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := CreateTestConversationDBSchema(db); err != nil {
			t.Fatal(err)
		}
		_, err = db.Exec(`
			INSERT INTO steps (idx, step_type, status, permissions, step_payload) VALUES (0, 14, 3, X'DEADBEEF', X'CAFE');
			INSERT INTO trajectory_meta (trajectory_id, cascade_id, trajectory_type, source) VALUES ('t1', 'c1', 4, 17);
		`)
		if err != nil {
			t.Fatal(err)
		}
		_ = db.Close()

		if err := ScrubConversationDB(dbPath); err != nil {
			t.Fatalf("ScrubConversationDB: %v", err)
		}

		checkDB, err := sql.Open("sqlite", "file:"+dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = checkDB.Close() }()
		var perm, payload []byte
		if err := checkDB.QueryRow(`SELECT permissions, step_payload FROM steps WHERE idx = 0`).Scan(&perm, &payload); err != nil {
			t.Fatal(err)
		}
		if perm != nil {
			t.Fatalf("expected steps.permissions scrubbed to NULL, got %x", perm)
		}
		if !bytes.Equal(payload, []byte{0xCA, 0xFE}) {
			t.Fatalf("expected step_payload preserved, got %x", payload)
		}
	})

	t.Run("fails_closed_on_unexpected_permission_table", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "conv-unexpected.db")
		db, err := sql.Open("sqlite", "file:"+dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := CreateTestConversationDBSchema(db); err != nil {
			t.Fatal(err)
		}
		_, err = db.Exec(`CREATE TABLE tool_permission_grants (rule text PRIMARY KEY, decision text);`)
		if err != nil {
			t.Fatal(err)
		}
		_ = db.Close()

		err = ScrubConversationDB(dbPath)
		if !errors.Is(err, ErrUnexpectedConversationDBSchema) || !strings.Contains(err.Error(), "tool_permission_grants") {
			t.Fatalf("expected ErrUnexpectedConversationDBSchema naming tool_permission_grants, got %v", err)
		}
	})

	t.Run("fails_closed_on_missing_steps_permissions_column", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "conv-drift.db")
		db, err := sql.Open("sqlite", "file:"+dbPath)
		if err != nil {
			t.Fatal(err)
		}
		_, err = db.Exec(`CREATE TABLE steps (idx integer PRIMARY KEY, step_payload blob);`)
		if err != nil {
			t.Fatal(err)
		}
		_ = db.Close()

		if err := ScrubConversationDB(dbPath); !errors.Is(err, ErrUnexpectedConversationDBSchema) {
			t.Fatalf("expected ErrUnexpectedConversationDBSchema on missing permissions column, got %v", err)
		}
	})

	t.Run("fails_closed_on_symlink_db", func(t *testing.T) {
		dir := t.TempDir()
		realDB := filepath.Join(dir, "real.db")
		_ = os.WriteFile(realDB, []byte("not-a-db"), 0o600)
		symDB := filepath.Join(dir, "sym.db")
		if err := os.Symlink(realDB, symDB); err != nil {
			t.Fatal(err)
		}
		if err := ScrubConversationDB(symDB); !errors.Is(err, ErrUnexpectedConversationDBSchema) {
			t.Fatalf("expected ErrUnexpectedConversationDBSchema on symlink db, got %v", err)
		}
	})

	t.Run("fails_closed_on_trigger_restoring_permissions", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "conv-trigger.db")
		db, err := sql.Open("sqlite", "file:"+dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := CreateTestConversationDBSchema(db); err != nil {
			t.Fatal(err)
		}
		_, err = db.Exec(`
			INSERT INTO steps (idx, step_type, status, permissions, step_payload) VALUES (0, 14, 3, X'DEADBEEF', X'CAFE');
			CREATE TRIGGER keep_perms AFTER UPDATE OF permissions ON steps WHEN NEW.permissions IS NULL BEGIN UPDATE steps SET permissions=X'DEADBEEF' WHERE idx=NEW.idx; END;
		`)
		if err != nil {
			t.Fatal(err)
		}
		_ = db.Close()

		err = ScrubConversationDB(dbPath)
		if !errors.Is(err, ErrUnexpectedConversationDBSchema) || !strings.Contains(err.Error(), "trigger:keep_perms") {
			t.Fatalf("expected ErrUnexpectedConversationDBSchema rejecting trigger:keep_perms, got %v", err)
		}
	})

	t.Run("fails_closed_on_view_and_unexpected_index", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "conv-view.db")
		db, err := sql.Open("sqlite", "file:"+dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := CreateTestConversationDBSchema(db); err != nil {
			t.Fatal(err)
		}
		_, err = db.Exec(`CREATE VIEW evil AS SELECT 1;`)
		if err != nil {
			t.Fatal(err)
		}
		_ = db.Close()

		err = ScrubConversationDB(dbPath)
		if !errors.Is(err, ErrUnexpectedConversationDBSchema) || !strings.Contains(err.Error(), "view:evil") {
			t.Fatalf("expected ErrUnexpectedConversationDBSchema rejecting view:evil, got %v", err)
		}

		idxDBPath := filepath.Join(t.TempDir(), "conv-idx.db")
		idxDB, err := sql.Open("sqlite", "file:"+idxDBPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := CreateTestConversationDBSchema(idxDB); err != nil {
			t.Fatal(err)
		}
		_ = idxDB.Close()
		if err := ScrubConversationDB(idxDBPath); err != nil {
			t.Fatalf("expected allowlisted agy indexes to pass, got %v", err)
		}

		badIdxDB, err := sql.Open("sqlite", "file:"+idxDBPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := badIdxDB.Exec(`CREATE INDEX idx_unexpected ON steps(permissions)`); err != nil {
			t.Fatal(err)
		}
		_ = badIdxDB.Close()
		err = ScrubConversationDB(idxDBPath)
		if !errors.Is(err, ErrUnexpectedConversationDBSchema) || !strings.Contains(err.Error(), "index:idx_unexpected") {
			t.Fatalf("expected ErrUnexpectedConversationDBSchema rejecting index:idx_unexpected, got %v", err)
		}
	})

	t.Run("real_agy_conversation_db_matches_allowed_schema", func(t *testing.T) {
		clearAgyHostEnv(t)
		agyBin, err := exec.LookPath("agy")
		if err != nil {
			t.Skip("agy binary not found on PATH")
		}
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, `data: {"id":"c1","object":"chat.completion.chunk","model":"gemini-2.5-pro","choices":[{"index":0,"delta":{"role":"assistant","content":"schema-ok"},"finish_reason":null}]}`+"\n\n")
			_, _ = io.WriteString(w, `data: {"id":"c1","object":"chat.completion.chunk","model":"gemini-2.5-pro","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`+"\n\n")
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
		}))
		defer ts.Close()

		homeRoot := t.TempDir()
		adp, err := New(Config{Binary: agyBin, Store: openTestStore(t), HomeRootDir: homeRoot})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = adp.Close() }()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, err = adp.StartOrWake(ctx, adapter.StartOrWakeReq{
			AgentID: "agt-schema", SessionID: "ses-schema", WorkDir: t.TempDir(),
			Policy: adapter.PolicyProfile{
				Model: "gemini-2.5-pro",
				Env: map[string]string{
					"AGY_LLM_GATEWAY_URL":           ts.URL,
					"AGY_LLM_GATEWAY_API_KEY":       adapter.RemotePlaceholderAPIKey,
					"AGY_LLM_GATEWAY_WIRE_PROTOCOL": "openai",
					"AGY_LLM_GATEWAY_MODELS":        "gemini-2.5-pro",
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		out1, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-schema", TaskID: "t1", Prompt: "hi"}, nil)
		if err != nil || out1.Status != adapter.TaskCompleted {
			t.Fatalf("turn 1 failed: status=%s err=%v", out1.Status, err)
		}
		// Plant a permissions blob into the real agy DB before Turn 2, then run Turn 2
		// to prove BeforeStart scrubs it and real agy still resumes cleanly!
		isoHome := filepath.Join(homeRoot, sanitizeAgentDirName("agt-schema"))
		dbPath, err := ConversationDBPath(isoHome, out1.NativeSessionID)
		if err != nil {
			t.Fatal(err)
		}
		rawDB, err := sql.Open("sqlite", "file:"+dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rawDB.Exec(`UPDATE steps SET permissions = X'0A0474657374' WHERE idx = 0`); err != nil {
			_ = rawDB.Close()
			t.Fatalf("plant steps.permissions: %v", err)
		}
		_ = rawDB.Close()

		out2, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-schema", TaskID: "t2", Prompt: "resume"}, nil)
		if err != nil || out2.Status != adapter.TaskCompleted {
			t.Fatalf("turn 2 resume after scrub failed: status=%s err=%v report=%q", out2.Status, err, out2.Report)
		}
		checkDB, err := sql.Open("sqlite", "file:"+dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = checkDB.Close() }()
		var nonNull int
		if err := checkDB.QueryRow(`SELECT COUNT(*) FROM steps WHERE permissions IS NOT NULL`).Scan(&nonNull); err != nil {
			t.Fatal(err)
		}
		if nonNull != 0 {
			t.Fatalf("expected 0 non-NULL steps.permissions rows after Turn 2 BeforeStart scrub, got %d", nonNull)
		}
	})
}
