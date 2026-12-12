package engine_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/engine"
	"github.com/tchoi2/tawl/internal/executor"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/store"
)

type recordingExecutor struct {
	mu        sync.Mutex
	readPaths []string
	execCmds  []string
	files     map[string]string
}

func (r *recordingExecutor) Read(_ context.Context, req executor.ReadReq) (executor.ReadResp, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.readPaths = append(r.readPaths, req.Path)
	body, ok := r.files[req.Path]
	if !ok {
		return executor.ReadResp{}, executor.ErrNotSupported
	}
	return executor.ReadResp{Data: []byte(body), Size: int64(len(body))}, nil
}

func (r *recordingExecutor) Write(context.Context, executor.WriteReq) (executor.WriteResp, error) {
	return executor.WriteResp{}, executor.ErrNotSupported
}
func (r *recordingExecutor) Edit(context.Context, executor.EditReq) (executor.EditResp, error) {
	return executor.EditResp{}, executor.ErrNotSupported
}
func (r *recordingExecutor) Exec(_ context.Context, req executor.ExecReq) (executor.ExecResp, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.execCmds = append(r.execCmds, strings.Join(req.Argv, " "))
	return executor.ExecResp{ExitCode: 0, Stdout: "subagent-remote-ok\n"}, nil
}
func (r *recordingExecutor) Upload(context.Context, executor.UploadReq) (executor.UploadResp, error) {
	return executor.UploadResp{}, executor.ErrNotSupported
}
func (r *recordingExecutor) Download(context.Context, executor.DownloadReq) (executor.DownloadResp, error) {
	return executor.DownloadResp{}, executor.ErrNotSupported
}
func (r *recordingExecutor) PTYAttach(context.Context, executor.PTYAttachReq) (executor.PTYStream, error) {
	return nil, executor.ErrNotSupported
}

type subagentScriptProvider struct {
	mu    sync.Mutex
	calls int
}

func (p *subagentScriptProvider) ContextWindow(string) int { return 128_000 }

func (p *subagentScriptProvider) GenerateStream(_ context.Context, req provider.GenerateRequest, _ provider.StreamCallbacks) (provider.GenerateResult, error) {
	p.mu.Lock()
	idx := p.calls
	p.calls++
	p.mu.Unlock()
	if idx == 0 {
		return provider.GenerateResult{
			Parts: []store.MessagePart{{
				FunctionCall: &store.FunctionCall{
					ID:   "sub_c1",
					Name: "bash",
					Args: json.RawMessage(`{"command":"echo from_subagent"}`),
				},
			}},
		}, nil
	}
	var out string
	for _, m := range req.Messages {
		for _, part := range m.Parts {
			if part.FunctionResponse != nil {
				if s, ok := part.FunctionResponse.Response["output"].(string); ok {
					out = s
				}
			}
		}
	}
	return provider.GenerateResult{
		Parts: []store.MessagePart{{Text: "sub_done:" + strings.TrimSpace(out)}},
	}, nil
}

func TestRunSubagentPropagatesRemoteExecutor(t *testing.T) {
	dir := t.TempDir()
	st, err := store.OpenSessionStore(filepath.Join(dir, "session.db"))
	if err != nil {
		t.Fatalf("OpenSessionStore: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg := config.Default()
	cfg.Model = "replay/test"
	scfg := store.DefaultSessionConfig(cfg.Model)
	if _, err := st.InitOrLoadMeta(store.SessionMeta{ID: "ses_sub_remote", Title: "sub", Kind: store.KindStandard, Cwd: "/remote/ws"}, scfg); err != nil {
		t.Fatalf("InitOrLoadMeta: %v", err)
	}

	rec := &recordingExecutor{
		files: map[string]string{
			"AGENTS.md": "REMOTE_SUBAGENT_RULE",
		},
	}
	eng := engine.New("ses_sub_remote", "/remote/ws", store.KindStandard, cfg, st, &subagentScriptProvider{}, nil, engine.WithExecutor(rec))

	ans, err := eng.RunSubagent(context.Background(), "inspector", "run bash check", true)
	if err != nil {
		t.Fatalf("RunSubagent: %v", err)
	}
	if !strings.Contains(ans, "subagent-remote-ok") {
		t.Fatalf("expected subagent bash to run through remote Executor, got %q", ans)
	}
	rec.mu.Lock()
	execCount := len(rec.execCmds)
	rec.mu.Unlock()
	if execCount != 1 {
		t.Fatalf("expected 1 remote Exec call from subagent, got %d", execCount)
	}
}
