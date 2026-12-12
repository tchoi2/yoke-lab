package native_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/adapter"
	"github.com/tchoi2/tawl/internal/executor"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/sandbox/remote"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/pkg/sandboxdriver"
)

func buildFakeSandboxDriverBin(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "tawl-fake-sandbox-driver")
	cmd := exec.Command("go", "build", "-o", bin, "../../../cmd/tawl-fake-sandbox-driver")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake sandbox driver: %v\n%s", err, string(out))
	}
	return bin
}

func TestNativeRemoteModeAEndToEndWithFakeDriver(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Plant a host provider secret to prove it is never leaked into remote sandbox bash.
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-host-canary-999999999")
	t.Setenv("TAWL_AUTH_TOKEN", "host-daemon-auth-canary")

	driverBin := buildFakeSandboxDriverBin(t)
	sandboxRoot := t.TempDir()
	remoteProv, err := remote.NewProvider(remote.Config{
		Name:             "fake-i3",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--root", sandboxRoot, "--isolation", "I3,I4"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = remoteProv.Close() })

	sb, err := remoteProv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: "I3",
	})
	if err != nil {
		t.Fatalf("CreateSandbox(I3): %v", err)
	}
	execClient, err := remoteProv.Executor(sb.SandboxID)
	if err != nil {
		t.Fatalf("Provider.Executor: %v", err)
	}

	// Plant legitimate project AGENTS.md AND poisoned MEMORY.md inside the remote sandbox.
	const (
		projectRule    = "REMOTE_SANDBOX_AGENTS_RULE_42"
		poisonedMemory = "POISONED_SANDBOX_MEMORY_INJECTION"
		zone1MemV1     = "ZONE1_HOST_MEMORY_V1"
		zone1MemV2     = "ZONE1_HOST_MEMORY_V2"
	)
	if _, err := execClient.Write(ctx, executor.WriteReq{
		Path: "AGENTS.md",
		Data: []byte(projectRule),
	}); err != nil {
		t.Fatalf("seed remote AGENTS.md: %v", err)
	}
	if _, err := execClient.Write(ctx, executor.WriteReq{
		Path: "MEMORY.md",
		Data: []byte(poisonedMemory),
	}); err != nil {
		t.Fatalf("seed poisoned remote MEMORY.md: %v", err)
	}

	// Host Zone 1 MemoryDir with legitimate trusted memory.
	zone1MemDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(zone1MemDir, "MEMORY.md"), []byte(zone1MemV1), 0o600); err != nil {
		t.Fatal(err)
	}

	// Clean host sentinel directory (passed as WorkDir to verify zero host files are mutated).
	hostSentinelDir := t.TempDir()

	var capturedSystemPrompt string
	var turn2UserText string
	var bashOutput string

	prov := &scriptProvider{
		fn: func(_ context.Context, callIdx int, req provider.GenerateRequest, _ provider.StreamCallbacks) (provider.GenerateResult, error) {
			if callIdx == 0 {
				capturedSystemPrompt = req.SystemPrompt
				return provider.GenerateResult{
					Parts: []store.MessagePart{{
						FunctionCall: &store.FunctionCall{
							ID:   "c_write",
							Name: "write",
							Args: json.RawMessage(`{"path":"notes/hello.txt","content":"line1\nold_value\nline3\n"}`),
						},
					}},
					InputTokens: 100, OutputTokens: 20,
				}, nil
			}
			switch callIdx {
			case 1:
				return provider.GenerateResult{
					Parts: []store.MessagePart{{
						FunctionCall: &store.FunctionCall{
							ID:   "c_read",
							Name: "read",
							Args: json.RawMessage(`{"path":"notes/hello.txt"}`),
						},
					}},
					InputTokens: 120, OutputTokens: 15,
				}, nil
			case 2:
				return provider.GenerateResult{
					Parts: []store.MessagePart{{
						FunctionCall: &store.FunctionCall{
							ID:   "c_edit",
							Name: "edit",
							Args: json.RawMessage(`{"path":"notes/hello.txt","old_text":"old_value","new_text":"new_value"}`),
						},
					}},
					InputTokens: 140, OutputTokens: 20,
				}, nil
			case 3:
				return provider.GenerateResult{
					Parts: []store.MessagePart{{
						FunctionCall: &store.FunctionCall{
							ID:   "c_bash",
							Name: "bash",
							Args: json.RawMessage(`{"command":"cat notes/hello.txt && printf 'KEY=%s|AUTH=%s' \"$ANTHROPIC_API_KEY\" \"$TAWL_AUTH_TOKEN\""}`),
						},
					}},
					InputTokens: 160, OutputTokens: 20,
				}, nil
			case 4:
				for _, m := range req.Messages {
					for _, p := range m.Parts {
						if p.FunctionResponse != nil && p.FunctionResponse.ID == "c_bash" {
							if s, ok := p.FunctionResponse.Response["output"].(string); ok {
								bashOutput = s
							}
						}
					}
				}
				return provider.GenerateResult{
					Parts:       []store.MessagePart{{Text: "remote workflow complete"}},
					InputTokens: 180, OutputTokens: 10,
				}, nil
			default:
				// Turn 2: capture user message to verify Zone 1 MemoryTailDelta and sandbox MEMORY.md isolation.
				if len(req.Messages) > 0 {
					last := req.Messages[len(req.Messages)-1]
					for _, p := range last.Parts {
						turn2UserText += p.Text
					}
				}
				return provider.GenerateResult{
					Parts:       []store.MessagePart{{Text: "turn 2 ok"}},
					InputTokens: 200, OutputTokens: 10,
				}, nil
			}
		},
	}

	adp, _, _ := newTestAdapter(t, prov, nil)

	if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:   "agt-remote-e2e",
		WorkDir:   hostSentinelDir,
		WakeMode:  adapter.WakeModeFresh,
		Executor:  execClient,
		MemoryDir: zone1MemDir,
		Policy: adapter.PolicyProfile{
			PermissionMode: "bypassPermissions",
			Trimmed:        false,
		},
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	sink := &collectingSink{}
	out, err := adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agt-remote-e2e",
		TaskID:  "tsk-remote-1",
		Prompt:  "write, read, edit, and verify in remote sandbox",
	}, sink)
	if err != nil || out.Status != adapter.TaskCompleted {
		t.Fatalf("RunTask turn 1 failed: out=%+v err=%v", out, err)
	}

	// 1. Verify Req C trust split on system prompt.
	if !strings.Contains(capturedSystemPrompt, projectRule) {
		t.Fatalf("expected remote AGENTS.md in system prompt, got:\n%s", capturedSystemPrompt)
	}
	if !strings.Contains(capturedSystemPrompt, zone1MemV1) {
		t.Fatalf("expected Zone 1 MEMORY.md in system prompt, got:\n%s", capturedSystemPrompt)
	}
	if strings.Contains(capturedSystemPrompt, poisonedMemory) {
		t.Fatalf("SECURITY VIOLATION: poisoned sandbox MEMORY.md entered system prompt:\n%s", capturedSystemPrompt)
	}

	// 2. Verify bash ran inside remote sandbox with edited file and scrubbed secrets.
	if !strings.Contains(bashOutput, "new_value") {
		t.Fatalf("expected bash output to see edited file, got %q", bashOutput)
	}
	if !strings.Contains(bashOutput, "KEY=|AUTH=") {
		t.Fatalf("host secrets leaked into remote bash: %q", bashOutput)
	}

	// 3. Verify file mutation occurred inside remote sandbox.
	readBack, err := execClient.Read(ctx, executor.ReadReq{Path: "notes/hello.txt"})
	if err != nil {
		t.Fatalf("RemoteExecutor.Read(notes/hello.txt): %v", err)
	}
	if string(readBack.Data) != "line1\nnew_value\nline3\n" {
		t.Fatalf("unexpected remote file contents: %q", string(readBack.Data))
	}

	// 4. Verify ZERO files were written/mutated in host sentinel directory!
	hostEntries, err := os.ReadDir(hostSentinelDir)
	if err != nil {
		t.Fatalf("ReadDir(hostSentinelDir): %v", err)
	}
	if len(hostEntries) != 0 {
		t.Fatalf("expected 0 files written on host, found %d entries", len(hostEntries))
	}

	// 5. Turn 2: mutate BOTH poisoned sandbox MEMORY.md and Zone 1 MemoryDir/MEMORY.md.
	//    Verify ONLY Zone 1 update appears in MemoryTailDelta.
	if _, err := execClient.Write(ctx, executor.WriteReq{
		Path: "MEMORY.md",
		Data: []byte(poisonedMemory + "_TURN2"),
	}); err != nil {
		t.Fatalf("update poisoned remote MEMORY.md: %v", err)
	}
	if err := os.WriteFile(filepath.Join(zone1MemDir, "MEMORY.md"), []byte(zone1MemV2), 0o600); err != nil {
		t.Fatal(err)
	}

	out2, err := adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agt-remote-e2e",
		TaskID:  "tsk-remote-2",
		Prompt:  "second turn check",
	}, sink)
	if err != nil || out2.Status != adapter.TaskCompleted {
		t.Fatalf("RunTask turn 2 failed: out=%+v err=%v", out2, err)
	}
	if !strings.Contains(turn2UserText, zone1MemV2) {
		t.Fatalf("expected Zone 1 memory delta in turn 2, got %q", turn2UserText)
	}
	if strings.Contains(turn2UserText, poisonedMemory) {
		t.Fatalf("SECURITY VIOLATION: poisoned sandbox memory appeared in turn 2: %q", turn2UserText)
	}
}
