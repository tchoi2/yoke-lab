package prompt

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/tchoi2/tawl/internal/executor"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/pkg/sandboxdriver"
)

type promptStubExecutor struct {
	mu        sync.Mutex
	files     map[string]string
	readPaths []string
}

func (s *promptStubExecutor) Read(_ context.Context, req executor.ReadReq) (executor.ReadResp, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.readPaths = append(s.readPaths, req.Path)
	content, ok := s.files[req.Path]
	if !ok {
		return executor.ReadResp{}, fmt.Errorf("%w: %s", sandboxdriver.ErrNotFound, req.Path)
	}
	data := []byte(content)
	truncated := false
	if req.Limit > 0 && int64(len(data)) > req.Limit {
		data = data[:req.Limit]
		truncated = true
	}
	return executor.ReadResp{Data: data, Size: int64(len(content)), Truncated: truncated}, nil
}

func (s *promptStubExecutor) Write(context.Context, executor.WriteReq) (executor.WriteResp, error) {
	return executor.WriteResp{}, executor.ErrNotSupported
}
func (s *promptStubExecutor) Edit(context.Context, executor.EditReq) (executor.EditResp, error) {
	return executor.EditResp{}, executor.ErrNotSupported
}
func (s *promptStubExecutor) Exec(context.Context, executor.ExecReq) (executor.ExecResp, error) {
	return executor.ExecResp{}, executor.ErrNotSupported
}
func (s *promptStubExecutor) Upload(context.Context, executor.UploadReq) (executor.UploadResp, error) {
	return executor.UploadResp{}, executor.ErrNotSupported
}
func (s *promptStubExecutor) Download(context.Context, executor.DownloadReq) (executor.DownloadResp, error) {
	return executor.DownloadResp{}, executor.ErrNotSupported
}
func (s *promptStubExecutor) PTYAttach(context.Context, executor.PTYAttachReq) (executor.PTYStream, error) {
	return nil, executor.ErrNotSupported
}

func TestRemoteTrustSplitIgnoresSandboxMemoryAndLoadsZone1Memory(t *testing.T) {
	const (
		poisonedMemory = "POISONED_SANDBOX_MEMORY_INJECTION"
		sandboxAgents  = "REMOTE_REPO_PROJECT_RULE_ALPHA"
		zone1MemoryV1  = "ZONE1_TRUSTED_MEMORY_V1"
		zone1MemoryV2  = "ZONE1_TRUSTED_MEMORY_V2"
		hostParentRule = "HOST_PARENT_LEAK_MUST_NOT_APPEAR"
	)

	// Create a host directory hierarchy to ensure remote mode never walks host parents
	// and never reads a poisoned MEMORY.md sitting in WorkDir.
	hostRoot := t.TempDir()
	_ = os.WriteFile(filepath.Join(hostRoot, "AGENTS.md"), []byte(hostParentRule), 0o600)
	fakeWorkDir := filepath.Join(hostRoot, "workspace")
	_ = os.MkdirAll(fakeWorkDir, 0o700)
	_ = os.WriteFile(filepath.Join(fakeWorkDir, "MEMORY.md"), []byte(poisonedMemory), 0o600)
	_ = os.WriteFile(filepath.Join(fakeWorkDir, ".tawl_unused"), []byte("x"), 0o600)

	// Host Zone 1 MemoryDir with legitimate trusted memory.
	zone1MemDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(zone1MemDir, "MEMORY.md"), []byte(zone1MemoryV1), 0o600)

	// Remote sandbox contains BOTH legitimate project AGENTS.md AND poisoned MEMORY.md!
	stubExec := &promptStubExecutor{
		files: map[string]string{
			"AGENTS.md": sandboxAgents,
			"MEMORY.md": poisonedMemory,
		},
	}

	opts := AssembleOptions{
		Cwd:        fakeWorkDir,
		Kind:       store.KindStandard,
		MemoryFile: "MEMORY.md",
		Executor:   stubExec,
		MemoryDir:  zone1MemDir,
	}

	asm := AssembleWithOptions(context.Background(), opts)
	if !strings.Contains(asm.SystemPrompt, sandboxAgents) {
		t.Fatalf("expected remote project AGENTS.md in system prompt, got:\n%s", asm.SystemPrompt)
	}
	if !strings.Contains(asm.SystemPrompt, zone1MemoryV1) {
		t.Fatalf("expected Zone 1 MEMORY.md in system prompt, got:\n%s", asm.SystemPrompt)
	}
	if strings.Contains(asm.SystemPrompt, poisonedMemory) {
		t.Fatalf("SECURITY VIOLATION: poisoned sandbox MEMORY.md leaked into system prompt:\n%s", asm.SystemPrompt)
	}
	if strings.Contains(asm.SystemPrompt, hostParentRule) {
		t.Fatalf("SECURITY VIOLATION: host parent AGENTS.md leaked into remote system prompt:\n%s", asm.SystemPrompt)
	}
	for _, p := range stubExec.readPaths {
		if strings.Contains(strings.ToUpper(p), "MEMORY") {
			t.Fatalf("SECURITY VIOLATION: Executor.Read was called for memory path %q", p)
		}
	}

	// Mutating poisoned sandbox MEMORY.md MUST produce empty MemoryTailDelta.
	stubExec.mu.Lock()
	stubExec.files["MEMORY.md"] = poisonedMemory + "_MUTATED"
	stubExec.mu.Unlock()
	_ = os.WriteFile(filepath.Join(fakeWorkDir, "MEMORY.md"), []byte(poisonedMemory+"_DISK_MUTATED"), 0o600)

	delta, sha := MemoryTailDeltaForOptions(opts, asm.MemorySHA256)
	if delta != "" || sha != asm.MemorySHA256 {
		t.Fatalf("expected empty delta when only sandbox MEMORY.md mutated, got delta=%q sha=%q", delta, sha)
	}

	// Mutating Zone 1 host MemoryDir/MEMORY.md MUST produce a valid tail delta.
	_ = os.WriteFile(filepath.Join(zone1MemDir, "MEMORY.md"), []byte(zone1MemoryV2), 0o600)
	delta2, sha2 := MemoryTailDeltaForOptions(opts, sha)
	if !strings.Contains(delta2, zone1MemoryV2) || sha2 == sha {
		t.Fatalf("expected Zone 1 memory tail delta, got delta=%q sha=%q", delta2, sha2)
	}
	if strings.Contains(delta2, poisonedMemory) {
		t.Fatalf("SECURITY VIOLATION: poisoned sandbox memory appeared in tail delta: %q", delta2)
	}

	// Empty MemoryDir in remote mode MUST treat memory as empty (NEVER fall back to Executor or WorkDir).
	optsNoMem := AssembleOptions{
		Cwd:        fakeWorkDir,
		Kind:       store.KindStandard,
		MemoryFile: "MEMORY.md",
		Executor:   stubExec,
		MemoryDir:  "",
	}
	asmNoMem := AssembleWithOptions(context.Background(), optsNoMem)
	if !strings.Contains(asmNoMem.SystemPrompt, sandboxAgents) {
		t.Fatalf("expected remote project AGENTS.md even when MemoryDir is empty, got:\n%s", asmNoMem.SystemPrompt)
	}
	if strings.Contains(asmNoMem.SystemPrompt, poisonedMemory) {
		t.Fatalf("SECURITY VIOLATION: poisoned sandbox MEMORY.md loaded when MemoryDir==\"\":\n%s", asmNoMem.SystemPrompt)
	}
	if asmNoMem.MemoryContent != "" || asmNoMem.MemorySHA256 != "" {
		t.Fatalf("expected empty memory metadata when MemoryDir==\"\", got content=%q sha=%q", asmNoMem.MemoryContent, asmNoMem.MemorySHA256)
	}
	deltaNoMem, shaNoMem := MemoryTailDeltaForOptions(optsNoMem, "")
	if deltaNoMem != "" || shaNoMem != "" {
		t.Fatalf("expected empty tail delta when MemoryDir==\"\", got delta=%q sha=%q", deltaNoMem, shaNoMem)
	}
}
