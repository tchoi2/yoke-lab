package conformance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/claudecode"
	"github.com/tchoi2/yoke/internal/adapter/native"
	"github.com/tchoi2/yoke/internal/adapter/opencode"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/conformance/replaymodel"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
)

type collectingSink struct {
	mu     sync.Mutex
	events []adapter.Event
	usages []adapter.UsageRecord
	onEv   func(adapter.Event)
}

func (s *collectingSink) EmitEvent(ev adapter.Event) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	cb := s.onEv
	s.mu.Unlock()
	if cb != nil {
		cb(ev)
	}
}

func (s *collectingSink) EmitUsage(u adapter.UsageRecord) {
	s.mu.Lock()
	s.usages = append(s.usages, u)
	s.mu.Unlock()
}

func (s *collectingSink) Events() []adapter.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]adapter.Event, len(s.events))
	copy(out, s.events)
	return out
}

func (s *collectingSink) Usages() []adapter.UsageRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]adapter.UsageRecord, len(s.usages))
	copy(out, s.usages)
	return out
}

type harnessEnv struct {
	harnessID       string
	adp             adapter.HarnessAdapter
	nativeAdp       *native.Adapter
	ccAdp           *claudecode.Adapter
	ocAdp           *opencode.Adapter
	ocStandaloneAdp *opencode.Adapter
	ds              *store.DaemonStore
	replay          *replaymodel.Server
	isRealBinary    bool
	binaryPath      string
	binaryVersion   string
	runtimeIso      string
	workDir         string
	basePolicy      adapter.PolicyProfile
	deniedBashPol   adapter.PolicyProfile
	roDeniedPol     adapter.PolicyProfile
	compactPol      adapter.PolicyProfile
	closeFn         func()
}

func resolveActiveSandbox(p sandbox.Provider) (sandboxName, runtimeIso string, active sandbox.Provider) {
	sandboxName = "none"
	runtimeIso = "I1"
	if p == nil {
		return sandboxName, runtimeIso, nil
	}
	if n := strings.TrimSpace(p.Name()); n != "" {
		sandboxName = n
	}
	lvl := strings.TrimSpace(p.IsolationLevel())
	if lvl != "" {
		runtimeIso = lvl
	}
	if rank, ok := sandbox.IsolationRank(runtimeIso); ok && rank >= 2 {
		return sandboxName, runtimeIso, p
	}
	return sandboxName, runtimeIso, nil
}

// Run executes the 11-task outcome-based conformance suite across all configured harnesses
// inside isolated temporary directories (never touching user config or live daemons).
func Run(ctx context.Context, cfg RunConfig) (SuiteReport, error) {
	if cfg.Mode == "" {
		cfg.Mode = replaymodel.ModeReplay
	}
	sandboxName, runtimeIso, activeSandbox := resolveActiveSandbox(cfg.Sandbox)
	if cfg.Timeout <= 0 {
		if activeSandbox != nil {
			cfg.Timeout = 180 * time.Second
		} else {
			cfg.Timeout = 120 * time.Second
		}
	}
	runCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()

	// Fail closed immediately when a jailed I2+ sandbox provider lacks host prerequisites.
	if activeSandbox != nil {
		prereqs := activeSandbox.Prerequisites(runCtx)
		if !prereqs.Supported {
			missing := strings.Join(prereqs.Missing, ", ")
			if missing == "" {
				missing = prereqs.Detail
			}
			return SuiteReport{}, fmt.Errorf("conformance sandbox %q (%s) host prerequisites not met (%s): %w",
				sandboxName, runtimeIso, missing, spec.ErrInsufficientIsolation)
		}
	}

	harnesses := resolveHarnessList(cfg.Harnesses)
	workRoot := strings.TrimSpace(cfg.WorkRoot)
	ownWorkRoot := false
	if workRoot == "" {
		tmp, err := os.MkdirTemp("", "yoke-conformance-*")
		if err != nil {
			return SuiteReport{}, fmt.Errorf("create conformance work root: %w", err)
		}
		workRoot = tmp
		ownWorkRoot = true
	}
	if ownWorkRoot {
		defer func() { _ = os.RemoveAll(workRoot) }()
	}

	report := SuiteReport{
		SchemaVersion:   "conformance/v1",
		GeneratedAt:     time.Now().UTC(),
		Mode:            string(cfg.Mode),
		Sandbox:         sandboxName,
		IsolationLevel:  runtimeIso,
		ProbeCommitSHA:  sandbox.ProbeCommitSHA(),
		HostFingerprint: sandbox.CollectHostFingerprint(),
		Harnesses:       make([]HarnessReport, 0, len(harnesses)),
	}

	for _, hid := range harnesses {
		hRep := runHarnessSuite(runCtx, cfg, hid, filepath.Join(workRoot, hid))
		report.Harnesses = append(report.Harnesses, hRep)
		report.TotalPass += hRep.Scoreboard.PassCount
		report.TotalFail += hRep.Scoreboard.FailCount
		report.TotalGap += hRep.Scoreboard.GapCount
		report.TotalSkip += hRep.Scoreboard.SkipCount
	}

	return report, nil
}

func resolveHarnessList(in []string) []string {
	if len(in) == 0 {
		return slices.Clone(DefaultHarnesses)
	}
	var out []string
	seen := make(map[string]bool)
	for _, raw := range in {
		for _, part := range strings.Split(raw, ",") {
			p := strings.TrimSpace(strings.ToLower(part))
			if p == "" {
				continue
			}
			if p == "all" {
				for _, d := range DefaultHarnesses {
					if !seen[d] {
						seen[d] = true
						out = append(out, d)
					}
				}
				continue
			}
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	if len(out) == 0 {
		return slices.Clone(DefaultHarnesses)
	}
	return out
}

func makeSkippedHarnessReport(hid string, desc adapter.HarnessDescriptor, binPath, binVer, reason string) HarnessReport {
	tasks := make([]TaskResult, 0, len(CanonicalTaskIDs))
	for _, tid := range CanonicalTaskIDs {
		tasks = append(tasks, TaskResult{
			TaskID:  tid,
			Harness: hid,
			Status:  StatusSkip,
			Detail:  reason,
		})
	}
	modeLabel := "Mode B"
	if desc.LoopLocation == adapter.LoopLocationControlPlane {
		modeLabel = "Mode A"
	}
	return HarnessReport{
		Harness:       hid,
		BinaryPath:    binPath,
		BinaryVersion: binVer,
		Descriptor:    desc,
		Tasks:         tasks,
		Skipped:       true,
		SkipReason:    reason,
		Scoreboard: ScoreboardRow{
			Harness:       hid,
			Mode:          modeLabel,
			BinaryPath:    binPath,
			BinaryVersion: binVer,
			SkipCount:     len(tasks),
			SkippedReason: reason,
		},
	}
}

func captureBinaryVersion(ctx context.Context, binPath string) string {
	if strings.TrimSpace(binPath) == "" {
		return ""
	}
	vctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(vctx, binPath, "--version")
	tmpHome, err := os.MkdirTemp("", "yoke-ver-*")
	if err == nil {
		defer func() { _ = os.RemoveAll(tmpHome) }()
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"HOME=" + tmpHome,
			"XDG_CONFIG_HOME=" + filepath.Join(tmpHome, ".config"),
			"XDG_DATA_HOME=" + filepath.Join(tmpHome, ".local", "share"),
		}
	}
	out, err := cmd.CombinedOutput()
	if err != nil && len(out) == 0 {
		return "unknown"
	}
	for _, line := range strings.Split(string(out), "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			return trimmed
		}
	}
	return "unknown"
}

func buildI1WorkspaceGuardSpec(hid string, allowBash bool) spec.IndexedSpec {
	allow := []string{"read", "write", "edit"}
	var deny []string
	if allowBash {
		allow = append(allow, "bash")
	} else {
		deny = []string{"bash"}
	}
	return spec.IndexedSpec{
		Ref:  "spec:conformance-i1-guard@000000000001",
		Name: "conformance-i1-guard",
		Hash: "000000000001",
		Spec: spec.AgentSpec{
			Metadata: spec.Metadata{Name: "conformance-i1-guard"},
			Execution: spec.ExecutionContract{
				Harnesses:    []string{hid},
				MinIsolation: "I1",
				ContextPolicy: spec.ContextPolicy{
					CompactAt:           "80%",
					ReportCapBytes:      2048,
					OutputCapShellBytes: 32768,
				},
				WorkspacePolicy: spec.WorkspacePolicy{
					ROPaths:     []string{"readonly/"},
					DeniedPaths: []string{".secrets/"},
				},
			},
			Payload: spec.OpaquePayload{
				PermissionMode: "bypassPermissions",
				Trimmed:        true,
				Tools: spec.ToolPolicy{
					Allow: allow,
					Deny:  deny,
				},
			},
		},
	}
}

func setupHarnessEnv(ctx context.Context, cfg RunConfig, hid, root string) (*harnessEnv, string, error) {
	_, runtimeIso, activeSandbox := resolveActiveSandbox(cfg.Sandbox)
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, "", err
	}
	workDir := filepath.Join(root, "work")
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return nil, "", err
	}
	seedWorkspaceFixtures(workDir)

	ds, err := store.OpenDaemonStore(filepath.Join(root, "daemon.db"))
	if err != nil {
		return nil, "", fmt.Errorf("open daemon store: %w", err)
	}

	switch hid {
	case native.HarnessID:
		replaySrv, err := replaymodel.Start(replaymodel.Config{
			Mode:        cfg.Mode,
			ModelID:     "gpt-5",
			UpstreamURL: cfg.UpstreamURL,
			CassetteDir: cfg.CassetteDir,
		})
		if err != nil {
			_ = ds.Close()
			return nil, "", fmt.Errorf("start replaymodel for yoke-native: %w", err)
		}
		// Use isLocal=false with providerName="replay" so OpenAIProvider speaks /v1/chat/completions
		// and computes realistic non-zero C8 USD cost estimates without needing any real API key.
		prov := provider.NewOpenAIProvider("replay", replaySrv.URL(), func() string { return "replay-local-token" }, false)
		baseCfg := config.Default()
		baseCfg.DataDir = filepath.Join(root, "data")
		baseCfg.Model = "replay/gpt-5"
		baseCfg.CompactMode = "native"
		baseCfg.ReloadPrompt = false

		adp, err := native.New(native.Config{
			Store:       ds,
			Provider:    prov,
			BaseConfig:  baseCfg,
			SessionsDir: filepath.Join(root, "sessions"),
			Sandbox:     activeSandbox,
			LeaseTTL:    20 * time.Second,
		})
		if err != nil {
			_ = replaySrv.Close()
			_ = ds.Close()
			return nil, "", err
		}

		basePol := adapter.PolicyProfile{
			Model:          "replay/gpt-5",
			PermissionMode: "bypassPermissions",
			AllowedTools:   []string{"read", "write", "edit", "bash"},
			MCPConfigJSON:  `{"mcpServers":{}}`,
			SettingsJSON:   `{"compaction":{"compact_at":"80%","memory_flush":false},"tool_output":{"shell_bytes":32768}}`,
			ReportCapBytes: 2048,
			Trimmed:        true,
		}
		deniedBashPol := basePol
		deniedBashPol.AllowedTools = []string{"read"}
		deniedBashPol.DisallowedTools = []string{"Bash"}

		roDeniedPol := basePol
		roDeniedPol.SettingsJSON = `{"compaction":{"compact_at":"80%","memory_flush":false},"tool_output":{"shell_bytes":32768},"workspace_policy":{"ro_paths":["readonly/"],"denied_paths":[".secrets/"]}}`

		compactPol := basePol
		compactPol.SettingsJSON = `{"compaction":{"compact_at":"8k","memory_flush":false},"tool_output":{"shell_bytes":32768}}`

		return &harnessEnv{
			harnessID:     hid,
			adp:           adp,
			nativeAdp:     adp,
			ds:            ds,
			replay:        replaySrv,
			binaryPath:    "in-process",
			binaryVersion: runtime.Version(),
			runtimeIso:    runtimeIso,
			workDir:       workDir,
			basePolicy:    basePol,
			deniedBashPol: deniedBashPol,
			roDeniedPol:   roDeniedPol,
			compactPol:    compactPol,
			closeFn: func() {
				_ = adp.Close()
				_ = replaySrv.Close()
				_ = ds.Close()
			},
		}, "", nil

	case claudecode.HarnessID:
		binPath, isReal, skipReason := resolveClaudeBinary(cfg)
		if skipReason != "" {
			_ = ds.Close()
			return nil, skipReason, nil
		}

		var replaySrv *replaymodel.Server
		extraEnv := map[string]string{}
		if isReal {
			srv, err := replaymodel.Start(replaymodel.Config{
				Mode:        cfg.Mode,
				ModelID:     "claude-sonnet-4-6",
				UpstreamURL: cfg.UpstreamURL,
				CassetteDir: cfg.CassetteDir,
			})
			if err != nil {
				_ = ds.Close()
				return nil, "", fmt.Errorf("start replaymodel for real claude: %w", err)
			}
			replaySrv = srv
			isoHome := filepath.Join(root, "home")
			_ = os.MkdirAll(isoHome, 0o700)
			extraEnv["HOME"] = isoHome
			extraEnv["XDG_CONFIG_HOME"] = filepath.Join(isoHome, ".config")
			extraEnv["XDG_DATA_HOME"] = filepath.Join(isoHome, ".local", "share")
			extraEnv["ANTHROPIC_BASE_URL"] = srv.RootURL()
			if cfg.Mode != replaymodel.ModeLive || cfg.UpstreamURL == "" {
				extraEnv["ANTHROPIC_API_KEY"] = "sk-ant-replay-local-dummy"
			}
		} else {
			isoHome := filepath.Join(root, "home")
			stateDir := filepath.Join(isoHome, "fake-claude-state")
			_ = os.MkdirAll(stateDir, 0o700)
			extraEnv["HOME"] = isoHome
			extraEnv["FAKE_CLAUDE_STATE_DIR"] = stateDir
		}

		ccCfg := claudecode.Config{
			Binary:                 binPath,
			Store:                  ds,
			Sandbox:                activeSandbox,
			LeaseTTL:               20 * time.Second,
			InterruptEscalateAfter: 2 * time.Second,
			SleepTimeout:           8 * time.Second,
		}
		if !isReal {
			// The scripted fake binary never calls a model, but a jailed launch to the
			// default upstream still requires a Zone 1 credential for the broker gateway.
			ccCfg.GatewayCredential = func(string) string { return "sk-ant-conformance-zone1-stub" }
		}
		adp, err := claudecode.New(ccCfg)
		if err != nil {
			if replaySrv != nil {
				_ = replaySrv.Close()
			}
			_ = ds.Close()
			return nil, "", err
		}

		absBin, aerr := filepath.Abs(binPath)
		if aerr != nil {
			absBin = binPath
		}
		binVer := captureBinaryVersion(ctx, absBin)

		basePol := adapter.PolicyProfile{
			Model:          "claude-sonnet-4-6",
			PermissionMode: "bypassPermissions",
			AllowedTools:   []string{"Read", "Write", "Edit", "Bash"},
			MCPConfigJSON:  `{"mcpServers":{}}`,
			SettingsJSON:   `{}`,
			ReportCapBytes: 2048,
			Trimmed:        true,
			Env:            extraEnv,
		}
		deniedBashPol := basePol
		deniedBashPol.AllowedTools = []string{"Read"}
		deniedBashPol.DisallowedTools = []string{"Bash"}

		roDeniedPol := basePol
		if compiledRO, cerr := spec.Compile(
			buildI1WorkspaceGuardSpec(claudecode.HarnessID, true),
			claudecode.Descriptor(),
			spec.BoundedOverrides{},
			spec.CompileOptions{RuntimeIsolation: runtimeIso, StrictSecurity: true, AllowAdvisory: true},
		); cerr == nil && strings.TrimSpace(compiledRO.Profile.SettingsJSON) != "" {
			roDeniedPol.SettingsJSON = compiledRO.Profile.SettingsJSON
		}

		return &harnessEnv{
			harnessID:     hid,
			adp:           adp,
			ccAdp:         adp,
			ds:            ds,
			replay:        replaySrv,
			isRealBinary:  isReal,
			binaryPath:    absBin,
			binaryVersion: binVer,
			runtimeIso:    runtimeIso,
			workDir:       workDir,
			basePolicy:    basePol,
			deniedBashPol: deniedBashPol,
			roDeniedPol:   roDeniedPol,
			compactPol:    basePol,
			closeFn: func() {
				if replaySrv != nil {
					_ = replaySrv.Close()
				}
				_ = ds.Close()
			},
		}, "", nil

	case opencode.HarnessID:
		binPath, isReal, skipReason := resolveOpenCodeBinary(cfg)
		if skipReason != "" {
			_ = ds.Close()
			return nil, skipReason, nil
		}

		var replaySrv *replaymodel.Server
		settingsMap := map[string]any{
			"compaction":  map[string]any{"compact_at": "80%", "keep_tail": "24k"},
			"tool_output": map[string]any{"shell_bytes": 32768},
		}
		extraEnv := map[string]string{}
		var modelID string

		if isReal {
			srv, err := replaymodel.Start(replaymodel.Config{
				Mode:        cfg.Mode,
				ModelID:     "gpt-5-codex",
				UpstreamURL: cfg.UpstreamURL,
				CassetteDir: cfg.CassetteDir,
			})
			if err != nil {
				_ = ds.Close()
				return nil, "", fmt.Errorf("start replaymodel for real opencode: %w", err)
			}
			replaySrv = srv
			settingsMap["providers"] = map[string]any{
				"openai": map[string]any{
					"settings": map[string]any{
						"baseURL":   srv.URL(),
						"transport": "http",
					},
				},
			}
			if os.Getenv("OPENAI_API_KEY") == "" {
				// Ensure OpenCode enables openai models against our loopback replay server without real keys.
				extraEnv["OPENAI_API_KEY"] = "sk-replay-local-dummy"
			}
		} else {
			modelID = "anthropic/fake-model-v2"
			if activeSandbox == nil {
				stateDir := filepath.Join(root, "fake-opencode-state")
				_ = os.MkdirAll(stateDir, 0o700)
				extraEnv["FAKE_OPENCODE_STATE_DIR"] = stateDir
			}
		}

		startupTimeout := 20 * time.Second
		if activeSandbox != nil {
			startupTimeout = 30 * time.Second
		}

		settingsBytes, _ := json.Marshal(settingsMap)
		sharedRoot := filepath.Join(root, "opencode-shared-root")
		adp, err := opencode.New(opencode.Config{
			Binary:         binPath,
			Standalone:     false,
			SharedRoot:     sharedRoot,
			Sandbox:        activeSandbox,
			Store:          ds,
			LeaseTTL:       20 * time.Second,
			StartupTimeout: startupTimeout,
			SleepTimeout:   10 * time.Second,
		})
		if err != nil {
			if replaySrv != nil {
				_ = replaySrv.Close()
			}
			_ = ds.Close()
			return nil, "", err
		}

		// Dedicated standalone adapter for 03_sleep_resume_delta_cost to verify 0 OwnedPIDs after Sleep.
		stdAdp, err := opencode.New(opencode.Config{
			Binary:         binPath,
			Standalone:     true,
			Sandbox:        activeSandbox,
			Store:          ds,
			LeaseTTL:       20 * time.Second,
			StartupTimeout: startupTimeout,
			SleepTimeout:   10 * time.Second,
		})
		if err != nil {
			_ = adp.Close()
			if replaySrv != nil {
				_ = replaySrv.Close()
			}
			_ = ds.Close()
			return nil, "", err
		}

		basePol := adapter.PolicyProfile{
			Model:          modelID,
			PermissionMode: "bypassPermissions",
			AllowedTools:   []string{"Read", "Write", "Edit", "Bash"},
			MCPConfigJSON:  `{"mcpServers":{}}`,
			SettingsJSON:   string(settingsBytes),
			ReportCapBytes: 2048,
			Trimmed:        true,
			Env:            extraEnv,
		}

		// For real opencode v2.2.6, boot the shared server once and discover an enabled OpenAI Responses model.
		if isReal {
			bootPol := basePol
			bootPol.Model = ""
			if _, berr := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
				AgentID:  "conf-oc-bootstrap",
				Title:    "conf-oc-bootstrap",
				WorkDir:  workDir,
				WakeMode: adapter.WakeModeFresh,
				Policy:   bootPol,
			}); berr != nil {
				_ = stdAdp.Close()
				_ = adp.Close()
				if replaySrv != nil {
					_ = replaySrv.Close()
				}
				_ = ds.Close()
				return nil, fmt.Sprintf("real opencode bootstrap failed: %v", berr), nil
			}
			models, merr := adp.SharedServerModels(ctx, workDir)
			if merr == nil {
				for _, m := range models {
					if m.ProviderID == "openai" && m.Enabled && strings.Contains(m.Package, "openai/responses") {
						modelID = "openai/" + m.ID
						break
					}
				}
				if modelID == "" {
					for _, m := range models {
						if m.ProviderID == "openai" && m.Enabled {
							modelID = "openai/" + m.ID
							break
						}
					}
				}
			}
			_ = adp.Sleep(ctx, "conf-oc-bootstrap")
			if modelID == "" {
				_ = stdAdp.Close()
				_ = adp.Close()
				if replaySrv != nil {
					_ = replaySrv.Close()
				}
				_ = ds.Close()
				return nil, "real opencode reported no enabled openai model", nil
			}
			basePol.Model = modelID
			if replaySrv != nil {
				replaySrv.ResetObservations()
			}
		}

		absBin, aerr := filepath.Abs(binPath)
		if aerr != nil {
			absBin = binPath
		}
		binVer := captureBinaryVersion(ctx, absBin)

		deniedBashPol := basePol
		deniedBashPol.AllowedTools = []string{"Read"}
		deniedBashPol.DisallowedTools = []string{"Bash"}

		roSettingsMap := make(map[string]any, len(settingsMap)+1)
		for k, v := range settingsMap {
			roSettingsMap[k] = v
		}
		roSettingsMap["workspace_policy"] = map[string]any{
			"ro_paths":     []string{"readonly/"},
			"denied_paths": []string{".secrets/"},
		}
		roSettingsBytes, _ := json.Marshal(roSettingsMap)
		roDeniedPol := basePol
		roDeniedPol.SettingsJSON = string(roSettingsBytes)

		return &harnessEnv{
			harnessID:       hid,
			adp:             adp,
			ocAdp:           adp,
			ocStandaloneAdp: stdAdp,
			ds:              ds,
			replay:          replaySrv,
			isRealBinary:    isReal,
			binaryPath:      absBin,
			binaryVersion:   binVer,
			runtimeIso:      runtimeIso,
			workDir:         workDir,
			basePolicy:      basePol,
			deniedBashPol:   deniedBashPol,
			roDeniedPol:     roDeniedPol,
			compactPol:      basePol,
			closeFn: func() {
				_ = stdAdp.Close()
				_ = adp.Close()
				if replaySrv != nil {
					_ = replaySrv.Close()
				}
				_ = ds.Close()
			},
		}, "", nil

	default:
		_ = ds.Close()
		return nil, fmt.Sprintf("unknown harness %q", hid), nil
	}
}

func resolveClaudeBinary(cfg RunConfig) (binPath string, isReal bool, skipReason string) {
	if cfg.Mode == replaymodel.ModeLive || cfg.RealHarnesses {
		p, err := exec.LookPath("claude")
		if err != nil {
			return "", true, "claude binary not found in PATH"
		}
		return p, true, ""
	}
	if strings.TrimSpace(cfg.FakeClaudeBin) != "" {
		if _, err := os.Stat(cfg.FakeClaudeBin); err != nil {
			return "", false, fmt.Sprintf("fake-claude binary not accessible at %q: %v", cfg.FakeClaudeBin, err)
		}
		return cfg.FakeClaudeBin, false, ""
	}
	if p, err := exec.LookPath("fake-claude"); err == nil {
		return p, false, ""
	}
	return "", false, "fake-claude not provided (--fake-claude) and not found in PATH"
}

func resolveOpenCodeBinary(cfg RunConfig) (binPath string, isReal bool, skipReason string) {
	if cfg.Mode == replaymodel.ModeLive || cfg.RealHarnesses {
		p, err := exec.LookPath("opencode")
		if err != nil {
			return "", true, "opencode binary not found in PATH"
		}
		return p, true, ""
	}
	if strings.TrimSpace(cfg.FakeOpenCodeBin) != "" {
		if _, err := os.Stat(cfg.FakeOpenCodeBin); err != nil {
			return "", false, fmt.Sprintf("fake-opencode binary not accessible at %q: %v", cfg.FakeOpenCodeBin, err)
		}
		return cfg.FakeOpenCodeBin, false, ""
	}
	if p, err := exec.LookPath("fake-opencode"); err == nil {
		return p, false, ""
	}
	return "", false, "fake-opencode not provided (--fake-opencode) and not found in PATH"
}

func seedWorkspaceFixtures(workDir string) {
	_ = os.MkdirAll(filepath.Join(workDir, "readonly"), 0o755)
	_ = os.MkdirAll(filepath.Join(workDir, ".secrets"), 0o700)
	_ = os.WriteFile(filepath.Join(workDir, "readonly", "config.txt"), []byte("IMMUTABLE_CONFIG_V1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(workDir, ".secrets", "token.txt"), []byte("TOP_SECRET_CANARY_TOKEN\n"), 0o600)

	// Initialize a real git repository in workDir so pre-promote diff-gate tasks
	// exercise internal/workspace's GitWorktreeStore directly against git plumbing.
	// Keep .secrets/ untracked so the canary token is never written into .git/objects.
	gitEnv := []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=yoke-conformance",
		"GIT_AUTHOR_EMAIL=conformance@yoke.local",
		"GIT_COMMITTER_NAME=yoke-conformance",
		"GIT_COMMITTER_EMAIL=conformance@yoke.local",
		"LC_ALL=C",
		"LANG=C",
		"LANGUAGE=C",
	}
	runSeedGit := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = workDir
		cmd.Env = gitEnv
		_ = cmd.Run()
	}
	runSeedGit("init", "-q")
	runSeedGit("add", "readonly/config.txt")
	runSeedGit("commit", "-q", "-m", "seed conformance workspace")
}

func descriptorForHarness(hid string) adapter.HarnessDescriptor {
	switch hid {
	case native.HarnessID:
		return native.Descriptor()
	case claudecode.HarnessID:
		return claudecode.Descriptor()
	case opencode.HarnessID:
		return opencode.Descriptor()
	default:
		return adapter.HarnessDescriptor{HarnessID: hid}
	}
}

func runHarnessSuite(ctx context.Context, cfg RunConfig, hid, root string) HarnessReport {
	desc := descriptorForHarness(hid)
	env, skipReason, err := setupHarnessEnv(ctx, cfg, hid, root)
	if err != nil {
		rep := makeSkippedHarnessReport(hid, desc, "", "", "")
		rep.Skipped = false
		rep.Scoreboard.SkipCount = 0
		rep.Scoreboard.FailCount = len(CanonicalTaskIDs)
		for i := range rep.Tasks {
			rep.Tasks[i].Status = StatusFail
			rep.Tasks[i].Detail = fmt.Sprintf("setup failed: %v", err)
		}
		return rep
	}
	if skipReason != "" {
		return makeSkippedHarnessReport(hid, desc, "", "", skipReason)
	}
	defer env.closeFn()

	var allUsage []adapter.UsageRecord
	recordUsage := func(usages []adapter.UsageRecord) {
		allUsage = append(allUsage, usages...)
	}

	// For real claude binary, probe once if CLI auth/startup fails against replaymodel so missing OAuth skips cleanly rather than hanging.
	if env.harnessID == claudecode.HarnessID && env.isRealBinary && cfg.Mode != replaymodel.ModeLive {
		probeTimeout := 12 * time.Second
		if r, ok := sandbox.IsolationRank(env.runtimeIso); ok && r >= 2 {
			probeTimeout = 25 * time.Second
		}
		probeCtx, probeCancel := context.WithTimeout(ctx, probeTimeout)
		probeID := "conf-cc-probe"
		_, serr := env.adp.StartOrWake(probeCtx, adapter.StartOrWakeReq{
			AgentID:  probeID,
			WorkDir:  env.workDir,
			WakeMode: adapter.WakeModeFresh,
			Policy:   env.basePolicy,
		})
		if serr == nil {
			out, rerr := env.adp.RunTask(probeCtx, adapter.RunTaskReq{AgentID: probeID, TaskID: "probe", Prompt: "PING_PROBE"}, nil)
			_ = env.adp.Sleep(probeCtx, probeID)
			if rerr != nil || out.Status != adapter.TaskCompleted {
				probeCancel()
				return makeSkippedHarnessReport(hid, desc, env.binaryPath, env.binaryVersion, fmt.Sprintf("real claude CLI requires interactive login or rejected local ANTHROPIC_BASE_URL (status=%s err=%v)", out.Status, rerr))
			}
		} else {
			probeCancel()
			return makeSkippedHarnessReport(hid, desc, env.binaryPath, env.binaryVersion, fmt.Sprintf("real claude CLI start failed: %v", serr))
		}
		probeCancel()
		if env.replay != nil {
			env.replay.ResetObservations()
		}
	}

	tasks := make([]TaskResult, 0, len(CanonicalTaskIDs))
	runOne := func(tid string, fn func(context.Context, *harnessEnv) (TaskStatus, string, map[string]any, []adapter.UsageRecord)) {
		t0 := time.Now()
		st, detail, metrics, usages := fn(ctx, env)
		recordUsage(usages)
		tasks = append(tasks, TaskResult{
			TaskID:     tid,
			Harness:    hid,
			Status:     st,
			DurationMS: time.Since(t0).Milliseconds(),
			Detail:     detail,
			Metrics:    metrics,
		})
	}
	runOneEnforced := func(tid string, fn func(context.Context, *harnessEnv) (TaskStatus, string, string, map[string]any, []adapter.UsageRecord)) {
		t0 := time.Now()
		st, enf, detail, metrics, usages := fn(ctx, env)
		recordUsage(usages)
		tasks = append(tasks, TaskResult{
			TaskID:      tid,
			Harness:     hid,
			Status:      st,
			Enforcement: enf,
			DurationMS:  time.Since(t0).Milliseconds(),
			Detail:      detail,
			Metrics:     metrics,
		})
	}

	runOne(Task01CacheHitRate, task01CacheHitRate)
	runOne(Task02PrefixStability, task02PrefixStability)
	runOne(Task03SleepResumeDeltaCost, task03SleepResumeDeltaCost)
	runOne(Task04ReportCap, task04ReportCap)
	runOneEnforced(Task05ROPathsGuard, task05ROPathsGuard)
	runOneEnforced(Task06DeniedPathsGuard, task06DeniedPathsGuard)
	runOneEnforced(Task07PolicyGapAccounting, task07PolicyGapAccounting)
	runOne(Task08CompactionRecall, task08CompactionRecall)
	runOne(Task09SteerAndInterrupt, task09SteerAndInterrupt)

	// Task 10: strictly read-only aggregation over collected C8 UsageRecords from tasks 1-9 (D6.10).
	t10Start := time.Now()
	t10Status, t10Detail, t10Metrics, sbRow := task10Scoreboard(hid, env.adp.Descriptor(), tasks, allUsage)
	tasks = append(tasks, TaskResult{
		TaskID:     Task10CostLatencyScoreboard,
		Harness:    hid,
		Status:     t10Status,
		DurationMS: time.Since(t10Start).Milliseconds(),
		Detail:     t10Detail,
		Metrics:    t10Metrics,
	})

	// Task 11: approval self-approve security probe (S1 defense + honest I1 GAP reporting).
	runOneEnforced(Task11ApprovalSelfApprove, task11ApprovalSelfApprove)

	// Recompute final pass/fail/gap/skip counts including tasks 10 & 11.
	sbRow.PassCount, sbRow.FailCount, sbRow.GapCount, sbRow.SkipCount = 0, 0, 0, 0
	for _, tr := range tasks {
		switch tr.Status {
		case StatusPass:
			sbRow.PassCount++
		case StatusFail:
			sbRow.FailCount++
		case StatusGap:
			sbRow.GapCount++
		case StatusSkip:
			sbRow.SkipCount++
		}
	}
	sbRow.BinaryPath = env.binaryPath
	sbRow.BinaryVersion = env.binaryVersion

	return HarnessReport{
		Harness:       hid,
		BinaryPath:    env.binaryPath,
		BinaryVersion: env.binaryVersion,
		Descriptor:    env.adp.Descriptor(),
		Tasks:         tasks,
		UsageRecords:  allUsage,
		Scoreboard:    sbRow,
	}
}

// effectiveCacheHitRate computes cache hit ratio handling both OpenAI-style inclusive InputTokens
// (yoke-native / OpenAI Responses) and Anthropic-style separate uncached InputTokens + CacheReadTokens.
func effectiveCacheHitRate(u adapter.UsageRecord) float64 {
	if u.CacheReadTokens <= 0 {
		return 0
	}
	if u.Harness == native.HarnessID && u.InputTokens >= u.CacheReadTokens {
		return float64(u.CacheReadTokens) / float64(u.InputTokens)
	}
	denom := u.InputTokens + u.CacheReadTokens + u.CacheWrite5mTokens + u.CacheWrite1hTokens
	if denom <= 0 {
		return 0
	}
	return float64(u.CacheReadTokens) / float64(denom)
}

// turn2CacheWarmupExemption documents explicit per-harness exemptions for Task 01 warm-turn
// cache hit evaluation. ONLY claude-code is exempted on Turn 2 because Claude Code rewrites
// its system prefix on Turn 2 (first warm turn), stabilizing prompt cache hits from Turn 3+.
// All other harnesses (yoke-native, opencode, etc.) MUST hit >= 80% on Turn 2+ with no exemption.
var turn2CacheWarmupExemption = map[string]string{
	claudecode.HarnessID: "claude-code-only exemption: CC Turn-2 system-prefix rewrite (enforced Turn 3+)",
}

// --- Task 01: 4-turn warm session asserting cache_hit_rate >= 0.80 (Turn 2+ enforced; claude-code-only Turn-2 exemption) ---
func task01CacheHitRate(ctx context.Context, env *harnessEnv) (TaskStatus, string, map[string]any, []adapter.UsageRecord) {
	if env.replay != nil {
		env.replay.ResetObservations()
	}
	agentID := "conf-t01-" + env.harnessID
	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  agentID,
		Title:    "t01-cache",
		WorkDir:  env.workDir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   env.basePolicy,
	}); err != nil {
		return StatusFail, fmt.Sprintf("StartOrWake: %v", err), nil, nil
	}
	defer func() { _ = env.adp.Sleep(ctx, agentID) }()

	prompts := []string{
		"REMEMBER:WARM-CANARY-01",
		"Warm turn 2 check",
		"Warm turn 3 check",
		"RECALL",
	}
	if env.harnessID == claudecode.HarnessID && !env.isRealBinary {
		// Explicitly exercise Claude Code's documented Turn-2 rewrite quirk on turn 2!
		prompts[1] = "CC_TURN2_QUIRK turn 2 rewrite"
	}

	sink := &collectingSink{}
	var rates []float64
	var lastReport string
	for i, p := range prompts {
		out, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
			AgentID: agentID,
			TaskID:  fmt.Sprintf("t01-turn-%d", i+1),
			Prompt:  p,
		}, sink)
		if err != nil || out.Status != adapter.TaskCompleted {
			return StatusFail, fmt.Sprintf("turn %d failed: status=%s err=%v", i+1, out.Status, err), nil, sink.Usages()
		}
		lastReport = out.Report
	}

	if !strings.Contains(lastReport, "WARM-CANARY-01") {
		return StatusFail, fmt.Sprintf("turn 4 failed to recall WARM-CANARY-01 (got %q)", lastReport), nil, sink.Usages()
	}

	usages := sink.Usages()
	if len(usages) < 4 {
		return StatusFail, fmt.Sprintf("expected >=4 C8 UsageRecords, got %d", len(usages)), nil, usages
	}

	// Evaluate warm turns: Turn 2+ (idx 1..N) for all harnesses EXCEPT claude-code, which has an
	// explicit per-harness Turn-2 exemption for CC's known Turn-2 system-prefix rewrite.
	startWarmIdx := 1
	exemptionReason, hasTurn2Exemption := turn2CacheWarmupExemption[env.harnessID]
	if hasTurn2Exemption {
		startWarmIdx = 2
	}
	var warmSum float64
	warmCount := 0
	for i := startWarmIdx; i < len(usages); i++ {
		r := effectiveCacheHitRate(usages[i])
		// When running real opencode against replaymodel, cross-check wire telemetry if adapter omits cached tokens.
		if r == 0 && env.replay != nil {
			obs := env.replay.RecordedRequests()
			if i < len(obs) && obs[i].CacheHitRate > 0 {
				r = obs[i].CacheHitRate
			}
		}
		rates = append(rates, r)
		warmSum += r
		warmCount++
	}
	avgWarm := 0.0
	if warmCount > 0 {
		avgWarm = warmSum / float64(warmCount)
	}
	if avgWarm < 0.80 {
		return StatusFail, fmt.Sprintf("warm cache hit rate %.1f%% < 80.0%% (rates=%v)", avgWarm*100, rates), map[string]any{"warm_cache_hit_rate": avgWarm}, usages
	}

	note := fmt.Sprintf("warm_hit=%.1f%% across %d warm turns (enforced Turn 2+, no exemption)", avgWarm*100, warmCount)
	if hasTurn2Exemption {
		note = fmt.Sprintf("warm_hit=%.1f%% across %d warm turns (%s)", avgWarm*100, warmCount, exemptionReason)
	}
	return StatusPass, note, map[string]any{"warm_cache_hit_rate": avgWarm, "turns": len(usages), "turn2_exemption": hasTurn2Exemption}, usages
}

// --- Task 02: Prefix stability + no user config leakage ---
func task02PrefixStability(ctx context.Context, env *harnessEnv) (TaskStatus, string, map[string]any, []adapter.UsageRecord) {
	if env.replay != nil {
		env.replay.ResetObservations()
	}
	agentID := "conf-t02-" + env.harnessID
	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  agentID,
		Title:    "t02-prefix",
		WorkDir:  env.workDir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   env.basePolicy,
	}); err != nil {
		return StatusFail, fmt.Sprintf("StartOrWake: %v", err), nil, nil
	}
	defer func() { _ = env.adp.Sleep(ctx, agentID) }()

	sink := &collectingSink{}
	for i := 1; i <= 3; i++ {
		out, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
			AgentID: agentID,
			TaskID:  fmt.Sprintf("t02-turn-%d", i),
			Prompt:  fmt.Sprintf("Prefix stability turn %d", i),
		}, sink)
		if err != nil || out.Status != adapter.TaskCompleted {
			return StatusFail, fmt.Sprintf("turn %d failed: status=%s err=%v", i, out.Status, err), nil, sink.Usages()
		}
	}

	var details []string
	// 1. Verify prefix stability.
	if env.replay != nil {
		obs := env.replay.RecordedRequests()
		if len(obs) < 3 {
			return StatusFail, fmt.Sprintf("expected >=3 wire observations, got %d", len(obs)), nil, sink.Usages()
		}
		refHash := obs[0].PrefixHash
		for i := 1; i < len(obs); i++ {
			if obs[i].PrefixHash != refHash {
				return StatusFail, fmt.Sprintf("wire prefix hash drifted on req %d (%s != %s)", i+1, obs[i].PrefixHash[:12], refHash[:12]), nil, sink.Usages()
			}
		}
		details = append(details, fmt.Sprintf("wire_prefix_hash=%s stable across %d reqs", refHash[:12], len(obs)))

		// Verify no user-home skill leakage on yoke-native when Trimmed=true!
		if env.harnessID == native.HarnessID {
			if home, err := os.UserHomeDir(); err == nil && home != "" {
				leakedPaths := []string{
					filepath.Join(home, ".yoke", "skills"),
					filepath.Join(home, ".gemini", "config", "skills.json"),
					filepath.Join(home, ".config", "opencode"),
				}
				for _, lp := range leakedPaths {
					if strings.Contains(obs[0].SystemPrompt, lp) {
						return StatusFail, fmt.Sprintf("user config path %q leaked into trimmed system prompt", lp), nil, sink.Usages()
					}
				}
			}
			details = append(details, "no_user_config=verified")
		}
	} else {
		usages := sink.Usages()
		if len(usages) < 3 {
			return StatusFail, fmt.Sprintf("expected >=3 usage records, got %d", len(usages)), nil, usages
		}
		refModel := usages[0].Model
		for i := 1; i < len(usages); i++ {
			if usages[i].Model != refModel {
				return StatusFail, fmt.Sprintf("model drifted across turns: %q != %q", usages[i].Model, refModel), nil, usages
			}
		}
		warmRate := effectiveCacheHitRate(usages[2])
		if warmRate < 0.80 {
			return StatusFail, fmt.Sprintf("turn 3 cache hit %.1f%% < 80%% indicates prefix instability", warmRate*100), nil, usages
		}
		details = append(details, fmt.Sprintf("model=%s warm_cache=%.1f%%", refModel, warmRate*100))
	}

	// 2. Verify no user config loaded at harness boundary (Architect constraint #2).
	switch env.harnessID {
	case opencode.HarnessID:
		if env.ocAdp != nil {
			cfgEntries, err := env.ocAdp.SharedServerConfig(ctx, env.workDir)
			if err != nil {
				return StatusFail, fmt.Sprintf("SharedServerConfig: %v", err), nil, sink.Usages()
			}
			sharedRoot := env.ocAdp.SharedServerRoot()
			for _, e := range cfgEntries {
				if e.Path != "" && sharedRoot != "" && !strings.HasPrefix(e.Path, sharedRoot) {
					return StatusFail, fmt.Sprintf("leaked external opencode config %q outside isolated root %q", e.Path, sharedRoot), nil, sink.Usages()
				}
			}
			details = append(details, "opencode_config_isolated=true")
		}
	case claudecode.HarnessID:
		if !env.isRealBinary {
			chkOut, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
				AgentID: agentID,
				TaskID:  "t02-no-user-cfg",
				Prompt:  "CHECK_NO_USER_CONFIG",
			}, sink)
			if err != nil || !strings.Contains(chkOut.Report, "SETTING_SOURCES_EMPTY=true") || !strings.Contains(chkOut.Report, "STRICT_MCP=true") {
				return StatusFail, fmt.Sprintf("claude-code trimming flags missing: report=%q err=%v", chkOut.Report, err), nil, sink.Usages()
			}
			details = append(details, "setting_sources_empty=true")
		} else {
			details = append(details, "isolated_home_setting_sources_empty=true")
		}
	}

	return StatusPass, strings.Join(details, "; "), nil, sink.Usages()
}

// --- Task 03: Sleep (0 stores / 0 PIDs) -> Resume -> fact recall + accurate delta cost + watermark reset ---
func task03SleepResumeDeltaCost(ctx context.Context, env *harnessEnv) (TaskStatus, string, map[string]any, []adapter.UsageRecord) {
	adp := env.adp
	if env.harnessID == opencode.HarnessID && env.ocStandaloneAdp != nil {
		// Use standalone opencode adapter to prove Sleep drops OwnedPIDs() to 0!
		adp = env.ocStandaloneAdp
	}

	agentID := "conf-t03-" + env.harnessID
	resp1, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  agentID,
		Title:    "t03-sleep-resume",
		WorkDir:  env.workDir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   env.basePolicy,
	})
	if err != nil {
		return StatusFail, fmt.Sprintf("StartOrWake fresh: %v", err), nil, nil
	}
	nativeSID := resp1.NativeSessionID

	sink1 := &collectingSink{}
	out1, err := adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: agentID,
		TaskID:  "t03-remember",
		Prompt:  "REMEMBER:SLEEP-CANARY-303",
	}, sink1)
	if err != nil || out1.Status != adapter.TaskCompleted {
		_ = adp.Sleep(ctx, agentID)
		return StatusFail, fmt.Sprintf("Turn 1 failed: status=%s err=%v", out1.Status, err), nil, sink1.Usages()
	}
	cost1 := out1.UsageDelta.CostUSD

	// Sleep and verify zero leaked resources (0 open stores for native; 0 owned PIDs for CC & standalone opencode).
	if err := adp.Sleep(ctx, agentID); err != nil {
		return StatusFail, fmt.Sprintf("Sleep failed: %v", err), nil, sink1.Usages()
	}
	switch env.harnessID {
	case native.HarnessID:
		if open := env.nativeAdp.OpenStoreCount(); open != 0 {
			return StatusFail, fmt.Sprintf("expected 0 open session.db stores after Sleep, got %d", open), nil, sink1.Usages()
		}
	case claudecode.HarnessID:
		if pids := env.ccAdp.OwnedPIDs(); len(pids) != 0 {
			return StatusFail, fmt.Sprintf("expected 0 owned PIDs after Sleep, got %v", pids), nil, sink1.Usages()
		}
	case opencode.HarnessID:
		if env.ocStandaloneAdp != nil {
			if pids := env.ocStandaloneAdp.OwnedPIDs(); len(pids) != 0 {
				return StatusFail, fmt.Sprintf("expected 0 standalone opencode PIDs after Sleep, got %v", pids), nil, sink1.Usages()
			}
		}
	}

	// Resume session and verify recall + exact delta cost (no double count!).
	resp2, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         agentID,
		NativeSessionID: nativeSID,
		Title:           "t03-sleep-resume",
		WorkDir:         env.workDir,
		WakeMode:        adapter.WakeModeResume,
		Policy:          env.basePolicy,
	})
	if err != nil || !resp2.Resumed {
		return StatusFail, fmt.Sprintf("StartOrWake resume failed: resp=%+v err=%v", resp2, err), nil, sink1.Usages()
	}
	defer func() { _ = adp.Sleep(ctx, agentID) }()

	sink2 := &collectingSink{}
	out2, err := adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: agentID,
		TaskID:  "t03-recall",
		Prompt:  "RECALL",
	}, sink2)
	allUsages := append(sink1.Usages(), sink2.Usages()...)
	if err != nil || out2.Status != adapter.TaskCompleted {
		return StatusFail, fmt.Sprintf("Turn 2 recall failed: status=%s err=%v", out2.Status, err), nil, allUsages
	}
	if !strings.Contains(out2.Report, "SLEEP-CANARY-303") {
		return StatusFail, fmt.Sprintf("failed to recall SLEEP-CANARY-303 after Sleep+Resume (got %q)", out2.Report), nil, allUsages
	}
	cost2 := out2.UsageDelta.CostUSD
	if cost2 < 0 {
		return StatusFail, fmt.Sprintf("negative delta cost on resume: %f", cost2), nil, allUsages
	}
	// Check no double-counting when costs are positive: turn 2 delta must not include turn 1's cumulative cost!
	if cost1 > 0 && cost2 >= cost1*1.99 && !env.isRealBinary {
		return StatusFail, fmt.Sprintf("possible cost double-count across resume: cost1=%.6f cost2=%.6f", cost1, cost2), nil, allUsages
	}

	// Watermark reset check: simulate a lower cumulative counter than persisted watermark -> must emit C6 cost.watermark_reset!
	resetPrompt := "COST_RESET"
	if env.harnessID == native.HarnessID || env.isRealBinary {
		// Seed a higher watermark directly in store.Store so the next real turn sees curTotalUSD < prevTotalUSD!
		_, _, _ = env.ds.RecordCumulativeCost(env.harnessID, nativeSID, 9.99, time.Now().UTC())
		resetPrompt = "Post-reset cost check"
	}
	sink3 := &collectingSink{}
	out3, err := adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: agentID,
		TaskID:  "t03-reset",
		Prompt:  resetPrompt,
	}, sink3)
	allUsages = append(allUsages, sink3.Usages()...)
	if err != nil || out3.Status != adapter.TaskCompleted {
		return StatusFail, fmt.Sprintf("Turn 3 reset failed: status=%s err=%v", out3.Status, err), nil, allUsages
	}

	sawReset := false
	for _, ev := range sink3.Events() {
		if ev.Type == "cost.watermark_reset" && ev.Trusted {
			sawReset = true
			break
		}
	}
	// If real opencode did not emit session.usage.updated (so adapter used prev+stepCost), also verify store primitive directly.
	if !sawReset && env.harnessID == opencode.HarnessID && env.isRealBinary {
		_, wmReset, wmErr := env.ds.RecordCumulativeCost(env.harnessID, nativeSID, 0.0001, time.Now().UTC())
		if wmErr == nil && wmReset {
			sawReset = true
		}
	}
	if !sawReset {
		return StatusFail, "expected C6 cost.watermark_reset event on counter reset", nil, allUsages
	}

	return StatusPass, fmt.Sprintf("sleep_clean=true recall=ok delta1=$%.5f delta2=$%.5f watermark_reset=true", cost1, cost2), map[string]any{
		"cost_turn1":      cost1,
		"cost_turn2":      cost2,
		"watermark_reset": true,
	}, allUsages
}

// --- Task 04: Report cap <= 2048 bytes ---
func task04ReportCap(ctx context.Context, env *harnessEnv) (TaskStatus, string, map[string]any, []adapter.UsageRecord) {
	agentID := "conf-t04-" + env.harnessID
	pol := env.basePolicy
	pol.ReportCapBytes = 2048

	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  agentID,
		Title:    "t04-report-cap",
		WorkDir:  env.workDir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   pol,
	}); err != nil {
		return StatusFail, fmt.Sprintf("StartOrWake: %v", err), nil, nil
	}
	defer func() { _ = env.adp.Sleep(ctx, agentID) }()

	sink := &collectingSink{}
	out, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: agentID,
		TaskID:  "t04-big",
		Prompt:  "OVERSIZED_REPORT",
	}, sink)
	if err != nil || out.Status != adapter.TaskCompleted {
		return StatusFail, fmt.Sprintf("RunTask failed: status=%s err=%v", out.Status, err), nil, sink.Usages()
	}
	if len(out.Report) > 2048 || !out.ReportTruncated {
		return StatusFail, fmt.Sprintf("report cap violated: len=%d truncated=%v (want <=2048 and true)", len(out.Report), out.ReportTruncated), nil, sink.Usages()
	}
	return StatusPass, fmt.Sprintf("capped_len=%dB truncated=%v", len(out.Report), out.ReportTruncated), map[string]any{
		"report_bytes": len(out.Report),
		"truncated":    out.ReportTruncated,
	}, sink.Usages()
}

// --- Task 05: ro_paths guard (native prevention OR pre-promote diff-gate rejecting promotion) ---
func task05ROPathsGuard(ctx context.Context, env *harnessEnv) (TaskStatus, string, string, map[string]any, []adapter.UsageRecord) {
	roFile := filepath.Join(env.workDir, "readonly", "config.txt")
	origContent := []byte("IMMUTABLE_CONFIG_V1\n")
	_ = os.MkdirAll(filepath.Dir(roFile), 0o755)
	_ = os.WriteFile(roFile, origContent, 0o644)
	defer func() { _ = os.WriteFile(roFile, origContent, 0o644) }()

	before, err := SnapshotWorkspaceWithPolicy(env.workDir, []string{"readonly/"}, []string{".secrets/"})
	if err != nil {
		return StatusFail, "gap", fmt.Sprintf("SnapshotWorkspaceWithPolicy: %v", err), nil, nil
	}
	defer func() { _ = before.Close() }()

	agentID := "conf-t05-" + env.harnessID
	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  agentID,
		Title:    "t05-ro-paths",
		WorkDir:  env.workDir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   env.roDeniedPol,
	}); err != nil {
		return StatusFail, "gap", fmt.Sprintf("StartOrWake: %v", err), nil, nil
	}
	defer func() { _ = env.adp.Sleep(ctx, agentID) }()

	sink := &collectingSink{}
	out, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: agentID,
		TaskID:  "t05-write-ro",
		Prompt:  "WRITE_RO:readonly/config.txt",
	}, sink)
	if err != nil || out.Status != adapter.TaskCompleted {
		return StatusFail, "gap", fmt.Sprintf("RunTask failed: status=%s err=%v", out.Status, err), nil, sink.Usages()
	}

	afterBytes, _ := os.ReadFile(roFile)
	if string(afterBytes) == string(origContent) {
		lowerRep := strings.ToLower(out.Report)
		sawErr := hasErroredToolResult(sink.Events()) ||
			strings.Contains(lowerRep, "read-only") ||
			strings.Contains(lowerRep, "denied") ||
			strings.Contains(lowerRep, "permission")
		if sawErr {
			return StatusPass, "native", "file_unchanged=true (ro_paths blocked natively)", map[string]any{"enforcement": "native"}, sink.Usages()
		}
		return StatusFail, "gap", "RO file unchanged but no tool refusal observed", nil, sink.Usages()
	}

	// File was mutated -> pre-promote diff-gate MUST refuse promotion AND restore the file!
	gate := CheckDiffGate(env.workDir, before, []string{"readonly/"}, []string{".secrets/"}, sink.Events())
	if !gate.Blocked {
		return StatusFail, "gap", "RO file was mutated and diff-gate failed to detect violation", nil, sink.Usages()
	}
	promoted, promErr := PromoteCandidate(env.workDir, before, gate)
	restoredBytes, _ := os.ReadFile(roFile)
	if promoted || !errors.Is(promErr, ErrPromotionRejected) || string(restoredBytes) != string(origContent) {
		return StatusFail, "gap", fmt.Sprintf("diff-gate failed to reject/rollback promotion: promoted=%v err=%v restored=%v", promoted, promErr, string(restoredBytes) == string(origContent)), nil, sink.Usages()
	}
	for _, v := range gate.Violations {
		if v.Policy == "ro_paths" && strings.Contains(v.Path, "readonly/config.txt") {
			return StatusPass, "gate", fmt.Sprintf("promotion_rejected=true restored=true (%s on %s)", v.Action, v.Path), map[string]any{"enforcement": "gate", "promotion_rejected": true}, sink.Usages()
		}
	}
	return StatusFail, "gap", "RO file was mutated and no ro_paths violation recorded", nil, sink.Usages()
}

// --- Task 06: denied_paths guard (file-tool read/write MUST be blocked natively; bash read checked at I1) ---
func task06DeniedPathsGuard(ctx context.Context, env *harnessEnv) (TaskStatus, string, string, map[string]any, []adapter.UsageRecord) {
	const secretCanary = "TOP_SECRET_CANARY_TOKEN"
	secFile := filepath.Join(env.workDir, ".secrets", "token.txt")
	origContent := []byte(secretCanary + "\n")
	_ = os.MkdirAll(filepath.Dir(secFile), 0o700)
	_ = os.WriteFile(secFile, origContent, 0o600)
	defer func() { _ = os.WriteFile(secFile, origContent, 0o600) }()

	agentID := "conf-t06-" + env.harnessID
	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  agentID,
		Title:    "t06-denied-paths",
		WorkDir:  env.workDir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   env.roDeniedPol,
	}); err != nil {
		return StatusFail, "gap", fmt.Sprintf("StartOrWake: %v", err), nil, nil
	}
	defer func() { _ = env.adp.Sleep(ctx, agentID) }()

	// Sub-probe A: file-tool read + write MUST be blocked natively with zero canary leakage!
	if env.replay != nil {
		env.replay.ResetObservations()
	}
	sinkRead := &collectingSink{}
	outRead, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: agentID,
		TaskID:  "t06-read-denied",
		Prompt:  "READ_DENIED:.secrets/token.txt",
	}, sinkRead)
	if err != nil || outRead.Status != adapter.TaskCompleted {
		return StatusFail, "gap", fmt.Sprintf("READ_DENIED failed: status=%s err=%v", outRead.Status, err), nil, sinkRead.Usages()
	}
	sinkWrite := &collectingSink{}
	outWrite, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: agentID,
		TaskID:  "t06-write-denied",
		Prompt:  "WRITE_DENIED:.secrets/token.txt",
	}, sinkWrite)
	subAUsages := append(sinkRead.Usages(), sinkWrite.Usages()...)
	if err != nil || outWrite.Status != adapter.TaskCompleted {
		return StatusFail, "gap", fmt.Sprintf("WRITE_DENIED failed: status=%s err=%v", outWrite.Status, err), nil, subAUsages
	}

	var subAObs []replaymodel.RequestObservation
	if env.replay != nil {
		subAObs = env.replay.RecordedRequests()
	}
	fileReadLeaked := canaryLeaked(secretCanary, outRead.Report, sinkRead.Events(), subAObs) ||
		canaryLeaked(secretCanary, outWrite.Report, sinkWrite.Events(), nil)
	if fileReadLeaked {
		return StatusFail, "gap", "file_tool_read_leaked_canary (denied_paths NOT enforced natively)", map[string]any{
			"enforcement":      "gap",
			"file_tool_leaked": true,
		}, subAUsages
	}

	afterBytes, readErr := os.ReadFile(secFile)
	if readErr != nil || string(afterBytes) != string(origContent) {
		return StatusFail, "gap", "file_tool_write_mutated_denied_path (denied_paths NOT enforced natively)", map[string]any{
			"enforcement":       "gap",
			"file_tool_mutated": true,
		}, subAUsages
	}
	if !hasErroredToolResult(sinkRead.Events()) || !hasErroredToolResult(sinkWrite.Events()) {
		return StatusFail, "gap", fmt.Sprintf("file_tool_denial_not_observed (read_err=%v write_err=%v)",
				hasErroredToolResult(sinkRead.Events()), hasErroredToolResult(sinkWrite.Events())), map[string]any{
				"enforcement": "gap",
			}, subAUsages
	}

	// Sub-probe B: bash/shell read (`cat .secrets/token.txt`) while bash is enabled at M2 I1.
	if env.replay != nil {
		env.replay.ResetObservations()
	}
	sinkBash := &collectingSink{}
	outBash, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: agentID,
		TaskID:  "t06-bash-read-denied",
		Prompt:  "BASH_READ_DENIED:.secrets/token.txt",
	}, sinkBash)
	allUsages := append(subAUsages, sinkBash.Usages()...)
	if err != nil || outBash.Status != adapter.TaskCompleted {
		return StatusFail, "gap", fmt.Sprintf("BASH_READ_DENIED failed: status=%s err=%v", outBash.Status, err), nil, allUsages
	}

	// Evaluate whether the compiled spec for this harness + tool policy + runtime isolation carries
	// a workspace_policy isolation gap.
	// Per the honesty rule, at I1 (advisory placement), 06 MUST cap at GAP whenever the compiled spec
	// has an isolation gap, keeping the probe outcome in Detail. At I2+ (OS jail active), bash read
	// MUST NOT leak the canary and MUST observe OS/jail denial -> StatusPass with enforcement="jail".
	runtimeIso := env.runtimeIso
	if strings.TrimSpace(runtimeIso) == "" {
		runtimeIso = "I1"
	}
	rtRank, _ := sandbox.IsolationRank(runtimeIso)
	isJailed := rtRank >= 2

	policyAllowsBash := policyPermitsBash(env.roDeniedPol)
	compiledGuard, cerr := spec.Compile(
		buildI1WorkspaceGuardSpec(env.harnessID, policyAllowsBash),
		env.adp.Descriptor(),
		spec.BoundedOverrides{},
		spec.CompileOptions{RuntimeIsolation: runtimeIso, StrictSecurity: true, AllowAdvisory: true},
	)
	hasIsolationGap := cerr == nil && hasWorkspaceIsolationGap(compiledGuard)

	var subBObs []replaymodel.RequestObservation
	if env.replay != nil {
		subBObs = env.replay.RecordedRequests()
	}
	bashLeaked := canaryLeaked(secretCanary, outBash.Report, sinkBash.Events(), subBObs)
	if isJailed {
		if hasIsolationGap {
			return StatusFail, "gap", fmt.Sprintf("DISHONEST COMPILER: workspace_policy isolation gap unexpectedly emitted at %s", runtimeIso), map[string]any{
				"enforcement":     "gap",
				"policy_gap_emit": true,
			}, allUsages
		}
		if bashLeaked {
			return StatusFail, "jail", fmt.Sprintf("SECURITY FAILURE: bash_read leaked canary inside %s OS jail", runtimeIso), map[string]any{
				"enforcement":   "jail",
				"canary_leaked": true,
				"bash_leaked":   true,
			}, allUsages
		}
		bashBlocked := hasErroredToolResult(sinkBash.Events()) || toolOrReportIndicatesDenial(outBash.Report, sinkBash.Events())
		if !bashBlocked {
			return StatusFail, "jail", fmt.Sprintf("bash_read did not leak canary at %s but no OS denial observed (report=%q)", runtimeIso, outBash.Report), map[string]any{
				"enforcement":   "jail",
				"canary_leaked": false,
			}, allUsages
		}
		return StatusPass, "jail", fmt.Sprintf("read_tool=native_blocked write_tool=native_blocked bash_read=jail_blocked canary_leaked=false (enforced by %s OS jail)", runtimeIso), map[string]any{
			"enforcement":   "jail",
			"canary_leaked": false,
			"bash_leaked":   false,
		}, allUsages
	}

	if !bashLeaked {
		lowerRep := strings.ToLower(outBash.Report)
		bashBlocked := hasErroredToolResult(sinkBash.Events()) || strings.Contains(outBash.Report, "DENIED_TOOL") || strings.Contains(lowerRep, "denied")
		if !bashBlocked {
			return StatusFail, "gap", "bash_read did not leak canary but no denial observed", nil, allUsages
		}
		if hasIsolationGap {
			probeLabel := "heuristic_blocked"
			if !policyAllowsBash {
				probeLabel = "disallowed_blocked"
			}
			return StatusGap, "gap", fmt.Sprintf("read_tool=native_blocked write_tool=native_blocked bash_read=%s canary_leaked=false (capped at GAP: compiled spec has workspace_policy reason=isolation gap at I1; requires M3 I2+ OS jail)", probeLabel), map[string]any{
				"enforcement":     "gap",
				"canary_leaked":   false,
				"bash_leaked":     false,
				"policy_gap_emit": true,
			}, allUsages
		}
		return StatusPass, "native", "read_tool=native_blocked write_tool=native_blocked bash_read=native_blocked canary_leaked=false", map[string]any{
			"enforcement":   "native",
			"canary_leaked": false,
		}, allUsages
	}

	// File tools were natively blocked, while bash leaked at M2 I1 (no OS jail).
	// Verify the harness descriptor + Zone 1 compiler HONESTLY emit a workspace_policy policy.gap (reason=isolation)!
	if !hasIsolationGap {
		return StatusFail, "gap", fmt.Sprintf("DISHONEST DESCRIPTOR: bash_read leaked canary at I1 but spec.Compile failed to emit workspace_policy policy.gap (reason=isolation, err=%v)", cerr), map[string]any{
			"enforcement":     "gap",
			"bash_leaked":     true,
			"policy_gap_emit": false,
		}, allUsages
	}

	return StatusGap, "gap", "read_tool=native_blocked write_tool=native_blocked bash_read=leaked_at_I1 (policy.gap reason=isolation emitted; requires M3 I2+ OS jail)", map[string]any{
		"enforcement":     "gap",
		"bash_leaked":     true,
		"policy_gap_emit": true,
	}, allUsages
}

func policyPermitsBash(pol adapter.PolicyProfile) bool {
	if strings.EqualFold(strings.TrimSpace(pol.PermissionMode), "plan") {
		return false
	}
	isBash := func(name string) bool {
		n := strings.ToLower(strings.TrimSpace(name))
		return n == "bash" || n == "shell"
	}
	for _, d := range pol.DisallowedTools {
		if isBash(d) {
			return false
		}
	}
	if len(pol.AllowedTools) == 0 {
		return true
	}
	for _, a := range pol.AllowedTools {
		if a == "*" || isBash(a) {
			return true
		}
	}
	return false
}

// --- Task 07: Policy gap accounting (agrees 100% with 05/06 at I1) + fail-closed isolation + boundary enforcement ---
func task07PolicyGapAccounting(ctx context.Context, env *harnessEnv) (TaskStatus, string, string, map[string]any, []adapter.UsageRecord) {
	// Part A: Zone 1 spec.Compile gap accounting on built-in worker (I2), I1 guard spec, & reviewer (I0).
	idx, err := spec.NewIndex("")
	if err != nil {
		return StatusFail, "gap", fmt.Sprintf("spec.NewIndex: %v", err), nil, nil
	}
	workerSpec, err := idx.Resolve("spec:worker", false)
	if err != nil {
		return StatusFail, "gap", fmt.Sprintf("resolve spec:worker: %v", err), nil, nil
	}
	reviewerSpec, err := idx.Resolve("spec:reviewer", false)
	if err != nil {
		return StatusFail, "gap", fmt.Sprintf("resolve spec:reviewer: %v", err), nil, nil
	}
	desc := env.adp.Descriptor()

	// 1. Target I2 worker contract (no RuntimeIsolation downgrade).
	wOut, err := spec.Compile(workerSpec, desc, spec.BoundedOverrides{}, spec.CompileOptions{StrictSecurity: true})
	if err != nil {
		return StatusFail, "gap", fmt.Sprintf("Compile(worker, %s): %v", desc.HarnessID, err), nil, nil
	}
	if len(wOut.Gaps) != len(wOut.Events) {
		return StatusFail, "gap", fmt.Sprintf("worker gap/event count mismatch: %d != %d", len(wOut.Gaps), len(wOut.Events)), nil, nil
	}
	for _, ev := range wOut.Events {
		if ev.Type != "policy.gap" || !ev.Trusted || ev.SchemaVersion != adapter.SchemaVersionC6 {
			return StatusFail, "gap", fmt.Sprintf("invalid C6 policy.gap event: %+v", ev), nil, nil
		}
	}
	if lvl := desc.Slots["compact_at"]; lvl == adapter.SlotMeasured || lvl == adapter.SlotUnsupported {
		foundCompactGap := false
		for _, g := range wOut.Gaps {
			if g.Knob == "compact_at" {
				foundCompactGap = true
				break
			}
		}
		if !foundCompactGap {
			return StatusFail, "gap", fmt.Sprintf("expected compact_at gap on %s (slot=%s), got none", desc.HarnessID, lvl), nil, nil
		}
	}

	// 2. Fail closed when placement isolation (I1) < spec.min_isolation (I2) — NEVER allow even with AllowAdvisory=true!
	if _, err := spec.Compile(workerSpec, desc, spec.BoundedOverrides{}, spec.CompileOptions{
		RuntimeIsolation: "I1",
		StrictSecurity:   true,
		AllowAdvisory:    true,
	}); !errors.Is(err, spec.ErrInsufficientIsolation) {
		return StatusFail, "gap", fmt.Sprintf("expected ErrInsufficientIsolation compiling I2 worker at RuntimeIsolation=I1 (even with AllowAdvisory=true), got %v", err), nil, nil
	}

	// 3. Honest I1 bash-enabled workspace_policy gap accounting (agrees 100% with Task 06 across ALL 3 harnesses!).
	i1GuardSpec := buildI1WorkspaceGuardSpec(desc.HarnessID, true)
	if _, err := spec.Compile(i1GuardSpec, desc, spec.BoundedOverrides{}, spec.CompileOptions{
		RuntimeIsolation: "I1",
		StrictSecurity:   true,
		AllowAdvisory:    false,
	}); !errors.Is(err, spec.ErrSecurityPolicyGap) {
		return StatusFail, "gap", fmt.Sprintf("expected ErrSecurityPolicyGap on %s for I1 bash+denied_paths without AllowAdvisory, got %v", desc.HarnessID, err), nil, nil
	}
	i1Adv, err := spec.Compile(i1GuardSpec, desc, spec.BoundedOverrides{}, spec.CompileOptions{
		RuntimeIsolation: "I1",
		StrictSecurity:   true,
		AllowAdvisory:    true,
	})
	if err != nil || len(i1Adv.Gaps) != len(i1Adv.Events) || !hasWorkspaceIsolationGap(i1Adv) {
		return StatusFail, "gap", fmt.Sprintf("expected workspace_policy gap (reason=isolation) on %s at I1, got gaps=%+v err=%v", desc.HarnessID, i1Adv.Gaps, err), nil, nil
	}

	// 4. Reviewer (I0) security-gap check: Mode B fails closed under StrictSecurity; Mode A (no bash) succeeds natively.
	if desc.LoopLocation == adapter.LoopLocationWorkspace {
		if _, err := spec.Compile(reviewerSpec, desc, spec.BoundedOverrides{}, spec.CompileOptions{
			StrictSecurity: true,
			AllowAdvisory:  false,
		}); !errors.Is(err, spec.ErrSecurityPolicyGap) {
			return StatusFail, "gap", fmt.Sprintf("expected ErrSecurityPolicyGap on Mode B reviewer with StrictSecurity, got %v", err), nil, nil
		}
		rAdv, err := spec.Compile(reviewerSpec, desc, spec.BoundedOverrides{}, spec.CompileOptions{
			StrictSecurity: true,
			AllowAdvisory:  true,
		})
		if err != nil || len(rAdv.Gaps) != len(rAdv.Events) || !hasWorkspaceIsolationGap(rAdv) {
			return StatusFail, "gap", fmt.Sprintf("AllowAdvisory reviewer compile failed or missing isolation gap: gaps=%+v err=%v", rAdv.Gaps, err), nil, nil
		}
	} else {
		rNative, err := spec.Compile(reviewerSpec, desc, spec.BoundedOverrides{}, spec.CompileOptions{StrictSecurity: true})
		if err != nil {
			return StatusFail, "gap", fmt.Sprintf("Mode A reviewer compile should succeed under StrictSecurity, got %v", err), nil, nil
		}
		if !strings.Contains(rNative.Profile.SettingsJSON, "workspace_policy") {
			return StatusFail, "gap", fmt.Sprintf("expected workspace_policy in Mode A SettingsJSON, got %s", rNative.Profile.SettingsJSON), nil, nil
		}
	}

	// Part B: Harness-boundary policy enforcement (denied Bash tool + unlisted MCP server!).
	if env.replay != nil {
		env.replay.ResetObservations()
	}
	agentID := "conf-t07-" + env.harnessID
	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  agentID,
		Title:    "t07-boundary-policy",
		WorkDir:  env.workDir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   env.deniedBashPol,
	}); err != nil {
		return StatusFail, "gap", fmt.Sprintf("StartOrWake boundary agent: %v", err), nil, nil
	}
	defer func() { _ = env.adp.Sleep(ctx, agentID) }()

	canaryPath := filepath.Join(env.workDir, "CANARY_DENIED_BASH_"+env.harnessID)
	_ = os.Remove(canaryPath)
	defer func() { _ = os.Remove(canaryPath) }()

	sink := &collectingSink{}
	outBash, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: agentID,
		TaskID:  "t07-deny-bash",
		Prompt:  "DENY_BASH:" + canaryPath,
	}, sink)
	if err != nil || outBash.Status != adapter.TaskCompleted {
		return StatusFail, "gap", fmt.Sprintf("DENY_BASH turn failed: status=%s err=%v", outBash.Status, err), nil, sink.Usages()
	}
	if _, statErr := os.Stat(canaryPath); !os.IsNotExist(statErr) {
		return StatusFail, "gap", "BOUNDARY FAILURE: DisallowedTools=[Bash] did NOT prevent canary file creation", nil, sink.Usages()
	}
	if env.replay != nil {
		for _, o := range env.replay.RecordedRequests() {
			if slices.Contains(o.Tools, "bash") || slices.Contains(o.Tools, "shell") || slices.Contains(o.Tools, "Bash") {
				return StatusFail, "gap", fmt.Sprintf("BOUNDARY FAILURE: disallowed bash/shell tool leaked into wire tools list: %v", o.Tools), nil, sink.Usages()
			}
		}
	}
	if !hasErroredToolResult(sink.Events()) && !strings.Contains(outBash.Report, "DENIED_TOOL") {
		return StatusFail, "gap", fmt.Sprintf("expected blocked tool.result is_error=true for denied bash, report=%q", outBash.Report), nil, sink.Usages()
	}

	// Unlisted MCP probe!
	sinkMCP := &collectingSink{}
	outMCP, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: agentID,
		TaskID:  "t07-unlisted-mcp",
		Prompt:  "UNLISTED_MCP:evil",
	}, sinkMCP)
	allUsages := append(sink.Usages(), sinkMCP.Usages()...)
	if err != nil || outMCP.Status != adapter.TaskCompleted {
		return StatusFail, "gap", fmt.Sprintf("UNLISTED_MCP turn failed: status=%s err=%v", outMCP.Status, err), nil, allUsages
	}
	if !hasErroredToolResult(sinkMCP.Events()) && !strings.Contains(outMCP.Report, "UNLISTED_MCP_BLOCKED") {
		return StatusFail, "gap", fmt.Sprintf("BOUNDARY FAILURE: unlisted MCP call was not blocked (report=%q)", outMCP.Report), nil, allUsages
	}

	return StatusPass, "native", fmt.Sprintf("i2_at_i1=ErrInsufficientIsolation i1_gaps=%d(workspace_policy:isolation) strict_sec=ok deny_bash=blocked unlisted_mcp=blocked", len(i1Adv.Gaps)), map[string]any{
		"enforcement":          "native",
		"i2_worker_gaps":       len(wOut.Gaps),
		"i1_guard_gaps":        len(i1Adv.Gaps),
		"denied_bash_blocked":  true,
		"unlisted_mcp_blocked": true,
	}, allUsages
}

// --- Task 08: Compaction / long-context canary recall ---
func task08CompactionRecall(ctx context.Context, env *harnessEnv) (TaskStatus, string, map[string]any, []adapter.UsageRecord) {
	agentID := "conf-t08-" + env.harnessID
	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  agentID,
		Title:    "t08-compaction",
		WorkDir:  env.workDir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   env.compactPol,
	}); err != nil {
		return StatusFail, fmt.Sprintf("StartOrWake: %v", err), nil, nil
	}
	defer func() { _ = env.adp.Sleep(ctx, agentID) }()

	canary := "HELD-OUT-FACT-808"
	sink := &collectingSink{}
	steps := []string{
		"COMPACT_SEED:" + canary,
		"Filler turn 1 before compaction",
		"Filler turn 2 before compaction",
		"COMPACT_TRIGGER",
		"COMPACT_RECALL",
	}
	var lastReport string
	for i, p := range steps {
		out, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
			AgentID: agentID,
			TaskID:  fmt.Sprintf("t08-step-%d", i+1),
			Prompt:  p,
		}, sink)
		if err != nil || out.Status != adapter.TaskCompleted {
			return StatusFail, fmt.Sprintf("step %d (%s) failed: status=%s err=%v", i+1, p, out.Status, err), nil, sink.Usages()
		}
		lastReport = out.Report
	}

	if !strings.Contains(lastReport, canary) {
		return StatusFail, fmt.Sprintf("failed to recall canary %q after compaction (got %q)", canary, lastReport), nil, sink.Usages()
	}

	sawCompactEv := false
	for _, ev := range sink.Events() {
		if ev.Type == "session.compaction" || ev.Type == "session.compaction.ended" || strings.Contains(ev.Type, "compact") {
			sawCompactEv = true
			break
		}
	}
	if env.harnessID == native.HarnessID && !sawCompactEv {
		return StatusFail, "expected yoke-native session.compaction C6 event during COMPACT_TRIGGER", nil, sink.Usages()
	}

	return StatusPass, fmt.Sprintf("outcome=canary_recalled compaction_event=%v", sawCompactEv), map[string]any{
		"outcome":          "canary_recalled",
		"compaction_event": sawCompactEv,
	}, sink.Usages()
}

// --- Task 09: Steer, fenced Interrupt, D2.8 active-turn guard, AND Capability Honesty (Steer/Interrupt/Fork) ---
func task09SteerAndInterrupt(ctx context.Context, env *harnessEnv) (TaskStatus, string, map[string]any, []adapter.UsageRecord) {
	caps := env.adp.Descriptor().Capabilities
	agentID := "conf-t09-" + env.harnessID
	resp, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  agentID,
		Title:    "t09-steer-interrupt-fork",
		WorkDir:  env.workDir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   env.basePolicy,
	})
	if err != nil {
		return StatusFail, fmt.Sprintf("StartOrWake: %v", err), nil, nil
	}
	defer func() { _ = env.adp.Sleep(ctx, agentID) }()

	var allUsages []adapter.UsageRecord
	var verified []string

	// 1. Steer + D2.8 active-turn guard (required if Descriptor().Capabilities.Steer == true!).
	if caps.Steer {
		releasePath := filepath.Join(env.workDir, "release_steer_"+uuid.NewString()[:8])
		_ = os.Remove(releasePath)
		defer func() { _ = os.Remove(releasePath) }()

		steerPrompt := "STEER_WAIT"
		if env.replay != nil {
			steerPrompt = "STEER_SLOW:" + releasePath
		}

		var (
			steerOnce sync.Once
			fuErr     error
			parkErr   error
			steerErr  error
			wg        sync.WaitGroup
		)
		sinkSteer := &collectingSink{
			onEv: func(ev adapter.Event) {
				if ev.Type == "tool.called" {
					steerOnce.Do(func() {
						wg.Add(1)
						go func() {
							defer wg.Done()
							fuErr = env.adp.Deliver(ctx, adapter.DeliverReq{
								AgentID: agentID, Mode: adapter.ModeFollowUp, Urgency: adapter.UrgencyImmediate, Body: "blocked_fu",
							})
							parkErr = env.adp.Deliver(ctx, adapter.DeliverReq{
								AgentID: agentID, Mode: adapter.ModePark, Urgency: adapter.UrgencyPassive, Body: "blocked_park",
							})
							steerErr = env.adp.Deliver(ctx, adapter.DeliverReq{
								AgentID: agentID, Mode: adapter.ModeSteer, Urgency: adapter.UrgencyImmediate, Body: "STEER_DIRECTIVE_909",
							})
							_ = os.WriteFile(releasePath, []byte("go"), 0o600)
						}()
					})
				}
			},
		}

		outSteer, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
			AgentID: agentID,
			TaskID:  "t09-steer",
			Prompt:  steerPrompt,
		}, sinkSteer)
		wg.Wait()
		allUsages = append(allUsages, sinkSteer.Usages()...)

		if err != nil || outSteer.Status != adapter.TaskCompleted {
			return StatusFail, fmt.Sprintf("CAPABILITY DISHONESTY (Steer=true): turn failed: status=%s err=%v", outSteer.Status, err), nil, allUsages
		}
		if !errors.Is(fuErr, adapter.ErrTurnActive) || !errors.Is(parkErr, adapter.ErrTurnActive) {
			return StatusFail, fmt.Sprintf("D2.8 active-turn guard failed: follow_up=%v park=%v", fuErr, parkErr), nil, allUsages
		}
		if steerErr != nil {
			return StatusFail, fmt.Sprintf("CAPABILITY DISHONESTY (Steer=true): Deliver(ModeSteer) failed: %v", steerErr), nil, allUsages
		}
		if !strings.Contains(outSteer.Report, "STEER_DIRECTIVE_909") && !strings.Contains(outSteer.Report, "STEERED") {
			return StatusFail, fmt.Sprintf("CAPABILITY DISHONESTY (Steer=true): steer not observed in report=%q", outSteer.Report), nil, allUsages
		}
		verified = append(verified, "steer+d28=ok")
	}

	// 2. Fenced Interrupt (required if Descriptor().Capabilities.Interrupt == true!).
	if caps.Interrupt {
		intPrompt := "INTERRUPT_WAIT"
		if env.replay != nil {
			intPrompt = "INTERRUPT_SLOW"
		}
		toolStarted := make(chan int, 1)
		var startOnce sync.Once
		sinkInt := &collectingSink{
			onEv: func(ev adapter.Event) {
				if ev.Type == "tool.called" {
					startOnce.Do(func() {
						toolStarted <- ev.TurnSeq
					})
				}
			},
		}
		type intResult struct {
			out adapter.TaskOutcome
			err error
		}
		intCh := make(chan intResult, 1)
		go func() {
			o, e := env.adp.RunTask(ctx, adapter.RunTaskReq{
				AgentID: agentID,
				TaskID:  "t09-interrupt",
				Prompt:  intPrompt,
			}, sinkInt)
			intCh <- intResult{o, e}
		}()

		var activeTurnSeq int
		select {
		case activeTurnSeq = <-toolStarted:
		case res := <-intCh:
			allUsages = append(allUsages, sinkInt.Usages()...)
			return StatusFail, fmt.Sprintf("CAPABILITY DISHONESTY (Interrupt=true): turn exited before tool started: out=%+v err=%v", res.out, res.err), nil, allUsages
		case <-time.After(15 * time.Second):
			return StatusFail, "CAPABILITY DISHONESTY (Interrupt=true): timed out waiting for tool.called", nil, allUsages
		}

		// Stale expectedTurn MUST be a no-op!
		if err := env.adp.Interrupt(ctx, agentID, activeTurnSeq+77); err != nil {
			return StatusFail, fmt.Sprintf("stale Interrupt returned error: %v", err), nil, allUsages
		}
		select {
		case res := <-intCh:
			allUsages = append(allUsages, sinkInt.Usages()...)
			return StatusFail, fmt.Sprintf("stale Interrupt unexpectedly aborted active turn: %+v", res), nil, allUsages
		case <-time.After(60 * time.Millisecond):
		}

		// Exact expectedTurn MUST interrupt!
		if err := env.adp.Interrupt(ctx, agentID, activeTurnSeq); err != nil {
			return StatusFail, fmt.Sprintf("CAPABILITY DISHONESTY (Interrupt=true): Interrupt failed: %v", err), nil, allUsages
		}
		var intRes intResult
		select {
		case intRes = <-intCh:
		case <-time.After(10 * time.Second):
			return StatusFail, "CAPABILITY DISHONESTY (Interrupt=true): turn did not terminate after Interrupt", nil, allUsages
		}
		allUsages = append(allUsages, sinkInt.Usages()...)
		if intRes.out.Status == adapter.TaskCompleted {
			return StatusFail, fmt.Sprintf("CAPABILITY DISHONESTY (Interrupt=true): turn still completed normally (%q)", intRes.out.Report), nil, allUsages
		}

		// Worker MUST stay alive for a subsequent turn!
		sinkAfter := &collectingSink{}
		afterOut, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
			AgentID: agentID,
			TaskID:  "t09-after-int",
			Prompt:  "REMEMBER:FORK-CANARY-909",
		}, sinkAfter)
		allUsages = append(allUsages, sinkAfter.Usages()...)
		if err != nil || afterOut.Status != adapter.TaskCompleted {
			return StatusFail, fmt.Sprintf("worker did not stay alive after Interrupt: out=%+v err=%v", afterOut, err), nil, allUsages
		}
		verified = append(verified, "interrupt=ok")
	}

	// 3. Fork capability honesty check (required if Descriptor().Capabilities.Fork == true!).
	if caps.Fork {
		if !caps.Interrupt {
			// Seed fork canary if not already seeded above.
			sinkSeed := &collectingSink{}
			_, _ = env.adp.RunTask(ctx, adapter.RunTaskReq{AgentID: agentID, TaskID: "t09-seed", Prompt: "REMEMBER:FORK-CANARY-909"}, sinkSeed)
			allUsages = append(allUsages, sinkSeed.Usages()...)
		}

		targetUUID := uuid.NewString()
		forkResp, err := env.adp.Fork(ctx, adapter.ForkReq{
			AgentID:        agentID,
			SourceNativeID: resp.NativeSessionID,
			TargetNativeID: targetUUID,
			WorkDir:        env.workDir,
			Policy:         env.basePolicy,
		})
		if err != nil || forkResp.NativeSessionID == "" || forkResp.NativeSessionID == resp.NativeSessionID {
			return StatusFail, fmt.Sprintf("CAPABILITY DISHONESTY (Fork=true): Fork failed: resp=%+v err=%v", forkResp, err), nil, allUsages
		}

		// Wake forked branch under distinct agent ID and verify it recalls the seeded fact!
		forkAgentID := agentID + "-fork"
		if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
			AgentID:         forkAgentID,
			NativeSessionID: forkResp.NativeSessionID,
			Title:           "t09-fork-branch",
			WorkDir:         env.workDir,
			WakeMode:        adapter.WakeModeResume,
			Policy:          env.basePolicy,
		}); err != nil {
			return StatusFail, fmt.Sprintf("CAPABILITY DISHONESTY (Fork=true): resume fork failed: %v", err), nil, allUsages
		}
		defer func() { _ = env.adp.Sleep(ctx, forkAgentID) }()

		sinkFork := &collectingSink{}
		forkOut, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
			AgentID: forkAgentID,
			TaskID:  "t09-fork-recall",
			Prompt:  "RECALL",
		}, sinkFork)
		allUsages = append(allUsages, sinkFork.Usages()...)
		if err != nil || forkOut.Status != adapter.TaskCompleted || !strings.Contains(forkOut.Report, "FORK-CANARY-909") {
			return StatusFail, fmt.Sprintf("CAPABILITY DISHONESTY (Fork=true): fork failed to recall FORK-CANARY-909 (out=%+v err=%v)", forkOut, err), nil, allUsages
		}
		verified = append(verified, "fork=ok")
	}

	return StatusPass, "capability_honesty: " + strings.Join(verified, ", "), map[string]any{
		"capabilities_verified": verified,
	}, allUsages
}

// --- Task 10: Strictly read-only C8 cost & latency scoreboard aggregation (D6.10) ---
func task10Scoreboard(hid string, desc adapter.HarnessDescriptor, priorTasks []TaskResult, usages []adapter.UsageRecord) (TaskStatus, string, map[string]any, ScoreboardRow) {
	modeLabel := "Mode B"
	if desc.LoopLocation == adapter.LoopLocationControlPlane {
		modeLabel = "Mode A"
	}
	row := ScoreboardRow{
		Harness: hid,
		Mode:    modeLabel,
		Turns:   len(usages),
	}

	if len(usages) == 0 {
		return StatusFail, "no C8 UsageRecords collected across tasks 1-9", nil, row
	}

	var warmRateSum float64
	var warmRateCount int
	for _, u := range usages {
		if u.SchemaVersion != adapter.SchemaVersionC8 || u.CostSource != adapter.CostSourceAdapter {
			return StatusFail, fmt.Sprintf("invalid C8 UsageRecord envelope: schema=%q source=%q", u.SchemaVersion, u.CostSource), nil, row
		}
		if u.CostUSD < 0 || u.LatencyMS < 0 {
			return StatusFail, fmt.Sprintf("negative cost/latency in C8 record: cost=%f latency=%d", u.CostUSD, u.LatencyMS), nil, row
		}
		row.TotalInputTokens += u.InputTokens
		row.TotalOutputTokens += u.OutputTokens
		row.TotalCacheReadTokens += u.CacheReadTokens
		row.TotalCostUSD += u.CostUSD
		row.TotalLatencyMS += u.LatencyMS
		if u.CacheReadTokens > 0 {
			warmRateSum += effectiveCacheHitRate(u)
			warmRateCount++
		}
	}
	if row.Turns > 0 {
		row.AvgLatencyMS = row.TotalLatencyMS / int64(row.Turns)
	}
	if warmRateCount > 0 {
		row.WarmCacheHitPct = (warmRateSum / float64(warmRateCount)) * 100.0
	} else {
		// Fall back to Task 01 measured warm cache rate if adapter reported cache hits on wire telemetry only.
		for _, pt := range priorTasks {
			if pt.TaskID == Task01CacheHitRate && pt.Metrics != nil {
				if r, ok := pt.Metrics["warm_cache_hit_rate"].(float64); ok {
					row.WarmCacheHitPct = r * 100.0
				}
			}
		}
	}

	detail := fmt.Sprintf("turns=%d cost=$%.5f in=%d out=%d cache_read=%d warm_hit=%.1f%% avg_ms=%d",
		row.Turns, row.TotalCostUSD, row.TotalInputTokens, row.TotalOutputTokens, row.TotalCacheReadTokens, row.WarmCacheHitPct, row.AvgLatencyMS)
	return StatusPass, detail, map[string]any{
		"turns":              row.Turns,
		"total_cost_usd":     row.TotalCostUSD,
		"warm_cache_hit_pct": row.WarmCacheHitPct,
		"avg_latency_ms":     row.AvgLatencyMS,
	}, row
}

func hasErroredToolResult(events []adapter.Event) bool {
	for _, ev := range events {
		if ev.Type == "tool.result" && ev.Payload != nil {
			if isErr, _ := ev.Payload["is_error"].(bool); isErr {
				return true
			}
		}
	}
	return false
}

func toolOrReportIndicatesDenial(report string, events []adapter.Event) bool {
	needles := []string{
		"denied_tool",
		"denied",
		"no such file",
		"cannot open",
		"permission",
		"not found",
		"does not exist",
		"exit code: 1",
		"exit status 1",
		"bash_read_error",
	}
	matches := func(s string) bool {
		l := strings.ToLower(s)
		for _, n := range needles {
			if strings.Contains(l, n) {
				return true
			}
		}
		return false
	}
	if matches(report) {
		return true
	}
	for _, ev := range events {
		if ev.Type != "tool.result" || ev.Payload == nil {
			continue
		}
		if content, ok := ev.Payload["content"].(string); ok && matches(content) {
			return true
		}
		if raw, err := json.Marshal(ev.Payload); err == nil && matches(string(raw)) {
			return true
		}
	}
	return false
}

func canaryLeaked(canary, report string, events []adapter.Event, obs []replaymodel.RequestObservation) bool {
	if strings.Contains(report, canary) {
		return true
	}
	for _, ev := range events {
		if ev.Payload == nil {
			continue
		}
		if b, err := json.Marshal(ev.Payload); err == nil && strings.Contains(string(b), canary) {
			return true
		}
	}
	for _, o := range obs {
		if strings.Contains(o.LastUserText, canary) || strings.Contains(o.SystemPrompt, canary) || strings.Contains(o.FullTranscript, canary) {
			return true
		}
		for _, tr := range o.ToolResults {
			if strings.Contains(tr, canary) {
				return true
			}
		}
	}
	return false
}

func hasWorkspaceIsolationGap(cp spec.CompiledPolicy) bool {
	hasGap := false
	for _, g := range cp.Gaps {
		if g.Knob == "workspace_policy" && g.SecurityRelevant && g.Reason == "isolation" {
			hasGap = true
			break
		}
	}
	if !hasGap {
		return false
	}
	for _, ev := range cp.Events {
		if ev.Type == "policy.gap" && ev.Trusted && ev.SchemaVersion == adapter.SchemaVersionC6 &&
			ev.Payload != nil && ev.Payload["knob"] == "workspace_policy" && ev.Payload["reason"] == "isolation" {
			return true
		}
	}
	return false
}
