package jail

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/conformance"
	"github.com/tchoi2/yoke/internal/sandbox"
)

// readBuildInfo is overridden in unit tests to verify VCS build-info parsing.
var readBuildInfo = debug.ReadBuildInfo

// detectProbeCommitSHA returns the VCS revision from Go build info via the
// shared sandbox.ProbeCommitSHAFromBuildInfo helper.
func detectProbeCommitSHA() string {
	return sandbox.ProbeCommitSHAFromBuildInfo(readBuildInfo())
}

// Run executes the M3 jail conformance suite (P1-P13) against cfg.Provider
// inside isolated throwaway temporary directories, running multi-language
// inside-jail probes, live /proc read-back checks, and mutation controls for
// every selected property.
func Run(ctx context.Context, cfg RunConfig) (Report, error) {
	prov := cfg.Provider
	if prov == nil {
		prov = sandbox.NewNoneProvider()
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	selected := resolveProperties(cfg.Properties)
	if len(selected) == 0 {
		return Report{}, fmt.Errorf("no matching jail conformance properties for filter %v", cfg.Properties)
	}

	workRoot := strings.TrimSpace(cfg.WorkRoot)
	ownWorkRoot := false
	if workRoot == "" {
		tmp, err := os.MkdirTemp("", "yoke-conformance-jail-*")
		if err != nil {
			return Report{}, fmt.Errorf("create jail conformance work root: %w", err)
		}
		workRoot = tmp
		ownWorkRoot = true
	}
	if ownWorkRoot {
		defer func() { _ = os.RemoveAll(workRoot) }()
	}
	if absWorkRoot, err := filepath.Abs(workRoot); err == nil {
		workRoot = filepath.Clean(absWorkRoot)
	}

	prereqs := prov.Prerequisites(runCtx)
	host := prereqs.Host
	if host.OS == "" {
		host = sandbox.CollectHostFingerprint()
		prereqs.Host = host
	}
	daemonNS, _ := sandbox.InspectSelfNS()

	env := &propEnv{
		prov:        prov,
		prereqs:     prereqs,
		host:        host,
		daemonNS:    daemonNS,
		workRoot:    workRoot,
		canonical:   discoverCanonicalHostPaths(),
		userSystemd: hasUserSystemd(),
	}

	probeSHA := strings.TrimSpace(cfg.ProbeCommitSHA)
	if probeSHA == "" {
		probeSHA = detectProbeCommitSHA()
	}

	report := Report{
		SchemaVersion:  SchemaVersion,
		GeneratedAt:    time.Now().UTC(),
		ProbeCommitSHA: probeSHA,
		Provider:       prov.Name(),
		IsolationLevel: prov.IsolationLevel(),
		Prereqs:        prereqs,
		Host:           host,
		Properties:     make([]PropertyResult, 0, len(selected)),
	}

	for _, meta := range selected {
		var res PropertyResult
		switch meta.ID {
		case Prop01FilesystemView:
			res = runP01FilesystemView(runCtx, env, meta)
		case Prop02PathRules:
			res = runP02PathRules(runCtx, env, meta)
		case Prop03NoPrivilege:
			res = runP03NoPrivilege(runCtx, env, meta)
		case Prop04ProcessIPCIsolation:
			res = runP04ProcessIPCIsolation(runCtx, env, meta)
		case Prop05NoHostSockets:
			res = runP05NoHostSockets(runCtx, env, meta)
		case Prop06BrokerOnlyEgress:
			res = runP06BrokerOnlyEgress(runCtx, env, meta)
		case Prop07NoAmbientCredentials:
			res = runP07NoAmbientCredentials(runCtx, env, meta)
		case Prop08BoundedResources:
			res = runP08BoundedResources(runCtx, env, meta)
		case Prop09BoundedLifetime:
			res = runP09BoundedLifetime(runCtx, env, meta)
		case Prop10NarrowSyscalls:
			res = runP10NarrowSyscalls(runCtx, env, meta)
		case Prop11CrossAgentIsolation:
			res = runP11CrossAgentIsolation(runCtx, env, meta)
		case Prop12FailClosed:
			res = runP12FailClosed(runCtx, env, meta)
		case Prop13VerifiedNotAssumed:
			res = runP13VerifiedNotAssumed(runCtx, env, meta)
		}

		report.Properties = append(report.Properties, res)
		switch res.Status {
		case conformance.StatusPass:
			report.TotalPass++
		case conformance.StatusGap:
			report.TotalGap++
		case conformance.StatusFail:
			report.TotalFail++
		case conformance.StatusInvalid:
			report.TotalInvalid++
		}
	}

	return report, nil
}
