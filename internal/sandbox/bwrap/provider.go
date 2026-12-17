package bwrap

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/sandbox"
)

var _ sandbox.Provider = (*Provider)(nil)

// ProviderOption configures a bwrap.Provider.
type ProviderOption func(*Provider)

// WithBwrapPath overrides the bubblewrap executable path (default: PATH lookup).
func WithBwrapPath(path string) ProviderOption {
	return func(p *Provider) {
		p.bwrapPath = strings.TrimSpace(path)
	}
}

// WithExecPath overrides the host binary path mounted read-only inside the jail
// at InJailExecPath to execute `yoke __jail-exec` (default: os.Executable()).
func WithExecPath(path string) ProviderOption {
	return func(p *Provider) {
		p.execPath = strings.TrimSpace(path)
	}
}

// WithPrereqFunc overrides host prerequisite detection. Primarily used in unit
// tests to validate P12 fail-closed behavior deterministically on any OS.
func WithPrereqFunc(fn func(context.Context) sandbox.PrereqReport) ProviderOption {
	return func(p *Provider) {
		p.prereqFn = fn
	}
}

// DefaultLaunchProbeTimeout bounds the whole prerequisite re-probe done on every
// Launch (all checks together).
const DefaultLaunchProbeTimeout = 45 * time.Second

// WithProbeOptions overrides the per-check prerequisite probe budget and timeout
// retry policy (defaults: 15s per check, 2 attempts).
func WithProbeOptions(opts ProbeOptions) ProviderOption {
	return func(p *Provider) {
		p.probeOpts = opts
	}
}

// WithForbiddenSockets registers additional host Unix socket paths (such as the
// active daemon's control-plane SocketPath) that must never be mounted inside
// a jail as an ingest socket.
func WithForbiddenSockets(paths ...string) ProviderOption {
	return func(p *Provider) {
		for _, path := range paths {
			if s := strings.TrimSpace(path); s != "" {
				p.forbiddenSockets = append(p.forbiddenSockets, s)
			}
		}
	}
}

// Provider implements sandbox.Provider for Linux I2 local OS jails using
// bubblewrap, a build-time pinned cBPF seccomp filter, Landlock ABI >= 4,
// RLIMIT_FSIZE, pre-exec /proc read-back verification (P13), and transient
// `systemd-run --user --scope` cgroup v2 bounds and draining.
type Provider struct {
	bwrapPath        string
	execPath         string
	prereqFn         func(context.Context) sandbox.PrereqReport
	probeOpts        ProbeOptions
	forbiddenSockets []string
}

// NewProvider constructs a production I2 bwrap sandbox.Provider.
func NewProvider(opts ...ProviderOption) *Provider {
	p := &Provider{}
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
	}
	return p
}

// Name returns the canonical sandbox backend name ("bwrap").
func (p *Provider) Name() string { return "bwrap" }

// IsolationLevel returns the OS isolation tier provided ("I2").
func (p *Provider) IsolationLevel() string { return "I2" }

// Prerequisites evaluates all Linux I2 host prerequisites without modifying
// host packages, sysctls, or systemd configuration.
func (p *Provider) Prerequisites(ctx context.Context) sandbox.PrereqReport {
	if p.prereqFn != nil {
		return p.prereqFn(ctx)
	}
	_, rep, _, _ := probePrerequisitesOpts(ctx, p.bwrapPath, p.probeOpts)
	return rep
}

// Launch validates P12 fail-closed prerequisites and min_isolation, launches
// argv inside the I2 bubblewrap jail + transient systemd user scope, verifies
// live /proc/<pid> isolation invariants BEFORE releasing target execve (P13),
// and returns the supervised Handle.
func (p *Provider) Launch(ctx context.Context, spec sandbox.LaunchSpec, argv []string) (sandbox.Handle, error) {
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return nil, fmt.Errorf("bwrap launch requires non-empty argv: %w", sandbox.ErrInvalidSpec)
	}

	var (
		prereqs       sandbox.PrereqReport
		resolvedBwrap string
		bwrapVer      BwrapVersion
	)
	if p.prereqFn != nil {
		prereqs = p.prereqFn(ctx)
	} else {
		// Cap the whole per-launch probe so a stalled host cannot hold a launch for
		// checks x attempts x per-check budget; an unfinished probe is transient.
		pctx, pcancel := context.WithTimeout(ctx, DefaultLaunchProbeTimeout)
		_, prereqs, resolvedBwrap, bwrapVer = probePrerequisitesOpts(pctx, p.bwrapPath, p.probeOpts)
		pcancel()
	}

	if err := enforceFailClosed(p.Name(), p.IsolationLevel(), prereqs, spec); err != nil {
		return nil, err
	}

	return p.launchPlatform(ctx, spec, argv, prereqs, resolvedBwrap, bwrapVer)
}

// enforceFailClosed implements P12 fail-closed prerequisite and min_isolation
// enforcement: missing prerequisites or insufficient isolation ALWAYS fail with
// ErrInsufficientIsolation and NEVER degrade silently to I1.
func enforceFailClosed(provName, provLevel string, prereqs sandbox.PrereqReport, spec sandbox.LaunchSpec) error {
	disableP12 := strings.EqualFold(strings.TrimSpace(spec.Fault.DisableProperty), "P12")
	if disableP12 {
		return nil
	}

	if dp := strings.ToLower(strings.TrimSpace(spec.Fault.DisablePrereq)); dp != "" {
		return fmt.Errorf("%s: required prerequisite %q disabled (fail-closed, no I1 fallback): %w",
			provName, dp, sandbox.ErrInsufficientIsolation)
	}

	if !prereqs.Supported {
		missing := strings.Join(prereqs.Missing, ", ")
		if missing == "" {
			missing = prereqs.Detail
		}
		if prereqs.Transient {
			// Retryable: the same refusal type the Guard uses, so callers do not treat a
			// stalled probe as a permanently bad spec.
			return fmt.Errorf("%s: host prerequisites could not be verified, probe incomplete (%s); refusing launch fail-closed: %w: %w",
				provName, missing, sandbox.ErrIsolationUnverified, sandbox.ErrInsufficientIsolation)
		}
		return fmt.Errorf("%s: host prerequisites not met (%s): %w",
			provName, missing, sandbox.ErrInsufficientIsolation)
	}

	if minIso := strings.TrimSpace(spec.MinIsolation); minIso != "" {
		minRank, ok := sandbox.IsolationRank(minIso)
		if !ok {
			return fmt.Errorf("invalid min_isolation %q: %w", minIso, sandbox.ErrInvalidSpec)
		}
		provRank, _ := sandbox.IsolationRank(provLevel)
		if provRank < minRank {
			return fmt.Errorf("%s provides %s, below required min_isolation %s: %w",
				provName, provLevel, minIso, sandbox.ErrInsufficientIsolation)
		}
	}
	return nil
}

// verifyBeforeRelease performs live /proc/<pid> read-back verification BEFORE
// releasing the jailed child to execve target code (P13).
// When Fault.DisableProperty is empty (ALL normal production runs and enforced
// conformance runs), EVERY property P1-P10 is strictly checked.
func verifyBeforeRelease(spec sandbox.LaunchSpec, host sandbox.HostFingerprint, daemonNS sandbox.NamespaceSet, rb sandbox.ProcReadback) error {
	if spec.Fault.SkipReadbackCheck {
		return nil
	}

	dp := strings.ToUpper(strings.TrimSpace(spec.Fault.DisableProperty))
	skip := map[string]bool{}
	switch dp {
	case "P1", "P01":
		skip["P1"] = true
		skip["P2"] = true
		skip["P5"] = true
		skip["P8"] = true
	case "P2", "P02":
		skip["P2"] = true
	case "P3", "P03":
		skip["P3"] = true
		skip["P10"] = true
	case "P4", "P04":
		skip["P4"] = true
	case "P5", "P05":
		skip["P1"] = true
		skip["P5"] = true
		skip["P6"] = true
		skip["P8"] = true
	case "P6", "P06":
		skip["P5"] = true
		skip["P6"] = true
	case "P7", "P07":
		skip["P7"] = true
	case "P8", "P08":
		skip["P8"] = true
	case "P9", "P09":
		skip["P1"] = true
		skip["P4"] = true
		skip["P5"] = true
		skip["P8"] = true
		skip["P9"] = true
	case "P10":
		skip["P10"] = true
	case "P11":
		skip["P1"] = true
		skip["P3"] = true
		skip["P4"] = true
		skip["P5"] = true
		skip["P6"] = true
		skip["P8"] = true
	case "P12", "P13":
		// P12/P13 controls may intentionally relax checks; SkipReadbackCheck handles P13.
	}

	var mismatches []string
	for _, code := range []string{"P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P9", "P10"} {
		if skip[code] {
			continue
		}
		mm, _ := sandbox.VerifyPropertyReadback(code, spec, sandbox.VerifySpec{}, host, daemonNS, rb)
		mismatches = append(mismatches, mm...)
	}
	if len(mismatches) > 0 {
		return fmt.Errorf("P13 pre-exec /proc read-back mismatch: %s", strings.Join(mismatches, "; "))
	}
	return nil
}

// controlMutationForProperty translates a conformance mutation-control
// Fault.DisableProperty ("P1".."P13") into the single intentional weakening
// applied during control runs. Never active when DisableProperty is empty.
func controlMutationForProperty(dp string) planMutation {
	switch strings.ToUpper(strings.TrimSpace(dp)) {
	case "P1", "P01":
		return planMutation{
			Mount:   mountMutation{HostRootRWBind: true, ShareHostTmp: true},
			Wrapper: wrapperMutation{SkipLandlock: true},
		}
	case "P2", "P02":
		return planMutation{
			Mount:   mountMutation{OmitROPaths: true, OmitDeniedPaths: true},
			Wrapper: wrapperMutation{SkipLandlock: true},
		}
	case "P3", "P03":
		return planMutation{
			Mount:          mountMutation{OmitCapDropAll: true},
			DisableSeccomp: true,
			Wrapper:        wrapperMutation{SkipLandlock: true},
		}
	case "P4", "P04":
		return planMutation{
			Mount: mountMutation{OmitUnsharePIDIPCUTS: true},
		}
	case "P5", "P05":
		return planMutation{
			Mount:   mountMutation{OmitUnshareNet: true, ShareHostTmp: true, HostRootRWBind: true},
			Wrapper: wrapperMutation{SkipLandlock: true},
		}
	case "P6", "P06":
		return planMutation{
			Mount: mountMutation{OmitUnshareNet: true},
		}
	case "P7", "P07":
		return planMutation{
			Mount: mountMutation{OmitClearEnv: true},
		}
	case "P8", "P08":
		return planMutation{
			Wrapper: wrapperMutation{SkipRLimitFSize: true},
		}
	case "P9", "P09":
		mut := planMutation{
			Mount: mountMutation{
				OmitUnsharePIDIPCUTS: true,
				OmitUnshareCgroup:    true,
				OmitDieWithParent:    true,
				ExtraEnv:             map[string]string{},
			},
		}
		runUser := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR"))
		if runUser == "" {
			runUser = fmt.Sprintf("/run/user/%d", os.Getuid())
		}
		runUser = filepath.Clean(runUser)
		mut.Mount.ExtraEnv["XDG_RUNTIME_DIR"] = runUser
		if dbus := strings.TrimSpace(os.Getenv("DBUS_SESSION_BUS_ADDRESS")); dbus != "" {
			mut.Mount.ExtraEnv["DBUS_SESSION_BUS_ADDRESS"] = dbus
		}
		if _, err := os.Stat(runUser); err == nil {
			mut.Mount.ExtraBindRW = []bindMountSpec{
				{Src: runUser, Dst: runUser, AllowLandlock: true},
			}
		}
		return mut
	case "P10":
		return planMutation{
			DisableSeccomp: true,
		}
	case "P11":
		return planMutation{
			Mount: mountMutation{
				OmitUnshareUser:      true,
				OmitUnsharePIDIPCUTS: true,
				OmitUnshareNet:       true,
				HostRootRWBind:       true,
				ShareHostTmp:         true,
			},
			Wrapper: wrapperMutation{SkipLandlock: true},
		}
	default:
		return planMutation{}
	}
}
