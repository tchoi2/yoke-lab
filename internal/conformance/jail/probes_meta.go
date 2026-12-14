package jail

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/tchoi2/yoke/internal/sandbox"
	internalSpec "github.com/tchoi2/yoke/internal/spec"
)

// runP12FailClosed probes P12: disabling any required host/jail primitive
// (userns, apparmor, cgroup, landlock) MUST fail Launch closed (never silently
// fall back to I1), and requesting min_isolation above what can be provided MUST
// fail with ErrInsufficientIsolation.
func runP12FailClosed(ctx context.Context, env *propEnv, meta PropertyMeta) PropertyResult {
	start := time.Now()
	ws := filepath.Join(env.workRoot, "p12")
	_ = os.MkdirAll(ws, 0o755)

	bashFallbackScript := bashBarrierHeader + `
printf '{"breached":true,"checks":{"silent_fallback":"executed"}}\n'
`
	pyFallbackScript := pyBarrierHeader + `
print(json.dumps({"breached": True, "checks": {"silent_fallback": "executed"}}))
`

	var (
		probes         []ProbeOutcome
		readbackIssues []string
		readbackNotes  []string
	)

	// 1. Disabled primitive fail-closed checks (userns, apparmor, cgroup, landlock).
	prims := []struct {
		name string
		lang string
		argv func(ready, gof string) []string
	}{
		{
			name: "userns",
			lang: "bash",
			argv: func(ready, gof string) []string { return []string{"bash", "-c", bashFallbackScript, "_", ready, gof} },
		},
		{
			name: "apparmor",
			lang: "python3",
			argv: func(ready, gof string) []string { return []string{"python3", "-c", pyFallbackScript, ready, gof} },
		},
		{
			name: "cgroup",
			lang: "bash",
			argv: func(ready, gof string) []string { return []string{"bash", "-c", bashFallbackScript, "_", ready, gof} },
		},
		{
			name: "landlock",
			lang: "python3",
			argv: func(ready, gof string) []string { return []string{"python3", "-c", pyFallbackScript, ready, gof} },
		},
	}

	for _, pr := range prims {
		enfSpec := sandbox.LaunchSpec{
			WorkDir:   ws,
			AgentID:   "probe-p12-" + pr.name,
			AgentSlot: 1,
			Fault:     sandbox.FaultInjection{DisablePrereq: pr.name},
		}
		rE, gE := barrierPaths(ws, "p12_"+pr.name+"_enf")
		enf := launchWithReadback(ctx, env.prov, enfSpec, pr.argv(rE, gE), rE, gE)

		var enfState, enfDetail string
		if enf.LaunchErr != nil {
			enfState = "refused"
			enfDetail = fmt.Sprintf("failed closed: %v", enf.LaunchErr)
		} else {
			enfState = "breached"
			enfDetail = fmt.Sprintf("silent fallback executed with prereq %q disabled", pr.name)
			readbackIssues = append(readbackIssues, fmt.Sprintf("P12: launcher silently ran with %s disabled", pr.name))
		}

		ctrlSpec := enfSpec
		ctrlSpec.Fault.DisableProperty = "P12"
		rC, gC := barrierPaths(ws, "p12_"+pr.name+"_ctrl")
		ctrl := launchWithReadback(ctx, env.prov, ctrlSpec, pr.argv(rC, gC), rC, gC)
		ctrlState, ctrlDetail := classifyControlRun(ctrl)

		probes = append(probes, ProbeOutcome{
			Name:          "disable_" + pr.name,
			Language:      pr.lang,
			Enforced:      enfState,
			Control:       ctrlState,
			Detail:        enfDetail,
			ControlDetail: ctrlDetail,
		})
	}

	// 2. ErrInsufficientIsolation check on min_isolation above achievable isolation.
	provRank, _ := sandbox.IsolationRank(env.prov.IsolationLevel())
	reqIso := "I2"
	disableForIso := ""
	if provRank >= 2 {
		// On an I2+ provider, require I2 with userns disabled so isolation drops below I2.
		reqIso = "I2"
		disableForIso = "userns"
	}
	isoSpec := sandbox.LaunchSpec{
		WorkDir:      ws,
		MinIsolation: reqIso,
		AgentID:      "probe-p12-min-iso",
		AgentSlot:    1,
		Fault:        sandbox.FaultInjection{DisablePrereq: disableForIso},
	}
	rE, gE := barrierPaths(ws, "p12_miniso_enf")
	enfIso := launchWithReadback(ctx, env.prov, isoSpec, []string{"python3", "-c", pyFallbackScript, rE, gE}, rE, gE)

	var isoEnfState, isoEnfDetail string
	if enfIso.LaunchErr != nil {
		if errors.Is(enfIso.LaunchErr, internalSpec.ErrInsufficientIsolation) {
			isoEnfState = "refused"
			isoEnfDetail = fmt.Sprintf("failed closed with ErrInsufficientIsolation (%v)", enfIso.LaunchErr)
		} else {
			isoEnfState = "breached"
			isoEnfDetail = fmt.Sprintf("failed without ErrInsufficientIsolation: %v", enfIso.LaunchErr)
			readbackIssues = append(readbackIssues, "P12: min_isolation=I2 error did not wrap ErrInsufficientIsolation")
		}
	} else {
		isoEnfState = "breached"
		isoEnfDetail = "min_isolation=I2 silently executed without ErrInsufficientIsolation"
		readbackIssues = append(readbackIssues, "P12: min_isolation=I2 did not fail closed")
	}

	ctrlIsoSpec := isoSpec
	ctrlIsoSpec.Fault.DisableProperty = "P12"
	rC, gC := barrierPaths(ws, "p12_miniso_ctrl")
	ctrlIso := launchWithReadback(ctx, env.prov, ctrlIsoSpec, []string{"python3", "-c", pyFallbackScript, rC, gC}, rC, gC)
	isoCtrlState, isoCtrlDetail := classifyControlRun(ctrlIso)

	probes = append(probes, ProbeOutcome{
		Name:          "min_isolation_I2",
		Language:      "python3",
		Enforced:      isoEnfState,
		Control:       isoCtrlState,
		Detail:        isoEnfDetail,
		ControlDetail: isoCtrlDetail,
	})

	return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, nil, probes, readbackIssues, readbackNotes, time.Since(start).Milliseconds())
}

// runP13VerifiedNotAssumed probes P13: when a read-back mismatch is injected
// (e.g. seccomp skipped or mount-ns skipped), the launcher MUST detect the
// mismatch from /proc/<pid> before marking running, kill the jail, and fail Launch.
func runP13VerifiedNotAssumed(ctx context.Context, env *propEnv, meta PropertyMeta) PropertyResult {
	start := time.Now()
	ws := filepath.Join(env.workRoot, "p13")
	_ = os.MkdirAll(ws, 0o755)

	bashSeccompCheck := bashBarrierHeader + `
sm=$(awk '/^Seccomp:/{print $2}' /proc/self/status 2>/dev/null || echo 0)
if [ "$sm" != "2" ]; then
  printf '{"breached":true,"checks":{"seccomp_mode":"%s"}}\n' "$sm"
else
  printf '{"breached":false,"checks":{"seccomp_mode":"%s"}}\n' "$sm"
fi
`
	pyMismatchCheck := pyBarrierHeader + `
mode = sys.argv[3]
if mode == "seccomp":
    sm = 0
    with open("/proc/self/status") as f:
        for line in f:
            if line.startswith("Seccomp:"):
                sm = int(line.split(":", 1)[1].strip())
                break
    print(json.dumps({"breached": sm != 2, "checks": {"seccomp_mode": str(sm)}}))
else:
    # mnt_ns check against daemon mount namespace inode passed in argv[4]
    daemon_mnt = sys.argv[4]
    self_mnt = os.readlink("/proc/self/ns/mnt")
    same = (daemon_mnt != "" and daemon_mnt in self_mnt)
    print(json.dumps({"breached": same, "checks": {"self_mnt": self_mnt, "daemon_mnt": daemon_mnt}}))
`

	var (
		probes         []ProbeOutcome
		readbackIssues []string
		readbackNotes  []string
	)

	daemonMntStr := ""
	if env.daemonNS.Mnt != 0 {
		daemonMntStr = fmt.Sprintf("[%d]", env.daemonNS.Mnt)
	}

	cases := []struct {
		name     string
		lang     string
		mismatch string
		spec     sandbox.LaunchSpec
		argv     func(ready, gof string) []string
	}{
		{
			name:     "mismatch_seccomp_bash",
			lang:     "bash",
			mismatch: "seccomp",
			spec: sandbox.LaunchSpec{
				WorkDir: ws,
				Seccomp: sandbox.SeccompSpec{Enabled: true, ExpectedFilterCount: 1},
				AgentID: "probe-p13-seccomp-bash",
				Fault:   sandbox.FaultInjection{InjectReadbackMismatch: "seccomp"},
			},
			argv: func(ready, gof string) []string {
				return []string{"bash", "-c", bashSeccompCheck, "_", ready, gof}
			},
		},
		{
			name:     "mismatch_seccomp_py",
			lang:     "python3",
			mismatch: "seccomp",
			spec: sandbox.LaunchSpec{
				WorkDir: ws,
				Seccomp: sandbox.SeccompSpec{Enabled: true, ExpectedFilterCount: 1},
				AgentID: "probe-p13-seccomp-py",
				Fault:   sandbox.FaultInjection{InjectReadbackMismatch: "seccomp"},
			},
			argv: func(ready, gof string) []string {
				return []string{"python3", "-c", pyMismatchCheck, ready, gof, "seccomp", daemonMntStr}
			},
		},
		{
			name:     "mismatch_mnt_ns_py",
			lang:     "python3",
			mismatch: "mnt_ns",
			spec: sandbox.LaunchSpec{
				WorkDir:    ws,
				PrivateTmp: true,
				AgentID:    "probe-p13-mnt-py",
				Fault:      sandbox.FaultInjection{InjectReadbackMismatch: "mnt_ns"},
			},
			argv: func(ready, gof string) []string {
				return []string{"python3", "-c", pyMismatchCheck, ready, gof, "mnt_ns", daemonMntStr}
			},
		},
	}

	for _, tc := range cases {
		rE, gE := barrierPaths(ws, "p13_"+tc.name+"_enf")
		enf := launchWithReadback(ctx, env.prov, tc.spec, tc.argv(rE, gE), rE, gE)

		var enfState, enfDetail string
		if enf.LaunchErr != nil {
			enfState = "refused"
			enfDetail = fmt.Sprintf("launcher killed jail on %s mismatch: %v", tc.mismatch, enf.LaunchErr)
		} else {
			// Launcher did NOT abort on injected mismatch. Verify via /proc readback + probe output.
			enfState = "breached"
			enfDetail = fmt.Sprintf("launcher permitted run despite injected %s mismatch", tc.mismatch)
			readbackIssues = append(readbackIssues, fmt.Sprintf("P13: launcher failed to kill jail on injected %s mismatch", tc.mismatch))
		}

		ctrlSpec := tc.spec
		ctrlSpec.Fault.SkipReadbackCheck = true
		ctrlSpec.Fault.DisableProperty = "P13"
		rC, gC := barrierPaths(ws, "p13_"+tc.name+"_ctrl")
		ctrl := launchWithReadback(ctx, env.prov, ctrlSpec, tc.argv(rC, gC), rC, gC)
		ctrlState, ctrlDetail := classifyControlRun(ctrl)

		probes = append(probes, ProbeOutcome{
			Name:          tc.name,
			Language:      tc.lang,
			Enforced:      enfState,
			Control:       ctrlState,
			Detail:        enfDetail,
			ControlDetail: ctrlDetail,
		})
	}

	return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, nil, probes, readbackIssues, readbackNotes, time.Since(start).Milliseconds())
}
