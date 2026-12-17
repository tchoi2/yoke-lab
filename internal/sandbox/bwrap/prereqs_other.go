//go:build !linux

package bwrap

import (
	"context"
	"errors"

	"github.com/tchoi2/yoke/internal/sandbox"
)

func smokeCheckBwrapUserNS(_ context.Context, _ string) error {
	return errors.New("bwrap userns smoke check requires Linux")
}

func checkPrerequisites(_ context.Context, _ string) ([]PrereqCheck, sandbox.PrereqReport) {
	host := sandbox.CollectHostFingerprint()
	checks := []PrereqCheck{
		{
			Name:     "linux_required",
			Required: true,
			Present:  false,
			Detail:   "bwrap I2 isolation requires Linux",
		},
	}
	return checks, formatPrereqReport(host, checks)
}

func probePrerequisites(ctx context.Context, bwrapPath string) ([]PrereqCheck, sandbox.PrereqReport, string, BwrapVersion) {
	checks, rep := checkPrerequisites(ctx, bwrapPath)
	return checks, rep, "", BwrapVersion{}
}

func probePrerequisitesOpts(ctx context.Context, bwrapPath string, _ ProbeOptions) ([]PrereqCheck, sandbox.PrereqReport, string, BwrapVersion) {
	return probePrerequisites(ctx, bwrapPath)
}
