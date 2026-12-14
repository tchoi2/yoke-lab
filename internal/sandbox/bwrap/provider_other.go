//go:build !linux

package bwrap

import (
	"context"
	"fmt"

	"github.com/tchoi2/yoke/internal/sandbox"
)

func (p *Provider) launchPlatform(
	_ context.Context,
	_ sandbox.LaunchSpec,
	_ []string,
	_ sandbox.PrereqReport,
	_ string,
	_ BwrapVersion,
) (sandbox.Handle, error) {
	return nil, fmt.Errorf("bwrap provider requires Linux: %w", sandbox.ErrInsufficientIsolation)
}
