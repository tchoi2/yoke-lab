package bwrap

import (
	"runtime"

	"github.com/tchoi2/tawl/internal/sandbox"
)

const (
	// MinHarnessTasksMax is the minimum default TasksMax / pids.max ceiling for
	// agent harnesses whose runtimes scale thread pools with host CPU count.
	MinHarnessTasksMax int64 = 512

	// MinHarnessMemoryBytes is the minimum default memory.max ceiling (1 GiB)
	// required for Node and Bun agent harnesses.
	MinHarnessMemoryBytes int64 = 1 << 30

	// DefaultMaxFileSizeBytes is the default per-file RLIMIT_FSIZE cap (256 MiB).
	DefaultMaxFileSizeBytes int64 = 256 << 20

	// DefaultTmpfsSizeBytes is the default /tmp tmpfs size cap (256 MiB) used
	// when bubblewrap >= 0.7.0 supports --size.
	DefaultTmpfsSizeBytes int64 = 256 << 20
)

// HarnessDefaultLimits returns the baseline resource bounds calibrated for
// local I2 agent harnesses on a host with nproc logical CPUs. When nproc <= 0,
// runtime.NumCPU() is used.
func HarnessDefaultLimits(nproc int) sandbox.ResourceLimits {
	if nproc <= 0 {
		nproc = runtime.NumCPU()
	}
	if nproc < 1 {
		nproc = 1
	}
	maxPIDs := int64(3 * nproc)
	if maxPIDs < MinHarnessTasksMax {
		maxPIDs = MinHarnessTasksMax
	}
	return sandbox.ResourceLimits{
		MaxPIDs:          maxPIDs,
		MaxMemoryBytes:   MinHarnessMemoryBytes,
		MaxFileSizeBytes: DefaultMaxFileSizeBytes,
		TmpfsSizeBytes:   DefaultTmpfsSizeBytes,
	}
}

// ApplyHarnessDefaults fills only zero/unset fields of limits from
// HarnessDefaultLimits(nproc) without clobbering explicit smaller limits
// (such as tight conformance or test ceilings).
func ApplyHarnessDefaults(limits sandbox.ResourceLimits, nproc int) sandbox.ResourceLimits {
	def := HarnessDefaultLimits(nproc)
	if limits.MaxPIDs <= 0 {
		limits.MaxPIDs = def.MaxPIDs
	}
	if limits.MaxMemoryBytes <= 0 {
		limits.MaxMemoryBytes = def.MaxMemoryBytes
	}
	if limits.MaxFileSizeBytes <= 0 {
		limits.MaxFileSizeBytes = def.MaxFileSizeBytes
	}
	if limits.TmpfsSizeBytes <= 0 {
		limits.TmpfsSizeBytes = def.TmpfsSizeBytes
	}
	return limits
}
