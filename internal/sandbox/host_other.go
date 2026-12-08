//go:build !linux

package sandbox

import "runtime"

// CollectHostFingerprint returns a minimal host fingerprint on non-Linux hosts.
func CollectHostFingerprint() HostFingerprint {
	return HostFingerprint{
		OS:   runtime.GOOS,
		Arch: runtime.GOARCH,
	}
}
