//go:build !linux

package bwrap

func stopSystemdScope(_, _ string) error {
	return nil
}
