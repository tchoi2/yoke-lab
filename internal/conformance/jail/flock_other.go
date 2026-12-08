//go:build !linux

package jail

func isFlockHeld(_ string) bool {
	return false
}
