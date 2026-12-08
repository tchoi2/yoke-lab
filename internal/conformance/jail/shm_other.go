//go:build !linux

package jail

import "errors"

func createEphemeralSysVShm(key int) (int, func(), error) {
	return -1, func() {}, errors.New("sysv shm probe only supported on Linux")
}
