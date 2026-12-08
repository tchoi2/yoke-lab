//go:build !linux

package bwrap

import (
	"errors"
	"os"
	"time"
)

var errSyncLinuxOnly = errors.New("bwrap sync/memfd helpers require Linux")

func createMemFD(_ string, _ []byte) (*os.File, error) {
	return nil, errSyncLinuxOnly
}

type syncPair struct {
	childF *os.File
}

func newSyncPair() (*syncPair, error) {
	return nil, errSyncLinuxOnly
}

func (sp *syncPair) closeChild() {}

func (sp *syncPair) closeHost() {}

func (sp *syncPair) waitChildPID(_ time.Duration) (int, error) {
	return 0, errSyncLinuxOnly
}

func (sp *syncPair) release() error {
	return errSyncLinuxOnly
}
