//go:build !linux && !darwin

package wsd

import "net"

func verifyUnixPeerSameUID(_ net.Conn) error {
	return nil
}
