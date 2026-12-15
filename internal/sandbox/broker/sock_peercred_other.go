//go:build !linux && !darwin

package broker

import "net"

func verifyUnixPeerSameUID(_ net.Conn) error {
	return nil
}
