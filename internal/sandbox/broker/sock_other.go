//go:build !unix

package broker

import "net"

func ensurePrivateSocketDir(_ string) error {
	return nil
}

func listenUnixPrivate(sockPath string) (net.Listener, error) {
	return net.Listen("unix", sockPath)
}
