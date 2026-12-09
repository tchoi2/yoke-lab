//go:build !unix

package bwrap

import "os"

func checkSingleLinkSocket(_ os.FileInfo) error {
	return nil
}
