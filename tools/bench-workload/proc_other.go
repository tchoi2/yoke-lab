//go:build !linux

package main

import (
	"io/fs"
	"os"
	"path/filepath"
)

func ReadProcessRSSBytes(_ int) (rssBytes, hwmBytes int64) { return 0, 0 }
func ReadProcessTreeRSSBytes(_ int) int64                  { return 0 }
func ReadCgroupMemoryPeakBytes(_ int) int64                { return 0 }

func DirSizeBytes(root string) int64 {
	var total int64
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.Type()&os.ModeSymlink != 0 || d.IsDir() {
			return nil
		}
		if info, ierr := d.Info(); ierr == nil && info.Mode().IsRegular() {
			total += info.Size()
		}
		return nil
	})
	return total
}
