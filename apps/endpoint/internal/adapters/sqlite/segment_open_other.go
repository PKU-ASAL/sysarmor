//go:build !windows

package sqlite

import "os"

func openSegmentReadFile(path string, flags int, _ tailMode) (*os.File, error) {
	return os.OpenFile(path, flags, 0)
}
