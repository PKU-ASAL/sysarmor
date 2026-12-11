//go:build windows

package sqlite

import (
	"math"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func filesystemFreeBytes(path string) (int64, error) {
	directory, err := windows.UTF16PtrFromString(filepath.Clean(path))
	if err != nil {
		return 0, err
	}
	var available, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(directory, &available, &total, &free); err != nil {
		return 0, err
	}
	if available > math.MaxInt64 {
		return math.MaxInt64, nil
	}
	return int64(available), nil
}
