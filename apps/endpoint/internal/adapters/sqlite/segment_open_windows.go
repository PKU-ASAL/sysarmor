//go:build windows

package sqlite

import (
	"fmt"
	"os"
	"syscall"
)

func openSegmentReadFile(path string, flags int, mode tailMode) (*os.File, error) {
	if mode != tailIgnore || flags != os.O_RDONLY {
		return os.OpenFile(path, flags, 0)
	}
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := syscall.CreateFile(
		name,
		syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(handle), path)
	if file == nil {
		_ = syscall.CloseHandle(handle)
		return nil, fmt.Errorf("wrap ETW telemetry segment handle")
	}
	return file, nil
}
