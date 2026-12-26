package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// lockDir stops two monitors writing to the same data directory by opening a
// file without sharing.
func lockDir(dir string) (*os.File, error) {
	name := filepath.Join(dir, "lock")
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, fmt.Errorf("%s is in use by another running monitor (%v)", dir, err)
	}
	return os.NewFile(uintptr(h), name), nil
}
