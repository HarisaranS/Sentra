package scan

import (
	"os"
	"syscall"
)

func openRegular(name string) (*os.File, error) {
	// Reject final-component symlinks and avoid blocking on a substituted FIFO.
	fd, err := syscall.Open(name, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func openOCIRootFile(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
}
