package scan

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func lockCSAFHistory(filename string) (func(), error) {
	fd, err := unix.Open(filename+".lock", unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, fmt.Errorf("open Red Hat history lock: %w", err)
	}
	file := os.NewFile(uintptr(fd), filename+".lock")
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		file.Close()
		return nil, fmt.Errorf("Red Hat history lock must be a regular file")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		file.Close()
		return nil, fmt.Errorf("lock Red Hat history: %w", err)
	}
	return func() { _ = file.Close() }, nil
}
