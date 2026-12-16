package elfid

import (
	"errors"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

func OpenRoot(filename string) (*os.File, error) {
	fd, err := unix.Open(filename, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "library-root"), nil
}

func OpenBeneath(root *os.File, filename string) (*os.File, error) {
	fd, err := unix.Openat2(int(root.Fd()), filename, &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil {
		return nil, err
	}
	if info.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, errors.New("library path is not a regular file")
	}
	pinned, err := unix.Open("/proc/self/fd/"+strconv.Itoa(fd), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(pinned), "shared-object"), nil
}
