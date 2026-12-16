package scan

import (
	"context"
	"fmt"
	"io"
	"os/exec"
)

// openXZ returns a stream and separate callbacks for confirming successful
// decoding and releasing the process on every exit path.
func openXZ(ctx context.Context, input io.Reader, memoryMiB int) (io.Reader, func() error, func(), error) {
	childCtx, cancel := context.WithCancel(ctx)
	command := exec.CommandContext(childCtx, "xz", "--decompress", "--stdout", fmt.Sprintf("--memlimit-decompress=%dMiB", memoryMiB), "--")
	command.Env = []string{"LC_ALL=C"}
	command.Stdin = input
	stdout, err := command.StdoutPipe()
	if err != nil {
		cancel()
		return nil, nil, nil, fmt.Errorf("open xz stream: %w", err)
	}
	if err := command.Start(); err != nil {
		cancel()
		return nil, nil, nil, fmt.Errorf("start xz: %w", err)
	}
	finish := func() error {
		if err := command.Wait(); err != nil {
			return fmt.Errorf("decompress xz stream: %w", err)
		}
		return nil
	}
	closeStream := func() {
		cancel()
		if command.ProcessState == nil {
			_ = command.Wait()
		}
	}
	return stdout, finish, closeStream, nil
}
