package scan

import (
	"context"
	"fmt"
	"os"
	"strings"
)

func readVMFilesystemFile(ctx context.Context, kind, erofs string, file *os.File, name string) ([]byte, error) {
	const image = "/proc/self/fd/3"
	var executable string
	var args []string
	switch kind {
	case "squashfs":
		executable = "/usr/bin/unsquashfs"
		args = []string{"-cat", "-processors", "1", "-no-wildcards", image, name}
	case "erofs":
		executable = erofs
		args = []string{"--cat", "--path=/" + name, image}
	default:
		return nil, fmt.Errorf("unsupported VM filesystem %q", kind)
	}
	data, diagnostic, err := boundedArtifactCommand(ctx, executable, []*os.File{file}, osInventoryLimit(name), args...)
	diagnostic = strings.TrimSpace(diagnostic)
	if kind == "erofs" && len(data) == 0 && strings.HasSuffix(diagnostic, "read inode failed @ /"+name) {
		return nil, nil
	}
	if err != nil {
		if kind == "squashfs" && (strings.HasPrefix(diagnostic, "cat: no matches for /") || strings.HasPrefix(diagnostic, "cat: not a regular file")) {
			return nil, nil
		}
		return nil, fmt.Errorf("read %s metadata %q with %s: %w (%s)", kind, name, executable, err, diagnostic)
	}
	if diagnostic != "" {
		return nil, fmt.Errorf("read %s metadata %q: %s", kind, name, diagnostic)
	}
	return data, nil
}
