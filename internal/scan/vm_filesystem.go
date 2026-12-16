package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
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

const maxVMStatusFragments = 1024

func readVMDebStatusFragments(ctx context.Context, kind, debugfs, erofs string, file *os.File, result map[string][]byte) error {
	const listLimit = 1 << 20
	var names []string
	inodes := make(map[string]uint64)
	switch kind {
	case "ext":
		raw, diagnostic, err := debugfsRead(ctx, debugfs, file, "ls -p /"+dpkgStatusDirectory, listLimit)
		if err != nil {
			return fmt.Errorf("list VM Debian status fragments: %w", err)
		}
		switch strings.TrimSpace(diagnostic) {
		case "/" + dpkgStatusDirectory + ": File not found by ext2_lookup",
			"/" + dpkgStatusDirectory + ": Ext2 inode is not a directory":
			return nil
		case "":
		default:
			return fmt.Errorf("list VM Debian status fragments: %s", strings.TrimSpace(diagnostic))
		}
		for line := range strings.SplitSeq(string(raw), "\n") {
			fields := strings.Split(line, "/")
			if len(fields) != 8 || !strings.HasPrefix(fields[2], "100") {
				continue
			}
			name := dpkgStatusDirectory + "/" + fields[5]
			if !isDebStatusFragment(name) {
				continue
			}
			inode, err := strconv.ParseUint(fields[1], 10, 32)
			if err != nil || inode == 0 {
				return fmt.Errorf("invalid VM Debian status inode for %q", name)
			}
			names = append(names, name)
			inodes[name] = inode
		}
	case "squashfs":
		raw, diagnostic, err := boundedArtifactCommand(ctx, "/usr/bin/unsquashfs", []*os.File{file}, listLimit,
			"-lls", "-processors", "1", "-no-wildcards", "/proc/self/fd/3", dpkgStatusDirectory)
		if err != nil || strings.TrimSpace(diagnostic) != "" {
			return fmt.Errorf("list SquashFS Debian status fragments: %w", errors.Join(err, errors.New(strings.TrimSpace(diagnostic))))
		}
		for line := range strings.SplitSeq(string(raw), "\n") {
			_, name, found := strings.Cut(line, " squashfs-root/")
			if found && strings.HasPrefix(line, "-") && isDebStatusFragment(name) {
				names = append(names, name)
			}
		}
	case "erofs":
		raw, diagnostic, err := boundedArtifactCommand(ctx, erofs, []*os.File{file}, listLimit,
			"--ls", "--path=/"+dpkgStatusDirectory, "/proc/self/fd/3")
		if len(raw) == 0 && strings.Contains(diagnostic, "read inode failed @ /"+dpkgStatusDirectory) {
			return nil
		}
		if err != nil || strings.TrimSpace(diagnostic) != "" {
			return fmt.Errorf("list EROFS Debian status fragments: %w", errors.Join(err, errors.New(strings.TrimSpace(diagnostic))))
		}
		for line := range strings.SplitSeq(string(raw), "\n") {
			line = strings.TrimLeft(line, " ")
			nid, rest, ok := strings.Cut(line, " ")
			if !ok {
				continue
			}
			if _, err := strconv.ParseUint(nid, 10, 64); err != nil {
				continue
			}
			kind, rest, ok := strings.Cut(strings.TrimLeft(rest, " "), " ")
			name := dpkgStatusDirectory + "/" + strings.TrimLeft(rest, " ")
			if ok && kind == "1" && isDebStatusFragment(name) {
				names = append(names, name)
			}
		}
	default:
		return nil
	}
	if len(names) > maxVMStatusFragments {
		return errors.New("VM Debian status directory exceeds the file count limit")
	}
	var metadata osInventoryMetadata
	for _, name := range names {
		if _, exists := result[name]; exists {
			return fmt.Errorf("duplicate VM Debian status fragment %q", name)
		}
		var raw []byte
		if kind == "ext" {
			data, diagnostic, err := debugfsRead(ctx, debugfs, file, fmt.Sprintf("cat <%d>", inodes[name]), osInventoryLimit(name))
			if err != nil || strings.TrimSpace(diagnostic) != "" {
				return fmt.Errorf("could not read bounded VM Debian status fragment %q", name)
			}
			raw = data
		} else {
			var err error
			raw, err = readVMFilesystemFile(ctx, kind, erofs, file, name)
			if err != nil {
				return err
			}
		}
		if err := metadata.store(name, raw); err != nil {
			return err
		}
		result[name] = raw
	}
	return nil
}
