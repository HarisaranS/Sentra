package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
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
	case "squashfs", "erofs":
		entries, err := listVMReadOnlyDirectory(ctx, kind, erofs, file, dpkgStatusDirectory)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			name := dpkgStatusDirectory + "/" + entry.name
			if !entry.directory && isDebStatusFragment(name) {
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

func listVMExtNPMDirectory(ctx context.Context, executable string, file *os.File, name string) ([]string, error) {
	raw, diagnostic, err := debugfsRead(ctx, executable, file, "ls -p /"+name, maxSourceBytes)
	if err != nil {
		return nil, fmt.Errorf("list VM npm directory %q: %w", name, err)
	}
	switch strings.TrimSpace(diagnostic) {
	case "/" + name + ": File not found by ext2_lookup", "/" + name + ": Ext2 inode is not a directory":
		return nil, nil
	case "":
	default:
		return nil, fmt.Errorf("list VM npm directory %q: %s", name, diagnostic)
	}
	var names []string
	for line := range strings.SplitSeq(string(raw), "\n") {
		fields := strings.Split(line, "/")
		if len(fields) == 8 && (strings.HasPrefix(fields[2], "040") ||
			(strings.HasPrefix(fields[2], "100") && isVMApplicationFile(name, fields[5]))) {
			names = append(names, fields[5])
		}
	}
	return names, nil
}

type vmDirectoryEntry struct {
	name      string
	directory bool
}

// listVMReadOnlyDirectory returns immediate regular files and directories.
func listVMReadOnlyDirectory(ctx context.Context, kind, erofs string, file *os.File, dir string) ([]vmDirectoryEntry, error) {
	const image = "/proc/self/fd/3"
	var executable string
	var args []string
	switch kind {
	case "squashfs":
		executable = "/usr/bin/unsquashfs"
		depth := strconv.Itoa(strings.Count(dir, "/") + 2)
		args = []string{"-lln", "-max-depth", depth, "-processors", "1", "-no-wildcards", image}
		if dir != "." {
			args = append(args, dir)
		}
	case "erofs":
		executable = erofs
		args = []string{"--ls", "--path=" + path.Join("/", dir), image}
	default:
		return nil, fmt.Errorf("unsupported VM filesystem %q", kind)
	}
	raw, diagnostic, err := boundedArtifactCommand(ctx, executable, []*os.File{file}, maxSourceBytes, args...)
	diagnostic = strings.TrimSpace(diagnostic)
	first, _, _ := strings.Cut(diagnostic, "\n")
	if kind == "erofs" && len(raw) == 0 && first == "<E> erofs: read inode failed @ /"+dir {
		return nil, nil
	}
	if err != nil || diagnostic != "" {
		if diagnostic != "" {
			err = errors.Join(err, errors.New(diagnostic))
		}
		return nil, fmt.Errorf("list %s VM directory %q: %w", kind, dir, err)
	}
	var entries []vmDirectoryEntry
	for line := range strings.SplitSeq(string(raw), "\n") {
		if kind == "squashfs" {
			_, name, found := strings.Cut(line, " squashfs-root/")
			if found && path.Dir(name) == dir && (line[0] == 'd' || line[0] == '-') {
				entries = append(entries, vmDirectoryEntry{path.Base(name), line[0] == 'd'})
			}
			continue
		}
		nid, rest, ok := strings.Cut(strings.TrimLeft(line, " "), " ")
		if !ok {
			continue
		}
		if _, err := strconv.ParseUint(nid, 10, 64); err != nil {
			continue
		}
		typ, name, ok := strings.Cut(strings.TrimLeft(rest, " "), " ")
		name = strings.TrimLeft(name, " ")
		if ok && (typ == "1" || typ == "2") && name != "." && name != ".." && name != "" && !strings.Contains(name, "/") {
			entries = append(entries, vmDirectoryEntry{name, typ == "2"})
		}
	}
	return entries, nil
}
