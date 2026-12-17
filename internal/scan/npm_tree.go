package scan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

type npmTreeMetadata struct {
	files map[string][]byte
	bytes int
}

func isNPMTreeMetadata(name string) bool {
	switch path.Base(name) {
	case pnpmWorkspaceMarker, ".npmrc", "package.json":
		return !excludedPath(name) || installedNPMName(name) != ""
	default:
		return false
	}
}

func (tree *npmTreeMetadata) store(name string, data []byte) error {
	if tree.files == nil {
		tree.files = make(map[string][]byte)
	}
	tree.bytes += len(data)
	if tree.bytes > maxZIPExpandedBytes || len(tree.files) >= maxZIPScanEntries {
		return errors.New("npm workspace metadata exceeds the tree scan budget")
	}
	tree.files[name] = data
	return nil
}

func (tree *npmTreeMetadata) addTo(ctx context.Context, result *Result) error {
	var workspaces []string
	for name := range tree.files {
		if path.Base(name) == pnpmWorkspaceMarker {
			workspaces = append(workspaces, path.Dir(name))
		}
	}
	slices.Sort(workspaces)
	selected := make(map[string][]byte)
	if len(workspaces) != 0 {
		if len(workspaces) > 128 {
			return errors.New("too many pnpm workspaces in the scan")
		}
		directories := make(map[string]map[string]bool)
		for file := range tree.files {
			for dir := path.Dir(file); dir != "."; dir = path.Dir(dir) {
				parent := path.Dir(dir)
				if directories[parent] == nil {
					directories[parent] = make(map[string]bool)
				}
				base := path.Base(dir)
				if directories[parent][base] {
					break
				}
				directories[parent][base] = true
			}
		}
		list := func(dir string) ([]string, error) { return slices.Sorted(maps.Keys(directories[dir])), nil }
		read := func(name string) ([]byte, error) { return tree.files[name], nil }
		if err := readNPMProjects(ctx, selected, list, read, workspaces, nil, nil); err != nil {
			return err
		}
	}
	for name, data := range tree.files {
		if installedNPMName(name) == "" {
			continue
		}
		if !slices.ContainsFunc(workspaces, func(root string) bool {
			return root == "." || strings.HasPrefix(name, root+"/")
		}) {
			selected[name] = data
		}
	}
	for _, name := range slices.Sorted(maps.Keys(selected)) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := appendInstalledNPM(result, installedNPMName(name), name, selected[name]); err != nil {
			return err
		}
	}
	return nil
}

// addLocalWorkspaceInventory opens only workspace files and package manifests
// selected by the matcher. The source walk can continue skipping dependency trees.
func addLocalWorkspaceInventory(ctx context.Context, root string, workspaces []string, result *Result) error {
	if len(workspaces) == 0 {
		return nil
	}
	if len(workspaces) > 128 {
		return errors.New("too many pnpm workspaces in the scan")
	}
	tree, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer tree.Close()

	list := func(name string) ([]string, error) {
		dir, err := openLocalNPMPath(tree, name, true)
		if err != nil || dir == nil {
			return nil, err
		}
		defer dir.Close()
		entries, err := dir.ReadDir(maxZIPScanEntries + 1)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		if len(entries) > maxZIPScanEntries {
			return nil, errors.New("npm workspace directory exceeds the entry limit")
		}
		var names []string
		for _, entry := range entries {
			if entry.IsDir() && entry.Name() != ".git" {
				names = append(names, entry.Name())
			}
		}
		return names, nil
	}
	read := func(name string) ([]byte, error) {
		file, err := openLocalNPMPath(tree, name, false)
		if err != nil || file == nil {
			return nil, err
		}
		defer file.Close()
		data, err := io.ReadAll(io.LimitReader(file, maxSourceBytes+1))
		if len(data) > maxSourceBytes {
			return nil, fmt.Errorf("npm workspace metadata %q exceeds the file limit", name)
		}
		return data, err
	}
	selected := make(map[string][]byte)
	if err := readNPMProjects(ctx, selected, list, read, workspaces, nil, nil); err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(selected)) {
		if err := appendInstalledNPM(result, installedNPMName(name), name, selected[name]); err != nil {
			return err
		}
	}
	return nil
}

func openLocalNPMPath(tree *os.Root, name string, directory bool) (*os.File, error) {
	var current string
	parts := strings.Split(name, "/")
	var info os.FileInfo
	for index, part := range parts {
		if part == ".git" || part == ".." {
			return nil, nil
		}
		current = path.Join(current, part)
		entry, err := tree.Lstat(filepath.FromSlash(current))
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if index < len(parts)-1 || directory {
			if !entry.IsDir() {
				return nil, nil
			}
		} else if !entry.Mode().IsRegular() {
			return nil, nil
		}
		info = entry
	}
	file, err := tree.Open(filepath.FromSlash(current))
	if err != nil {
		return nil, err
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		file.Close()
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("npm workspace path %q changed during scan", name)
	}
	return file, nil
}
