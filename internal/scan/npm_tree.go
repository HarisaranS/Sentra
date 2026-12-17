package scan

import (
	"context"
	"errors"
	"maps"
	"path"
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
