package scan

import (
	"context"
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

var vmWorkspaceGlob = regexp.MustCompile(`^[A-Za-z0-9._@+*?\[\]-]+$`)

type vmWorkspacePattern struct {
	parts   []string
	exclude bool
}

func readVMWorkspacePatterns(raw []byte) ([]vmWorkspacePattern, error) {
	var workspace struct {
		Packages []string `yaml:"packages"`
	}
	if err := yaml.Unmarshal(raw, &workspace); err != nil {
		return nil, errors.New("invalid pnpm workspace package patterns")
	}
	if len(workspace.Packages) > 128 {
		return nil, errors.New("pnpm workspace exceeds the package pattern limit")
	}
	var patterns []vmWorkspacePattern
	for _, glob := range workspace.Packages {
		glob, exclude := strings.CutPrefix(glob, "!")
		glob = path.Clean(glob)
		parts := strings.Split(glob, "/")
		if len(parts) > 12 || len(glob) > 1024 || glob == "." {
			continue
		}
		valid := true
		for _, part := range parts {
			if !vmWorkspaceGlob.MatchString(part) || part == ".." || part == "node_modules" {
				valid = false
				break
			}
			if _, err := path.Match(part, ""); err != nil {
				valid = false
				break
			}
		}
		if valid {
			patterns = append(patterns, vmWorkspacePattern{parts, exclude})
		}
	}
	return patterns, nil
}

// vmWorkspaceMatches applies component globbing with recursive ** and reports
// whether a prefix can still lead to a matching member.
func vmWorkspaceMatches(pattern, names []string, prefix bool) bool {
	var states [13]bool
	states[0] = true
	for _, name := range names {
		var next [13]bool
		for index, component := range pattern {
			if !states[index] {
				continue
			}
			if component == "**" {
				states[index+1] = true
				if !strings.HasPrefix(name, ".") {
					next[index] = true
				}
				continue
			}
			matched, _ := path.Match(component, name)
			if matched && (!strings.HasPrefix(name, ".") || strings.HasPrefix(component, ".")) {
				next[index+1] = true
			}
		}
		states = next
	}
	for index, component := range pattern {
		if states[index] && component == "**" {
			states[index+1] = true
		}
	}
	if prefix {
		return slices.Contains(states[:len(pattern)+1], true)
	}
	return states[len(pattern)]
}

func vmWorkspaceMembers(ctx context.Context, root string, patterns []vmWorkspacePattern, remaining *int,
	list func(string) ([]string, error), read func(string) ([]byte, error)) ([]string, error) {
	if !slices.ContainsFunc(patterns, func(p vmWorkspacePattern) bool { return !p.exclude }) {
		return nil, nil
	}
	queue := []string{""}
	var members []string
	for index := 0; index < len(queue); index++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rel := queue[index]
		if rel != "" {
			parts := strings.Split(rel, "/")
			included, excluded := false, false
			for _, pattern := range patterns {
				if vmWorkspaceMatches(pattern.parts, parts, false) {
					included = included || !pattern.exclude
					excluded = excluded || pattern.exclude
				}
			}
			if included && !excluded {
				raw, err := read(path.Join(root, rel, "package.json"))
				if err != nil {
					return nil, err
				}
				var manifest map[string]json.RawMessage
				if json.Unmarshal(raw, &manifest) == nil && manifest != nil {
					members = append(members, path.Join(root, rel))
				}
			}
			if len(parts) == 8 {
				continue
			}
		}
		if *remaining == 0 {
			return nil, errors.New("pnpm workspace members exceed the VM discovery directory limit")
		}
		*remaining = *remaining - 1
		names, err := list(path.Join(root, rel))
		if err != nil {
			return nil, err
		}
		slices.Sort(names)
		for _, name := range names {
			if !vmStoreComponent.MatchString(name) || name == "." || name == ".." ||
				name == ".git" || name == "node_modules" || name == pnpmWorkspaceMarker {
				continue
			}
			next := path.Join(rel, name)
			parts := strings.Split(next, "/")
			if slices.ContainsFunc(patterns, func(p vmWorkspacePattern) bool {
				return !p.exclude && vmWorkspaceMatches(p.parts, parts, true)
			}) {
				if len(queue)-index > *remaining {
					return nil, errors.New("pnpm workspace members exceed the VM discovery directory limit")
				}
				queue = append(queue, next)
			}
		}
	}
	return members, nil
}
