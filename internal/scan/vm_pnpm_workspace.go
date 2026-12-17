package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

var vmWorkspaceGlob = regexp.MustCompile(`^[A-Za-z0-9._@+*?^!():|\[\]-]+$`)

type vmWorkspacePattern struct {
	parts   []string
	extglob map[int][]pnpmGlobAtom
	exclude bool
}

func readVMWorkspacePatterns(raw []byte) ([]vmWorkspacePattern, error) {
	var workspace struct {
		Packages []string `yaml:"packages"`
	}
	if err := yaml.Unmarshal(raw, &workspace); err != nil {
		return nil, errors.New("invalid pnpm workspace package patterns")
	}
	return compileWorkspacePatterns(workspace.Packages)
}

func compileWorkspacePatterns(globs []string) ([]vmWorkspacePattern, error) {
	if len(globs) > 128 {
		return nil, errors.New("pnpm workspace exceeds the package pattern limit")
	}
	const maxExpandedPatterns = 256
	var patterns []vmWorkspacePattern
	for _, glob := range globs {
		exclude := strings.HasPrefix(glob, "!") && !strings.HasPrefix(glob, "!(")
		if exclude {
			glob = strings.TrimPrefix(glob, "!")
		}
		if len(glob) > 1024 {
			continue
		}
		expanded, err := expandWorkspaceBraces(glob, maxExpandedPatterns-len(patterns))
		if err != nil {
			return nil, err
		}
		for _, candidate := range expanded {
			candidate = path.Clean(candidate)
			parts := strings.Split(candidate, "/")
			if len(parts) > 12 || candidate == "." {
				continue
			}
			valid := true
			extglob := make(map[int][]pnpmGlobAtom)
			for index, part := range parts {
				part = strings.ReplaceAll(part, "[!", "[^")
				if !vmWorkspaceGlob.MatchString(part) || part == ".." || part == "node_modules" {
					valid = false
					break
				}
				if strings.ContainsAny(part, "()|:") {
					compiled, err := parsePNPMExtglob(part)
					if err != nil {
						valid = false
						break
					}
					extglob[index] = compiled
				} else if _, err := path.Match(part, ""); err != nil {
					valid = false
					break
				}
				parts[index] = part
			}
			if valid {
				patterns = append(patterns, vmWorkspacePattern{parts: parts, extglob: extglob, exclude: exclude})
			}
		}
	}
	return patterns, nil
}

// expandWorkspaceBraces expands comma-separated alternatives before splitting
// path components, since an alternative can itself contain a slash.
func expandWorkspaceBraces(glob string, limit int) ([]string, error) {
	pending := []string{glob}
	var expanded []string
	for len(pending) != 0 {
		if len(pending)+len(expanded) > limit {
			return nil, errors.New("pnpm workspace exceeds the expanded package pattern limit")
		}
		item := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		start, end, alternatives := workspaceBraceGroup(item)
		if len(alternatives) == 1 {
			var err error
			alternatives, err = expandWorkspaceBraceRange(alternatives[0], limit-len(pending)-len(expanded))
			if err != nil {
				return nil, err
			}
		}
		if len(alternatives) == 0 {
			expanded = append(expanded, item)
			continue
		}
		for _, alternative := range alternatives {
			pending = append(pending, item[:start]+alternative+item[end+1:])
		}
	}
	return expanded, nil
}

func workspaceBraceGroup(glob string) (int, int, []string) {
	start, part, depth := 0, 0, 0
	inClass := false
	var alternatives []string
	for index, ch := range glob {
		if inClass {
			if ch == ']' {
				inClass = false
			}
			continue
		}
		switch ch {
		case '[':
			inClass = true
		case '{':
			if depth == 0 {
				start, part = index, index+1
			}
			depth++
		case ',':
			if depth == 1 {
				alternatives = append(alternatives, glob[part:index])
				part = index + 1
			}
		case '}':
			if depth == 0 {
				continue
			}
			depth--
			if depth == 0 && (len(alternatives) != 0 || strings.Contains(glob[part:index], "..")) {
				return start, index, append(alternatives, glob[part:index])
			}
		}
	}
	return 0, 0, nil
}

func expandWorkspaceBraceRange(spec string, limit int) ([]string, error) {
	parts := strings.Split(spec, "..")
	if len(parts) != 2 && len(parts) != 3 {
		return nil, nil
	}
	first, firstErr := strconv.Atoi(parts[0])
	last, lastErr := strconv.Atoi(parts[1])
	alpha := firstErr != nil || lastErr != nil
	if alpha {
		letter := func(s string) bool {
			return len(s) == 1 && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z'))
		}
		if !letter(parts[0]) || !letter(parts[1]) || (parts[0][0] >= 'a') != (parts[1][0] >= 'a') {
			return nil, nil
		}
		first, last = int(parts[0][0]), int(parts[1][0])
	}
	// The endpoint bound keeps arithmetic independent of native integer width.
	if first < -1_000_000 || first > 1_000_000 || last < -1_000_000 || last > 1_000_000 {
		return nil, nil
	}
	step := 1
	if len(parts) == 3 {
		value, err := strconv.Atoi(parts[2])
		if err != nil || value == 0 || value < -1_000_000 || value > 1_000_000 {
			return nil, nil
		}
		step = max(value, -value)
	}
	count := max(last-first, first-last)/step + 1
	if count > limit {
		return nil, errors.New("pnpm workspace exceeds the expanded package pattern limit")
	}
	if last < first {
		step = -step
	}
	width := 0
	for _, endpoint := range parts[:2] {
		if digits := strings.TrimPrefix(endpoint, "-"); len(digits) > 1 && digits[0] == '0' {
			width = max(len(parts[0]), len(parts[1]))
		}
	}
	values := make([]string, 0, count)
	for index := 0; index < count; index++ {
		value := first + index*step
		if alpha {
			values = append(values, string(rune(value)))
		} else if width > 0 {
			values = append(values, fmt.Sprintf("%0*d", width, value))
		} else {
			values = append(values, strconv.Itoa(value))
		}
	}
	return values, nil
}

// vmWorkspaceMatches applies component globbing with recursive ** and reports
// whether a prefix can still lead to a matching member.
func vmWorkspaceMatches(compiled vmWorkspacePattern, names []string, prefix bool) bool {
	pattern := compiled.parts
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
			atoms, isExtended := compiled.extglob[index]
			explicitStart := strings.HasPrefix(component, ".") || strings.HasPrefix(component, "[") ||
				(isExtended && len(atoms) > 0 && atoms[0].operator != 0)
			if strings.HasPrefix(name, ".") && !explicitStart {
				continue
			}
			matched, _ := path.Match(component, name)
			if isExtended {
				matched = matchPNPMExtglob(atoms, name)
			}
			if matched {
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
				if vmWorkspaceMatches(pattern, parts, false) {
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
				return !p.exclude && vmWorkspaceMatches(p, parts, true)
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
