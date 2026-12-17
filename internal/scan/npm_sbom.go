package scan

import (
	"encoding/json"
	"maps"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"

	"sentra/internal/evidence"
)

type npmSBOMInput struct {
	source    string
	data      []byte
	ambiguous bool
}

func (input *npmSBOMInput) observe(name string, data []byte, oversized bool) {
	if oversized {
		return
	}
	if name == "npm-shrinkwrap.json" || (name == "package-lock.json" && input.source == "") {
		input.source, input.data = name, data
	}
}

// observeArtifact selects a root lockfile or the only nested project. A
// root-level project takes precedence regardless of archive entry order.
func (input *npmSBOMInput) observeArtifact(name string, data []byte, oversized bool) {
	if oversized || !isNPMLock(name) || strings.Contains(name, "!/") {
		return
	}
	directory := path.Dir(name)
	if directory == "." {
		if input.ambiguous || (input.source != "" && path.Dir(input.source) != ".") {
			*input = npmSBOMInput{}
		}
		input.observe(name, data, false)
		return
	}
	if input.ambiguous || (input.source != "" && path.Dir(input.source) == ".") {
		return
	}
	if input.source != "" && path.Dir(input.source) != directory {
		*input = npmSBOMInput{ambiguous: true}
		return
	}
	if input.source == "" || path.Base(name) == "npm-shrinkwrap.json" {
		input.source, input.data = name, data
	}
}

func (input npmSBOMInput) apply(result *Result, reconcileInstalled bool) {
	if input.data != nil {
		result.sbomVEX = npmLockSBOM(input.data, input.source, result.Packages, reconcileInstalled)
	}
}

func npmLockSBOM(data []byte, source string, inventory []Package, reconcileInstalled bool) *sbomVEXScope {
	type entry struct {
		Name         string            `json:"name"`
		Version      string            `json:"version"`
		Resolved     string            `json:"resolved"`
		Workspaces   []string          `json:"workspaces"`
		Link         bool              `json:"link"`
		License      string            `json:"license"`
		Dependencies map[string]string `json:"dependencies"`
		Optional     map[string]string `json:"optionalDependencies"`
		Peers        map[string]string `json:"peerDependencies"`
		Dev          map[string]string `json:"devDependencies"`
	}
	var lock struct {
		Version  int              `json:"lockfileVersion"`
		Packages map[string]entry `json:"packages"`
	}
	if json.Unmarshal(data, &lock) != nil || (lock.Version != 2 && lock.Version != 3) ||
		len(lock.Packages) == 0 || len(lock.Packages) > maxResultRecords ||
		evidence.ValidateUniqueJSON(data) != nil {
		return nil
	}
	subject, ok := lock.Packages[""]
	if !ok {
		return nil
	}
	if !pnpmPackageName.MatchString(subject.Name) {
		return nil
	}
	root := npmSBOMComponent(".", subject.Name, subject.Version, subject.License)
	if root.PURL == "" {
		root = bomComponent{Ref: ".", Name: subject.Name, Version: subject.Version}
	}
	paths := slices.Sorted(maps.Keys(lock.Packages))
	patterns, err := compileWorkspacePatterns(subject.Workspaces)
	if err != nil {
		return nil
	}
	members := make(map[string]string)
	links := make(map[string]string)
	for _, location := range paths[1:] {
		item := lock.Packages[location]
		if !item.Link {
			continue
		}
		name, installed := npmLockLocation(location)
		target := strings.TrimPrefix(item.Resolved, "./")
		member, exists := lock.Packages[target]
		if !installed || location != "node_modules/"+name || !exists || member.Link ||
			!safeNPMWorkspace(target) || !npmWorkspaceMember(patterns, target) ||
			(member.Name != "" && member.Name != name) {
			continue
		}
		if previous := members[target]; previous != "" && previous != name {
			return nil
		}
		members[target], links[location] = name, target
	}
	components := make([]bomComponent, 0, len(paths)-1)
	known := make(map[string]bool)
	installations := make(map[string]Package)
	for _, location := range paths[1:] {
		item := lock.Packages[location]
		if item.Link {
			continue
		}
		name, valid := npmLockLocation(location)
		member := members[location]
		if member != "" {
			name, valid = member, true
		} else if base, tail, nested := strings.Cut(location, "/node_modules/"); nested && members[base] != "" {
			name, valid = npmLockLocation("node_modules/" + tail)
		}
		ref := location
		if !valid {
			// The inventory parser sees these occurrences, but the workspace
			// graph cannot establish a path to their installation locations.
			full := "/" + location
			index := strings.LastIndex(full, "/node_modules/")
			if index < 0 || item.Version == "" {
				continue
			}
			name, ref = full[index+len("/node_modules/"):], ""
		}
		if item.Name != "" {
			name = item.Name
		}
		component := npmSBOMComponent(ref, name, item.Version, item.License)
		if component.PURL == "" {
			if member == "" {
				return nil
			}
			component = bomComponent{Ref: location, Name: name, Version: item.Version}
		}
		if valid {
			known[location] = true
			if reconcileInstalled && member == "" {
				if pkg, ok := sbomVEXIdentity(component); ok {
					manifest := path.Join(path.Dir(source), location, "package.json")
					installations[manifest] = pkg
				}
			}
		}
		components = append(components, component)
	}
	dependencies := make([]bomDependency, 0, len(paths))
	remaining := maxResultRecords
	for _, location := range paths {
		if location != "" && !known[location] {
			continue
		}
		item := lock.Packages[location]
		locations := make(map[string]string)
		for name := range item.Peers {
			locations[name] = npmLockParent(location)
		}
		for _, declared := range []map[string]string{item.Dependencies, item.Optional} {
			for name := range declared {
				locations[name] = location
			}
		}
		if location == "" || members[location] != "" {
			for name := range item.Dev {
				locations[name] = location
			}
		}
		if len(locations) > remaining {
			return nil
		}
		remaining -= len(locations)
		dependency := bomDependency{Ref: location}
		if location == "" {
			dependency.Ref = root.Ref
			dependency.DependsOn = slices.Sorted(maps.Keys(members))
		}
		for name, base := range locations {
			if !pnpmPackageName.MatchString(name) {
				return nil
			}
			for {
				if path.Base(base) != "node_modules" {
					candidate := path.Join(base, "node_modules", name)
					if _, found := lock.Packages[candidate]; found {
						if target := links[candidate]; target != "" {
							dependency.DependsOn = append(dependency.DependsOn, target)
						} else if known[candidate] {
							dependency.DependsOn = append(dependency.DependsOn, candidate)
						}
						break
					}
				}
				if base == "" {
					break
				}
				base = path.Dir(base)
				if base == "." {
					base = ""
				}
			}
		}
		dependencies = append(dependencies, dependency)
	}
	scope := buildSBOMVEXScope(root, components, dependencies)
	if scope == nil {
		return nil
	}
	represented := make(map[Package]bool)
	for _, node := range scope.graph.Components {
		pkg := node.Package
		pkg.License = ""
		represented[pkg] = true
	}
	seen := make(map[Package]bool)
	for _, pkg := range inventory {
		identity := pkg
		identity.Source, identity.License = "", ""
		installed, samePath := installations[pkg.Source]
		if (pkg.Source == source && represented[identity]) || (samePath && installed == identity) {
			continue
		}
		occurrence := pkg
		occurrence.License = ""
		if seen[occurrence] {
			continue
		}
		seen[occurrence] = true
		delete(scope.dependencies, identity)
		if len(scope.graph.Components) >= maxResultRecords {
			return nil
		}
		ref := "sentra-inventory-" + strconv.Itoa(len(seen))
		scope.graph.Components = append(scope.graph.Components, SBOMNode{Ref: ref, Package: pkg})
	}
	return scope
}

func safeNPMWorkspace(location string) bool {
	if location == "" || location == "." || len(location) > 4096 || path.Clean(location) != location {
		return false
	}
	for part := range strings.SplitSeq(location, "/") {
		if part == ".." || part == "node_modules" || !pnpmPackageName.MatchString(part) {
			return false
		}
	}
	return true
}

func npmWorkspaceMember(patterns []vmWorkspacePattern, location string) bool {
	parts := strings.Split(location, "/")
	included := false
	for _, pattern := range patterns {
		if vmWorkspaceMatches(pattern, parts, false) {
			included = !pattern.exclude
		}
	}
	return included
}

func npmLockParent(location string) string {
	if index := strings.LastIndex(location, "/node_modules/"); index >= 0 {
		return location[:index]
	}
	return ""
}

func npmSBOMComponent(ref, name, version, license string) bomComponent {
	if _, valid := parseSemver(version); !pnpmPackageName.MatchString(name) || !valid {
		return bomComponent{}
	}
	name = strings.ReplaceAll(url.PathEscape(name), "%2F", "/")
	name = strings.ReplaceAll(name, "@", "%40")
	return bomComponent{
		Ref: ref, PURL: "pkg:npm/" + name + "@" + url.PathEscape(version),
		declaredLicense: license,
	}
}

func npmLockLocation(location string) (string, bool) {
	path, ok := strings.CutPrefix(location, "node_modules/")
	if !ok || len(location) > 4096 {
		return "", false
	}
	var name string
	for segment := range strings.SplitSeq(path, "/node_modules/") {
		if !pnpmPackageName.MatchString(segment) {
			return "", false
		}
		name = segment
	}
	return name, true
}
