package scan

import (
	"encoding/json"
	"maps"
	"net/url"
	"slices"
	"strings"

	"sentra/internal/evidence"
)

func npmLockSBOM(data []byte) *sbomVEXScope {
	type entry struct {
		Name         string            `json:"name"`
		Version      string            `json:"version"`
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
	root := npmSBOMComponent(".", subject.Name, subject.Version, subject.License)
	if root.PURL == "" {
		return nil
	}
	paths := slices.Sorted(maps.Keys(lock.Packages))
	components := make([]bomComponent, 0, len(paths)-1)
	for _, location := range paths[1:] {
		item := lock.Packages[location]
		name, valid := npmLockLocation(location)
		if !valid || item.Link {
			return nil
		}
		if item.Name != "" {
			name = item.Name
		}
		component := npmSBOMComponent(location, name, item.Version, item.License)
		if component.PURL == "" {
			return nil
		}
		components = append(components, component)
	}
	dependencies := make([]bomDependency, 0, len(paths))
	remaining := maxResultRecords
	for _, location := range paths {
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
		if location == "" {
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
		}
		for name, base := range locations {
			if !pnpmPackageName.MatchString(name) {
				return nil
			}
			for {
				candidate := "node_modules/" + name
				if base != "" {
					candidate = base + "/" + candidate
				}
				if _, found := lock.Packages[candidate]; found {
					dependency.DependsOn = append(dependency.DependsOn, candidate)
					break
				}
				if base == "" {
					break
				}
				base = npmLockParent(base)
			}
		}
		dependencies = append(dependencies, dependency)
	}
	return buildSBOMVEXScope(root, components, dependencies)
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
