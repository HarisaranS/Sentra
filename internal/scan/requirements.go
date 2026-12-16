package scan

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
)

// Match the exact-pin subset. Markers, includes, URLs, and ranges require a resolver.
var exactRequirement = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[A-Za-z0-9_,. -]+\])?[ \t]*==[ \t]*([0-9][A-Za-z0-9_.+!-]*)$`)

func requirementsPackages(filename string, data []byte) []Package {
	var packages []Package
	for raw := range strings.SplitSeq(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if index := strings.Index(line, " #"); index >= 0 {
			line = strings.TrimSpace(line[:index])
		}
		if match := exactRequirement.FindStringSubmatch(line); match != nil {
			packages = append(packages, Package{Ecosystem: "pypi", Name: normalizePythonName(match[1]), Version: match[2], Source: filename})
		}
	}
	return packages
}

func pipfilePackages(filename string, data []byte) ([]Package, error) {
	type dependency struct {
		Version  string `json:"version"`
		Index    string `json:"index"`
		Git      string `json:"git"`
		Hg       string `json:"hg"`
		Svn      string `json:"svn"`
		Bzr      string `json:"bzr"`
		File     string `json:"file"`
		Path     string `json:"path"`
		Editable bool   `json:"editable"`
	}
	var groups map[string]json.RawMessage
	if err := json.Unmarshal(data, &groups); err != nil {
		return nil, err
	}
	var meta struct {
		Specification int                          `json:"pipfile-spec"`
		Sources       []struct{ Name, URL string } `json:"sources"`
	}
	if json.Unmarshal(groups["_meta"], &meta) != nil || meta.Specification != 6 {
		return nil, errors.New("invalid or unsupported Pipfile.lock metadata")
	}
	sourceURLs := make(map[string]string)
	for _, source := range meta.Sources {
		if _, exists := sourceURLs[source.Name]; exists || source.Name == "" {
			return nil, errors.New("invalid Pipfile.lock source names")
		}
		sourceURLs[source.Name] = strings.TrimSuffix(source.URL, "/")
	}
	delete(groups, "_meta")
	var packages []Package
	seen := make(map[[2]string]bool)
	for _, group := range groups {
		var items map[string]dependency
		if err := json.Unmarshal(group, &items); err != nil {
			return nil, err
		}
		for name, item := range items {
			index := item.Index
			if index == "" && len(meta.Sources) == 1 {
				index = meta.Sources[0].Name
			}
			if sourceURLs[index] != "https://pypi.org/simple" || item.Editable || item.Git != "" || item.Hg != "" || item.Svn != "" || item.Bzr != "" || item.File != "" || item.Path != "" {
				continue
			}
			match := exactRequirement.FindStringSubmatch(name + item.Version)
			if !pythonName.MatchString(name) || match == nil {
				continue
			}
			key := [2]string{normalizePythonName(name), match[2]}
			if !seen[key] {
				if len(packages) >= maxResultRecords {
					return nil, errors.New("Pipfile inventory exceeds the record limit")
				}
				packages = append(packages, Package{Ecosystem: "pypi", Name: key[0], Version: key[1], Source: filename})
				seen[key] = true
			}
		}
	}
	slices.SortFunc(packages, func(a, b Package) int {
		if result := strings.Compare(a.Name, b.Name); result != 0 {
			return result
		}
		return strings.Compare(a.Version, b.Version)
	})
	return packages, nil
}
