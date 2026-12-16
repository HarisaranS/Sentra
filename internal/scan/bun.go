package scan

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

func bunPackages(filename string, data []byte) ([]Package, error) {
	standard, err := bunJSON(data)
	if err != nil {
		return nil, err
	}
	var manifest struct {
		Version  int `json:"lockfileVersion"`
		Packages map[string][]json.RawMessage
	}
	if json.Unmarshal(standard, &manifest) != nil || manifest.Version != 1 || manifest.Packages == nil {
		return nil, errors.New("invalid or unsupported Bun text lockfile")
	}
	var packages []Package
	seen := make(map[[2]string]bool)
	for _, tuple := range manifest.Packages {
		if len(tuple) != 4 {
			continue
		}
		var locator, tarball, integrity string
		if json.Unmarshal(tuple[0], &locator) != nil || json.Unmarshal(tuple[1], &tarball) != nil ||
			json.Unmarshal(tuple[3], &integrity) != nil || !strings.HasPrefix(integrity, "sha") || !isNPMRegistryTarball(tarball) {
			continue
		}
		start := 0
		if strings.HasPrefix(locator, "@") {
			start = 1
		}
		nameTail, version, found := strings.Cut(locator[start:], "@")
		name := locator[:start] + nameTail
		if _, valid := parseSemver(version); !found || !valid || !pnpmPackageName.MatchString(name) {
			continue
		}
		key := [2]string{name, version}
		if seen[key] {
			continue
		}
		if len(packages) >= maxResultRecords {
			return nil, errors.New("Bun inventory exceeds the scan record limit")
		}
		seen[key] = true
		packages = append(packages, Package{Ecosystem: "npm", Name: name, Version: version, Source: filename})
	}
	slices.SortFunc(packages, func(a, b Package) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return strings.Compare(a.Version, b.Version)
	})
	return packages, nil
}

// bunJSON removes JSONC comments and trailing commas while leaving quoted
// strings intact. encoding/json still validates the normalized document.
func bunJSON(data []byte) ([]byte, error) {
	out := make([]byte, 0, len(data))
	last, previous := -1, byte(0)
	for i := 0; i < len(data); {
		switch data[i] {
		case '"':
			start := i
			i++
			for i < len(data) && data[i] != '"' {
				if data[i] == '\\' {
					i++
				}
				i++
			}
			if i >= len(data) {
				return nil, errors.New("unterminated string in Bun lockfile")
			}
			out = append(out, data[start:i+1]...)
			previous, last = '"', len(out)-1
			i++
		case '/':
			if i+1 >= len(data) {
				return nil, errors.New("invalid comment in Bun lockfile")
			}
			switch data[i+1] {
			case '/':
				i += 2
				for i < len(data) && data[i] != '\n' && data[i] != '\r' {
					i++
				}
			case '*':
				i += 2
				for i+1 < len(data) && !(data[i] == '*' && data[i+1] == '/') {
					i++
				}
				if i+1 >= len(data) {
					return nil, errors.New("unterminated comment in Bun lockfile")
				}
				i += 2
			default:
				return nil, errors.New("invalid comment in Bun lockfile")
			}
			out = append(out, ' ')
		default:
			current := data[i]
			if current != ' ' && current != '\n' && current != '\r' && current != '\t' {
				if current == ',' && (previous == '{' || previous == '[' || previous == ':' || previous == ',' || previous == 0) {
					return nil, errors.New("invalid comma in Bun lockfile")
				}
				if (current == '}' || current == ']') && previous == ',' {
					out[last] = ' '
				}
				previous, last = current, len(out)
			}
			out = append(out, current)
			i++
		}
	}
	return out, nil
}
