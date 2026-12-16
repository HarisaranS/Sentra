package scan

import (
	"bytes"
	"errors"
	"io"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

func yarnPackages(filename string, data []byte) ([]Package, error) {
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "# yarn lockfile v1" {
			return yarnClassicPackages(filename, data)
		}
		if line != "" && !strings.HasPrefix(line, "#") {
			break
		}
	}
	var entries map[string]struct {
		Version    string `yaml:"version"`
		Resolution string `yaml:"resolution"`
		LinkType   string `yaml:"linkType"`
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&entries); err != nil {
		return nil, errors.New("invalid Yarn lockfile")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return nil, errors.New("expected a single Yarn lockfile document")
	}
	switch entries["__metadata"].Version {
	case "4", "5", "6", "7", "8", "9", "10":
	default:
		return nil, errors.New("unsupported Yarn Berry lockfile version")
	}
	var packages []Package
	seen := make(map[[2]string]bool)
	for _, entry := range entries {
		name, version, registry := strings.Cut(entry.Resolution, "@npm:")
		if !registry || entry.LinkType != "hard" || !pnpmPackageName.MatchString(name) || entry.Version != version {
			continue
		}
		if _, valid := parseSemver(version); !valid {
			continue
		}
		key := [2]string{name, version}
		if seen[key] {
			continue
		}
		if len(packages) >= maxResultRecords {
			return nil, errors.New("Yarn inventory exceeds the record limit")
		}
		seen[key] = true
		packages = append(packages, Package{Ecosystem: "npm", Name: name, Version: version, Source: filename})
	}
	sortYarnPackages(packages)
	return packages, nil
}

func sortYarnPackages(packages []Package) {
	slices.SortFunc(packages, func(a, b Package) int {
		if result := strings.Compare(a.Name, b.Name); result != 0 {
			return result
		}
		return strings.Compare(a.Version, b.Version)
	})
}

func yarnClassicPackages(filename string, data []byte) ([]Package, error) {
	var packages []Package
	var version, resolved string
	var inEntry bool
	seen := make(map[[2]string]bool)
	appendEntry := func() error {
		address, err := url.Parse(resolved)
		if err != nil || address.Scheme != "https" || address.User != nil || address.RawQuery != "" ||
			(address.Host != "registry.yarnpkg.com" && address.Host != "registry.npmjs.org") {
			return nil
		}
		name, tarball, found := strings.Cut(strings.TrimPrefix(address.Path, "/"), "/-/")
		if !found || !pnpmPackageName.MatchString(name) || tarball != path.Base(name)+"-"+version+".tgz" {
			return nil
		}
		if _, valid := parseSemver(version); !valid {
			return nil
		}
		key := [2]string{name, version}
		if seen[key] {
			return nil
		}
		if len(packages) >= maxResultRecords {
			return errors.New("Yarn inventory exceeds the record limit")
		}
		seen[key] = true
		packages = append(packages, Package{Ecosystem: "npm", Name: name, Version: version, Source: filename})
		return nil
	}
	for raw := range strings.SplitSeq(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if raw[0] != ' ' && raw[0] != '\t' {
			if err := appendEntry(); err != nil {
				return nil, err
			}
			version, resolved, inEntry = "", "", strings.HasSuffix(line, ":")
			continue
		}
		if !inEntry || !strings.HasPrefix(raw, "  ") || len(raw) < 3 || raw[2] == ' ' || raw[2] == '\t' {
			continue
		}
		key, value, _ := strings.Cut(line, " ")
		if key != "version" && key != "resolved" {
			continue
		}
		value = strings.TrimSpace(value)
		if strings.HasPrefix(value, `"`) {
			var err error
			value, err = strconv.Unquote(value)
			if err != nil {
				return nil, errors.New("invalid Yarn Classic lockfile field")
			}
		}
		if key == "version" {
			version = value
		} else {
			resolved = value
		}
	}
	if err := appendEntry(); err != nil {
		return nil, err
	}
	sortYarnPackages(packages)
	return packages, nil
}
