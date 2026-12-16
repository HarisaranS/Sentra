package scan

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

var pnpmPackageName = regexp.MustCompile(`^(?:@[A-Za-z0-9][A-Za-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]*$`)

func pnpmPackages(filename string, data []byte) ([]Package, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var packages []Package
	var version string
	seen := make(map[[2]string]struct{})
	for document := 1; ; document++ {
		var lock struct {
			Version  string `yaml:"lockfileVersion"`
			Packages map[string]struct {
				Resolution struct {
					Integrity string `yaml:"integrity"`
					Tarball   string `yaml:"tarball"`
					Type      string `yaml:"type"`
					Directory string `yaml:"directory"`
					Repo      string `yaml:"repo"`
					Commit    string `yaml:"commit"`
				} `yaml:"resolution"`
			} `yaml:"packages"`
		}
		err := decoder.Decode(&lock)
		if err == io.EOF && document > 1 {
			return packages, nil
		}
		if err != nil {
			return nil, fmt.Errorf("invalid pnpm lockfile document %d", document)
		}
		if document == 1 {
			version = lock.Version
		}
		if document > 2 || lock.Version != version || version != "9.0" && !(document == 1 && (version == "6.0" || version == "5.4")) {
			return nil, errors.New("pnpm inventory supports lockfile 5.4, 6.0, and 9.0 with up to two documents for 9.0")
		}
		for _, key := range slices.Sorted(maps.Keys(lock.Packages)) {
			resolution := lock.Packages[key].Resolution
			if resolution.Integrity == "" || resolution.Type != "" || resolution.Directory != "" ||
				resolution.Repo != "" || resolution.Commit != "" || resolution.Tarball != "" {
				continue
			}
			name, version, ok := pnpmIdentity(key, lock.Version)
			if !ok {
				continue
			}
			identity := [2]string{name, version}
			if _, duplicate := seen[identity]; duplicate {
				continue
			}
			seen[identity] = struct{}{}
			if len(packages) >= maxResultRecords {
				return nil, errors.New("pnpm inventory exceeds the record limit")
			}
			packages = append(packages, Package{Ecosystem: "npm", Name: name, Version: version, Source: filename})
		}
	}
}

func pnpmIdentity(key, lockVersion string) (name, version string, valid bool) {
	if lockVersion == "5.4" || lockVersion == "6.0" {
		var registryPath bool
		key, registryPath = strings.CutPrefix(key, "/")
		if !registryPath {
			return "", "", false
		}
		if lockVersion == "5.4" {
			start := 0
			if strings.HasPrefix(key, "@") {
				start = strings.IndexByte(key, '/')
				if start < 0 {
					return "", "", false
				}
				start++
			}
			separator := strings.IndexByte(key[start:], '/')
			if separator < 0 {
				return "", "", false
			}
			separator += start
			name = key[:separator]
			version, _, _ = strings.Cut(key[separator+1:], "_")
			_, valid := parseSemver(version)
			return name, version, valid && pnpmPackageName.MatchString(name)
		}

		if base, peers, ok := strings.Cut(key, "("); ok {
			if !strings.HasSuffix(peers, ")") {
				return "", "", false
			}
			key = base
		}
	}
	separator := strings.LastIndexByte(key, '@')
	if separator < 1 || !pnpmPackageName.MatchString(key[:separator]) {
		return "", "", false
	}
	name, version = key[:separator], key[separator+1:]
	_, valid = parseSemver(version)
	return name, version, valid
}
