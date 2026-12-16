package scan

import (
	"bytes"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

var pubName = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,254}$`)

func pubPackages(filename string, data []byte) ([]Package, error) {
	var lock struct {
		Packages map[string]struct {
			Version     string    `yaml:"version"`
			Source      string    `yaml:"source"`
			Description yaml.Node `yaml:"description"`
		} `yaml:"packages"`
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&lock); err != nil {
		return nil, errors.New("invalid pubspec.lock")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return nil, errors.New("expected one pubspec.lock document")
	}
	var packages []Package
	for name, item := range lock.Packages {
		if item.Source != "hosted" {
			continue
		}
		var description struct{ Name, URL string }
		if err := item.Description.Decode(&description); err != nil {
			return nil, errors.New("invalid hosted Pub package description")
		}
		host := strings.TrimSuffix(description.URL, "/")
		if host != "https://pub.dev" && host != "https://pub.dartlang.org" {
			continue
		}
		if _, valid := parseSemver(item.Version); !valid || !pubName.MatchString(name) || description.Name != name {
			return nil, errors.New("invalid Pub package identity")
		}
		if len(packages) >= maxResultRecords {
			return nil, errors.New("Pub inventory exceeds the scan record limit")
		}
		packages = append(packages, Package{Ecosystem: "pub", Name: name, Version: item.Version, Source: filename})
	}
	slices.SortFunc(packages, func(a, b Package) int { return strings.Compare(a.Name, b.Name) })
	return packages, nil
}
