package scan

import (
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
)

var swiftRepositorySegment = regexp.MustCompile(`^[A-Za-z0-9_.~-]{1,255}$`)

func swiftRepository(value string) (string, bool) {
	address, err := url.Parse(value)
	if err != nil || address.Scheme != "https" || address.Hostname() == "" || address.Port() != "" ||
		address.User != nil || address.RawQuery != "" || address.ForceQuery || address.Fragment != "" || address.RawPath != "" {
		return "", false
	}
	repository := strings.TrimSuffix(strings.TrimSuffix(address.Path, "/"), ".git")
	parts := strings.Split(strings.TrimPrefix(repository, "/"), "/")
	if len(parts) < 2 {
		return "", false
	}
	for _, part := range parts {
		if part == "." || part == ".." || !swiftRepositorySegment.MatchString(part) {
			return "", false
		}
	}
	host := strings.ToLower(address.Host)
	if host == "github.com" {
		repository = strings.ToLower(repository)
	}
	return "https://" + host + repository, true
}

var swiftRegistryScope = regexp.MustCompile(`^[A-Za-z0-9]+(-[A-Za-z0-9]+)*$`)
var swiftRegistryName = regexp.MustCompile(`^[A-Za-z0-9]+([-_][A-Za-z0-9]+)*$`)

func swiftRegistryIdentity(value string) (string, bool) {
	scope, name, found := strings.Cut(value, ".")
	return strings.ToLower(value), found && len(scope) <= 39 && len(name) <= 100 &&
		swiftRegistryScope.MatchString(scope) && swiftRegistryName.MatchString(name)
}

func swiftPackages(filename string, data []byte) ([]Package, error) {
	type pin struct {
		Identity      string `json:"identity"`
		Kind          string `json:"kind"`
		Location      string `json:"location"`
		RepositoryURL string `json:"repositoryURL"`
		State         struct {
			Version string `json:"version"`
		} `json:"state"`
	}
	var lock struct {
		Version int   `json:"version"`
		Pins    []pin `json:"pins"`
		Object  struct {
			Pins []pin `json:"pins"`
		} `json:"object"`
	}
	if json.Unmarshal(data, &lock) != nil {
		return nil, errors.New("invalid Swift Package.resolved")
	}
	switch lock.Version {
	case 1:
		lock.Pins = lock.Object.Pins
	case 2, 3:
	default:
		return nil, errors.New("unsupported Swift Package.resolved version")
	}
	seen := make(map[[3]string]bool)
	var packages []Package
	for _, item := range lock.Pins {
		var ecosystem, name string
		var ok bool
		switch {
		case lock.Version == 1:
			ecosystem = "swifturl"
			name, ok = swiftRepository(item.RepositoryURL)
		case item.Kind == "remoteSourceControl":
			ecosystem = "swifturl"
			name, ok = swiftRepository(item.Location)
		case item.Kind == "registry":
			ecosystem = "swift-registry"
			name, ok = swiftRegistryIdentity(item.Identity)
		}
		version := strings.TrimPrefix(item.State.Version, "v")
		if _, valid := parseSemver(version); !valid || !ok {
			continue
		}
		key := [3]string{ecosystem, name, version}
		if seen[key] {
			continue
		}
		if len(packages) >= maxResultRecords {
			return nil, errors.New("Swift inventory exceeds the scan record limit")
		}
		seen[key] = true
		packages = append(packages, Package{Ecosystem: ecosystem, Name: name, Version: version, Source: filename})
	}
	return packages, nil
}
