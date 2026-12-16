package scan

import (
	"errors"
	"strings"

	"github.com/BurntSushi/toml"
)

func poetryPackages(filename string, data []byte) ([]Package, error) {
	var lock struct {
		Metadata struct {
			Version string `toml:"lock-version"`
		} `toml:"metadata"`
		Packages []struct {
			Name    string                      `toml:"name"`
			Version string                      `toml:"version"`
			Source  *struct{ Type, URL string } `toml:"source"`
		} `toml:"package"`
	}
	if _, err := toml.Decode(string(data), &lock); err != nil {
		return nil, errors.New("invalid Poetry lockfile")
	}
	switch lock.Metadata.Version {
	case "1.0", "1.1", "2.0", "2.1":
	default:
		return nil, errors.New("unsupported Poetry lockfile version")
	}
	var packages []Package
	seen := make(map[[2]string]bool)
	for _, item := range lock.Packages {
		if item.Source != nil && (item.Source.Type != "legacy" || strings.TrimSuffix(item.Source.URL, "/") != "https://pypi.org/simple") {
			continue
		}
		if !pythonName.MatchString(item.Name) || !exactRequirement.MatchString(item.Name+"=="+item.Version) {
			return nil, errors.New("invalid Poetry package identity")
		}
		key := [2]string{normalizePythonName(item.Name), item.Version}
		if seen[key] {
			continue
		}
		if len(packages) >= maxResultRecords {
			return nil, errors.New("Poetry inventory exceeds the scan record limit")
		}
		seen[key] = true
		packages = append(packages, Package{Ecosystem: "pypi", Name: key[0], Version: key[1], Source: filename})
	}
	return packages, nil
}
