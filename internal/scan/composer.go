package scan

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
)

func isComposerInventory(filename string) bool {
	const suffix = "vendor/composer/installed.json"
	return filename == suffix || strings.HasSuffix(filename, "/"+suffix)
}

func composerPackages(filename string, data []byte, installed bool) ([]Package, error) {
	type dependency struct {
		Name    string   `json:"name"`
		Version string   `json:"version"`
		License []string `json:"license"`
	}
	var manifest struct {
		Packages []dependency `json:"packages"`
		Dev      []dependency `json:"packages-dev"`
	}
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("[")) && installed {
		if json.Unmarshal(data, &manifest.Packages) != nil {
			return nil, errors.New("invalid Composer installed packages")
		}
	} else if json.Unmarshal(data, &manifest) != nil || manifest.Packages == nil || (!installed && manifest.Dev == nil) {
		return nil, errors.New("invalid Composer package manifest")
	}
	var packages []Package
	for _, item := range append(manifest.Packages, manifest.Dev...) {
		vendor, project, ok := strings.Cut(item.Name, "/")
		if !ok || vendor == "" || project == "" || strings.Contains(project, "/") || item.Version == "" {
			return nil, errors.New("invalid Composer package identity")
		}
		if len(packages) >= maxResultRecords {
			return nil, errors.New("Composer inventory exceeds the scan record limit")
		}
		packages = append(packages, Package{Ecosystem: "packagist", Name: strings.ToLower(item.Name),
			Version: strings.TrimPrefix(item.Version, "v"), Source: filename, License: strings.Join(item.License, " OR ")})
	}
	return packages, nil
}
