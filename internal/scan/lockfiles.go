package scan

import (
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/BurntSushi/toml"
)

func additionalLockfile(filename string) bool {
	base := path.Base(filename)
	return isCondaInventory(filename) || isComposerInventory(filename) || isLegacyGradleLockfile(filename) || base == "bun.lock" || base == "deno.lock" || strings.HasSuffix(base, ".deps.json") || base == "pubspec.lock" || base == "poetry.lock" || base == "Package.resolved" || base == "yarn.lock" || base == "Pipfile.lock" || base == "uv.lock" || base == "requirements.txt" || base == "pnpm-lock.yaml" || base == "gradle.lockfile" || base == "buildscript-gradle.lockfile" || base == "packages.config" || base == "project.assets.json" || base == "packages.lock.json" || base == "Gemfile.lock" || base == "Cargo.lock" || base == "composer.lock" || isPylockName(base)
}

func isPylockName(base string) bool {
	if base == "pylock.toml" {
		return true
	}
	name, prefixed := strings.CutPrefix(base, "pylock.")
	name, suffixed := strings.CutSuffix(name, ".toml")
	return prefixed && suffixed && name != "" && !strings.Contains(name, ".")
}

func additionalPackages(filename string, data []byte) ([]Package, error) {
	base := path.Base(filename)
	var packages []Package
	if isLegacyGradleLockfile(filename) {
		return gradlePackages(filename, data)
	}
	if isComposerInventory(filename) {
		return composerPackages(filename, data, true)
	}
	if isCondaInventory(filename) {
		identity := strings.TrimSuffix(base, ".json")
		pkg, ok := condaManifest(identity, data)
		if !ok {
			return nil, errors.New("invalid Conda installed package metadata")
		}
		pkg.Source = filename
		return []Package{pkg}, nil
	}
	if strings.HasSuffix(base, ".deps.json") {
		return dotnetRuntimePackages(filename, data)
	}
	switch base {
	case "bun.lock":
		return bunPackages(filename, data)
	case "deno.lock":
		return denoPackages(filename, data)
	case "pubspec.lock":
		return pubPackages(filename, data)
	case "poetry.lock":
		return poetryPackages(filename, data)
	case "Package.resolved":
		return swiftPackages(filename, data)
	case "yarn.lock":
		return yarnPackages(filename, data)
	case "Pipfile.lock":
		return pipfilePackages(filename, data)
	case "uv.lock":
		var lock struct {
			Version  int `toml:"version"`
			Packages []struct {
				Name    string `toml:"name"`
				Version string `toml:"version"`
				Source  struct {
					Registry string `toml:"registry"`
				} `toml:"source"`
			} `toml:"package"`
		}
		if _, err := toml.Decode(string(data), &lock); err != nil || lock.Version != 1 {
			return nil, errors.New("invalid or unsupported uv lockfile")
		}
		for _, item := range lock.Packages {
			if strings.TrimSuffix(item.Source.Registry, "/") != "https://pypi.org/simple" {
				continue
			}
			if !pythonName.MatchString(item.Name) || item.Version == "" {
				return nil, errors.New("invalid uv package identity")
			}
			packages = append(packages, Package{Ecosystem: "pypi", Name: normalizePythonName(item.Name), Version: item.Version, Source: filename})
		}
	case "requirements.txt":
		packages = requirementsPackages(filename, data)
	case "pnpm-lock.yaml":
		items, err := pnpmPackages(filename, data)
		if err != nil {
			return nil, err
		}
		packages = items
	case "gradle.lockfile", "buildscript-gradle.lockfile":
		items, err := gradlePackages(filename, data)
		if err != nil {
			return nil, err
		}
		packages = items
	case "packages.config":
		items, err := nugetConfigPackages(filename, data)
		if err != nil {
			return nil, err
		}
		packages = items
	case "project.assets.json":
		return nugetAssetsPackages(filename, data)
	case "packages.lock.json":
		items, err := nugetPackages(filename, data)
		if err != nil {
			return nil, err
		}
		packages = items
	case "Gemfile.lock":
		items, err := gemPackages(filename, data)
		if err != nil {
			return nil, err
		}
		packages = items
	case "Cargo.lock":
		var lock struct {
			Version  int `toml:"version"`
			Packages []struct {
				Name    string `toml:"name"`
				Version string `toml:"version"`
				Source  string `toml:"source"`
			} `toml:"package"`
		}
		if _, err := toml.Decode(string(data), &lock); err != nil || lock.Version > 4 || lock.Version < 0 || lock.Packages == nil {
			return nil, errors.New("invalid or unsupported Cargo lockfile")
		}
		for _, item := range lock.Packages {
			if item.Source != "registry+https://github.com/rust-lang/crates.io-index" &&
				item.Source != "registry+https://index.crates.io/" &&
				item.Source != "sparse+https://index.crates.io/" {
				continue
			}
			if _, valid := parseSemver(item.Version); !valid || item.Name == "" {
				return nil, errors.New("invalid crates.io package identity")
			}
			packages = append(packages, Package{Ecosystem: "crates.io", Name: item.Name, Version: item.Version, Source: filename})
		}
	case "composer.lock":
		return composerPackages(filename, data, false)
	default:
		if !isPylockName(base) {
			return nil, nil
		}
		var lock struct {
			Version  string `toml:"lock-version"`
			Packages []struct {
				Name      string `toml:"name"`
				Version   string `toml:"version"`
				Directory any    `toml:"directory"`
				VCS       any    `toml:"vcs"`
			} `toml:"packages"`
		}
		if _, err := toml.Decode(string(data), &lock); err != nil || lock.Version != "1.0" {
			return nil, fmt.Errorf("invalid or unsupported Python lockfile")
		}
		for _, item := range lock.Packages {
			if item.Directory != nil || item.VCS != nil || item.Version == "" {
				continue
			}
			if !pythonName.MatchString(item.Name) {
				return nil, errors.New("invalid Python lockfile package name")
			}
			packages = append(packages, Package{Ecosystem: "pypi", Name: normalizePythonName(item.Name), Version: item.Version, Source: filename})
		}
	}
	seen := make(map[Package]bool)
	unique := packages[:0]
	for _, pkg := range packages {
		if !seen[pkg] {
			seen[pkg] = true
			unique = append(unique, pkg)
		}
	}
	sortPackages(unique)
	return unique, nil
}
