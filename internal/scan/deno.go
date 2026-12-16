package scan

import (
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

var jsrPackageName = regexp.MustCompile(`^@[a-z0-9][a-z0-9-]{1,57}/[a-z0-9][a-z0-9-]{1,57}$`)

// denoPackages inventories explicit npm and JSR pins without resolving URLs or
// peer dependencies. npm peer variants share the underlying package identity.
func denoPackages(filename string, data []byte) ([]Package, error) {
	type lockedPackage struct{ Integrity, Tarball string }
	var lock struct {
		Version string
		NPM     json.RawMessage
		JSR     map[string]lockedPackage
	}
	if json.Unmarshal(data, &lock) != nil {
		return nil, errors.New("invalid Deno lockfile")
	}
	var npm map[string]lockedPackage
	switch lock.Version {
	case "2":
		var legacy struct{ Packages map[string]lockedPackage }
		if len(lock.NPM) > 0 && json.Unmarshal(lock.NPM, &legacy) != nil {
			return nil, errors.New("invalid Deno v2 npm section")
		}
		npm = legacy.Packages
	case "4", "5":
		if len(lock.NPM) > 0 && json.Unmarshal(lock.NPM, &npm) != nil {
			return nil, errors.New("invalid Deno npm section")
		}
	default:
		return nil, errors.New("unsupported Deno lockfile version")
	}
	var packages []Package
	seen := make(map[[3]string]bool)
	for _, ecosystem := range []string{"npm", "jsr"} {
		entries := npm
		if ecosystem == "jsr" {
			entries = lock.JSR
		}
		for key, pin := range entries {
			if pin.Integrity == "" {
				continue
			}
			start := 0
			if strings.HasPrefix(key, "@") {
				start = 1
			}
			nameTail, version, ok := strings.Cut(key[start:], "@")
			name := key[:start] + nameTail
			if !ok || !pnpmPackageName.MatchString(name) {
				return nil, errors.New("invalid package locator in Deno lockfile")
			}
			if ecosystem == "npm" {
				if strings.HasPrefix(name, "@jsr/") || !isNPMRegistryTarball(pin.Tarball) {
					continue
				}
				version, _, _ = strings.Cut(version, "_")
			} else if !jsrPackageName.MatchString(name) || pin.Tarball != "" {
				continue
			}
			if _, valid := parseSemver(version); !valid {
				return nil, errors.New("invalid package version in Deno lockfile")
			}
			identity := [3]string{ecosystem, name, version}
			if seen[identity] {
				continue
			}
			if len(packages) >= maxResultRecords {
				return nil, errors.New("Deno inventory exceeds the scan record limit")
			}
			seen[identity] = true
			packages = append(packages, Package{Ecosystem: ecosystem, Name: name, Version: version, Source: filename})
		}
	}
	slices.SortFunc(packages, func(a, b Package) int {
		if result := strings.Compare(a.Ecosystem, b.Ecosystem); result != 0 {
			return result
		}
		if result := strings.Compare(a.Name, b.Name); result != 0 {
			return result
		}
		return strings.Compare(a.Version, b.Version)
	})
	return packages, nil
}

func isNPMRegistryTarball(tarball string) bool {
	if tarball == "" {
		return true
	}
	address, err := url.Parse(tarball)
	return err == nil && address.Scheme == "https" && address.Host == "registry.npmjs.org" && address.User == nil
}
