package scan

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const nugetCacheMarker = ".nupkg.metadata"

func nugetCacheIdentity(filename string) (id, version string, valid bool) {
	base := path.Base(filename)
	extension := path.Ext(base)
	dir := path.Dir(filename)
	id = strings.ToLower(path.Base(path.Dir(dir)))
	if base != nugetCacheMarker && (!strings.EqualFold(extension, ".nuspec") ||
		!strings.EqualFold(strings.TrimSuffix(base, extension), id)) {
		return "", "", false
	}
	version, valid = canonicalNuGet(path.Base(dir))
	return id, version, valid && nugetName.MatchString(id)
}

func isNuGetCacheMetadata(filename string) bool {
	_, _, valid := nugetCacheIdentity(filename)
	return valid
}

const nugetGuestEnvironmentPath = "etc/environment"

func isNuGetCacheDiscoveryMetadata(name string) bool {
	return name == nugetGuestEnvironmentPath || strings.EqualFold(path.Base(name), nugetConfigName)
}

func nugetCacheLocation(filename string) (id, version string, installed bool, err error) {
	if path.Base(filepath.ToSlash(filename)) == nugetCacheMarker {
		return "", "", false, nil
	}
	id, version, valid := nugetCacheIdentity(filepath.ToSlash(filename))
	if !valid {
		return "", "", false, nil
	}
	info, err := os.Lstat(filepath.Join(filepath.Dir(filename), nugetCacheMarker))
	if errors.Is(err, os.ErrNotExist) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return id, version, info.Mode().IsRegular(), nil
}

func nugetCacheArchiveName(filename, id string) string {
	dir := path.Dir(filename)
	return path.Join(dir, id+"."+strings.ToLower(path.Base(dir))+".nupkg")
}

func addNuGetCacheInventory(ctx context.Context, result *Result, metadata func(string) []byte, names []string) error {
	installed := make(map[string]Package)
	for _, name := range names {
		if path.Base(name) == nugetCacheMarker {
			continue
		}
		id, version, valid := nugetCacheIdentity(name)
		if !valid || metadata(path.Join(path.Dir(name), nugetCacheMarker)) == nil {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		pkg, err := readNuGetCachePackage(name, id, version, metadata(name))
		if err != nil {
			return err
		}
		if recordCount(*result) >= maxResultRecords {
			return errors.New("NuGet cache inventory exceeds the scan record limit")
		}
		result.Packages = append(result.Packages, pkg)
		installed[nugetCacheArchiveName(name, id)] = pkg
	}
	if len(installed) != 0 {
		result.Packages = deduplicateNuGetCachePackages(result.Packages, installed)
	}
	return reportConfiguredNuGetCacheRoots(ctx, result, installed, metadata, names)
}

func reportConfiguredNuGetCacheRoots(ctx context.Context, result *Result, installed map[string]Package,
	metadata func(string) []byte, names []string) error {
	if len(installed) == 0 {
		return nil
	}
	var environment map[string]string
	configured := make(map[string]bool)
	for _, name := range names {
		if !strings.EqualFold(path.Base(name), nugetConfigName) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		setting := nugetConfigCacheSetting(metadata(name))
		if strings.Contains(setting, "%") && environment == nil {
			environment = parseNuGetGuestEnvironment(metadata(nugetGuestEnvironmentPath))
		}
		if root := resolveVMConfigPath(path.Dir(name), expandNuGetGuestPath(setting, environment)); root != "" {
			configured[root] = true
		}
	}
	discovered := make(map[string]bool)
	for _, pkg := range installed {
		root := path.Dir(path.Dir(path.Dir(pkg.Source)))
		if configured[root] {
			discovered[root] = true
		}
	}
	result.NuGetCacheRoots = slices.Sorted(maps.Keys(discovered))
	return nil
}

func readNuGetCachePackage(relative, id, version string, data []byte) (Package, error) {
	var manifest nugetManifest
	manifest.observe(filepath.Base(relative), data)
	if manifest.pkg.Name != id || manifest.pkg.Version != version {
		return Package{}, fmt.Errorf("NuGet cache manifest %q does not match its installed package path", relative)
	}
	pkg := manifest.pkg
	pkg.Source = relative
	return pkg, nil
}

// NuGet normally leaves a copy of the package archive next to the extracted
// manifest. Prefer the installed manifest when both sources match.
func deduplicateNuGetCachePackages(packages []Package, installed map[string]Package) []Package {
	return slices.DeleteFunc(packages, func(pkg Package) bool {
		outer, _, nested := strings.Cut(pkg.Source, "!/")
		if !nested || !strings.EqualFold(filepath.Ext(outer), ".nupkg") {
			return false
		}
		cache, found := installed[path.Join(path.Dir(outer), strings.ToLower(path.Base(outer)))]
		return found && pkg.Ecosystem == cache.Ecosystem && pkg.Name == cache.Name && pkg.Version == cache.Version
	})
}

const nugetConfigName = "NuGet.Config"

var nugetGuestEnvName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

func validateNuGetGuestEnv(values map[string]string) error {
	if len(values) > 32 {
		return errors.New("VM scanning accepts at most 32 NuGet guest environment values")
	}
	for key, value := range values {
		if !nugetGuestEnvName.MatchString(key) || value == "" || len(value) > 4096 ||
			strings.ContainsAny(value, "\x00\r\n%") {
			return errors.New("invalid NuGet guest environment assignment")
		}
	}
	return nil
}

// NuGet expands percent-delimited names on Linux. Discovery uses only literal
// guest assignments and explicit overrides, without recursive substitution.
func expandNuGetGuestPath(configured string, environment map[string]string) string {
	var output strings.Builder
	for {
		literal, remainder, found := strings.Cut(configured, "%")
		if output.Len()+len(literal) > 4096 {
			return ""
		}
		output.WriteString(literal)
		if !found {
			return output.String()
		}
		key, tail, closed := strings.Cut(remainder, "%")
		value, exists := environment[key]
		if !closed || !exists || !nugetGuestEnvName.MatchString(key) || output.Len()+len(value) > 4096 {
			return ""
		}
		output.WriteString(value)
		configured = tail
	}
}

func nugetConfigCacheRoot(name string, raw []byte, environment map[string]string) string {
	return resolveVMConfigPath(path.Dir(name), expandNuGetGuestPath(nugetConfigCacheSetting(raw), environment))
}

func nugetConfigCacheSetting(raw []byte) string {
	var config struct {
		XMLName  xml.Name `xml:"configuration"`
		Settings struct {
			Operations []struct {
				XMLName xml.Name
				Key     string `xml:"key,attr"`
				Value   string `xml:"value,attr"`
			} `xml:",any"`
		} `xml:"config"`
	}
	if len(raw) == 0 || decodeNuGetXML(raw, &config) != nil {
		return ""
	}
	var cache string
	for _, operation := range config.Settings.Operations {
		if operation.XMLName.Local == "clear" {
			cache = ""
		}
		if !strings.EqualFold(operation.Key, "globalPackagesFolder") {
			continue
		}
		switch operation.XMLName.Local {
		case "add":
			cache = strings.TrimSpace(operation.Value)
		case "remove":
			cache = ""
		}
	}
	return cache
}

var nugetGuestPathLiteral = regexp.MustCompile(`^[A-Za-z0-9./_@+-]+$`)

// /etc/environment is assignment data. Read only literal, path-safe values;
// quoted assignments and comments are allowed, shell expansion is not.
func parseNuGetGuestEnvironment(raw []byte) map[string]string {
	values := make(map[string]string)
	for line := range strings.SplitSeq(string(raw), "\n") {
		key, rawValue, ok := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !ok || !nugetGuestEnvName.MatchString(key) {
			continue
		}
		delete(values, key)
		value := strings.TrimSpace(rawValue)
		if len(value) > 0 && (value[0] == '"' || value[0] == '\'') {
			literal, tail, closed := strings.Cut(value[1:], value[:1])
			tail = strings.TrimSpace(tail)
			if !closed || (tail != "" && !strings.HasPrefix(tail, "#")) {
				continue
			}
			value = literal
		} else if index := strings.IndexAny(value, " \t"); index >= 0 {
			tail := strings.TrimSpace(value[index:])
			if tail != "" && !strings.HasPrefix(tail, "#") {
				continue
			}
			value = value[:index]
		}
		if len(value) <= 4096 && nugetGuestPathLiteral.MatchString(value) {
			values[key] = value
		}
	}
	return values
}

// readVMNuGetCache discovers extracted packages without opening cached archives
// or mounting the disk on the host.
func readVMNuGetCache(ctx context.Context, files map[string][]byte,
	list func(string) ([]string, error), read func(string) ([]byte, error), configs, customRoots []string, environment map[string]string) error {
	homes, err := list("home")
	if err != nil {
		return err
	}
	slices.Sort(homes)
	roots := []string{".nuget/packages", "root/.nuget/packages"}
	userHomes := []string{"root"}
	for _, home := range homes {
		if vmStoreComponent.MatchString(home) && !strings.HasPrefix(home, ".") {
			userHomes = append(userHomes, path.Join("home", home))
			roots = append(roots, path.Join("home", home, ".nuget/packages"))
			if len(roots) > 128 {
				return errors.New("VM NuGet cache discovery exceeds the home directory limit")
			}
		}
	}
	for _, home := range userHomes {
		for _, directory := range []string{".nuget/NuGet", ".config/NuGet"} {
			names, err := list(path.Join(home, directory))
			if err != nil {
				return err
			}
			for _, name := range names {
				if strings.EqualFold(name, nugetConfigName) {
					configs = append(configs, path.Join(home, directory, name))
				}
			}
		}
	}
	if len(configs) > 256 {
		return errors.New("VM NuGet cache discovery exceeds the config file limit")
	}
	var guestValues map[string]string
	for _, name := range configs {
		raw, err := read(name)
		if err != nil {
			return err
		}
		setting := nugetConfigCacheSetting(raw)
		values := environment
		if strings.Contains(setting, "%") {
			if guestValues == nil {
				raw, err := read(nugetGuestEnvironmentPath)
				if err != nil {
					return err
				}
				guestValues = parseNuGetGuestEnvironment(raw)
				maps.Copy(guestValues, environment)
			}
			values = guestValues
		}
		if root := resolveVMConfigPath(path.Dir(name), expandNuGetGuestPath(setting, values)); root != "" {
			roots = append(roots, root)
		}
	}
	roots = append(roots, customRoots...)
	const maxDirectories = 2048
	var directories, metadataBytes int
	seen := make(map[string]bool)
	for _, root := range roots {
		if seen[root] {
			continue
		}
		seen[root] = true
		ids, err := list(root)
		if err != nil {
			return err
		}
		slices.Sort(ids)
		for _, id := range ids {
			if !nugetName.MatchString(id) {
				continue
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			directories++
			if directories > maxDirectories {
				return errors.New("VM NuGet cache exceeds the directory limit")
			}
			packageDir := path.Join(root, id)
			versions, err := list(packageDir)
			if err != nil {
				return err
			}
			slices.Sort(versions)
			for _, version := range versions {
				if _, valid := canonicalNuGet(version); !valid {
					continue
				}
				if err := ctx.Err(); err != nil {
					return err
				}
				directories++
				if directories > maxDirectories {
					return errors.New("VM NuGet cache exceeds the directory limit")
				}
				dir := path.Join(packageDir, version)
				marker := path.Join(dir, nugetCacheMarker)
				markerData, err := read(marker)
				if err != nil {
					return err
				}
				if markerData == nil {
					continue
				}
				manifest := path.Join(dir, id+".nuspec")
				manifestData, err := read(manifest)
				if err != nil {
					return err
				}
				if manifestData == nil {
					continue
				}
				metadataBytes += len(markerData) + len(manifestData)
				if metadataBytes > maxLockBytes {
					return errors.New("VM NuGet cache exceeds the metadata byte limit")
				}
				files[marker] = markerData
				files[manifest] = manifestData
			}
		}
	}
	return nil
}
