package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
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
