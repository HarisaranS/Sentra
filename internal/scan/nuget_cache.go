package scan

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// nugetCacheLocation recognizes NuGet's ID/version/ID.nuspec layout.
// The extraction marker distinguishes an installed entry from a source file.
func nugetCacheLocation(filename string) (id, version string, installed bool, err error) {
	base := filepath.Base(filename)
	extension := filepath.Ext(base)
	if !strings.EqualFold(extension, ".nuspec") {
		return "", "", false, nil
	}
	id = strings.ToLower(strings.TrimSuffix(base, extension))
	dir := filepath.Dir(filename)
	version, valid := canonicalNuGet(filepath.Base(dir))
	if !valid || !nugetName.MatchString(id) || !strings.EqualFold(filepath.Base(filepath.Dir(dir)), id) {
		return "", "", false, nil
	}
	info, err := os.Lstat(filepath.Join(dir, ".nupkg.metadata"))
	if errors.Is(err, os.ErrNotExist) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return id, version, info.Mode().IsRegular(), nil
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
