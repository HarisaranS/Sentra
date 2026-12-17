package scan

import (
	"archive/tar"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/klauspost/compress/zstd"
)

const maxTarExpanded = 256 << 20

func scanTarArchive(ctx context.Context, filename string) (Result, error) {
	file, err := openRegular(filename)
	if err != nil {
		return Result{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > 128<<20 {
		return Result{}, errors.New("expected a regular tar archive of at most 128 MiB")
	}
	lower := strings.ToLower(filename)
	crate := strings.HasSuffix(lower, ".crate")
	var input io.Reader = contextReader{ctx, file}
	var finish func() error
	switch {
	case crate, strings.HasSuffix(lower, ".tgz"), strings.HasSuffix(lower, ".tar.gz"):
		compressed, err := gzip.NewReader(input)
		if err != nil {
			return Result{}, err
		}
		defer compressed.Close()
		input = compressed
	case strings.HasSuffix(lower, ".tar.bz2"), strings.HasSuffix(lower, ".tbz2"):
		input = bzip2.NewReader(input)
	case strings.HasSuffix(lower, ".tar.xz"), strings.HasSuffix(lower, ".tar.lzma"), strings.HasSuffix(lower, ".txz"):
		compressed, wait, closeStream, err := openXZ(ctx, input, 64)
		if err != nil {
			return Result{}, err
		}
		defer closeStream()
		input, finish = compressed, wait
	case strings.HasSuffix(lower, ".tzst"), strings.HasSuffix(lower, ".tar.zst"):
		compressed, err := zstd.NewReader(input, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(maxTarExpanded))
		if err != nil {
			return Result{}, err
		}
		defer compressed.Close()
		input = compressed
	}
	limited := &io.LimitedReader{R: input, N: maxTarExpanded + 1}
	stream := tar.NewReader(limited)
	result := Result{SchemaVersion: 1, Packages: []Package{}, Findings: []Finding{}}
	entries, remaining := maxZIPScanEntries, uint64(maxTarExpanded)
	seen := make(map[string]bool)
	var cratePackage *Package
	var metadata osInventoryMetadata
	for {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		header, err := stream.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Result{}, fmt.Errorf("read tar archive: %w", err)
		}
		entries--
		if entries < 0 {
			return Result{}, errors.New("tar archive exceeds the entry limit")
		}
		if header.Typeflag == tar.TypeGNUSparse {
			return Result{}, errors.New("sparse tar members are unsupported")
		}
		for key := range header.PAXRecords {
			if strings.HasPrefix(key, "GNU.sparse.") {
				return Result{}, errors.New("sparse tar members are unsupported")
			}
		}
		if header.Typeflag != tar.TypeReg {
			continue
		}
		name, err := archivePath(header.Name)
		if err != nil {
			return Result{}, err
		}
		if name == "." || seen[name] {
			return Result{}, errors.New("invalid or duplicate tar member path")
		}
		seen[name] = true
		if excludedPath(name) && installedNPMName(name) == "" {
			continue
		}
		limit := fileLimit(name)
		nested := isNestedPackageArchive(name)
		inventory := artifactInventoryPath(name)
		if nested {
			limit = maxNestedArchiveBytes
		} else if inventory {
			limit = osInventoryLimit(name)
		}
		if header.Size > limit {
			if inventory {
				return Result{}, fmt.Errorf("OS inventory metadata %q exceeds the size limit", name)
			}
			if nested {
				result.SkippedLarge++
				continue
			}
			if err := analyzeFile(ctx, name, nil, true, &result); err != nil {
				return Result{}, err
			}
			continue
		}
		if header.Size < 0 || uint64(header.Size) > remaining {
			return Result{}, errors.New("tar archive exceeds the expanded scan budget")
		}
		data, err := io.ReadAll(stream)
		if err != nil || int64(len(data)) != header.Size {
			return Result{}, fmt.Errorf("invalid tar member contents %q", name)
		}
		remaining -= uint64(len(data))
		if inventory {
			if err := metadata.store(name, data); err != nil {
				return Result{}, err
			}
		}
		metadata.npmGraph.observeArtifact(name, data, false)
		if isNPMTreeMetadata(name) {
			if err := metadata.npm.store(name, data); err != nil {
				return Result{}, err
			}
			if installedNPMName(name) != "" {
				continue
			}
		}
		if crate {
			top, member, _ := strings.Cut(name, "/")
			if member == "Cargo.toml" {
				pkg, err := crateManifest(top, name, data)
				if err != nil || cratePackage != nil {
					return Result{}, errors.New("expected one valid root Cargo package manifest")
				}
				cratePackage = &pkg
			}
		}
		if name == "package/package.json" {
			if pkg, ok := npmTarPackage(name, data); ok {
				if recordCount(result) >= maxResultRecords {
					return Result{}, errors.New("npm package inventory exceeds the scan record limit")
				}
				result.Packages = append(result.Packages, pkg)
			}
		}
		if name == "info/index.json" && strings.HasSuffix(lower, ".tar.bz2") {
			identity := filepath.Base(filename)
			identity = identity[:len(identity)-len(".tar.bz2")]
			if pkg, ok := condaManifest(identity, data); ok {
				if recordCount(result) >= maxResultRecords {
					return Result{}, errors.New("Conda inventory exceeds the scan record limit")
				}
				result.Packages = append(result.Packages, pkg)
			}
		}

		if pkg, ok := pythonSourceArchivePackage(name, data); ok {
			if recordCount(result) >= maxResultRecords {
				return Result{}, errors.New("Python source inventory exceeds the scan record limit")
			}
			result.Packages = append(result.Packages, pkg)
		}
		if err := analyzeArchiveMember(ctx, name, name, data, nested, 0, &entries, &remaining, &result); err != nil {
			return Result{}, err
		}
	}
	// Read the whole compression stream to check its trailer. Accept tar zero
	// padding, while rejecting undeclared data after the end marker.
	var padding [8192]byte
	for {
		n, err := limited.Read(padding[:])
		if len(bytes.Trim(padding[:n], "\x00")) != 0 {
			return Result{}, errors.New("unexpected trailing tar data")
		}
		if limited.N == 0 {
			return Result{}, errors.New("tar archive exceeds the expanded size limit")
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return Result{}, fmt.Errorf("verify tar archive: %w", err)
		}
	}
	if finish != nil {
		if err := finish(); err != nil {
			return Result{}, err
		}
	}
	if err := metadata.addTo(ctx, &result); err != nil {
		return Result{}, err
	}
	if crate {
		if cratePackage == nil {
			return Result{}, errors.New("missing root Cargo package manifest")
		}
		if recordCount(result) >= maxResultRecords {
			return Result{}, errors.New("Cargo package inventory exceeds the scan record limit")
		}
		result.Packages = append(result.Packages, *cratePackage)
	}
	metadata.npmGraph.apply(&result, true)
	return result, nil
}

func pythonSourceArchivePackage(name string, data []byte) (Package, bool) {
	top, member, ok := strings.Cut(name, "/")
	if !ok || member != "PKG-INFO" {
		return Package{}, false
	}
	pkg, err := pythonPackage(data, name)
	if err != nil {
		return Package{}, false
	}
	project, ok := strings.CutSuffix(top, "-"+pkg.Version)
	return pkg, ok && pythonName.MatchString(project) && normalizePythonName(project) == pkg.Name
}

var crateName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)

func crateManifest(directory, source string, data []byte) (Package, error) {
	var manifest struct {
		Package struct {
			Name    string `toml:"name"`
			Version string `toml:"version"`
			License string `toml:"license"`
		} `toml:"package"`
	}
	_, err := toml.Decode(string(data), &manifest)
	pkg := manifest.Package
	_, validVersion := parseSemver(pkg.Version)
	if err != nil || !validVersion || !crateName.MatchString(pkg.Name) || directory != pkg.Name+"-"+pkg.Version {
		return Package{}, errors.New("invalid Cargo package identity")
	}
	return Package{Ecosystem: "crates.io", Name: pkg.Name, Version: pkg.Version, License: pkg.License, Source: source}, nil
}

var npmTarName = regexp.MustCompile(`^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$`)

func npmTarPackage(source string, data []byte) (Package, bool) {
	var manifest struct {
		Name    string          `json:"name"`
		Version string          `json:"version"`
		Private bool            `json:"private"`
		License json.RawMessage `json:"license"`
	}
	if json.Unmarshal(data, &manifest) != nil || manifest.Private || len(manifest.Name) > 214 || !npmTarName.MatchString(manifest.Name) {
		return Package{}, false
	}
	if _, valid := parseSemver(manifest.Version); !valid {
		return Package{}, false
	}
	var license string
	if len(manifest.License) != 0 {
		_ = json.Unmarshal(manifest.License, &license)
	}
	return Package{Ecosystem: "npm", Name: manifest.Name, Version: manifest.Version, License: license, Source: source}, true
}

// installedNPMName identifies a package manifest at a node_modules install path.
func installedNPMName(name string) string {
	if path.Base(name) != "package.json" {
		return ""
	}
	parts := strings.Split(path.Dir(name), "/")
	if slices.Contains(parts, ".git") {
		return ""
	}
	index := len(parts) - 2
	if index >= 1 && strings.HasPrefix(parts[index], "@") {
		index--
	}
	if index < 0 || parts[index] != "node_modules" {
		return ""
	}
	identity := strings.Join(parts[index+1:], "/")
	if !npmTarName.MatchString(identity) {
		return ""
	}
	return identity
}

func appendInstalledNPM(result *Result, name, location string, data []byte) error {
	if pkg, ok := npmTarPackage(location, data); ok && pkg.Name == name {
		if recordCount(*result) >= maxResultRecords {
			return errors.New("installed npm inventory exceeds the scan record limit")
		}
		result.Packages = append(result.Packages, pkg)
	}
	return nil
}
