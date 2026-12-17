package scan

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

const (
	maxNestedArchiveBytes = 32 << 20
	maxZIPScanEntries     = 50_000
	maxZIPExpandedBytes   = 256 << 20
)

type nestedArchiveBudget struct {
	entries  int
	expanded uint64
}

func treeFileLimit(name string) int64 {
	if isNestedPackageArchive(name) {
		return maxNestedArchiveBytes
	}
	return fileLimit(name)
}

// scanFile applies a shared archive budget to a set of files.
func (budget *nestedArchiveBudget) scanFile(ctx context.Context, name string, data []byte, oversized bool, result *Result) error {
	if oversized || !isNestedPackageArchive(name) {
		return analyzeFile(ctx, name, data, oversized, result)
	}
	// Charge the outer member too, as walkArchive already does for nested members.
	if uint64(len(data)) > budget.expanded {
		return errors.New("package archives exceed the shared scan budget")
	}
	budget.expanded -= uint64(len(data))
	if err := analyzeArchiveMember(ctx, name, name, data, true, 0, &budget.entries, &budget.expanded, result); err != nil {
		return err
	}
	if recordCount(*result) > maxResultRecords {
		return errors.New("scan results exceed the record limit")
	}
	return nil
}

// Archive scans supported package and archive formats without extracting them.
func Archive(ctx context.Context, filename string) (Result, error) {
	lower := strings.ToLower(filename)
	switch {
	case strings.HasSuffix(lower, ".squashfs"):
		return VMDisk(ctx, filename, "/usr/sbin/debugfs")
	case strings.HasSuffix(lower, ".egg"):
		return scanPythonEgg(ctx, filename)
	case strings.HasSuffix(lower, ".conda"):
		return scanCondaArchive(ctx, filename)
	case strings.HasSuffix(lower, ".cpio"), strings.HasSuffix(lower, ".cpio.gz"), strings.HasSuffix(lower, ".cpio.zst"), strings.HasSuffix(lower, ".cpio.xz"), strings.HasSuffix(lower, ".cpio.lzma"), strings.HasSuffix(lower, ".cpio.bz2"):
		return scanCPIOArchive(ctx, filename)
	case strings.HasSuffix(lower, ".rpm"):
		return RPMArtifact(ctx, filename)
	case strings.HasSuffix(lower, ".ipk"):
		return scanIPKArchive(ctx, filename)
	case strings.HasSuffix(lower, ".apk"):
		return scanAPKArchive(ctx, filename)
	case strings.HasSuffix(lower, ".gem"):
		return scanGemArchive(ctx, filename)
	case strings.HasSuffix(lower, ".deb"), strings.HasSuffix(lower, ".udeb"), strings.HasSuffix(lower, ".ddeb"):
		return scanBinaryPackageArchive(ctx, filename, "deb")
	case strings.HasSuffix(lower, ".crate"), strings.HasSuffix(lower, ".tar"), strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"), strings.HasSuffix(lower, ".tar.bz2"), strings.HasSuffix(lower, ".tbz2"), strings.HasSuffix(lower, ".tar.xz"), strings.HasSuffix(lower, ".tar.lzma"), strings.HasSuffix(lower, ".txz"), strings.HasSuffix(lower, ".tar.zst"), strings.HasSuffix(lower, ".tzst"):
		return scanTarArchive(ctx, filename)
	case strings.HasSuffix(lower, ".nupkg"), strings.HasSuffix(lower, ".snupkg"):
		return scanNuGetArchive(ctx, filename)
	default:
		return scanArchive(ctx, filename, nil)
	}
}

func scanArchive(ctx context.Context, filename string, observe func(string, []byte)) (Result, error) {
	result := Result{SchemaVersion: 1, Packages: []Package{}, Findings: []Finding{}}
	file, err := openRegular(filename)
	if err != nil {
		return Result{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 128<<20 {
		return Result{}, errors.New("expected a regular ZIP archive of at most 128 MiB")
	}
	reader, err := zip.NewReader(file, info.Size())
	if err != nil {
		return Result{}, fmt.Errorf("invalid ZIP archive: %w", err)
	}
	entries, remaining := maxZIPScanEntries, uint64(maxZIPExpandedBytes)
	var metadata *osInventoryMetadata
	var sourceDistributionRoot string
	if observe == nil {
		metadata = &osInventoryMetadata{}
		if base := filepath.Base(filename); strings.EqualFold(filepath.Ext(base), ".zip") {
			sourceDistributionRoot = strings.TrimSuffix(base, filepath.Ext(base))
		}
	}
	if err := walkArchive(ctx, reader, "", sourceDistributionRoot, 0, &entries, &remaining, &result, observe, metadata); err != nil {
		return Result{}, err
	}
	if metadata != nil {
		if err := metadata.addTo(ctx, &result); err != nil {
			return Result{}, err
		}
		metadata.npmGraph.apply(&result, true)
	}
	return result, nil
}

func walkArchive(ctx context.Context, reader *zip.Reader, prefix, sourceDistributionRoot string, depth int, entryBudget *int, remaining *uint64, result *Result, observe func(string, []byte), metadata *osInventoryMetadata) error {
	*entryBudget -= len(reader.File)
	if *entryBudget < 0 {
		return errors.New("ZIP archive exceeds the entry limit")
	}

	seen := make(map[string]bool)
	var sdistPackage *Package
	for _, entry := range reader.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := entry.Name
		if !entry.Mode().IsRegular() {
			continue
		}
		if name == "." || name == ".." || strings.HasPrefix(name, "../") || path.IsAbs(name) ||
			path.Clean(name) != name || strings.ContainsAny(name, "\\\x00") {
			return errors.New("ZIP archive contains an invalid entry path")
		}
		if seen[name] {
			return errors.New("ZIP archive contains duplicate regular entry paths")
		}
		seen[name] = true
		if excludedPath(name) && installedNPMName(name) == "" {
			continue
		}
		location := prefix + name
		limit := fileLimit(name)
		nested := isNestedPackageArchive(name)
		inventory := metadata != nil && artifactInventoryPath(name)
		if nested {
			limit = maxNestedArchiveBytes
		} else if inventory {
			limit = osInventoryLimit(name)
		}
		if entry.UncompressedSize64 > uint64(limit) {
			if inventory {
				return fmt.Errorf("OS inventory metadata %q exceeds the size limit", name)
			}
			if nested {
				result.SkippedLarge++
				continue
			}
			if err := analyzeFile(ctx, location, nil, true, result); err != nil {
				return err
			}
			continue
		}
		if entry.UncompressedSize64 > *remaining {
			return errors.New("ZIP archive exceeds the expanded scan budget")
		}
		stream, err := entry.Open()
		if err != nil {
			return fmt.Errorf("%q: %w", name, err)
		}
		data, err := io.ReadAll(io.LimitReader(stream, int64(entry.UncompressedSize64)+1))
		stream.Close()
		if err != nil || uint64(len(data)) != entry.UncompressedSize64 {
			return fmt.Errorf("%q: invalid ZIP entry contents", name)
		}
		*remaining -= uint64(len(data))
		if inventory {
			if err := metadata.store(name, data); err != nil {
				return err
			}
		}
		if metadata != nil {
			metadata.npmGraph.observeArtifact(name, data, false)
		}
		if metadata != nil && isNPMTreeMetadata(name) {
			if err := metadata.npm.store(name, data); err != nil {
				return err
			}
			if installedNPMName(name) != "" {
				continue
			}
		}
		if sourceDistributionRoot != "" && name == sourceDistributionRoot+"/PKG-INFO" {
			if pkg, ok := pythonSourceArchivePackage(name, data); ok {
				sdistPackage = &pkg
			}
		}
		if observe != nil {
			observe(name, data)
		}
		if err := analyzeArchiveMember(ctx, name, location, data, nested, depth, entryBudget, remaining, result); err != nil {
			return err
		}
	}
	if sdistPackage != nil {
		result.Packages = slices.DeleteFunc(result.Packages, func(pkg Package) bool {
			source := pkg.Source
			pkg.Source = sdistPackage.Source
			return pkg == *sdistPackage && strings.HasPrefix(source, sourceDistributionRoot+"/") &&
				strings.HasSuffix(source, ".egg-info/PKG-INFO")
		})
		if recordCount(*result) >= maxResultRecords {
			return errors.New("Python source inventory exceeds the scan record limit")
		}
		result.Packages = append(result.Packages, *sdistPackage)
	}
	return nil
}

func analyzeArchiveMember(ctx context.Context, name, location string, data []byte, nested bool, depth int, entryBudget *int, remaining *uint64, result *Result) error {
	if npmName := installedNPMName(name); npmName != "" {
		return appendInstalledNPM(result, npmName, location, data)
	}
	if nested {
		if depth >= 3 {
			return fmt.Errorf("%q: nested package archive depth exceeds the limit", location)
		}
		child, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return fmt.Errorf("%q: invalid nested package archive: %w", location, err)
		}
		prefix := location + "!/"
		var observe func(string, []byte)
		var appendPackage func(*Result, string) error
		switch strings.ToLower(path.Ext(name)) {
		case ".nupkg", ".snupkg":
			var manifest nugetManifest
			observe = manifest.observe
			appendPackage = manifest.appendTo
		case ".egg":
			var manifest eggManifest
			observe = manifest.observe
			appendPackage = manifest.appendTo
		}
		if err := walkArchive(ctx, child, prefix, "", depth+1, entryBudget, remaining, result, observe, nil); err != nil {
			return err
		}
		if appendPackage != nil {
			if err := appendPackage(result, prefix); err != nil {
				return fmt.Errorf("%q: %w", location, err)
			}
		}
		return nil
	}
	if pkg, ok := mavenArchiveIdentity(name, data); ok {
		pkg.Source = location
		result.Packages = append(result.Packages, pkg)
	}
	return analyzeFile(ctx, location, data, false, result)
}

func isNestedPackageArchive(filename string) bool {
	switch strings.ToLower(path.Ext(filename)) {
	case ".jar", ".war", ".ear", ".aar", ".whl", ".egg", ".nupkg", ".snupkg":
		return true
	default:
		return false
	}
}

func mavenArchiveIdentity(filename string, data []byte) (Package, bool) {
	metadataPath := filename
	for _, prefix := range []string{"WEB-INF/classes/", "BOOT-INF/classes/"} {
		if relative, found := strings.CutPrefix(filename, prefix); found {
			metadataPath = relative
			break
		}
	}
	parts := strings.Split(metadataPath, "/")
	if len(parts) != 5 || parts[0] != "META-INF" || parts[1] != "maven" || parts[4] != "pom.properties" ||
		!mavenCoordinate.MatchString(parts[2]) || !mavenCoordinate.MatchString(parts[3]) || len(data) > 16384 {
		return Package{}, false
	}
	fields := make(map[string]string)
	for line := range strings.SplitSeq(string(data), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		key = strings.TrimSpace(key)
		if ok && (key == "groupId" || key == "artifactId" || key == "version") {
			if _, duplicate := fields[key]; duplicate {
				return Package{}, false
			}
			fields[key] = strings.TrimSpace(value)
		}
	}
	if fields["groupId"] != parts[2] || fields["artifactId"] != parts[3] || !mavenVersion.MatchString(fields["version"]) {
		return Package{}, false
	}
	return Package{Ecosystem: "maven", Name: parts[2] + ":" + parts[3], Version: fields["version"], Source: filename}, true
}
