// Package scan inventories local source trees without network access.
package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"sentra/internal/evidence"
)

const (
	maxSourceBytes   = 1 << 20
	maxLockBytes     = 16 << 20
	maxResultRecords = 200_000
)

type Package struct {
	Ecosystem    string `json:"ecosystem"`
	Name         string `json:"name"`
	Version      string `json:"version"`
	Source       string `json:"source"`
	License      string `json:"declared_license,omitempty"`
	Architecture string `json:"architecture,omitempty"`
	RPMModule    string `json:"rpm_module,omitempty"`
}

type Finding struct {
	Rule string `json:"rule"`
	Path string `json:"path"`
	Line int    `json:"line"`
}

type Result struct {
	terraformRedirects        *terraformRedirectIndex
	terraformS3               *terraformS3Index
	sbomVEX                   *sbomVEXScope
	imageVEXRepository        string
	NuGetCacheRoots           []string                  `json:"nuget_cache_roots,omitempty"`
	OCIRepositoryNotices      []OCIRepositoryNotice     `json:"oci_repository_notices,omitempty"`
	Mobile                    []MobileArtifact          `json:"mobile,omitempty"`
	SchemaVersion             int                       `json:"schema_version"`
	Packages                  []Package                 `json:"packages"`
	Licenses                  []LicenseDeclaration      `json:"licenses,omitempty"`
	Findings                  []Finding                 `json:"findings"`
	Vulnerabilities           *[]Vulnerability          `json:"vulnerabilities,omitempty"`
	Misconfigurations         []Misconfiguration        `json:"misconfigurations,omitempty"`
	UnsupportedAdvisoryRanges int                       `json:"unsupported_advisory_ranges,omitempty"`
	ImageManifest             string                    `json:"image_manifest_digest,omitempty"`
	ImageVerification         *evidence.VerifiedImage   `json:"image_verification,omitempty"`
	ArtifactSHA256            string                    `json:"artifact_sha256,omitempty"`
	Runtime                   *RuntimeMatch             `json:"runtime,omitempty"`
	AdvisoryRelease           *evidence.VerifiedRelease `json:"advisory_release,omitempty"`
	AdvisorySyncedAt          *time.Time                `json:"advisory_synced_at,omitempty"`
	AdvisoryDigest            string                    `json:"advisory_sha256,omitempty"`
	SkippedPythonSources      int                       `json:"skipped_python_sources,omitempty"`
	SkippedComponents         int                       `json:"skipped_components,omitempty"`
	SkippedLarge              int                       `json:"skipped_large_files"`
}

var rules = []secretRule{
	{id: "private-key", pattern: regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`)},
	{id: "github-token", pattern: regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{70,255})\b`)},
	{id: "aws-access-key-id", pattern: regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`)},
}

func Directory(ctx context.Context, root string) (Result, error) {
	return walkDirectory(ctx, root, false, false)
}

func RootFS(ctx context.Context, root string) (Result, error) {
	return walkDirectory(ctx, root, true, false)
}

// Infrastructure scans supported configuration files or directories.
func Infrastructure(ctx context.Context, root string) (Result, error) {
	return walkDirectory(ctx, root, false, true)
}

func walkDirectory(ctx context.Context, root string, inventoryOS, configurationOnly bool) (Result, error) {
	var osMetadata osInventoryMetadata
	var workspaces []string
	var npmGraph npmSBOMInput
	installedNuGet := make(map[string]Package)
	budget := nestedArchiveBudget{maxZIPScanEntries, maxZIPExpandedBytes}
	result := Result{SchemaVersion: 1, Packages: []Package{}, Findings: []Finding{}}
	result.terraformRedirects = &terraformRedirectIndex{}
	result.terraformS3 = &terraformS3Index{}
	info, err := os.Stat(root)
	if err != nil {
		return Result{}, err
	}
	relativeTo := root
	if !info.IsDir() {
		if !configurationOnly {
			return Result{}, errors.New("scan target must be a directory")
		}
		if !info.Mode().IsRegular() || !iacSourcePath(root) {
			return Result{}, errors.New("IaC target must be a directory or a regular .tf, .json, .yaml, or .yml file")
		}
		relativeTo = filepath.Dir(root)
	}
	err = filepath.WalkDir(root, func(filename string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.IsDir() {
			if filename != root && (entry.Name() == ".git" || (!inventoryOS && entry.Name() == "node_modules")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		relative, err := filepath.Rel(relativeTo, filename)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		if !inventoryOS && !configurationOnly && path.Base(relative) == pnpmWorkspaceMarker {
			workspaces = append(workspaces, path.Dir(relative))
		}
		var npmName string
		if inventoryOS && excludedPath(relative) {
			npmName = installedNPMName(relative)
			if npmName == "" {
				return nil
			}

		}
		if configurationOnly && !iacSourcePath(relative) {
			return nil
		}
		limit := treeFileLimit(relative)
		if configurationOnly {
			limit = maxSourceBytes
		}
		if inventoryOS && artifactInventoryPath(relative) {
			limit = osInventoryLimit(relative)
		}
		data, oversized, err := readFile(filename, entry, limit)
		if err != nil {
			return fmt.Errorf("%q: %w", relative, err)
		}
		if inventoryOS {
			npmGraph.observeArtifact(relative, data, oversized)
		}
		if !configurationOnly && !inventoryOS {
			npmGraph.observe(relative, data, oversized)
			if !oversized && isNuGetCacheDiscoveryMetadata(relative) {
				if err := osMetadata.store(relative, data); err != nil {
					return err
				}
			}
			id, version, installed, err := nugetCacheLocation(filename)
			if err != nil {
				return fmt.Errorf("inspect NuGet cache entry %q: %w", relative, err)
			}
			if installed && !oversized {
				pkg, err := readNuGetCachePackage(relative, id, version, data)
				if err != nil {
					return err
				}
				if recordCount(result) >= maxResultRecords {
					return errors.New("NuGet cache inventory exceeds the scan record limit")
				}
				result.Packages = append(result.Packages, pkg)
				bundle := path.Join(path.Dir(relative), id+"."+strings.ToLower(filepath.Base(filepath.Dir(filename)))+".nupkg")
				installedNuGet[bundle] = pkg
			}
		}
		if inventoryOS && !oversized && isNPMTreeMetadata(relative) {
			if err := osMetadata.npm.store(relative, data); err != nil {
				return err
			}
		}
		if npmName != "" {
			if oversized {
				result.SkippedLarge++
			}
			return nil
		}
		if inventoryOS && artifactInventoryPath(relative) {
			if oversized {
				return fmt.Errorf("OS inventory metadata %q exceeds the size limit", relative)
			}
			if err := osMetadata.store(relative, data); err != nil {
				return err
			}
		}
		if configurationOnly {
			if oversized {
				result.SkippedLarge++
				return nil
			}
			if err := analyzeIaC(relative, data, &result); err != nil {
				return err
			}
			if recordCount(result) > maxResultRecords {
				return errors.New("scan results exceed the record limit")
			}
			return nil
		}
		return budget.scanFile(ctx, relative, data, oversized, &result)
	})
	if err != nil {
		return Result{}, err
	}
	if err := result.terraformRedirects.finish(&result); err != nil {
		return Result{}, err
	}
	result.terraformRedirects = nil
	if err := result.terraformS3.finish(&result); err != nil {
		return Result{}, err
	}
	result.terraformS3 = nil
	if configurationOnly {
		return result, nil
	}
	if inventoryOS {
		if err := osMetadata.addTo(ctx, &result); err != nil {
			return Result{}, err
		}
	} else if err := addLocalWorkspaceInventory(ctx, root, workspaces, &result); err != nil {
		return Result{}, err
	}
	if len(installedNuGet) > 0 {
		result.Packages = deduplicateNuGetCachePackages(result.Packages, installedNuGet)
		if err := reportConfiguredNuGetCacheRoots(ctx, &result, installedNuGet,
			func(name string) []byte { return osMetadata.files[name] }, slices.Sorted(maps.Keys(osMetadata.files))); err != nil {
			return Result{}, err
		}
	}
	npmGraph.apply(&result, inventoryOS)
	return result, nil
}

func iacSourcePath(filename string) bool {
	switch path.Ext(filename) {
	case ".json", ".yaml", ".yml", ".tf":
		return true
	default:
		return false
	}
}

func isNPMLock(filename string) bool {
	base := path.Base(filename)
	return base == "package-lock.json" || base == "npm-shrinkwrap.json"
}

func fileLimit(filename string) int64 {
	if isNPMLock(filename) || isGoVendor(filename) || isPythonMetadata(filename) || additionalLockfile(filename) {
		return maxLockBytes
	}
	return maxSourceBytes
}

func analyzeFile(ctx context.Context, filename string, data []byte, oversized bool, result *Result) error {
	if oversized {
		if isNPMLock(filename) || isGoVendor(filename) || isPythonMetadata(filename) || additionalLockfile(filename) {
			return fmt.Errorf("%q exceeds the package manifest size limit", filename)
		}
		result.SkippedLarge++
		return nil
	}
	if isNPMLock(filename) {
		packages, err := npmPackages(data, filename)
		if err != nil {
			return fmt.Errorf("%q: %w", filename, err)
		}
		result.Packages = append(result.Packages, packages...)
	}
	if additionalLockfile(filename) {
		packages, err := additionalPackages(filename, data)
		if err != nil {
			return fmt.Errorf("%q: %w", filename, err)
		}
		result.Packages = append(result.Packages, packages...)
	}
	if isGoVendor(filename) {
		packages, err := goVendor(data, filename)
		if err != nil {
			return fmt.Errorf("%q: %w", filename, err)
		}
		result.Packages = append(result.Packages, packages...)
	}
	if isPythonMetadata(filename) {
		pkg, err := pythonPackage(data, filename)
		if err != nil {
			return fmt.Errorf("%q: %w", filename, err)
		}
		result.Packages = append(result.Packages, pkg)
	}
	if !isNPMLock(filename) {
		if err := analyzeIaC(filename, data, result); err != nil {
			return err
		}
	}
	if !bytes.ContainsRune(data, 0) {
		result.Licenses = append(result.Licenses, licenseDeclarations(filename, data)...)
		if err := findSecrets(ctx, data, filename, result); err != nil {
			return err
		}
	}
	if recordCount(*result) > maxResultRecords {
		return errors.New("scan results exceed the record limit")
	}
	return nil
}

func readFile(filename string, entry fs.DirEntry, limit int64) ([]byte, bool, error) {
	before, err := entry.Info()
	if err != nil {
		return nil, false, err
	}
	if !before.Mode().IsRegular() {
		return nil, false, errors.New("file type changed during scan")
	}
	if before.Size() > limit {
		return nil, true, nil
	}
	file, err := openRegular(filename)
	if err != nil {
		return nil, false, err
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil {
		return nil, false, err
	}
	if !after.Mode().IsRegular() || !os.SameFile(before, after) {
		return nil, false, errors.New("file changed during scan")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	return data, int64(len(data)) > limit, err
}

func npmPackages(data []byte, source string) ([]Package, error) {
	var lock struct {
		Version      int                            `json:"lockfileVersion"`
		Dependencies map[string]npmLegacyDependency `json:"dependencies"`
		Packages     map[string]struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Link    bool   `json:"link"`
			License string `json:"license"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, errors.New("invalid npm lockfile JSON or schema")
	}
	if lock.Version == 1 {
		return npmLegacyPackages(lock.Dependencies, source)
	}
	if (lock.Version != 2 && lock.Version != 3) || lock.Packages == nil {
		return nil, errors.New("expected a supported npm lockfile with dependency inventory")
	}
	packages := make([]Package, 0, len(lock.Packages))
	seen := make(map[[2]string]int)
	for location, item := range lock.Packages {
		dependencyPath := "/" + location
		index := strings.LastIndex(dependencyPath, "/node_modules/")
		if item.Link || item.Version == "" || index < 0 {
			continue
		}
		name := item.Name
		if name == "" {
			name = dependencyPath[index+len("/node_modules/"):]
		}
		if name == "" || path.Clean(name) != name {
			return nil, errors.New("invalid package name in npm lockfile")
		}
		key := [2]string{name, item.Version}
		if index, exists := seen[key]; exists {
			if packages[index].License != item.License {
				packages[index].License = ""
			}
			continue
		}
		seen[key] = len(packages)
		packages = append(packages, Package{Ecosystem: "npm", Name: name, Version: item.Version, Source: source, License: item.License})
	}
	sortPackages(packages)
	return packages, nil
}

type npmLegacyDependency struct {
	Version      string                         `json:"version"`
	Dependencies map[string]npmLegacyDependency `json:"dependencies"`
}

func npmLegacyPackages(dependencies map[string]npmLegacyDependency, source string) ([]Package, error) {
	seen := make(map[[2]string]bool)
	var packages []Package
	pending := []map[string]npmLegacyDependency{dependencies}
	for len(pending) > 0 {
		items := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		for name, item := range items {
			if len(item.Dependencies) > 0 {
				pending = append(pending, item.Dependencies)
			}
			version := item.Version
			if alias, ok := strings.CutPrefix(version, "npm:"); ok {
				if split := strings.LastIndex(alias, "@"); split > 0 {
					name, version = alias[:split], alias[split+1:]
				}
			}
			if _, valid := parseSemver(version); !valid || name == "" || path.Clean(name) != name {
				continue
			}
			key := [2]string{name, version}
			if !seen[key] {
				if len(packages) == maxResultRecords {
					return nil, errors.New("npm inventory exceeds the record limit")
				}
				seen[key] = true
				packages = append(packages, Package{Ecosystem: "npm", Name: name, Version: version, Source: source})
			}
		}
	}
	sortPackages(packages)
	return packages, nil
}

func sortPackages(packages []Package) {
	slices.SortFunc(packages, func(a, b Package) int {
		if order := strings.Compare(a.Name, b.Name); order != 0 {
			return order
		}
		return strings.Compare(a.Version, b.Version)
	})
}

func recordCount(result Result) int {
	return len(result.Packages) + len(result.Findings) + len(result.Misconfigurations) + len(result.Licenses)
}

func findSecrets(ctx context.Context, data []byte, source string, result *Result) error {
	applicable := rules
	if custom, _ := ctx.Value(secretRulesKey{}).([]secretRule); len(custom) != 0 {
		applicable = make([]secretRule, 0, len(rules)+len(custom))
		applicable = append(applicable, rules...)
		for _, rule := range custom {
			if rule.path == nil || rule.path.MatchString(source) {
				applicable = append(applicable, rule)
			}
		}
	}
	for line := 1; len(data) > 0; line++ {
		current, remainder, _ := bytes.Cut(data, []byte{'\n'})
		data = remainder
		for _, rule := range applicable {
			if match := rule.pattern.FindIndex(current); match != nil && match[0] != match[1] {
				if len(result.Findings) == maxResultRecords {
					return errors.New("potential credential findings exceed the record limit")
				}
				result.Findings = append(result.Findings, Finding{Rule: rule.id, Path: source, Line: line})
			}
		}
	}
	return nil
}
