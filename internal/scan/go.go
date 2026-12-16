package scan

import (
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"
)

var goToolchainVersion = regexp.MustCompile(`^go(\d+\.\d+)(?:\.(\d+))?(?:(beta|rc)(\d+))?$`)

func GoBinary(filename string) (Result, error) {
	result := Result{SchemaVersion: 1, Packages: []Package{}, Findings: []Finding{}}
	file, err := openRegular(filename)
	if err != nil {
		return Result{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return Result{}, err
	}
	if !info.Mode().IsRegular() {
		return Result{}, errors.New("Go executable must be a regular file")
	}
	binary, err := buildinfo.Read(file)
	if err != nil {
		return Result{}, fmt.Errorf("read Go executable build information: %w", err)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return Result{}, err
	}
	hash := sha256.New()
	size, err := io.Copy(hash, io.LimitReader(file, info.Size()+1))
	if err != nil || size != info.Size() {
		return Result{}, errors.New("could not hash a stable Go executable")
	}
	result.ArtifactSHA256 = fmt.Sprintf("%x", hash.Sum(nil))
	source := filepath.Base(filename)
	if version := goRelease(binary.GoVersion); version != "" {
		result.Packages = append(result.Packages, Package{Ecosystem: "go", Name: "stdlib", Version: version, Source: source})
	}
	for _, module := range append(binary.Deps, &binary.Main) {
		if module.Replace != nil {
			module = module.Replace
		}
		if pkg, ok := goPackage(module.Path, module.Version, source); ok {
			result.Packages = append(result.Packages, pkg)
		}
	}
	if recordCount(result) > maxResultRecords {
		return Result{}, errors.New("Go executable inventory exceeds the record limit")
	}
	return result, nil
}

func goRelease(value string) string {
	parts := goToolchainVersion.FindStringSubmatch(value)
	if parts == nil {
		return ""
	}
	patch := parts[2]
	if patch == "" {
		patch = "0"
	}
	version := parts[1] + "." + patch
	if parts[3] != "" {
		version += "-" + parts[3] + "." + parts[4]
	}
	return version
}

func goPackage(name, version, source string) (Package, bool) {
	if name == "" || !strings.HasPrefix(version, "v") {
		return Package{}, false
	}
	normalized := strings.TrimPrefix(version, "v")
	if _, valid := parseSemver(normalized); !valid {
		return Package{}, false
	}
	return Package{Ecosystem: "go", Name: name, Version: normalized, Source: source}, true
}

func goVendor(data []byte, source string) ([]Package, error) {
	var packages []Package
	seen := make(map[packageVersion]bool)
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		header, found := bytes.CutPrefix(line, []byte("# "))
		if !found {
			continue
		}
		fields := strings.Fields(string(header))
		if len(fields) < 2 || fields[1] == "=>" {
			continue
		}
		name, version := fields[0], fields[1]
		if len(fields) > 2 {
			if fields[2] != "=>" || len(fields) < 4 || len(fields) > 5 {
				return nil, errors.New("invalid Go vendor module header")
			}
			if len(fields) == 4 {
				continue
			}
			name, version = fields[3], fields[4]
		}
		pkg, valid := goPackage(name, version, source)
		if !valid {
			return nil, errors.New("invalid Go vendor package version")
		}
		key := packageVersion{pkg.Ecosystem, pkg.Name, pkg.Version}
		if !seen[key] {
			seen[key] = true
			packages = append(packages, pkg)
		}
	}
	return packages, nil
}

func isGoVendor(source string) bool {
	return source == "vendor/modules.txt" || strings.HasSuffix(source, "/vendor/modules.txt")
}
