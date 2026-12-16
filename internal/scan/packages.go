package scan

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net/textproto"
	"path"
	"regexp"
	"strings"
)

const (
	apkInstalled = "lib/apk/db/installed"
	opkgStatus   = "usr/lib/opkg/status"
)

func osInventoryPath(name string) bool {
	switch name {
	case dpkgStatus, apkInstalled, opkgStatus, etcRelease, osRelease:
		return true
	default:
		return rpmMetadataPath(name)
	}
}

func osInventoryLimit(name string) int64 {
	if rpmMetadataPath(name) {
		return maxRPMDatabaseBytes
	}
	if name == dpkgStatus || name == apkInstalled || name == opkgStatus {
		return maxLockBytes
	}
	return maxSourceBytes
}

func inventoryPaths() []string {
	paths := []string{etcRelease, osRelease, dpkgStatus, apkInstalled, opkgStatus}
	for _, directory := range rpmLocations {
		for _, database := range rpmDatabases {
			paths = append(paths, directory+"/"+database.filename)
		}
		paths = append(paths, directory+"/rpmdb.sqlite-wal")
	}
	return paths
}

func addOSInventory(ctx context.Context, result *Result, metadata func(string) []byte) error {
	release := metadata(etcRelease)
	if release == nil {
		release = metadata(osRelease)
	}
	distro, version := osIdentity(release)
	debs, err := debPackages(metadata(dpkgStatus), distro, version)
	if err != nil {
		return err
	}
	apks, err := apkPackages(metadata(apkInstalled), distro, version)
	if err != nil {
		return err
	}
	opkgs, err := controlStatusPackages(metadata(opkgStatus), "opkg", opkgStatus)
	if err != nil {
		return err
	}
	rpms, err := rpmPackages(ctx, metadata, distro, version)
	if err != nil {
		return err
	}
	if recordCount(*result)+len(debs)+len(apks)+len(opkgs)+len(rpms) > maxResultRecords {
		return errors.New("OS inventory exceeds the scan record limit")
	}
	result.Packages = append(result.Packages, debs...)
	result.Packages = append(result.Packages, apks...)
	result.Packages = append(result.Packages, opkgs...)
	result.Packages = append(result.Packages, rpms...)
	return nil
}

func apkPackages(raw []byte, distro, version string) ([]Package, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if bytes.ContainsRune(raw, 0) {
		return nil, errors.New("unsupported binary APK installed database")
	}
	ecosystem := "apk"
	if distro == "alpine" {
		parts := strings.Split(version, ".")
		if len(parts) >= 2 {
			ecosystem = "apk:alpine:" + strings.Join(parts[:2], ".")
		}
	}
	var packages []Package
	var name, revision, license, architecture string
	for _, line := range strings.Split(string(raw)+"\n\n", "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			if name != "" || revision != "" {
				if name == "" || revision == "" {
					return nil, errors.New("incomplete package in APK installed database")
				}
				packages = append(packages, Package{Ecosystem: ecosystem, Name: name, Version: revision, Source: apkInstalled, License: license, Architecture: architecture})
			}
			name, revision, license, architecture = "", "", "", ""
			continue
		}
		key, value, _ := strings.Cut(line, ":")
		switch key {
		case "P":
			name = value
		case "V":
			revision = value
		case "L":
			license = value
		case "A":
			architecture = value
		}
	}
	if len(packages) == 0 && len(bytes.TrimSpace(raw)) != 0 {
		return nil, errors.New("no package records in APK installed database")
	}
	return packages, nil
}

func isPythonMetadata(filename string) bool {
	base, parent := path.Base(filename), path.Base(path.Dir(filename))
	return (base == "METADATA" && strings.HasSuffix(parent, ".dist-info")) ||
		(base == "PKG-INFO" && strings.HasSuffix(parent, ".egg-info")) || strings.HasSuffix(base, ".egg-info")
}

var pythonName = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$`)
var pythonNameSeparators = regexp.MustCompile(`[-_.]+`)

func pythonPackage(data []byte, filename string) (Package, error) {
	reader := textproto.NewReader(bufio.NewReader(bytes.NewReader(data)))
	headers, err := reader.ReadMIMEHeader()
	if err != nil || len(headers.Values("Name")) != 1 || len(headers.Values("Version")) != 1 {
		return Package{}, errors.New("invalid Python distribution metadata headers")
	}
	name, version := headers.Get("Name"), headers.Get("Version")
	if !pythonName.MatchString(name) || version == "" || strings.ContainsAny(version, " \t\n\r") {
		return Package{}, errors.New("invalid Python distribution name or version")
	}
	return Package{Ecosystem: "pypi", Name: normalizePythonName(name), Version: version, Source: filename,
		License: headers.Get("License-Expression")}, nil
}

func normalizePythonName(name string) string {
	return pythonNameSeparators.ReplaceAllString(strings.ToLower(name), "-")
}
