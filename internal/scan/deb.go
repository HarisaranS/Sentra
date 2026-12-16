package scan

import (
	"errors"
	"path"
	"strings"
)

func osIdentity(release []byte) (string, string) {
	var distro, versionID string
	for _, line := range strings.Split(string(release), "\n") {
		key, value, _ := strings.Cut(line, "=")
		value = strings.Trim(strings.TrimSpace(value), "\"'")
		switch key {
		case "ID":
			distro = value
		case "VERSION_ID":
			versionID = value
		}
	}
	return distro, versionID
}

const dpkgStatusDirectory = "var/lib/dpkg/status.d"

func debEcosystem(distro, versionID string) string {
	if distro == "" || versionID == "" {
		return "deb"
	}
	return "deb:" + distro + ":" + versionID
}

func debPackages(raw []byte, distro, versionID string) ([]Package, error) {
	return controlStatusPackages(raw, debEcosystem(distro, versionID), dpkgStatus)
}

func isDebStatusFragment(name string) bool {
	if path.Clean(name) != name || path.Dir(name) != dpkgStatusDirectory {
		return false
	}
	base := path.Base(name)
	pkg, arch, qualified := strings.Cut(base, ":")
	return !strings.HasSuffix(base, ".md5sums") && validDebIdentifier(pkg) && (!qualified || validDebIdentifier(arch))
}

func controlStatusPackages(raw []byte, ecosystem, source string) ([]Package, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var packages []Package
	var name, version, status, architecture, license string
	for _, line := range strings.Split(string(raw)+"\n\n", "\n") {
		line = strings.TrimSuffix(line, "\r")
		key, value, _ := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		switch key {
		case "Package":
			name = value
		case "Version":
			version = value
		case "Architecture":
			architecture = value
		case "License":
			if ecosystem == "opkg" {
				license = value
			}
		case "Status":
			status = value
		case "":
			if line != "" {
				continue
			}
			words := strings.Fields(status)
			if len(words) == 3 && words[2] == "installed" {
				if name == "" || version == "" {
					return nil, errors.New("installed package status entry lacks a name or version: " + source)
				}
				packages = append(packages, Package{Ecosystem: ecosystem, Name: name, Version: version, Source: source, Architecture: architecture, License: license})
			}
			name, version, status, architecture, license = "", "", "", "", ""
		}
	}
	return packages, nil
}
