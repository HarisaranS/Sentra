package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const maxRPMDatabaseBytes = 64 << 20
const rpmQueryFormat = `%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{LICENSE}\t%{MODULARITYLABEL}\n`

const rpmArtifactQueryFormat = `%{NAME}	%{EPOCHNUM}	%{VERSION}	%{RELEASE}	%|SOURCEPACKAGE?{%|NOSOURCE?{nosrc}:{%|NOPATCH?{nosrc}:{src}|}|}:{%{ARCH}}|	%{LICENSE}	%{MODULARITYLABEL}
`

var sourceRHELRelease = regexp.MustCompile(`^(?:6|7|8|9|10)(?:\.[0-9]{1,2})?$`)

func AddSourceRPMRHELScope(result *Result, release string) error {
	if !sourceRHELRelease.MatchString(release) || len(result.Packages) != 1 ||
		result.Packages[0].Ecosystem != "rpm" || !isSourceRPMArch(result.Packages[0].Architecture) {
		return errors.New("source RPM release requires a standalone source RPM and explicit RHEL release")
	}
	result.Packages[0].Ecosystem = "rpm:rhel:" + release
	return nil
}

var rpmDatabases = []struct{ filename, backend string }{
	{"rpmdb.sqlite", "sqlite"},
	{"Packages.db", "ndb"},
	{"Packages", "bdb_ro"},
}

var rpmLocations = []string{"usr/lib/sysimage/rpm", "var/lib/rpm"}
var rpmIdentity = regexp.MustCompile(`^[A-Za-z0-9_+.%~-]{1,255}$`)
var rpmVersion = regexp.MustCompile(`^[A-Za-z0-9._+~^]{1,255}$`)
var rpmIndexNotice = regexp.MustCompile(`^warning: Generating [0-9]+ missing index\(es\), please wait\.\.\.$`)
var rpmReleaseIdentity = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// RPMArtifact inventories the package header without installing it.
func RPMArtifact(ctx context.Context, filename string) (Result, error) {
	file, err := openRegular(filename)
	if err != nil {
		return Result{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return Result{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > 256<<20 {
		return Result{}, errors.New("expected a regular RPM file up to 256 MiB")
	}
	var magic [4]byte
	if _, err := file.ReadAt(magic[:], 0); err != nil || magic != [4]byte{0xed, 0xab, 0xee, 0xdb} {
		return Result{}, errors.New("invalid RPM file header")
	}
	data, diagnostic, err := boundedArtifactCommand(ctx, "/usr/bin/rpm", []*os.File{file}, 16<<10,
		"--noplugins", "--nosignature", "--nodigest", "-qp", "--queryformat", rpmArtifactQueryFormat, "/proc/self/fd/3")
	if err != nil || diagnostic != "" {
		return Result{}, fmt.Errorf("read RPM package header: %v %s", err, strings.TrimSpace(diagnostic))
	}
	packages, err := parseRPMPackages(data, filepath.Base(filename), "", "")
	if err != nil {
		return Result{}, err
	}
	if len(packages) != 1 {
		return Result{}, errors.New("expected one RPM package identity")
	}
	return Result{SchemaVersion: 1, Packages: packages, Findings: []Finding{}}, nil
}

func isRPMEcosystem(value string) bool {
	return value == "rpm" || strings.HasPrefix(value, "rpm:")
}

// rpmModuleStream removes the build version while retaining context. Modules
// in different contexts can have different dependency stacks and fixes.
func rpmModuleStream(label string) (string, bool) {
	parts := strings.Split(label, ":")
	if len(parts) != 4 || !numeric(parts[2]) || parts[2] == "" {
		return "", false
	}
	stream := strings.Join([]string{parts[0], parts[1], parts[3]}, ":")
	return stream, validRPMModuleStream(stream)
}

func validRPMModuleStream(stream string) bool {
	parts := strings.Split(stream, ":")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if !rpmIdentity.MatchString(part) {
			return false
		}
	}
	return true
}

func rpmMetadataPath(name string) bool {
	if !slices.Contains(rpmLocations, path.Dir(name)) {
		return false
	}
	switch path.Base(name) {
	case "rpmdb.sqlite", "rpmdb.sqlite-wal", "Packages.db", "Packages":
		return true
	}
	return false
}

func rpmPackages(ctx context.Context, metadata func(string) []byte, distro, release string) ([]Package, error) {
	for _, directory := range rpmLocations {
		for _, database := range rpmDatabases {
			source := path.Join(directory, database.filename)
			if raw := metadata(source); raw != nil {
				var wal []byte
				if database.backend == "sqlite" {
					wal = metadata(source + "-wal")
				}
				return queryRPM(ctx, database.backend, source, raw, wal, distro, release)
			}
		}
	}
	return nil, nil
}

func queryRPM(ctx context.Context, backend, source string, database, wal []byte, distro, release string) ([]Package, error) {
	if len(database) == 0 {
		return nil, fmt.Errorf("empty RPM database %q", source)
	}
	if backend == "sqlite" && !strings.HasPrefix(string(database[:min(len(database), 16)]), "SQLite format 3\x00") {
		return nil, fmt.Errorf("invalid SQLite RPM database header in %q", source)
	}
	directory, err := os.MkdirTemp("", "sentra-rpm-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(directory)
	filename := filepath.Join(directory, path.Base(source))
	if err := os.WriteFile(filename, database, 0600); err != nil {
		return nil, err
	}
	if len(wal) > 0 {
		if err := os.WriteFile(filename+"-wal", wal, 0600); err != nil {
			return nil, err
		}
	}
	data, diagnostic, err := boundedArtifactCommand(ctx, "/usr/bin/rpm", nil, 16<<20,
		"--noplugins", "--define", "_db_backend "+backend, "--dbpath", directory, "-qa",
		"--queryformat", rpmQueryFormat)
	diagnostic = rpmQueryDiagnostics(strings.TrimSpace(diagnostic), backend, directory)
	if err != nil || diagnostic != "" {
		return nil, fmt.Errorf("query RPM database %q with /usr/bin/rpm (%s): %v %s", source, backend, err, strings.TrimSpace(diagnostic))
	}
	return parseRPMPackages(data, source, distro, release)
}

// The staged database omits regenerable indexes. Report all other diagnostics,
// including an absent or corrupt primary Berkeley DB.
func rpmQueryDiagnostics(diagnostic, backend, directory string) string {
	if backend == "ndb" && rpmIndexNotice.MatchString(diagnostic) {
		return ""
	}
	if backend != "bdb_ro" {
		return diagnostic
	}
	var problems []string
	for line := range strings.SplitSeq(diagnostic, "\n") {
		file, prefix := strings.CutPrefix(line, "warning: could not open "+directory+"/")
		index, suffix := strings.CutSuffix(file, ": No such file or directory")
		if prefix && suffix && index != "Packages" && rpmIdentity.MatchString(index) {
			continue
		}
		problems = append(problems, line)
	}
	return strings.Join(problems, "\n")
}

func parseRPMPackages(data []byte, source, distro, release string) ([]Package, error) {
	ecosystem := "rpm"
	if rpmReleaseIdentity.MatchString(distro) && rpmReleaseIdentity.MatchString(release) {
		ecosystem += ":" + distro + ":" + release
	}
	var packages []Package
	for line := range strings.SplitSeq(strings.TrimSuffix(string(data), "\n"), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) > 0 && fields[0] == "gpg-pubkey" {
			continue
		}
		if (len(fields) != 6 && len(fields) != 7) || !rpmIdentity.MatchString(fields[0]) || !rpmVersion.MatchString(fields[2]) || !rpmVersion.MatchString(fields[3]) || !rpmIdentity.MatchString(fields[4]) {
			return nil, errors.New("invalid package identity in RPM query output")
		}
		epoch, err := strconv.ParseUint(fields[1], 10, 32)
		if err != nil {
			return nil, errors.New("invalid epoch in RPM query output")
		}
		if len(packages) >= maxResultRecords {
			return nil, errors.New("RPM inventory exceeds the scan record limit")
		}
		license := fields[5]
		if license == "(none)" {
			license = ""
		}
		if len(license) > 4096 || strings.ContainsAny(license, "\x00\r") {
			return nil, errors.New("invalid license in RPM query output")
		}
		var module string
		if len(fields) == 7 && fields[6] != "(none)" && fields[6] != "" {
			module = fields[6]
			if _, valid := rpmModuleStream(module); !valid {
				return nil, errors.New("invalid RPM modularity label")
			}
		}
		evr := fields[2] + "-" + fields[3]
		if epoch != 0 {
			evr = strconv.FormatUint(epoch, 10) + ":" + evr
		}
		packages = append(packages, Package{Ecosystem: ecosystem, Name: fields[0], Version: evr, Architecture: fields[4], License: license, Source: source, RPMModule: module})
	}
	slices.SortFunc(packages, func(a, b Package) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		if c := strings.Compare(a.Version, b.Version); c != 0 {
			return c
		}
		return strings.Compare(a.Architecture, b.Architecture)
	})
	return packages, nil
}
