package scan

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"sentra/internal/evidence"
)

const maxAdvisoryBytes = 1536 << 20

type Vulnerability struct {
	VEX            *VEXAssessment `json:"vex,omitempty"`
	ID             string         `json:"id"`
	Package        Package        `json:"package"`
	Severity       string         `json:"severity"`
	Fixed          string         `json:"fixed_version,omitempty"`
	Risk           Risk           `json:"risk"`
	Waiver         *Waiver        `json:"waiver,omitempty"`
	Reachability   *Reachability  `json:"reachability,omitempty"`
	PythonSymbols  []string       `json:"python_symbols,omitempty"`
	RHELProductCPE string         `json:"rhel_product_cpe,omitempty"`
}

type AdvisoryOptions struct {
	Path            string
	PublicKey       string
	Signature       string
	ReleasePolicy   string
	RiskContext     RiskContext
	MaxAge          time.Duration
	RHELProductCPEs []string
}

type advisory struct {
	OCIRepositoryCPE          string          `json:"oci_repository_cpe,omitempty"`
	OCIRepositoryStatus       string          `json:"oci_repository_status,omitempty"`
	OCIRepositoryArchitecture string          `json:"oci_repository_architecture,omitempty"`
	OCITagArchitecture        string          `json:"oci_tag_architecture,omitempty"`
	ID                        string          `json:"id"`
	Ecosystem                 string          `json:"ecosystem"`
	Package                   string          `json:"package"`
	Versions                  []string        `json:"affected_versions,omitempty"`
	Ranges                    []advisoryRange `json:"npm_ranges,omitempty"`
	EcosystemRanges           []advisoryRange `json:"ecosystem_ranges,omitempty"`
	JSRRanges                 []advisoryRange `json:"jsr_ranges,omitempty"`
	PubRanges                 []advisoryRange `json:"pub_ranges,omitempty"`
	SwiftRanges               []advisoryRange `json:"swift_ranges,omitempty"`
	RPMCSAF                   bool            `json:"rpm_csaf,omitempty"`
	RPMProductCPE             string          `json:"rpm_product_cpe,omitempty"`
	VendorRPM                 bool            `json:"vendor_rpm,omitempty"`
	RPMArchitecture           string          `json:"rpm_architecture,omitempty"`
	RPMModule                 string          `json:"rpm_module,omitempty"`
	RPMExcludedVersions       []string        `json:"rpm_excluded_versions,omitempty"`
	RPMRanges                 []advisoryRange `json:"rpm_ranges,omitempty"`
	CrateRanges               []advisoryRange `json:"crate_ranges,omitempty"`
	GoRanges                  []advisoryRange `json:"go_ranges,omitempty"`
	Severity                  string          `json:"severity"`
	Fixed                     string          `json:"fixed_version,omitempty"`
	CVSS                      *float64        `json:"cvss,omitempty"`
	EPSS                      *float64        `json:"epss,omitempty"`
	KEV                       bool            `json:"kev,omitempty"`
	PythonSymbols             []string        `json:"python_symbols,omitempty"`
}

type advisoryDB struct {
	SchemaVersion     int          `json:"schema_version"`
	Advisories        []advisory   `json:"advisories"`
	SyncedAt          *time.Time   `json:"synced_at,omitempty"`
	Sources           []feedSource `json:"sources,omitempty"`
	UnsupportedRanges int          `json:"unsupported_ranges,omitempty"`
}

type packageVersion struct {
	ecosystem string
	name      string
	version   string
}

var advisoryID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

func MatchAdvisories(result *Result, options AdvisoryOptions) error {
	return MatchAdvisoriesContext(context.Background(), result, options)
}

func MatchAdvisoriesContext(ctx context.Context, result *Result, options AdvisoryOptions) error {
	if options.PublicKey == "" && options.Signature == "" && options.ReleasePolicy == "" {
		return matchAdvisoryStream(ctx, result, options)
	}
	data, err := readLocal(options.Path, maxAdvisoryBytes)
	if err != nil {
		return fmt.Errorf("read advisory database: %w", err)
	}
	if options.PublicKey != "" || options.Signature != "" {
		if err := verifyAdvisories(data, options); err != nil {
			return err
		}
	}
	if options.ReleasePolicy != "" {
		policy, err := evidence.ReadReleasePolicy(options.ReleasePolicy)
		if err != nil {
			return fmt.Errorf("read advisory release policy: %w", err)
		}
		release, err := evidence.VerifyReleaseBytes(ctx, data, policy)
		if err != nil {
			return fmt.Errorf("verify advisory release: %w", err)
		}
		result.AdvisoryRelease = &release
	}
	return matchAdvisoryData(result, data, options)
}

func matchAdvisoryData(result *Result, data []byte, options AdvisoryOptions) error {
	db, err := decodeAdvisories(data)
	if err != nil {
		return err
	}
	if err := checkAdvisoryAge(db.SyncedAt, options.MaxAge); err != nil {
		return err
	}
	if err := matchAdvisoryDBScoped(result, db, options.RiskContext, options.RHELProductCPEs); err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	result.AdvisoryDigest = hex.EncodeToString(sum[:])
	result.AdvisorySyncedAt = db.SyncedAt
	result.UnsupportedAdvisoryRanges = db.UnsupportedRanges
	return nil
}

func matchAdvisoryDB(result *Result, db advisoryDB, context RiskContext) error {
	return matchAdvisoryDBScoped(result, db, context, nil)
}

func matchAdvisoryDBScoped(result *Result, db advisoryDB, context RiskContext, productCPEs []string) error {
	var row int
	return matchAdvisoryRows(result, context, productCPEs, func() (*advisory, error) {
		if row == len(db.Advisories) {
			return nil, io.EOF
		}
		item := &db.Advisories[row]
		row++
		return item, nil
	})
}

func checkAdvisoryAge(syncedAt *time.Time, maxAge time.Duration) error {
	if maxAge > 0 {
		now := time.Now()
		if syncedAt == nil || syncedAt.After(now.Add(time.Minute)) || now.Sub(*syncedAt) > maxAge {
			return errors.New("advisory snapshot timestamp is missing, in the future, or older than --db-max-age")
		}
	}
	return nil
}

func matchAdvisoryRows(result *Result, context RiskContext, productCPEs []string, next func() (*advisory, error)) error {
	products := make(map[string]bool)
	extended := make(map[string]bool)
	for _, cpe := range productCPEs {
		scope := extendedRHELCPEScope(cpe)
		if scope == "" && !redHatProductCPE.MatchString(cpe) {
			return fmt.Errorf("invalid explicit RHEL product CPE %q", cpe)
		}
		products[cpe] = true
		if scope != "" && !isRHELAddOnCPE(cpe) {
			extended[scope] = true
		}
	}
	type packageIdentity struct {
		ecosystem, name string
	}
	neededVersions := make(map[packageVersion]bool)
	neededPackages := make(map[packageIdentity]bool)
	neededVendorPackages := make(map[packageIdentity]bool)
	for _, pkg := range result.Packages {
		key := installedVersion(pkg)
		neededVersions[key] = true
		neededPackages[packageIdentity{key.ecosystem, key.name}] = true
		if major := vendorRPMMajor(key.ecosystem); major != "" {
			neededVendorPackages[packageIdentity{major, key.name}] = true
		}
	}
	index := make(map[packageVersion][]*advisory)
	type rangeAdvisory struct {
		advisory *advisory
		bounds   versionRange
	}
	ranges := make(map[packageIdentity][]rangeAdvisory)
	type ecosystemRangeAdvisory struct {
		advisory *advisory
		bounds   orderedRange[ecosystemVersion]
	}
	nativeRanges := make(map[packageIdentity][]ecosystemRangeAdvisory)
	type rpmRangeAdvisory struct {
		advisory *advisory
		bounds   rpmBounds
		excluded []rpmEVR
	}
	rpmRanges := make(map[packageIdentity][]rpmRangeAdvisory)
	seen := make(map[struct {
		packageVersion
		id string
	}]struct{})
	var repositoryNotices []OCIRepositoryNotice
	repositories := make(map[string]map[string]bool)
	for _, pkg := range result.Packages {
		switch pkg.Ecosystem {
		case "oci", "oci-release", "oci-tag":
			if repositories[pkg.Name] == nil {
				repositories[pkg.Name] = make(map[string]bool)
			}
			repositories[pkg.Name][pkg.Architecture] = true
		}
	}

	for row := 0; ; row++ {
		item, err := next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if item.Ecosystem == "oci-repository" {
			status := item.OCIRepositoryStatus
			if !advisoryID.MatchString(item.ID) || !validOCIImageRepository(item.Package) || !redHatProductCPE.MatchString(item.OCIRepositoryCPE) ||
				(status != "known_affected" && status != "known_not_affected" && status != "conflicting") ||
				(item.OCIRepositoryArchitecture != "" && !ociPublisherArchitecture.MatchString(item.OCIRepositoryArchitecture)) {
				return fmt.Errorf("invalid OCI repository notice at advisory row %d", row+1)
			}
			arches := repositories[item.Package]
			if arches != nil && products[item.OCIRepositoryCPE] &&
				(item.OCIRepositoryArchitecture == "" || arches[item.OCIRepositoryArchitecture]) {
				if len(repositoryNotices) >= maxResultRecords {
					return errors.New("OCI repository notices exceed the record limit")
				}
				repositoryNotices = append(repositoryNotices, OCIRepositoryNotice{ID: item.ID, Repository: item.Package,
					ProductCPE: item.OCIRepositoryCPE, Status: status, Architecture: item.OCIRepositoryArchitecture})
			}
			continue
		}

		if !advisoryID.MatchString(item.ID) || item.Ecosystem == "" || item.Package == "" || len(item.Versions)+len(item.Ranges)+len(item.GoRanges)+len(item.CrateRanges)+len(item.RPMRanges)+len(item.SwiftRanges)+len(item.PubRanges)+len(item.JSRRanges)+len(item.EcosystemRanges) == 0 {
			return fmt.Errorf("invalid advisory at row %d", row+1)
		}
		if item.RPMModule != "" && (!isRPMEcosystem(item.Ecosystem) || !validRPMModuleStream(item.RPMModule) || len(item.RPMRanges) == 0 || len(item.Versions) > 0) {
			return fmt.Errorf("invalid modular RPM advisory at row %d", row+1)
		}
		if item.RPMCSAF {
			validScope := isRHELVendorScope(item.Ecosystem)
			if item.RPMProductCPE != "" {
				validScope = extendedRHELCPEScope(item.RPMProductCPE) == item.Ecosystem
			}
			if !validScope || !item.VendorRPM || (!csafBinaryArch(item.Ecosystem, item.RPMArchitecture) && !isSourceRPMArch(item.RPMArchitecture)) || len(item.RPMRanges) == 0 || len(item.Versions) > 0 {
				return fmt.Errorf("invalid Red Hat CSAF RPM scope at row %d", row+1)
			}
		} else if item.VendorRPM || item.RPMArchitecture != "" || item.RPMProductCPE != "" {
			rhel := isRHELVendorScope(item.Ecosystem)
			architecture := item.RPMArchitecture
			if item.RPMProductCPE != "" || !item.VendorRPM || len(item.RPMRanges) == 0 || len(item.Versions) > 0 ||
				(rhel && ((item.RPMModule == "" && architecture != "") || (item.RPMModule != "" && !rhelBinaryArch(architecture)))) ||
				(!rhel && (strings.HasPrefix(item.Ecosystem, "rpm:rhel:") || vendorRPMMajor(item.Ecosystem) != item.Ecosystem ||
					(architecture != "x86_64" && architecture != "noarch" && architecture != "i686"))) {
				return fmt.Errorf("invalid vendor RPM scope at row %d", row+1)
			}
		}
		if len(item.PythonSymbols) > 128 || (len(item.PythonSymbols) > 0 && item.Ecosystem != "pypi") {
			return fmt.Errorf("unexpected Python symbol list at advisory row %d", row+1)
		}
		for _, symbol := range item.PythonSymbols {
			if !pythonSymbol.MatchString(symbol) {
				return fmt.Errorf("invalid Python symbol at advisory row %d", row+1)
			}
		}
		switch item.Severity {
		case "critical", "high", "medium", "low", "unknown":
		default:
			return fmt.Errorf("invalid advisory severity at row %d", row+1)
		}
		if (item.CVSS != nil && (*item.CVSS < 0 || *item.CVSS > 10)) ||
			(item.EPSS != nil && (*item.EPSS < 0 || *item.EPSS > 1)) {
			return fmt.Errorf("out-of-range CVSS or EPSS at advisory row %d", row+1)
		}
		if (len(item.Ranges) > 0 && item.Ecosystem != "npm") || (len(item.GoRanges) > 0 && item.Ecosystem != "go") || (len(item.CrateRanges) > 0 && item.Ecosystem != "crates.io") || (len(item.RPMRanges) > 0 && !isRPMEcosystem(item.Ecosystem)) || (len(item.SwiftRanges) > 0 && item.Ecosystem != "swifturl") || (len(item.PubRanges) > 0 && item.Ecosystem != "pub") || (len(item.JSRRanges) > 0 && item.Ecosystem != "jsr") {
			return fmt.Errorf("unexpected ecosystem for version range at advisory row %d", row+1)
		}
		if len(item.EcosystemRanges) != 0 {
			parse := nativeEcosystemParser(item.Ecosystem)
			if parse == nil {
				return fmt.Errorf("unexpected ecosystem for native version range at advisory row %d", row+1)
			}
			name := item.Package
			if item.Ecosystem == "pypi" {
				name = normalizePythonName(name)
			}
			key := packageIdentity{item.Ecosystem, name}
			for _, constraint := range item.EcosystemRanges {
				bounds, valid := parseOrderedRange(constraint, parse, compareEcosystemVersions)
				if !valid {
					return fmt.Errorf("invalid native version range at advisory row %d", row+1)
				}
				if neededPackages[key] {
					nativeRanges[key] = append(nativeRanges[key], ecosystemRangeAdvisory{item, bounds})
				}
			}
		}
		constraints := item.Ranges
		switch item.Ecosystem {
		case "go":
			constraints = item.GoRanges
		case "crates.io":
			constraints = item.CrateRanges
		case "swifturl":
			constraints = item.SwiftRanges
		case "pub":
			constraints = item.PubRanges
		case "jsr":
			if !jsrPackageName.MatchString(item.Package) {
				return fmt.Errorf("invalid JSR package at advisory row %d", row+1)
			}
			constraints = item.JSRRanges
		}
		for _, constraint := range constraints {
			compare := compareSemver
			if item.Ecosystem == "pub" {
				compare = comparePubVersion
			}
			bounds, valid := constraint.parseOrdered(compare)
			if !valid {
				return fmt.Errorf("invalid version range at advisory row %d", row+1)
			}
			name := item.Package
			if item.Ecosystem == "swifturl" {
				var valid bool
				name, valid = swiftRepository(name)
				if !valid {
					return fmt.Errorf("invalid Swift repository at row %d", row+1)
				}
			}
			key := packageIdentity{item.Ecosystem, name}
			if neededPackages[key] {
				ranges[key] = append(ranges[key], rangeAdvisory{item, bounds})
			}
		}
		var excluded []rpmEVR
		if len(item.RPMExcludedVersions) > 0 {
			if len(item.RPMRanges) == 0 || (item.RPMModule == "" && !item.RPMCSAF) || len(item.RPMExcludedVersions) > 4096 {
				return fmt.Errorf("invalid RPM exclusions at advisory row %d", row+1)
			}
			for _, value := range item.RPMExcludedVersions {
				version, valid := parseRPMEVR(value)
				if !valid {
					return fmt.Errorf("invalid excluded RPM version at advisory row %d", row+1)
				}
				excluded = append(excluded, version)
			}
		}
		for _, interval := range item.RPMRanges {
			bounds, valid := parseRPMBounds(interval)
			if !valid {
				return fmt.Errorf("invalid RPM version range at advisory row %d", row+1)
			}
			key := packageIdentity{item.Ecosystem, item.Package}
			if neededPackages[key] || (item.VendorRPM && neededVendorPackages[key]) {
				rpmRanges[key] = append(rpmRanges[key], rpmRangeAdvisory{item, bounds, excluded})
			}
		}
		if item.OCITagArchitecture != "" && (item.Ecosystem != "oci-tag" || !ociPublisherArchitecture.MatchString(item.OCITagArchitecture)) {
			return fmt.Errorf("invalid OCI tag architecture at row %d", row+1)
		}
		for _, version := range item.Versions {
			if item.Ecosystem == "go" || item.Ecosystem == "packagist" {
				version = strings.TrimPrefix(version, "v")
			}
			if version == "" {
				return fmt.Errorf("empty affected version at row %d", row+1)
			}
			name := item.Package
			switch item.Ecosystem {
			case "pypi":
				name = normalizePythonName(name)
			case "nuget":
				name = strings.ToLower(name)
				normalized, ok := canonicalNuGet(version)
				if !ok {
					return fmt.Errorf("invalid NuGet affected version at row %d", row+1)
				}
				version = normalized
			case "packagist":
				name = strings.ToLower(name)
			case "jsr":
				if _, valid := parseSemver(version); !valid {
					return fmt.Errorf("invalid JSR version at advisory row %d", row+1)
				}
			case "swifturl":
				var ok bool
				name, ok = swiftRepository(name)
				if !ok {
					return fmt.Errorf("invalid Swift repository at row %d", row+1)
				}
				version = strings.TrimPrefix(version, "v")
			}
			if isRPMEcosystem(item.Ecosystem) {
				version = strings.TrimPrefix(version, "0:")
			}
			if item.Ecosystem == "oci-tag" {
				version += "@" + item.OCITagArchitecture
			}
			key := packageVersion{item.Ecosystem, name, version}
			identity := struct {
				packageVersion
				id string
			}{key, item.ID}
			if _, exists := seen[identity]; exists {
				return fmt.Errorf("duplicate advisory match at row %d", row+1)
			}
			seen[identity] = struct{}{}
			if neededVersions[key] {
				index[key] = append(index[key], item)
			}
		}
	}
	matches := []Vulnerability{}
	for _, pkg := range result.Packages {
		found := make(map[string]int)
		add := func(item *advisory, fixed string) {
			if position, exists := found[item.ID]; exists {
				if matches[position].Fixed == "" {
					matches[position].Fixed = fixed
				}
				return
			}
			found[item.ID] = len(matches)
			matches = append(matches, Vulnerability{ID: item.ID, Package: pkg, Severity: item.Severity, Fixed: fixed, Risk: advisoryRisk(*item, context), PythonSymbols: item.PythonSymbols, RHELProductCPE: item.RPMProductCPE})
		}
		key := installedVersion(pkg)
		for _, item := range index[key] {
			add(item, item.Fixed)
		}
		if constraints := ranges[packageIdentity{key.ecosystem, key.name}]; len(constraints) > 0 {
			version, valid := parseSemver(key.version)
			for _, item := range constraints {
				if item.bounds.matches(version, valid) {
					fixed := item.bounds.fixed
					if fixed == "" {
						fixed = item.advisory.Fixed
					}
					add(item.advisory, fixed)
				}
			}
		}
		if constraints := nativeRanges[packageIdentity{key.ecosystem, key.name}]; len(constraints) > 0 {
			version, valid := nativeEcosystemParser(key.ecosystem)(key.version)
			for _, item := range constraints {
				if item.bounds.matches(version, valid) {
					fixed := item.bounds.fixed
					if fixed == "" {
						fixed = item.advisory.Fixed
					}
					add(item.advisory, fixed)
				}
			}
		}
		matchRPMRanges := func(constraints []rpmRangeAdvisory, majorScope bool) {
			version, valid := parseRPMEVR(key.version)
			if !valid {
				return
			}
			for _, item := range constraints {
				if majorScope && !item.advisory.VendorRPM {
					continue
				}
				if cpe := item.advisory.RPMProductCPE; cpe != "" {
					scopeMatches := item.advisory.Ecosystem == pkg.Ecosystem ||
						((isRHELAddOnCPE(cpe) || item.advisory.Ecosystem == "rpm:rhel:7" || item.advisory.Ecosystem == "rpm:rhel:6") && item.advisory.Ecosystem == vendorRPMMajor(pkg.Ecosystem))
					if !products[cpe] || !scopeMatches {
						continue
					}
				} else if item.advisory.VendorRPM && extended[pkg.Ecosystem] {
					continue
				}
				if item.advisory.RPMArchitecture != "" && item.advisory.RPMArchitecture != pkg.Architecture {
					continue
				}
				if item.advisory.VendorRPM || item.advisory.RPMModule != "" {
					installed, valid := rpmModuleStream(pkg.RPMModule)
					if item.advisory.RPMModule != "" {
						if !valid || item.advisory.RPMModule != installed {
							continue
						}
					} else if pkg.RPMModule != "" || strings.Contains(version.release, ".module") {
						continue
					}
				}
				if item.bounds.matches(version) && !slices.ContainsFunc(item.excluded, func(excluded rpmEVR) bool { return version.compare(excluded) == 0 }) {
					fixed := item.bounds.fixed
					if fixed == "" {
						fixed = item.advisory.Fixed
					}
					add(item.advisory, fixed)
				}
			}
		}
		if constraints := rpmRanges[packageIdentity{key.ecosystem, key.name}]; len(constraints) > 0 {
			matchRPMRanges(constraints, false)
		}
		if major := vendorRPMMajor(key.ecosystem); major != "" && major != key.ecosystem {
			if constraints := rpmRanges[packageIdentity{major, key.name}]; len(constraints) > 0 {
				matchRPMRanges(constraints, true)
			}
		}

		if len(matches) > maxResultRecords {
			return errors.New("vulnerability results exceed the record limit")
		}
	}
	sortByRisk(matches)
	result.Vulnerabilities = &matches
	result.OCIRepositoryNotices = repositoryNotices
	return nil
}

func installedVersion(pkg Package) packageVersion {
	key := packageVersion{pkg.Ecosystem, pkg.Name, pkg.Version}
	switch pkg.Ecosystem {
	case "oci-tag":
		key.version += "@" + pkg.Architecture
	case "go":
		key.version = strings.TrimPrefix(key.version, "v")
	case "packagist":
		key.name = strings.ToLower(key.name)
		key.version = strings.TrimPrefix(key.version, "v")
	case "nuget":
		key.name = strings.ToLower(key.name)
		if version, ok := canonicalNuGet(key.version); ok {
			key.version = version
		}
	case "pypi":
		key.name = normalizePythonName(key.name)
	case "swifturl":
		if name, ok := swiftRepository(key.name); ok {
			key.name = name
		}
		key.version = strings.TrimPrefix(key.version, "v")
	}
	if isRPMEcosystem(pkg.Ecosystem) {
		key.version = strings.TrimPrefix(key.version, "0:")
	}
	return key
}

func decodeAdvisories(data []byte) (advisoryDB, error) {
	var db advisoryDB
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&db) != nil || decoder.Decode(new(any)) != io.EOF || db.SchemaVersion != 1 || db.Advisories == nil {
		return advisoryDB{}, errors.New("invalid advisory database, expected schema version 1")
	}
	return db, nil
}

func verifyAdvisories(data []byte, options AdvisoryOptions) error {
	keyText, err := readLocal(options.PublicKey, 256)
	if err != nil {
		return fmt.Errorf("read advisory public key: %w", err)
	}
	signatureText, err := readLocal(options.Signature, 256)
	if err != nil {
		return fmt.Errorf("read advisory signature: %w", err)
	}
	key, keyErr := hex.DecodeString(strings.TrimSpace(string(keyText)))
	signature, sigErr := hex.DecodeString(strings.TrimSpace(string(signatureText)))
	if keyErr != nil || sigErr != nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(key), data, signature) {
		return errors.New("advisory signature verification failed")
	}
	return nil
}

func readLocal(filename string, limit int64) ([]byte, error) {
	file, err := openRegular(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("expected a regular file within the configured size limit")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if int64(len(data)) > limit {
		return nil, errors.New("file exceeds the configured size limit")
	}
	return data, err
}
