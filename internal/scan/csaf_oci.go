package scan

import (
	"errors"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
)

var ociVEXRepository = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[0-9]{1,5})?(?:/[a-z0-9]+(?:[._-]+[a-z0-9]+)*)+$`)
var ociPublisherRelease = regexp.MustCompile(`^[vV]?[0-9][a-zA-Z0-9_.+-]{0,127}$`)
var ociPublisherTag = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$`)
var ociVEXDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// AddOCIImageIdentity binds an explicitly supplied repository to the verified
// digest of the locally scanned OCI manifest.
func AddOCIImageIdentity(result *Result, repository string) error {
	if !ociVEXDigest.MatchString(result.ImageManifest) || !validOCIImageRepository(repository) {
		return errors.New("image repository requires a valid repository name and a verified local OCI manifest digest")
	}
	if result.imageVEXRepository != "" {
		if result.imageVEXRepository != repository {
			return errors.New("scan already has an OCI image repository")
		}
		return nil
	}
	graph := result.SBOMGraph()
	if recordCount(*result) >= maxResultRecords || (graph != nil && len(graph.Components) >= maxResultRecords) {
		return errors.New("OCI image inventory exceeds the scan record limit")
	}
	result.imageVEXRepository = repository
	pkg := Package{Ecosystem: "oci", Name: repository, Version: result.ImageManifest, Source: "OCI image manifest"}
	result.Packages = append(result.Packages, pkg)
	if graph != nil {
		graph.Components = append(graph.Components, SBOMNode{
			Ref: "sentra-image-manifest", Package: pkg, PURL: OCIImagePackageURL(pkg),
		})
	}
	return nil
}

func validOCIImageRepository(repository string) bool {
	return len(repository) <= 255 && ociVEXRepository.MatchString(repository)
}

func exactOCIPackageURL(purl string) (Package, bool) {
	raw, ok := strings.CutPrefix(purl, "pkg:oci/")
	if !ok || len(raw) > 2048 || strings.Contains(raw, "#") {
		return Package{}, false
	}
	coordinate, query, _ := strings.Cut(raw, "?")
	name, version, versioned := strings.Cut(coordinate, "@")
	digest, err := url.PathUnescape(version)
	if !versioned || err != nil || !ociVEXDigest.MatchString(digest) {
		return Package{}, false
	}
	fields, err := url.ParseQuery(query)
	if err != nil || len(fields["repository_url"]) != 1 {
		return Package{}, false
	}
	repository := fields.Get("repository_url")
	if !validOCIImageRepository(repository) || path.Base(repository) != name {
		return Package{}, false
	}
	return Package{Ecosystem: "oci", Name: repository, Version: digest}, true
}

// Release identities come from explicit publisher metadata. They are separate
// from digest identities and are never synthesized from image archive tags.
func ociReleasePackageURL(purl string) (Package, bool) {
	raw, ok := strings.CutPrefix(purl, "pkg:oci/")
	if !ok || len(raw) > 2048 || strings.Contains(raw, "#") {
		return Package{}, false
	}
	coordinate, query, _ := strings.Cut(raw, "?")
	name, version, versioned := strings.Cut(coordinate, "@")
	version, err := url.PathUnescape(version)
	if err != nil || !versioned || !ociPublisherRelease.MatchString(version) {
		return Package{}, false
	}
	fields, err := url.ParseQuery(query)
	if err != nil || len(fields["repository_url"]) != 1 || len(fields["tag"]) > 1 ||
		len(fields) > 1+len(fields["tag"]) {
		return Package{}, false
	}
	repository := fields.Get("repository_url")
	if !validOCIImageRepository(repository) || path.Base(repository) != name {
		return Package{}, false
	}
	if len(fields["tag"]) == 1 {
		tag := fields.Get("tag")
		if !ociPublisherTag.MatchString(tag) {
			return Package{}, false
		}
		version += "@" + tag
	}
	return Package{Ecosystem: "oci-release", Name: repository, Version: version}, true
}

var ociPublisherArchitecture = regexp.MustCompile(`^[a-z0-9][a-z0-9_/-]{0,63}$`)

func supportedOCIPublisherTag(tag string) bool {
	lower := strings.ToLower(tag)
	return ociPublisherTag.MatchString(tag) && lower != "stable" && lower != "latest" && !strings.HasPrefix(lower, "latest-")
}

// Tag identities are publisher metadata. A digest or a local archive tag
// never substitutes for an explicitly supplied repository/tag/arch tuple.
func ociTagPackageURL(purl string) (Package, bool) {
	raw, ok := strings.CutPrefix(purl, "pkg:oci/")
	if !ok || len(raw) > 2048 || strings.Contains(raw, "#") {
		return Package{}, false
	}
	name, query, qualified := strings.Cut(raw, "?")
	if !qualified || strings.Contains(name, "@") {
		return Package{}, false
	}
	fields, err := url.ParseQuery(query)
	if err != nil || len(fields["repository_url"]) != 1 || len(fields["tag"]) != 1 ||
		len(fields["arch"]) > 1 || len(fields) != 2+len(fields["arch"]) {
		return Package{}, false
	}
	repository, tag := fields.Get("repository_url"), fields.Get("tag")
	if !validOCIImageRepository(repository) || path.Base(repository) != name || !supportedOCIPublisherTag(tag) {
		return Package{}, false
	}
	if len(fields["arch"]) != 0 && !ociPublisherArchitecture.MatchString(fields.Get("arch")) {
		return Package{}, false
	}
	return Package{Ecosystem: "oci-tag", Name: repository, Version: tag, Architecture: fields.Get("arch")}, true
}

func OCIImagePackageURL(pkg Package) string {
	if !validOCIImageRepository(pkg.Name) {
		return ""
	}
	query := url.Values{"repository_url": {pkg.Name}}
	version := pkg.Version
	switch pkg.Ecosystem {
	case "oci":
		if !ociVEXDigest.MatchString(version) {
			return ""
		}
	case "oci-tag":
		if !supportedOCIPublisherTag(version) || (pkg.Architecture != "" && !ociPublisherArchitecture.MatchString(pkg.Architecture)) {
			return ""
		}
		query.Set("tag", version)
		if pkg.Architecture != "" {
			query.Set("arch", pkg.Architecture)
		}
		return "pkg:oci/" + path.Base(pkg.Name) + "?" + query.Encode()
	case "oci-release":
		release, tag, tagged := strings.Cut(version, "@")
		if !ociPublisherRelease.MatchString(release) || (tagged && !ociPublisherTag.MatchString(tag)) {
			return ""
		}
		version = url.PathEscape(release)
		if tagged {
			query.Set("tag", tag)
		}
	default:
		return ""
	}
	return "pkg:oci/" + path.Base(pkg.Name) + "@" + version + "?" + query.Encode()
}

type csafOCIKey struct {
	cve, repository, version, ecosystem, arch string
}

type csafOCIStatus struct {
	affected, fixed, unaffected int
	severity                    string
	cvss                        *float64
}

func (c *csafCoverage) addOCI(purl, cve, status, severity string, score *float64) bool {
	pkg, ok := exactOCIPackageURL(purl)
	if !ok {
		pkg, ok = ociReleasePackageURL(purl)
	}
	if !ok {
		pkg, ok = ociTagPackageURL(purl)
	}
	if !ok || (!strings.HasPrefix(pkg.Name, "registry.redhat.io/") && !strings.HasPrefix(pkg.Name, "registry.access.redhat.com/")) {
		return false
	}
	if c == nil {
		return false
	}
	if c.oci == nil {
		c.oci = make(map[csafOCIKey]csafOCIStatus)
	}
	key := csafOCIKey{cve, pkg.Name, pkg.Version, pkg.Ecosystem, pkg.Architecture}
	entry := c.oci[key]
	if status == "affected" {
		entry.affected++
		if entry.severity == "" || (score != nil && (entry.cvss == nil || *score > *entry.cvss)) {
			entry.severity, entry.cvss = severity, score
		}
	} else if status == "fixed" {
		entry.fixed++
	} else {
		entry.unaffected++
	}
	c.oci[key] = entry
	switch pkg.Ecosystem {
	case "oci":
		c.OCIExactStatuses++
	case "oci-release":
		c.OCIReleaseStatuses++
	case "oci-tag":
		c.OCITagStatuses++
	}
	return true
}

func (c *csafCoverage) ociAdvisories() ([]advisory, int) {
	items := make([]advisory, 0)
	conflicts, exactFindings, tagFindings := 0, 0, 0
	for key, entry := range c.oci {
		if entry.affected == 0 {
			continue
		}
		if entry.fixed != 0 || entry.unaffected != 0 {
			conflicts += entry.affected + entry.fixed + entry.unaffected
			reason := "conflicting_oci_digest_status"
			count := entry.affected + entry.fixed + entry.unaffected
			if key.ecosystem == "oci" {
				c.OCIExactStatuses -= count
			} else if key.ecosystem == "oci-tag" {
				reason = "conflicting_oci_tag_status"
				c.OCITagStatuses -= count
			} else {
				reason = "conflicting_oci_release_status"
				c.OCIReleaseStatuses -= count
			}
			c.recordCount("affected", reason, entry.affected)
			c.recordCount("fixed", reason, entry.fixed)
			c.recordCount("unaffected", reason, entry.unaffected)
			continue
		}
		if key.ecosystem == "oci" {
			exactFindings++
		} else if key.ecosystem == "oci-tag" {
			tagFindings++
		}
		items = append(items, advisory{ID: key.cve, Ecosystem: key.ecosystem, Package: key.repository, Versions: []string{key.version}, Severity: entry.severity, CVSS: entry.cvss, OCITagArchitecture: key.arch})
	}
	c.oci = nil
	slices.SortFunc(items, func(a, b advisory) int {
		if order := strings.Compare(a.ID, b.ID); order != 0 {
			return order
		}
		if order := strings.Compare(a.Package, b.Package); order != 0 {
			return order
		}
		if order := strings.Compare(a.Ecosystem, b.Ecosystem); order != 0 {
			return order
		}
		if order := strings.Compare(a.Versions[0], b.Versions[0]); order != 0 {
			return order
		}
		return strings.Compare(a.OCITagArchitecture, b.OCITagArchitecture)
	})
	c.OCIExactFindings = exactFindings
	c.OCITagFindings = tagFindings
	c.OCIReleaseFindings = len(items) - exactFindings - tagFindings
	return items, conflicts
}
