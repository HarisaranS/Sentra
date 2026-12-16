package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const maxCSAFCombinedGroups = 8_000_000
const maxCSAFCombinedVersions = 24_000_000
const maxCSAFCombinedOCIDigests = 2_000_000
const maxCSAFDocumentBytes = 64 << 20

var csafCVE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,20}$`)

type csafProduct struct {
	architecture string
	ID           string                     `json:"product_id"`
	Helper       struct{ CPE, PURL string } `json:"product_identification_helper"`
}

type csafBranch struct {
	Category string
	Name     string
	Product  *csafProduct
	Branches []csafBranch
}

type csafRelationship struct {
	Category string
	Product  string      `json:"product_reference"`
	Parent   string      `json:"relates_to_product_reference"`
	Full     csafProduct `json:"full_product_name"`
}

type csafVulnerability struct {
	CVE    string
	Status struct {
		Fixed      []string
		Affected   []string `json:"known_affected"`
		Unaffected []string `json:"known_not_affected"`
	} `json:"product_status"`
	Scores []struct {
		Products []string
		CVSS     struct {
			Base *float64 `json:"baseScore"`
		} `json:"cvss_v3"`
	}
}

type csafDocument struct {
	Document struct {
		Category  string
		Version   string `json:"csaf_version"`
		Publisher struct{ Category, Namespace string }
		Tracking  struct{ ID, Status string }
		Severity  struct{ Text string } `json:"aggregate_severity"`
	}
	Tree struct {
		Branches      []csafBranch
		Products      []csafProduct `json:"full_product_names"`
		Relationships []csafRelationship
	} `json:"product_tree"`
	Vulnerabilities []csafVulnerability
}

type csafRPMKey struct{ CVE, Ecosystem, Name, Architecture, Module, ProductCPE string }

type csafRPMStatus struct {
	key      csafRPMKey
	evr      string
	kind     string
	severity string
	cvss     *float64
}

const redHatCSAFBase = "https://security.access.redhat.com/data/csaf/v2/"

type csafBatch struct {
	digest     hash.Hash
	normalizer csafNormalizer
	skipped    int
	coverage   csafCoverage
}

func (batch *csafBatch) add(name, expectedID string, raw []byte) error {
	return batch.addVerified(name, expectedID, fmt.Sprintf("%x", sha256.Sum256(raw)), raw)
}

func (batch *csafBatch) addVerified(name, expectedID, digest string, raw []byte) error {
	fmt.Fprintf(batch.digest, "%s\x00%s\n", name, digest)
	statuses, skipped, err := parseRHELCSAF(raw, expectedID, &batch.coverage)
	if err != nil {
		return fmt.Errorf("CSAF %q: %w", name, err)
	}
	batch.skipped += skipped
	if len(batch.coverage.binaryFixes)+len(batch.coverage.unqualifiedFixes) > maxCSAFCombinedGroups {
		return errors.New("too many distinct Red Hat fixed package identities")
	}
	if len(batch.coverage.oci)+len(batch.coverage.repositories) > maxCSAFCombinedOCIDigests {
		return errors.New("too many distinct Red Hat OCI digest statuses")
	}
	for _, status := range statuses {
		batch.normalizer.add(status)
		if len(batch.normalizer.groups) > maxCSAFCombinedGroups || batch.normalizer.versions > maxCSAFCombinedVersions {
			return fmt.Errorf("too many distinct CSAF RPM package scopes or versions (%d scopes, %d versions)", len(batch.normalizer.groups), batch.normalizer.versions)
		}
	}
	return nil
}

func readRHELCSAF(ctx context.Context, client *http.Client, directory string, ids []string, discover int, history string, backfillYear, backfillBudget, liveBudget int, historyUpdate *[]byte) ([]advisory, feedSource, error) {
	batch := csafBatch{digest: sha256.New()}
	if directory != "" {
		entries, err := os.ReadDir(directory)
		if err != nil {
			return nil, feedSource{}, err
		}
		if len(entries) > maxEntries {
			return nil, feedSource{}, errors.New("too many CSAF directory entries")
		}
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return nil, feedSource{}, err
			}
			if filepath.Ext(entry.Name()) != ".json" {
				continue
			}
			raw, err := readLocal(filepath.Join(directory, entry.Name()), maxCSAFDocumentBytes)
			if err != nil {
				return nil, feedSource{}, err
			}
			if err = batch.add(entry.Name(), "", raw); err != nil {
				return nil, feedSource{}, err
			}
		}
	}
	paths := make(map[string]string)
	for _, id := range ids {
		paths[id] = ""
	}
	var historyStats csafHistoryStats
	if history != "" && discover == 0 {
		state, err := readCSAFHistory(history)
		if err != nil {
			return nil, feedSource{}, err
		}
		if len(state.Documents) == 0 {
			return nil, feedSource{}, errors.New("Red Hat history is empty or missing")
		}
		if err := addCSAFHistoryDocuments(ctx, history+".documents", state, &batch, paths); err != nil {
			return nil, feedSource{}, err
		}
		historyStats.cached = len(state.Documents)
	} else if history != "" {
		var err error
		historyStats, err = refreshCSAFHistory(ctx, client, history, discover, backfillYear, backfillBudget, liveBudget, &batch, paths)
		if err != nil {
			return nil, feedSource{}, err
		}
	} else if discover > 0 {
		discovered, indexDigest, err := discoverRHELCSAF(ctx, client, discover)
		if err != nil {
			return nil, feedSource{}, err
		}
		fmt.Fprintf(batch.digest, "change-indexes\x00%s\n", indexDigest)
		for _, document := range discovered {
			paths[document.id] = document.path
		}
	}
	ids = make([]string, 0, len(paths))
	for id := range paths {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		raw, name, err := fetchRHELCSAFDocumentAt(ctx, client, id, paths[id])
		if err != nil {
			return nil, feedSource{}, fmt.Errorf("download CSAF %q: %w", id, err)
		}
		if err = batch.add(name, id, raw); err != nil {
			return nil, feedSource{}, err
		}
	}

	*historyUpdate = historyStats.nextState
	ociItems, conflicts := batch.coverage.ociAdvisories()
	batch.skipped -= batch.coverage.corroborateBinaryFixes()
	items := batch.normalizer.advisories()
	items = append(items, ociItems...)
	items = append(items, batch.coverage.repositoryAdvisories()...)
	batch.skipped += conflicts
	if len(items) == 0 && discover == 0 {
		return nil, feedSource{}, errors.New("no usable RHEL RPM advisories in the CSAF inputs")
	}
	return items, feedSource{Ecosystem: "Red Hat CSAF/VEX RPM", SHA256: fmt.Sprintf("%x", batch.digest.Sum(nil)), UnsupportedRanges: batch.skipped, CSAFCoverage: &batch.coverage, CachedDocuments: historyStats.cached, FetchedDocuments: historyStats.fetched, PendingDocuments: historyStats.pending, BackfilledDocuments: historyStats.backfilled, PendingBackfill: historyStats.pendingBackfill, BackfillYear: backfillYear, BackfillActive: historyStats.backfillActive, BackfillCached: historyStats.backfillCached, WithdrawnDocuments: historyStats.withdrawn}, nil
}

func fetchRHELCSAFDocument(ctx context.Context, client *http.Client, id string) ([]byte, string, error) {
	return fetchRHELCSAFDocumentAt(ctx, client, id, "")
}

func fetchRHELCSAFDocumentAt(ctx context.Context, client *http.Client, id, relativePath string) ([]byte, string, error) {
	var category, year, filename string
	switch {
	case redHatErratum.MatchString(id):
		category, year = "advisories", id[5:9]
		filename = strings.ReplaceAll(strings.ToLower(id), ":", "_") + ".json"
	case csafCVE.MatchString(id):
		category, year = "vex-feed", id[4:8]
		filename = strings.ToLower(id) + ".json"
	default:
		return nil, "", errors.New("expected an RHSA or CVE identifier")
	}
	if relativePath == "" {
		relativePath = category + "/" + year + "/" + filename
	} else {
		documentPath, ok := strings.CutPrefix(relativePath, category+"/")
		actual, err := csafIndexIdentity(documentPath, category)
		if !ok || err != nil || actual != id {
			return nil, "", errors.New("discovered Red Hat document path does not match its ID")
		}
	}
	address := redHatCSAFBase + relativePath
	raw, err := vendorDownload(ctx, client, address, maxCSAFDocumentBytes)
	if err != nil {
		return nil, "", err
	}
	if category == "advisories" {
		checksum, err := vendorDownload(ctx, client, address+".sha256", 1024)
		if err != nil {
			return nil, "", err
		}
		fields := strings.Fields(string(checksum))
		sum := sha256.Sum256(raw)
		if len(fields) != 2 || fields[1] != filename || fields[0] != hex.EncodeToString(sum[:]) {
			return nil, "", errors.New("Red Hat advisory SHA-256 mismatch")
		}
	}
	return raw, filename, nil
}

type csafCoverage struct {
	RPMFixesCorroborated     int `json:"rpm_fixes_corroborated,omitempty"`
	unqualifiedFixes         map[csafBinaryFixKey]int
	binaryFixes              map[csafBinaryFixKey]struct{}
	OCIRepositoryStatuses    int `json:"oci_repository_statuses,omitempty"`
	OCIRepositoryNotices     int `json:"oci_repository_notices,omitempty"`
	RPMArchitectureRecovered int `json:"rpm_architecture_recovered,omitempty"`
	repositories             map[csafRepositoryKey]csafRepositoryStatuses
	OCITagStatuses           int `json:"oci_publisher_tag_statuses,omitempty"`
	OCITagFindings           int `json:"oci_publisher_tag_advisories,omitempty"`
	OCIReleaseStatuses       int `json:"oci_publisher_release_statuses,omitempty"`
	OCIReleaseFindings       int `json:"oci_publisher_release_advisories,omitempty"`
	OCIExactStatuses         int `json:"oci_exact_digest_statuses,omitempty"`
	OCIExactFindings         int `json:"oci_exact_digest_advisories,omitempty"`
	oci                      map[csafOCIKey]csafOCIStatus
	Skipped                  map[string]int            `json:"skipped,omitempty"`
	NonRPMTypes              map[string]int            `json:"non_rpm_package_types,omitempty"`
	SkippedByStatus          map[string]map[string]int `json:"skipped_by_status,omitempty"`
	ProductCPEs              map[string]int            `json:"unsupported_product_cpes,omitempty"`
}

func (c *csafCoverage) record(status, reason, detail string) {
	if c == nil {
		return
	}
	c.recordCount(status, reason, 1)
	if reason == "non_red_hat_rpm" {
		if c.NonRPMTypes == nil {
			c.NonRPMTypes = make(map[string]int)
		}
		switch detail {
		case "oci", "maven", "npm", "generic", "golang", "cargo", "gem", "rpm":
		default:
			detail = "(other)"
		}
		c.NonRPMTypes[detail]++
		return
	}
	if reason != "unsupported_product_cpe" {
		return
	}
	if c.ProductCPEs == nil {
		c.ProductCPEs = make(map[string]int)
	}
	if len(detail) > 200 || (!strings.HasPrefix(detail, "cpe:/a:redhat:") && !strings.HasPrefix(detail, "cpe:/o:redhat:")) {
		detail = "(other)"
	}
	if len(c.ProductCPEs) >= 256 && c.ProductCPEs[detail] == 0 {
		detail = "(other)"
	}
	c.ProductCPEs[detail]++
}

func (c *csafCoverage) recordCount(status, reason string, count int) {
	if count == 0 {
		return
	}
	if c.Skipped == nil {
		c.Skipped = make(map[string]int)
	}
	c.Skipped[reason] += count
	if c.SkippedByStatus == nil {
		c.SkippedByStatus = make(map[string]map[string]int)
	}
	if c.SkippedByStatus[status] == nil {
		c.SkippedByStatus[status] = make(map[string]int)
	}
	c.SkippedByStatus[status][reason] += count
}

func parseRHELCSAF(raw []byte, expectedID string, reports ...*csafCoverage) ([]csafRPMStatus, int, error) {
	var coverage *csafCoverage
	if len(reports) > 0 {
		coverage = reports[0]
	}
	var doc csafDocument
	if json.Unmarshal(raw, &doc) != nil || doc.Document.Version != "2.0" ||
		(doc.Document.Category != "csaf_security_advisory" && doc.Document.Category != "csaf_vex") ||
		doc.Document.Publisher.Namespace != "https://www.redhat.com" || doc.Document.Publisher.Category != "vendor" ||
		doc.Document.Tracking.Status != "final" || !(redHatErratum.MatchString(doc.Document.Tracking.ID) || csafCVE.MatchString(doc.Document.Tracking.ID)) {
		return nil, 0, errors.New("expected a final Red Hat CSAF 2.0 security advisory or VEX document")
	}
	if expectedID != "" && doc.Document.Tracking.ID != expectedID {
		return nil, 0, errors.New("Red Hat CSAF tracking ID does not match the requested document")
	}
	products := make(map[string]csafProduct)
	type branchScope struct {
		branch       csafBranch
		architecture string
	}
	pending := make([]branchScope, 0, len(doc.Tree.Branches))
	for _, branch := range doc.Tree.Branches {
		pending = append(pending, branchScope{branch: branch})
	}
	for len(pending) > 0 {
		last := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		branch, architecture := last.branch, last.architecture
		if branch.Category == "architecture" {
			architecture = branch.Name
		}
		if branch.Product != nil {
			product := *branch.Product
			if _, exists := products[product.ID]; exists {
				return nil, 0, errors.New("duplicate CSAF branch product ID")
			}
			product.architecture = architecture
			products[product.ID] = product
		}
		for _, next := range branch.Branches {
			pending = append(pending, branchScope{branch: next, architecture: architecture})
		}
	}
	for _, product := range doc.Tree.Products {
		if _, exists := products[product.ID]; exists {
			return nil, 0, errors.New("duplicate CSAF full product ID")
		}
		products[product.ID] = product
	}
	relationships := make(map[string]csafRelationship)
	for _, r := range doc.Tree.Relationships {
		if _, exists := relationships[r.Full.ID]; exists {
			return nil, 0, errors.New("duplicate CSAF relationship ID")
		}
		relationships[r.Full.ID] = r
	}
	severity := strings.ToLower(strings.TrimSpace(doc.Document.Severity.Text))
	switch severity {
	case "important":
		severity = "high"
	case "moderate":
		severity = "medium"
	case "critical", "high", "medium", "low":
	default:
		severity = "unknown"
	}
	var statuses []csafRPMStatus
	var skipped int
	for _, vulnerability := range doc.Vulnerabilities {
		if !csafCVE.MatchString(vulnerability.CVE) {
			continue
		}
		for _, group := range []struct {
			kind string
			ids  []string
		}{
			{"fixed", vulnerability.Status.Fixed}, {"affected", vulnerability.Status.Affected}, {"unaffected", vulnerability.Status.Unaffected},
		} {
			for _, id := range group.ids {
				key, version, reason := resolveCSAFRPM(id, products, relationships)
				if reason == "" && version != "" && key.Architecture == "" && group.kind != "unaffected" {
					link := relationships[id]
					architecture := explicitCSAFBinaryArch(key, version, products[link.Product], link.Full)
					if architecture != "" {
						key.Architecture = architecture
						if coverage != nil {
							coverage.RPMArchitectureRecovered++
						}
					}
				}
				if reason == "" && group.kind == "fixed" && version != "" && coverage != nil {
					cpe := csafOriginalProductCPE(id, products, relationships)
					coverage.recordBinaryFix(csafBinaryFixKey{vulnerability.CVE, cpe, key.Name, version, key.Module}, key.Architecture)
				}
				switch {
				case reason != "":
				case group.kind == "fixed" && version == "":
					reason = "fixed_without_version"
				case group.kind == "fixed" && key.Architecture == "":
					reason = "fixed_without_binary_architecture"
				case group.kind == "affected" && version != "" && key.Architecture == "":
					reason = "versioned_affected_without_binary_architecture"
				}
				var score *float64
				rating := severity
				if reason == "" || key.ProductCPE == "oci" {
					score = csafCVSS(vulnerability, id)
					if score != nil {
						rating = cvssSeverity(*score)
					}
				}
				if reason == "non_red_hat_rpm" && key.ProductCPE == "oci" {
					link := relationships[id]
					purl := products[link.Product].Helper.PURL
					if purl == "" {
						purl = link.Full.Helper.PURL
					}
					if coverage.addOCI(purl, vulnerability.CVE, group.kind, rating, score) ||
						coverage.addOCIRepository(purl, vulnerability.CVE, products[link.Parent].Helper.CPE, group.kind) {
						continue
					}
				}
				if reason != "" {
					coverage.record(group.kind, reason, key.ProductCPE)
					skipped++
					continue
				}
				key.CVE = vulnerability.CVE
				if len(statuses)+len(rhelBinaryArchitectures)+3 > maxFeedEntries {
					return nil, 0, errors.New("too many CSAF RPM statuses in one document")
				}
				if group.kind == "affected" && key.Architecture == "" {
					// Red Hat omits architecture and version for unfixed binary packages.
					architectures := rhelBinaryArchitectures
					if key.Ecosystem == "rpm:rhel:6" || key.Ecosystem == "rpm:rhel:7" {
						architectures = append(slices.Clone(architectures), "ppc64", "ppc", "s390")
					}
					for _, architecture := range architectures {
						scoped := key
						scoped.Architecture = architecture
						statuses = append(statuses, csafRPMStatus{scoped, version, group.kind, rating, score})
					}
				} else {
					statuses = append(statuses, csafRPMStatus{key, version, group.kind, rating, score})
				}
			}
		}
	}
	return statuses, skipped, nil
}

func csafCVSS(v csafVulnerability, id string) *float64 {
	var highest *float64
	for _, score := range v.Scores {
		if s := score.CVSS.Base; s != nil && *s >= 0 && *s <= 10 && slices.Contains(score.Products, id) &&
			(highest == nil || *s > *highest) {
			highest = s
		}
	}
	return highest
}

func resolveCSAFRPM(id string, products map[string]csafProduct, relationships map[string]csafRelationship) (csafRPMKey, string, string) {
	var key csafRPMKey
	link, ok := relationships[id]
	if !ok || link.Category != "default_component_of" {
		return key, "", "missing_component_relationship"
	}
	purl := products[link.Product].Helper.PURL
	if purl == "" {
		purl = link.Full.Helper.PURL
	}
	if purl == "" {
		return key, "", "missing_package_url"
	}
	if !strings.HasPrefix(purl, "pkg:rpm/redhat/") {
		key.ProductCPE, _, _ = strings.Cut(strings.TrimPrefix(purl, "pkg:"), "/")
		return key, "", "non_red_hat_rpm"
	}
	rpm, evr, ok := parseCSAFRPMPURL(purl)
	if !ok {
		_, query, _ := strings.Cut(purl, "?")
		if fields, err := url.ParseQuery(query); err == nil {
			switch fields.Get("arch") {
			case "src", "nosrc":
				return key, "", "invalid_source_rpm_package_url"
			default:
				if arch := fields.Get("arch"); arch != "" && !rhelBinaryArch(arch) {
					return key, "", "unsupported_rpm_architecture"
				}
			}
		}
		return key, "", "invalid_rpm_package_url"
	}
	key.Name, key.Architecture, key.Module = rpm.Name, rpm.Architecture, rpm.RPMModule
	parent := link.Parent
	// Binary RPM entries may link through a module relationship instead of
	// directly to the RHEL product. Walk only component-of links.
	for depth := 0; depth < 8; depth++ {
		if cpe := products[parent].Helper.CPE; cpe != "" {
			key.Ecosystem = csafRHELScope(cpe)
			if key.Ecosystem == "" {
				key.Ecosystem = extendedRHELCPEScope(cpe)
				if key.Ecosystem != "" {
					key.ProductCPE = cpe
				}
			}
			if key.Ecosystem == "" {
				key.ProductCPE = cpe
				return key, evr, "unsupported_product_cpe"
			}
			if key.Architecture != "" && !csafBinaryArch(key.Ecosystem, key.Architecture) && !isSourceRPMArch(key.Architecture) {
				return key, evr, "unsupported_rpm_architecture"
			}
			if (depth != 0 || strings.Contains(evr, ".module")) && key.Module == "" {
				return key, evr, "missing_module_scope"
			}
			return key, evr, ""
		}
		ancestor, exists := relationships[parent]
		if !exists || ancestor.Category != "default_component_of" {
			break
		}
		if module, valid := rpmModuleStream(ancestor.Product); valid {
			if key.Module != "" && key.Module != module {
				return key, "", "conflicting_module_scope"
			}
			key.Module = module
		}
		parent = ancestor.Parent
	}
	return key, "", "missing_product_cpe"
}

func explicitCSAFBinaryArch(key csafRPMKey, version string, component, full csafProduct) string {
	architecture := component.architecture
	if architecture != "" && !csafBinaryArch(key.Ecosystem, architecture) {
		return ""
	}
	if full.Helper.PURL != "" && full.Helper.PURL != component.Helper.PURL {
		rpm, evr, ok := parseCSAFRPMPURL(full.Helper.PURL)
		if !ok || rpm.Name != key.Name || evr != version || rpm.RPMModule != key.Module {
			return ""
		}
		if rpm.Architecture != "" {
			if !csafBinaryArch(key.Ecosystem, rpm.Architecture) || (architecture != "" && architecture != rpm.Architecture) {
				return ""
			}
			return rpm.Architecture
		}
	}
	return architecture
}

func csafRHELScope(cpe string) string {
	cpe, ok := strings.CutPrefix(cpe, "cpe:/")
	if !ok {
		return ""
	}
	part, product, ok := strings.Cut(cpe, ":")
	if !ok || (part != "a" && part != "o") {
		return ""
	}
	suffix, ok := strings.CutPrefix(product, "redhat:enterprise_linux:")
	if !ok {
		return ""
	}
	switch suffix {
	case "8", "8::baseos", "8::appstream":
		return "rpm:rhel:8"
	case "9", "9::baseos", "9::appstream":
		return "rpm:rhel:9"
	}
	release, channel, qualified := strings.Cut(suffix, "::")
	if rhelMinor.MatchString(release) && (!qualified || channel == "baseos" || channel == "appstream") {
		return "rpm:rhel:" + release
	}
	return ""
}

func parseCSAFRPMPURL(raw string) (Package, string, bool) {
	var pkg Package
	raw, ok := strings.CutPrefix(raw, "pkg:rpm/redhat/")
	if !ok || strings.Contains(raw, "#") {
		return pkg, "", false
	}
	coordinate, query, _ := strings.Cut(raw, "?")
	values, err := url.ParseQuery(query)
	if err != nil {
		return pkg, "", false
	}
	for _, values := range values {
		if len(values) != 1 {
			return pkg, "", false
		}
	}
	name, encoded, versioned := strings.Cut(coordinate, "@")
	name, err = url.PathUnescape(name)
	if err != nil || !rpmIdentity.MatchString(name) {
		return pkg, "", false
	}
	pkg.Name = name
	pkg.Architecture = values.Get("arch")
	if pkg.Architecture != "" && !rhelBinaryArch(pkg.Architecture) && !legacyRHELArch(pkg.Architecture) && !isSourceRPMArch(pkg.Architecture) {
		return pkg, "", false
	}
	if label := values.Get("rpmmod"); label != "" {
		if pkg.RPMModule, ok = rpmModuleStream(label); !ok {
			return pkg, "", false
		}
	} else if upstream, _, found := strings.Cut(values.Get("upstream"), "/"); strings.Contains(upstream, ":") {
		if !found {
			return pkg, "", false
		}
		if pkg.RPMModule, ok = rpmModuleStream(upstream); !ok {
			return pkg, "", false
		}
	}
	if !versioned {
		return pkg, "", true
	}
	evr, err := url.PathUnescape(encoded)
	if err != nil || strings.Contains(evr, ":") {
		return pkg, "", false
	}
	if epoch := values.Get("epoch"); epoch != "" {
		number, err := strconv.ParseUint(epoch, 10, 32)
		if err != nil {
			return pkg, "", false
		}
		if number > 0 {
			evr = strconv.FormatUint(number, 10) + ":" + evr
		}
	}
	_, valid := parseRPMEVR(evr)
	return pkg, evr, valid
}

var rhelBinaryArchitectures = []string{"x86_64", "i686", "aarch64", "ppc64le", "s390x", "noarch"}

func isSourceRPMArch(value string) bool { return value == "src" || value == "nosrc" }

func rhelBinaryArch(value string) bool { return slices.Contains(rhelBinaryArchitectures, value) }

var extendedRHELRelease = regexp.MustCompile(`^(7|8|9|10)\.[0-9]{1,2}$`)

// Extended support scope requires evidence beyond os-release. Keep the
// exact CPE so a main-stream host cannot inherit xUS fixes.
func extendedRHELCPEScope(cpe string) string {
	fields := strings.Split(cpe, ":")
	if len(fields) != 5 && len(fields) != 6 && len(fields) != 7 {
		return ""
	}
	if fields[0] != "cpe" || (fields[1] != "/a" && fields[1] != "/o") || fields[2] != "redhat" {
		return ""
	}
	// Historical RHEV Manager records use the CPE update field for the EL base.
	if len(fields) == 6 && fields[3] == "rhev_manager" &&
		layeredRHELProductVersion.MatchString(fields[4]) && (fields[5] == "el7" || fields[5] == "el8") {
		return "rpm:rhel:" + strings.TrimPrefix(fields[5], "el")
	}
	if len(fields) == 5 && fields[3] == "enterprise_linux" && fields[4] == "7" {
		return "rpm:rhel:7"
	}

	if scope := rhelAddOnScope(fields); scope != "" {
		return scope
	}
	if fields[3] == "rhel_els" && len(fields) == 5 && (fields[4] == "6" || fields[4] == "7") {
		return "rpm:rhel:" + fields[4]
	}
	if fields[3] == "enterprise_linux" && (fields[4] == "6" || fields[4] == "7") && len(fields) == 7 && fields[5] == "" {
		switch fields[6] {
		case "server", "workstation", "client", "computenode":
			return "rpm:rhel:" + fields[4]
		}
	}
	if len(fields) == 6 || !extendedRHELRelease.MatchString(fields[4]) {
		return ""
	}
	switch fields[3] {
	case "rhel_eus", "rhel_eus_long_life", "rhel_aus", "rhel_tus", "rhel_e4s":
	case "enterprise_linux_eus":
		if !rhelMinor.MatchString(fields[4]) {
			return ""
		}
	default:
		return ""
	}
	if len(fields) == 7 && (fields[5] != "" || (fields[6] != "baseos" && fields[6] != "appstream" &&
		!(strings.HasPrefix(fields[4], "7.") && fields[6] == "server"))) {
		return ""
	}
	return "rpm:rhel:" + fields[4]
}

var layeredRHELProductVersion = regexp.MustCompile(`^[0-9]{1,3}(?:\.[0-9]{1,3}){0,2}$`)

func rhelAddOnScope(fields []string) string {
	if len(fields) != 7 || fields[5] != "" {
		return ""
	}
	if fields[3] == "enterprise_linux" {
		switch fields[6] {
		case "crb", "realtime", "nfv", "fastdatapath":
			return csafRHELScope(strings.Join(fields[:5], ":"))
		}
		return ""
	}
	if (fields[6] == "crb" || fields[6] == "realtime" || fields[6] == "nfv" || fields[6] == "fastdatapath") && extendedRHELRelease.MatchString(fields[4]) {
		switch fields[3] {
		case "rhel_eus", "rhel_eus_long_life", "rhel_e4s", "rhel_aus", "rhel_tus":
			return "rpm:rhel:" + fields[4]
		case "enterprise_linux_eus":
			if rhelMinor.MatchString(fields[4]) {
				return "rpm:rhel:" + fields[4]
			}
		}
	}
	if !layeredRHELProductVersion.MatchString(fields[4]) {
		return ""
	}
	switch fields[3] {
	case "advanced_virtualization", "ansible_automation_platform", "ceph_storage", "jboss_core_services",
		"jboss_enterprise_application_platform", "jboss_enterprise_application_platform_els", "jboss_enterprise_application_platform_eus",
		"openstack", "openshift", "openshift_ironic", "rhev_hypervisor", "rhel_dotnet", "rhosemc", "rhui", "service_mesh",
		"rhel_software_collections", "satellite", "satellite_capsule":
		switch fields[6] {
		case "el6", "el7", "el8", "el9", "el10":
			return "rpm:rhel:" + strings.TrimPrefix(fields[6], "el")
		}
	}
	return ""
}

func isRHELAddOnCPE(cpe string) bool {
	fields := strings.Split(cpe, ":")
	return rhelAddOnScope(fields) != "" || (len(fields) == 6 && fields[3] == "rhev_manager" && extendedRHELCPEScope(cpe) != "")
}

func legacyRHELArch(arch string) bool {
	return arch == "ppc64" || arch == "ppc" || arch == "s390"
}

func csafBinaryArch(scope, arch string) bool {
	return rhelBinaryArch(arch) || ((scope == "rpm:rhel:6" || scope == "rpm:rhel:7") && legacyRHELArch(arch))
}

type csafStatusGroup struct {
	fixed                    string
	affected, exclusions     map[string]bool
	allAffected, allExcluded bool
	severity                 string
	cvss                     *float64
}

type csafNormalizer struct {
	groups   map[csafRPMKey]*csafStatusGroup
	text     map[string]string
	versions int
}

func (n *csafNormalizer) intern(value string) string {
	if value == "" {
		return ""
	}
	if canonical, ok := n.text[value]; ok {
		return canonical
	}
	copy := strings.Clone(value)
	n.text[copy] = copy
	return copy
}

func (n *csafNormalizer) add(status csafRPMStatus) {
	if n.groups == nil {
		n.groups = make(map[csafRPMKey]*csafStatusGroup)
		n.text = make(map[string]string)
	}
	group := n.groups[status.key]
	if group == nil {
		status.key.CVE = n.intern(status.key.CVE)
		status.key.Name = n.intern(status.key.Name)
		status.key.Ecosystem = n.intern(status.key.Ecosystem)
		status.key.Architecture = n.intern(status.key.Architecture)
		status.key.Module = n.intern(status.key.Module)
		status.key.ProductCPE = n.intern(status.key.ProductCPE)
		group = &csafStatusGroup{severity: status.severity}
		n.groups[status.key] = group
	}
	switch status.kind {
	case "fixed":
		if group.fixed == "" {
			group.fixed = n.intern(status.evr)
		} else if group.fixed != status.evr {
			current, _ := parseRPMEVR(group.fixed)
			next, _ := parseRPMEVR(status.evr)
			if next.compare(current) < 0 {
				group.fixed = n.intern(status.evr)
			}
		}
	case "affected":
		if status.evr == "" {
			group.allAffected = true
			break
		}
		if group.affected == nil {
			group.affected = make(map[string]bool)
		}
		if !group.affected[status.evr] {
			group.affected[n.intern(status.evr)] = true
			n.versions++
		}
	case "unaffected":
		if status.evr == "" {
			group.allExcluded = true
			break
		}
		if group.exclusions == nil {
			group.exclusions = make(map[string]bool)
		}
		if !group.exclusions[status.evr] {
			group.exclusions[n.intern(status.evr)] = true
			n.versions++
		}
	}
	if status.cvss != nil && (group.cvss == nil || *status.cvss > *group.cvss) {
		group.cvss = status.cvss
		group.severity = status.severity
	}
}

func (n *csafNormalizer) advisories() []advisory {
	groups := n.groups
	n.groups, n.text = nil, nil
	var candidates int
	for key, group := range groups {
		if key.Architecture != "" && !group.allExcluded && (group.fixed != "" || group.allAffected || len(group.affected) != 0) {
			candidates++
		}
	}
	items := make([]advisory, 0, candidates)
	for key, g := range groups {
		if key.Architecture == "" {
			continue
		}
		// Wildcard exclusions remain accessible until every architecture is
		// normalized. Other groups can be released as their rows are emitted.
		delete(groups, key)
		if g.allExcluded {
			continue
		}
		wildcard := key
		wildcard.Architecture = ""
		if other := groups[wildcard]; other != nil && !isSourceRPMArch(key.Architecture) {
			if other.allExcluded {
				continue
			}
			for evr := range other.exclusions {
				if g.exclusions == nil {
					g.exclusions = make(map[string]bool)
				}
				g.exclusions[evr] = true
			}
		}
		item := advisory{ID: key.CVE, Ecosystem: key.Ecosystem, Package: key.Name, Severity: g.severity, CVSS: g.cvss, VendorRPM: true, RPMCSAF: true, RPMProductCPE: key.ProductCPE, RPMArchitecture: key.Architecture, RPMModule: key.Module}
		if g.fixed != "" || g.allAffected {
			item.RPMRanges = append(item.RPMRanges, advisoryRange{Introduced: "0", Fixed: g.fixed})
		}
		for evr := range g.affected {
			if evr == "" || evr == g.fixed || g.exclusions[evr] {
				continue
			}
			item.RPMRanges = append(item.RPMRanges, advisoryRange{Introduced: evr, Last: evr})
		}
		if len(item.RPMRanges) == 0 {
			continue
		}
		for evr := range g.exclusions {
			item.RPMExcludedVersions = append(item.RPMExcludedVersions, evr)
		}
		slices.Sort(item.RPMExcludedVersions)
		slices.SortFunc(item.RPMRanges, func(a, b advisoryRange) int { return strings.Compare(a.Introduced, b.Introduced) })
		items = append(items, item)
	}
	slices.SortFunc(items, func(a, b advisory) int {
		for _, order := range []int{strings.Compare(a.ID, b.ID), strings.Compare(a.Ecosystem, b.Ecosystem),
			strings.Compare(a.Package, b.Package), strings.Compare(a.RPMModule, b.RPMModule), strings.Compare(a.RPMArchitecture, b.RPMArchitecture), strings.Compare(a.RPMProductCPE, b.RPMProductCPE)} {
			if order != 0 {
				return order
			}
		}
		return 0
	})
	return items
}
