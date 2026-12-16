package scan

import (
	"crypto/sha256"
	"fmt"
	"testing"
)

func TestRHELSourceRPMIsolation(t *testing.T) {
	const raw = `{
 "document":{"category":"csaf_vex","csaf_version":"2.0","publisher":{"namespace":"https://www.redhat.com","category":"vendor"},"tracking":{"id":"CVE-2026-1000","status":"final"}},
 "product_tree":{"full_product_names":[
 {"product_id":"os","product_identification_helper":{"cpe":"cpe:/o:redhat:enterprise_linux:9"}},
 {"product_id":"source","product_identification_helper":{"purl":"pkg:rpm/redhat/example@2.0-1.el9?arch=src"}},
 {"product_id":"unaffected-binary","product_identification_helper":{"purl":"pkg:rpm/redhat/example"}}
 ],"relationships":[
 {"category":"default_component_of","product_reference":"source","relates_to_product_reference":"os","full_product_name":{"product_id":"source-on-os"}},
 {"category":"default_component_of","product_reference":"unaffected-binary","relates_to_product_reference":"os","full_product_name":{"product_id":"binary-on-os"}}
 ]},"vulnerabilities":[{"cve":"CVE-2026-1000","product_status":{"fixed":["source-on-os"],"known_not_affected":["binary-on-os"]}}]}`
	batch := csafBatch{digest: sha256.New()}
	if err := batch.add("source.json", "CVE-2026-1000", []byte(raw)); err != nil || batch.skipped != 0 {
		t.Fatalf("source normalization: %v, %d skipped", err, batch.skipped)
	}
	items := batch.normalizer.advisories()
	if len(items) != 1 || items[0].RPMArchitecture != "src" {
		t.Fatalf("unexpected source advisories: %+v", items)
	}
	result := Result{Packages: []Package{
		{Ecosystem: "rpm:rhel:9.6", Name: "example", Version: "1.0-1.el9", Architecture: "src"},
		{Ecosystem: "rpm:rhel:9.6", Name: "example", Version: "1.0-1.el9", Architecture: "x86_64"},
		{Ecosystem: "rpm:rhel:9.6", Name: "example", Version: "1.0-1.el9", Architecture: "nosrc"},
		{Ecosystem: "rpm:rhel:9.6", Name: "example", Version: "2.0-1.el9", Architecture: "src"},
	}}
	if err := matchAdvisoryDB(&result, advisoryDB{Advisories: items}, RiskContext{}); err != nil || len(*result.Vulnerabilities) != 1 ||
		(*result.Vulnerabilities)[0].Package != result.Packages[0] {
		t.Fatalf("source matching leaked across architectures or versions: %+v, %v", result.Vulnerabilities, err)
	}
}

func TestOCIReleaseIdentityIsExact(t *testing.T) {
	purl := func(identity, repository, tag string) string {
		return fmt.Sprintf("pkg:oci/example%s?repository_url=%s&tag=%s", identity, repository, tag)
	}
	const repo = "registry.redhat.io/ns/example"
	var coverage csafCoverage
	if !coverage.addOCI(purl("@2.0", repo, "100"), "CVE-2026-1000", "affected", "high", nil) ||
		!coverage.addOCI(purl("@2.0", repo, "200"), "CVE-2026-1000", "fixed", "high", nil) ||
		coverage.addOCI(purl("", repo, "latest"), "CVE-2026-1000", "affected", "high", nil) {
		t.Fatal("unexpected OCI release acceptance")
	}
	items, _ := coverage.ociAdvisories()
	result := Result{}
	for _, input := range []string{purl("@2.0", repo, "100"), purl("@2.0", repo, "200"), purl("@2.0", "registry.redhat.io/other/example", "100")} {
		pkg, ok := packageURLIdentity(input)
		roundtrip, valid := packageURLIdentity(OCIImagePackageURL(pkg))
		if !ok || !valid || roundtrip != pkg {
			t.Fatalf("invalid OCI release package URL: %q", input)
		}
		result.Packages = append(result.Packages, pkg)
	}
	if err := matchAdvisoryDB(&result, advisoryDB{Advisories: items}, RiskContext{}); err != nil ||
		len(*result.Vulnerabilities) != 1 || (*result.Vulnerabilities)[0].Package != result.Packages[0] {
		t.Fatalf("unexpected OCI release match: %+v, %v", result.Vulnerabilities, err)
	}
}

func TestOCITagEvidenceIsScoped(t *testing.T) {
	const repo = "registry.redhat.io/ns/example"
	purl := func(repository, tag, arch string) string {
		return fmt.Sprintf("pkg:oci/example?repository_url=%s&tag=%s%s", repository, tag, arch)
	}
	var coverage csafCoverage
	if !coverage.addOCI(purl(repo, "build-123", "&arch=amd64"), "CVE-2026-1000", "affected", "high", nil) ||
		!coverage.addOCI(purl(repo, "build-123", "&arch=arm64"), "CVE-2026-1000", "fixed", "high", nil) ||
		coverage.addOCI(purl(repo, "latest", ""), "CVE-2026-1000", "affected", "high", nil) {
		t.Fatal("unexpected OCI tag acceptance")
	}
	rows, conflicts := coverage.ociAdvisories()
	if conflicts != 0 || len(rows) != 1 || coverage.OCITagFindings != 1 {
		t.Fatalf("unexpected OCI tag rows: %+v", rows)
	}
	result := Result{}
	for _, input := range []string{purl(repo, "build-123", "&arch=amd64"), purl(repo, "build-123", "&arch=arm64"),
		purl(repo, "build-123", ""), purl("registry.redhat.io/other/example", "build-123", "&arch=amd64")} {
		pkg, ok := packageURLIdentity(input)
		roundtrip, valid := packageURLIdentity(OCIImagePackageURL(pkg))
		if !ok || !valid || roundtrip != pkg {
			t.Fatalf("invalid tag round trip: %q", input)
		}
		result.Packages = append(result.Packages, pkg)
	}
	if err := matchAdvisoryDB(&result, advisoryDB{Advisories: rows}, RiskContext{}); err != nil ||
		result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 1 || (*result.Vulnerabilities)[0].Package != result.Packages[0] {
		t.Fatalf("incorrect tag match: %+v, %v", result.Vulnerabilities, err)
	}
}
