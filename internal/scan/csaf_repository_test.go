package scan

import (
	"crypto/sha256"
	"testing"
)

func TestUnversionedOCIRepositoryNotice(t *testing.T) {
	const repository = "registry.redhat.io/openshift/test"
	const cpe = "cpe:/a:redhat:openshift:4.18"
	const purl = "pkg:oci/test?repository_url=" + repository
	var coverage csafCoverage
	if !coverage.addOCIRepository(purl, "CVE-2026-1234", cpe, "affected") ||
		coverage.addOCIRepository(purl, "CVE-2026-1234", cpe, "fixed") ||
		coverage.addOCIRepository(purl, "CVE-2026-1234", "", "unaffected") {
		t.Fatal("incorrect admission for unversioned OCI status")
	}
	rows := advisoryDB{Advisories: coverage.repositoryAdvisories()}
	result := Result{Packages: []Package{{Ecosystem: "oci", Name: repository, Version: "sha256:example"}}}
	if err := matchAdvisoryDB(&result, rows, RiskContext{}); err != nil || len(result.OCIRepositoryNotices) != 0 {
		t.Fatalf("reported repository notice without product scope: %+v %v", result.OCIRepositoryNotices, err)
	}
	if err := matchAdvisoryDBScoped(&result, rows, RiskContext{}, []string{cpe}); err != nil ||
		len(result.OCIRepositoryNotices) != 1 || result.OCIRepositoryNotices[0].Status != "known_affected" ||
		result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 0 {
		t.Fatalf("repository notice leaked into vulnerability findings: %+v %v", result, err)
	}
}

func TestRecoverExplicitCSAFArchitecture(t *testing.T) {
	const data = `{
 "document":{"category":"csaf_vex","csaf_version":"2.0","publisher":{"namespace":"https://www.redhat.com","category":"vendor"},"tracking":{"id":"CVE-2026-1234","status":"final"}},
 "product_tree":{"branches":[{"category":"architecture","name":"aarch64","branches":[{"product":{"product_id":"binary","product_identification_helper":{"purl":"pkg:rpm/redhat/test@2.0-1.el9"}}}]}],
 "full_product_names":[{"product_id":"os","product_identification_helper":{"cpe":"cpe:/o:redhat:enterprise_linux:9"}}],
 "relationships":[{"category":"default_component_of","product_reference":"binary","relates_to_product_reference":"os","full_product_name":{"product_id":"fix"}}]},
 "vulnerabilities":[{"cve":"CVE-2026-1234","product_status":{"fixed":["fix"]}}]}`
	batch := csafBatch{digest: sha256.New()}
	if err := batch.add("fixture", "CVE-2026-1234", []byte(data)); err != nil {
		t.Fatal(err)
	}
	rows := batch.normalizer.advisories()
	if batch.coverage.RPMArchitectureRecovered != 1 || len(rows) != 1 || rows[0].RPMArchitecture != "aarch64" {
		t.Fatalf("incorrect recovered architecture: %+v, %+v", batch.coverage, rows)
	}
	key := csafRPMKey{Name: "test", Ecosystem: "rpm:rhel:9"}
	var component, full csafProduct
	component.architecture = "aarch64"
	full.Helper.PURL = "pkg:rpm/redhat/test@2.0-1.el9?arch=x86_64"
	if explicitCSAFBinaryArch(key, "2.0-1.el9", component, full) != "" {
		t.Fatal("accepted contradictory architecture evidence")
	}
}
