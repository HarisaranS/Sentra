package scan

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

func TestCSAFOCIDigestMatching(t *testing.T) {
	const repository = "registry.redhat.io/example/test"
	first := "sha256:" + strings.Repeat("a", 64)
	second := "sha256:" + strings.Repeat("b", 64)
	third := "sha256:" + strings.Repeat("c", 64)
	purl := func(digest string) string {
		return fmt.Sprintf("pkg:oci/test@%s?repository_url=%s", digest, repository)
	}
	doc := fmt.Sprintf(`{
	"document":{"category":"csaf_vex","csaf_version":"2.0","publisher":{"namespace":"https://www.redhat.com","category":"vendor"},"tracking":{"id":"CVE-2026-1234","status":"final"}},
	"product_tree":{"full_product_names":[
	{"product_id":"one","product_identification_helper":{"purl":%q}},
	{"product_id":"two","product_identification_helper":{"purl":%q}},
	{"product_id":"three","product_identification_helper":{"purl":%q}},
	{"product_id":"tag","product_identification_helper":{"purl":%q}}
	],"relationships":[
	{"category":"default_component_of","product_reference":"one","full_product_name":{"product_id":"affected"}},
	{"category":"default_component_of","product_reference":"two","full_product_name":{"product_id":"conflict"}},
	{"category":"default_component_of","product_reference":"three","full_product_name":{"product_id":"safe"}},
	{"category":"default_component_of","product_reference":"tag","full_product_name":{"product_id":"mutable"}}
	]},
	"vulnerabilities":[{"cve":"CVE-2026-1234","product_status":{"known_affected":["affected","conflict","mutable"],"known_not_affected":["conflict","safe"]}}]}`,
		purl(first), purl(second), purl(third), "pkg:oci/test@stable?repository_url="+repository)
	batch := csafBatch{digest: sha256.New()}
	if err := batch.add("fixture.json", "CVE-2026-1234", []byte(doc)); err != nil {
		t.Fatal(err)
	}
	items, conflicts := batch.coverage.ociAdvisories()
	if len(items) != 1 || items[0].Package != repository || items[0].Versions[0] != first || conflicts != 2 || batch.skipped != 1 {
		t.Fatalf("unexpected OCI evidence: %+v, %d conflicting, %d skipped", items, conflicts, batch.skipped)
	}
	result := Result{ImageManifest: first}
	if err := AddOCIImageIdentity(&result, repository); err != nil {
		t.Fatal(err)
	}
	result.Packages = append(result.Packages,
		Package{Ecosystem: "oci", Name: "registry.redhat.io/other/test", Version: first},
		Package{Ecosystem: "oci", Name: repository, Version: second},
		Package{Ecosystem: "oci", Name: repository, Version: third},
	)
	if err := matchAdvisoryDB(&result, advisoryDB{Advisories: items}, RiskContext{}); err != nil || result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 1 ||
		(*result.Vulnerabilities)[0].Package.Version != first || (*result.Vulnerabilities)[0].Package.Name != repository {
		t.Fatalf("incorrect digest match: %+v, %v", result.Vulnerabilities, err)
	}
}

func TestExplicitLayeredRHELProductScopes(t *testing.T) {
	const layered = "cpe:/a:redhat:satellite:6.14::el8"
	const els = "cpe:/o:redhat:rhel_els:6"
	const realtime = "cpe:/a:redhat:enterprise_linux:9::realtime"
	packages := []Package{
		{Ecosystem: "rpm:rhel:8.8", Name: "example", Version: "1.0-1", Architecture: "aarch64"},
		{Ecosystem: "rpm:rhel:6.10", Name: "example", Version: "1.0-1", Architecture: "ppc64"},
		{Ecosystem: "rpm:rhel:9.8", Name: "example", Version: "1.0-1", Architecture: "x86_64"},
	}
	scopes := []string{layered, els, realtime}
	var db advisoryDB
	for i, cpe := range scopes {
		db.Advisories = append(db.Advisories, advisory{
			ID: fmt.Sprintf("TEST-%d", i), Ecosystem: extendedRHELCPEScope(cpe), Package: "example", Severity: "high",
			RPMCSAF: true, VendorRPM: true, RPMProductCPE: cpe, RPMArchitecture: packages[i].Architecture,
			RPMRanges: []advisoryRange{{Introduced: "0", Fixed: "2.0-1"}},
		})
	}
	for _, selected := range [][]string{nil, scopes} {
		result := Result{Packages: packages}
		if err := matchAdvisoryDBScoped(&result, db, RiskContext{}, selected); err != nil || result.Vulnerabilities == nil || len(*result.Vulnerabilities) != len(selected) {
			t.Fatalf("incorrect layered-product matching: %+v, %v", result.Vulnerabilities, err)
		}
	}
	if extendedRHELCPEScope("cpe:/a:redhat:rhel_software_collections:3") != "" {
		t.Fatal("accepted layered product without operating system evidence")
	}
}

func TestAdditionalExplicitRHELProductScopes(t *testing.T) {
	for cpe, want := range map[string]string{
		"cpe:/a:redhat:rhui:4::el8":                      "rpm:rhel:8",
		"cpe:/a:redhat:ceph_storage:8.1::el9":            "rpm:rhel:9",
		"cpe:/a:redhat:rhev_manager:4.4:el8":             "rpm:rhel:8",
		"cpe:/o:redhat:enterprise_linux:8::fastdatapath": "rpm:rhel:8",
		"cpe:/o:redhat:rhel_e4s:7.7::server":             "rpm:rhel:7.7",
		"cpe:/a:redhat:rhel_eus:8.4::nfv":                "rpm:rhel:8.4",
		"cpe:/a:redhat:rhui:4":                           "",
		"cpe:/a:redhat:unknown:4::el8":                   "",
	} {
		if actual := extendedRHELCPEScope(cpe); actual != want {
			t.Errorf("%s mapped to %q, want %q", cpe, actual, want)
		}
	}
}
