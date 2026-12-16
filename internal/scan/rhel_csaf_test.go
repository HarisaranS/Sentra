package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestCSAFModularRelationshipsAndVEXStatus(t *testing.T) {
	const document = `{
 "document":{"category":"csaf_vex","csaf_version":"2.0","publisher":{"category":"vendor","namespace":"https://www.redhat.com"},"tracking":{"id":"CVE-2026-12345","status":"final"}},
 "product_tree":{"full_product_names":[
 {"product_id":"rhel","product_identification_helper":{"cpe":"cpe:/a:redhat:enterprise_linux:9::appstream"}},
 {"product_id":"eus","product_identification_helper":{"cpe":"cpe:/a:redhat:rhel_eus:9.4::appstream"}},
 {"product_id":"nodejs:18:100:rhel9"},
 {"product_id":"fixed","product_identification_helper":{"purl":"pkg:rpm/redhat/nodejs@18.5.0-1.module%2Bel9?arch=x86_64&epoch=1"}},
 {"product_id":"unaffected","product_identification_helper":{"purl":"pkg:rpm/redhat/nodejs@18.0.1-1.module%2Bel9?arch=x86_64&epoch=1&rpmmod=nodejs:18:99:rhel9"}},
 {"product_id":"affected","product_identification_helper":{"purl":"pkg:rpm/redhat/tool@1.0.0-1.module%2Bel9?arch=x86_64&upstream=nodejs:18:100:rhel9/nodejs"}},
 {"product_id":"unknown","product_identification_helper":{"purl":"pkg:rpm/redhat/unproven@1.0.0-1.module%2Bel9?rpmmod=nodejs:18:100:rhel9"}}
 ],"relationships":[
 {"category":"default_component_of","product_reference":"nodejs:18:100:rhel9","relates_to_product_reference":"rhel","full_product_name":{"product_id":"rhel-module"}},
 {"category":"default_component_of","product_reference":"fixed","relates_to_product_reference":"rhel-module","full_product_name":{"product_id":"rhel-fix"}},
 {"category":"default_component_of","product_reference":"unaffected","relates_to_product_reference":"rhel","full_product_name":{"product_id":"rhel-excluded"}},
 {"category":"default_component_of","product_reference":"affected","relates_to_product_reference":"rhel","full_product_name":{"product_id":"rhel-affected"}},
 {"category":"default_component_of","product_reference":"unknown","relates_to_product_reference":"rhel","full_product_name":{"product_id":"rhel-unproven"}},
 {"category":"default_component_of","product_reference":"unaffected","relates_to_product_reference":"eus","full_product_name":{"product_id":"eus-fix"}}
 ]},"vulnerabilities":[{"cve":"CVE-2026-12345",
 "product_status":{"fixed":["rhel-fix","eus-fix"],"known_affected":["rhel-affected","rhel-unproven"],"known_not_affected":["rhel-excluded"]},
 "scores":[{"products":["rhel-fix"],"cvss_v3":{"baseScore":8.8}}]}]}
 `
	statuses, skipped, err := parseRHELCSAF([]byte(document), "CVE-2026-12345")
	if err != nil || len(statuses) != 4 || skipped != 1 {
		t.Fatalf("unexpected statuses: %+v, %d, %v", statuses, skipped, err)
	}
	mk := func(name, version, arch, context string) Package {
		return Package{Ecosystem: "rpm:rhel:9.7", Name: name, Version: version, Architecture: arch, RPMModule: "nodejs:18:42:" + context}
	}
	result := Result{Packages: []Package{
		mk("nodejs", "1:18.0.0-1.module+el9", "x86_64", "rhel9"),
		mk("nodejs", "1:18.0.1-1.module+el9", "x86_64", "rhel9"),
		mk("nodejs", "1:18.5.0-1.module+el9", "x86_64", "rhel9"),
		mk("nodejs", "1:18.0.0-1.module+el9", "x86_64", "other"),
		mk("nodejs", "1:18.0.0-1.module+el9", "aarch64", "rhel9"),
		mk("tool", "1.0.0-1.module+el9", "x86_64", "rhel9"),
		mk("tool", "1.0.1-1.module+el9", "x86_64", "rhel9"),
	}}
	db := advisoryDB{Advisories: normalizeCSAFStatuses(statuses)}
	if err = matchAdvisoryDB(&result, db, RiskContext{}); err != nil {
		t.Fatal(err)
	}
	if result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 2 ||
		(*result.Vulnerabilities)[0].Package.Version != "1:18.0.0-1.module+el9" ||
		(*result.Vulnerabilities)[0].Severity != "high" || (*result.Vulnerabilities)[1].Package.Name != "tool" {
		t.Fatalf("unexpected CSAF/VEX matches: %+v", result.Vulnerabilities)
	}
	extended := mk("nodejs", "1:18.0.0-1.module+el9", "x86_64", "rhel9")
	extended.Ecosystem = "rpm:rhel:9.4"
	extendedResult := Result{Packages: []Package{extended}}
	if err := matchAdvisoryDBScoped(&extendedResult, db, RiskContext{}, []string{"cpe:/a:redhat:rhel_eus:9.4::appstream"}); err != nil {
		t.Fatal(err)
	}
	if matches := *extendedResult.Vulnerabilities; len(matches) != 1 || matches[0].Fixed != "1:18.0.1-1.module+el9" || matches[0].RHELProductCPE == "" {
		t.Fatalf("unexpected EUS matches: %+v", matches)
	}
	extendedResult.Packages[0].Version = "1:18.0.4-1.module+el9"
	if err := matchAdvisoryDBScoped(&extendedResult, db, RiskContext{}, []string{"cpe:/a:redhat:rhel_eus:9.4::appstream"}); err != nil || len(*extendedResult.Vulnerabilities) != 0 {
		t.Fatalf("a standard-channel fix superseded the EUS fix: %+v, %v", extendedResult.Vulnerabilities, err)
	}

}

func TestCSAFDownloadsVerifyIdentityAndDigest(t *testing.T) {
	const doc = "test JSON"
	const filename = "rhsa-2026_12345.json"
	broken := false
	calls := 0
	client := &http.Client{Transport: feedTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.Scheme != "https" || req.URL.Host != "security.access.redhat.com" {
			t.Fatal(req.URL)
		}
		var data string
		switch req.URL.Path {
		case "/data/csaf/v2/advisories/2026/" + filename:
			data = doc
		case "/data/csaf/v2/advisories/2026/" + filename + ".sha256":
			data = fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(doc)), filename)
			if broken {
				data = strings.Replace(data, filename, "other.json", 1)
			}
		default:
			t.Fatal(req.URL)
		}
		return &http.Response{StatusCode: 200, ContentLength: int64(len(data)), Body: io.NopCloser(bytes.NewBufferString(data))}, nil
	})}
	raw, name, err := fetchRHELCSAFDocument(context.Background(), client, "RHSA-2026:12345")
	if err != nil || string(raw) != doc || name != filename {
		t.Fatalf("unexpected CSAF file result: %q, %q, %v", raw, name, err)
	}
	broken = true
	if _, _, err = fetchRHELCSAFDocument(context.Background(), client, "RHSA-2026:12345"); err == nil {
		t.Fatal("accepted mismatched filename in checksum")
	}
	if _, _, err = fetchRHELCSAFDocument(context.Background(), client, "../../other.json"); err == nil || calls != 4 {
		t.Fatal("invalid advisory ID caused a request")
	}
}

func TestJSRAdvisoryDoesNotMatchNPM(t *testing.T) {
	raw := []byte(`{"id":"JSR-TEST-1","affected":[{"package":{"ecosystem":"JSR","name":"@std/path"},"versions":["0.9.0"],"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.1.0"}]}]}]}`)
	records, _, _, err := osvRecords(raw, "JSR")
	if err != nil || len(records) != 1 || len(records[0].JSRRanges) != 1 {
		t.Fatalf("unexpected JSR records: %+v, %v", records, err)
	}
	result := Result{Packages: []Package{
		{Ecosystem: "jsr", Name: "@std/path", Version: "1.0.5"},
		{Ecosystem: "jsr", Name: "@std/path", Version: "0.9.0"},
		{Ecosystem: "jsr", Name: "@std/path", Version: "1.1.0"},
		{Ecosystem: "npm", Name: "@std/path", Version: "1.0.5"},
	}}
	if err = matchAdvisoryDB(&result, advisoryDB{Advisories: records}, RiskContext{}); err != nil || result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 2 {
		t.Fatalf("unexpected JSR matches: %+v, %v", result.Vulnerabilities, err)
	}
}

func TestDenoV2NPMInventory(t *testing.T) {
	const fixture = `{"version":"2","npm":{"packages":{"nanoid@3.3.4":{"integrity":"sha512-abc"}}}}`
	packages, err := additionalPackages("deno.lock", []byte(fixture))
	if err != nil || len(packages) != 1 || packages[0].Name != "nanoid" || packages[0].Version != "3.3.4" {
		t.Fatalf("unexpected Deno v2 inventory: %+v, %v", packages, err)
	}
}

func TestBunTextLockfileRegistryPins(t *testing.T) {
	const fixture = `{
 // Generated Bun lockfile
 "lockfileVersion":1,
 "packages":{
  "alias":["@scope/name@1.2.3","https://registry.npmjs.org/name/-/name-1.2.3.tgz",{},"sha512-test"],
  "private":["other@1.2.3","https://private.example/name.tgz",{},"sha512-test"],
  "workspace":["local@workspace:packages/local"],
 },
 /* Keep URLs inside strings. */
 }`
	packages, err := additionalPackages("bun.lock", []byte(fixture))
	if err != nil || len(packages) != 1 || packages[0].Name != "@scope/name" || packages[0].Version != "1.2.3" {
		t.Fatalf("unexpected Bun package inventory: %+v, %v", packages, err)
	}
	if _, err := bunJSON([]byte("{\"missing\":[,]}")); err == nil {
		t.Fatal("accepted an omitted JSON array value")
	}
}

func TestCSAFUnfixedBinaryArchitectureAndNonModularFix(t *testing.T) {
	const document = `{
 "document":{"category":"csaf_vex","csaf_version":"2.0","publisher":{"category":"vendor","namespace":"https://www.redhat.com"},"tracking":{"id":"CVE-2026-12345","status":"final"}},
 "product_tree":{"full_product_names":[
  {"product_id":"rhel","product_identification_helper":{"cpe":"cpe:/o:redhat:enterprise_linux:9"}},
  {"product_id":"unfixed","product_identification_helper":{"purl":"pkg:rpm/redhat/curl"}},
  {"product_id":"fixed","product_identification_helper":{"purl":"pkg:rpm/redhat/curl@8.1.0-3.el9?arch=x86_64"}},
  {"product_id":"unaffected","product_identification_helper":{"purl":"pkg:rpm/redhat/curl?arch=aarch64"}},
  {"product_id":"incomplete-module","product_identification_helper":{"purl":"pkg:rpm/redhat/curl?upstream=curl:8/curl"}}
 ],"relationships":[
  {"category":"default_component_of","product_reference":"unfixed","relates_to_product_reference":"rhel","full_product_name":{"product_id":"p1"}},
  {"category":"default_component_of","product_reference":"fixed","relates_to_product_reference":"rhel","full_product_name":{"product_id":"p2"}},
  {"category":"default_component_of","product_reference":"unaffected","relates_to_product_reference":"rhel","full_product_name":{"product_id":"p3"}},
  {"category":"default_component_of","product_reference":"incomplete-module","relates_to_product_reference":"rhel","full_product_name":{"product_id":"p4"}}
 ]},"vulnerabilities":[{"cve":"CVE-2026-12345","product_status":{"known_affected":["p1","p4"],"fixed":["p2"],"known_not_affected":["p3"]}}]}
 `
	statuses, skipped, err := parseRHELCSAF([]byte(document), "CVE-2026-12345")
	if err != nil || skipped != 1 || len(statuses) != 8 {
		t.Fatalf("unexpected VEX statuses: %+v, %d, %v", statuses, skipped, err)
	}
	result := Result{Packages: []Package{
		{Ecosystem: "rpm:rhel:9.7", Name: "curl", Version: "8.1.0-2.el9", Architecture: "x86_64"},
		{Ecosystem: "rpm:rhel:9.7", Name: "curl", Version: "8.1.0-3.el9", Architecture: "x86_64"},
		{Ecosystem: "rpm:rhel:9.7", Name: "curl", Version: "8.1.0-2.el9", Architecture: "aarch64"},
		{Ecosystem: "rpm:rhel:9.7", Name: "curl", Version: "8.1.0-2.el9", Architecture: "ppc64le"},
	}}
	if err = matchAdvisoryDB(&result, advisoryDB{Advisories: normalizeCSAFStatuses(statuses)}, RiskContext{}); err != nil {
		t.Fatal(err)
	}
	if got := *result.Vulnerabilities; len(got) != 2 || got[0].Fixed != "8.1.0-3.el9" || got[1].Package.Architecture != "ppc64le" || got[1].Fixed != "" {
		t.Fatalf("unexpected matches: %+v", got)
	}
}

func normalizeCSAFStatuses(statuses []csafRPMStatus) []advisory {
	var normalizer csafNormalizer
	for _, status := range statuses {
		normalizer.add(status)
	}
	return normalizer.advisories()
}

func TestRHELCRBAndEnterpriseEUSScopes(t *testing.T) {
	const crb = "cpe:/a:redhat:enterprise_linux:9::crb"
	const eus = "cpe:/o:redhat:enterprise_linux_eus:10.0"
	const els = "cpe:/o:redhat:rhel_els:7"
	if extendedRHELCPEScope(crb) != "rpm:rhel:9" || extendedRHELCPEScope(eus) != "rpm:rhel:10.0" || extendedRHELCPEScope(els) != "rpm:rhel:7" {
		t.Fatal("missing CRB or RHEL 10 EUS scope")
	}
	makeAdvisory := func(id, scope, cpe string) advisory {
		return advisory{ID: id, Ecosystem: scope, Package: "example", Severity: "high", RPMCSAF: true, VendorRPM: true,
			RPMArchitecture: "x86_64", RPMProductCPE: cpe, RPMRanges: []advisoryRange{{Introduced: "0", Fixed: "2.0-1"}}}
	}
	db := advisoryDB{Advisories: []advisory{
		makeAdvisory("BASE", "rpm:rhel:9", ""),
		makeAdvisory("CRB", "rpm:rhel:9", crb),
		makeAdvisory("EUS", "rpm:rhel:10.0", eus),
		makeAdvisory("ELS", "rpm:rhel:7", els),
	}}
	packages := []Package{
		{Ecosystem: "rpm:rhel:9.7", Name: "example", Version: "1.0-1", Architecture: "x86_64"},
		{Ecosystem: "rpm:rhel:10.0", Name: "example", Version: "1.0-1", Architecture: "x86_64"},
		{Ecosystem: "rpm:rhel:7.9", Name: "example", Version: "1.0-1", Architecture: "x86_64"},
	}
	for _, fixture := range []struct {
		cpes []string
		want int
	}{{nil, 1}, {[]string{crb}, 2}, {[]string{eus}, 2}, {[]string{crb, eus, els}, 4}} {
		result := Result{Packages: packages}
		if err := matchAdvisoryDBScoped(&result, db, RiskContext{}, fixture.cpes); err != nil || len(*result.Vulnerabilities) != fixture.want {
			t.Fatalf("unexpected result for %v: %+v, %v", fixture.cpes, result.Vulnerabilities, err)
		}
	}
}
