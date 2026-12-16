package scan

import (
	"crypto/sha256"
	"fmt"
	"testing"
)

func TestCorroboratesOnlyExactVendorBinaryFixes(t *testing.T) {
	document := func(id, cpe, version, query string) []byte {
		return []byte(fmt.Sprintf(`{
"document":{"category":"csaf_vex","csaf_version":"2.0","publisher":{"namespace":"https://www.redhat.com","category":"vendor"},"tracking":{"id":%q,"status":"final"}},
"product_tree":{"full_product_names":[
{"product_id":"product","product_identification_helper":{"cpe":%q}},
{"product_id":"package","product_identification_helper":{"purl":"pkg:rpm/redhat/example@%s%s"}}
],"relationships":[{"category":"default_component_of","product_reference":"package","relates_to_product_reference":"product","full_product_name":{"product_id":"fix"}}]},
"vulnerabilities":[{"cve":"CVE-2026-1000","product_status":{"fixed":["fix"]}}]}`, id, cpe, version, query))
	}
	const cpe = "cpe:/o:redhat:enterprise_linux:9::baseos"
	for _, exact := range []bool{false, true} {
		batch := csafBatch{digest: sha256.New()}
		fixtures := [][]byte{
			document("CVE-2026-1000", cpe, "2-1.el9", ""),
			document("RHSA-2026:1000", cpe, "2-1.el9", "?arch=src"),
			document("RHSA-2026:1001", "cpe:/a:redhat:enterprise_linux:9::appstream", "2-1.el9", "?arch=x86_64"),
			document("RHSA-2026:1002", cpe, "3-1.el9", "?arch=aarch64"),
		}
		if exact {
			fixtures = append(fixtures, document("RHSA-2026:1003", cpe, "2-1.el9", "?arch=x86_64"))
		}
		for _, raw := range fixtures {
			if err := batch.add("fixture", "", raw); err != nil {
				t.Fatal(err)
			}
		}
		rowsBefore := len(batch.normalizer.groups)
		recovered := batch.coverage.corroborateBinaryFixes()
		if batch.skipped != 1 || (recovered == 1) != exact || len(batch.normalizer.groups) != rowsBefore ||
			batch.coverage.Skipped["fixed_without_binary_architecture"] != 1-recovered {
			t.Fatalf("incorrect corroboration for exact=%v: %d, %+v", exact, recovered, batch.coverage.Skipped)
		}
	}
}
