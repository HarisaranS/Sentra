package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"sentra/internal/scan"
)

func TestOpenVEXImport(t *testing.T) {
	root, files := t.TempDir(), t.TempDir()
	testFile(t, root, "package-lock.json", []byte(`{"lockfileVersion":3,"packages":{"node_modules/demo":{"version":"1.0.0"},"node_modules/other":{"version":"1.0.0"}}}`))
	db := testFile(t, files, "db.json", []byte(`{"schema_version":1,"advisories":[
		{"id":"GHSA-DEMO","ecosystem":"npm","package":"demo","affected_versions":["1.0.0"],"severity":"high"},
		{"id":"GHSA-OTHER","ecosystem":"npm","package":"other","affected_versions":["1.0.0"],"severity":"high"}]}`))
	const header = `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.test/vex/fixture","author":"Fixture","timestamp":"2026-01-02T03:04:05Z","version":1,"statements":[`
	const demo = `{"vulnerability":{"name":"CVE-2026-12345","aliases":["GHSA-DEMO"]},"products":[{"@id":"pkg:npm/demo@1.0.0"}],"status":"not_affected","justification":"vulnerable_code_not_present"}`
	const other = `{"vulnerability":{"name":"GHSA-OTHER"},"products":[{"identifiers":{"purl":"pkg:npm/other@1.0.0"}}],"status":"fixed"}`

	scanCLI := func(t *testing.T, statements, format string, want int) []byte {
		t.Helper()
		path := testFile(t, files, "fixture.openvex.json", []byte(header+statements+`]}`))
		var stdout, stderr bytes.Buffer
		args := []string{"fs", "--format", format, "--db", db, "--vex", path, "--fail-on-vulnerability", root}
		if code := run(context.Background(), args, &stdout, &stderr); code != want {
			t.Fatalf("exit %d, want %d: %s", code, want, stderr.String())
		}
		return stdout.Bytes()
	}

	for _, tc := range []struct {
		name, statements    string
		status, assessments int
	}{
		{"one package", demo, 1, 1},
		{"both packages", demo + "," + other, 0, 2},
		{"other version", strings.Replace(demo, "demo@1.0.0", "demo@2.0.0", 1), 1, 0},
		{"versionless", strings.Replace(demo, "demo@1.0.0", "demo", 1), 1, 0},
		{"qualified", strings.Replace(demo, "demo@1.0.0", "demo@1.0.0?repository_url=internal.example.test", 1), 1, 0},
		{"subpath", strings.Replace(demo, "demo@1.0.0", "demo@1.0.0#lib", 1), 1, 0},
		{"subcomponent", strings.Replace(demo, `"pkg:npm/demo@1.0.0"`, `"pkg:npm/demo@1.0.0","subcomponents":[{"@id":"pkg:npm/other@1.0.0"}]`, 1), 1, 0},
		{"unverified hash", strings.Replace(demo, `"pkg:npm/demo@1.0.0"`, `"pkg:npm/demo@1.0.0","hashes":{"sha-256":"abcd"}`, 1), 1, 0},
		{"under investigation", strings.Replace(other, "fixed", "under_investigation", 1), 1, 1},
		{"missing justification", strings.Replace(demo, `,"justification":"vulnerable_code_not_present"`, "", 1), 2, 0},
		{"duplicate key", strings.Replace(demo, `"status":`, `"Status":"affected","status":`, 1), 2, 0},
		{"conflicting status", demo + "," + strings.Replace(demo, "not_affected", "fixed", 1), 2, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := scanCLI(t, tc.statements, "json", tc.status)
			if tc.status == 2 {
				if len(data) > 0 {
					t.Fatal("invalid VEX produced a report")
				}
				return
			}
			var result scan.Result
			if err := json.Unmarshal(data, &result); err != nil {
				t.Fatal(err)
			}
			if result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 2 {
				t.Fatalf("advisory matches were lost: %s", data)
			}
			var assessments int
			for _, item := range *result.Vulnerabilities {
				if item.VEX != nil {
					assessments++
					if item.VEX.Author != "Fixture" || item.VEX.Timestamp.IsZero() {
						t.Fatalf("VEX provenance missing: %+v", item.VEX)
					}
					if item.Package.Name == "other" && item.VEX.Status == "not_affected" {
						t.Fatal("VEX crossed package boundaries")
					}
				}
			}
			if assessments != tc.assessments {
				t.Fatalf("want %d assessments: %s", tc.assessments, data)
			}
		})
	}

	for format, marker := range map[string]string{"table": "OpenVEX not_affected", "sarif": `"suppressions"`, "cyclonedx": `"state": "resolved"`} {
		t.Run(format, func(t *testing.T) {
			if data := scanCLI(t, demo+","+other, format, 0); !bytes.Contains(data, []byte(marker)) {
				t.Fatalf("missing %q in %s", marker, data)
			}
		})
	}
}

func TestOpenVEXOCISubcomponents(t *testing.T) {
	root := t.TempDir()
	var members []tarMember
	descriptor := func(kind string, content []byte) (string, string) {
		digest := fmt.Sprintf("%x", sha256.Sum256(content))
		members = append(members, tarMember{"blobs/sha256/" + digest, content})
		return fmt.Sprintf(`{"mediaType":%q,"digest":"sha256:%s","size":%d}`, "application/vnd.oci.image."+kind, digest, len(content)), "sha256:" + digest
	}
	layer, _ := descriptor("layer.v1.tar", testTar(t, tarMember{"app/package-lock.json", []byte(
		`{"lockfileVersion":3,"packages":{"node_modules/demo":{"version":"1.0.0"},"node_modules/other":{"version":"1.0.0"}}}`)}))
	config, _ := descriptor("config.v1+json", []byte("{}"))
	manifest, digest := descriptor("manifest.v1+json", []byte(fmt.Sprintf(
		`{"schemaVersion":2,"config":%s,"layers":[%s]}`, config, layer)))
	members = append(members,
		tarMember{"oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`)},
		tarMember{"index.json", []byte(fmt.Sprintf(`{"schemaVersion":2,"manifests":[%s]}`, manifest))},
	)
	image := testFile(t, root, "oci.tar", testTar(t, members...))
	db := testFile(t, root, "db.json", []byte(`{"schema_version":1,"advisories":[
		{"id":"CVE-TEST","ecosystem":"npm","package":"demo","affected_versions":["1.0.0"],"severity":"high"},
		{"id":"CVE-TEST","ecosystem":"npm","package":"other","affected_versions":["1.0.0"],"severity":"high"}]}`))
	const repository = "registry.example.test/team/app"
	parent := "pkg:oci/app@" + digest + "?repository_url=registry.example.test%2Fteam%2Fapp"
	statement := fmt.Sprintf(`{"vulnerability":{"name":"CVE-TEST"},"products":[{"@id":%q,"subcomponents":[{"identifiers":{"purl":"pkg:npm/demo@1.0.0"}}]}],"status":"not_affected","justification":"vulnerable_code_not_in_execute_path"}`, parent)
	const header = `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.test/vex/fixture","author":"Fixture","timestamp":"2026-01-02T03:04:05Z","version":1,"statements":[`
	for _, tc := range []struct {
		name, repository, statements string
		want, code                   int
	}{
		{"exact parent and child", repository, statement, 1, 1},
		{"both children", repository, strings.Replace(statement, `"pkg:npm/demo@1.0.0"}}`, `"pkg:npm/demo@1.0.0"}},{"@id":"pkg:npm/other@1.0.0"}`, 1), 2, 0},
		{"missing repository", "", statement, 0, 1},
		{"different repository", "other.example.test/team/app", statement, 0, 1},
		{"different digest", repository, strings.Replace(statement, digest, "sha256:"+strings.Repeat("0", 64), 1), 0, 1},
		{"different child version", repository, strings.Replace(statement, "demo@1.0.0", "demo@2.0.0", 1), 0, 1},
		{"mutable product tag", repository, strings.Replace(statement, digest, "latest", 1), 0, 1},
		{"conflicting direct statement", repository, statement + `,{"vulnerability":{"name":"CVE-TEST"},"products":[{"@id":"pkg:npm/demo@1.0.0"}],"status":"affected","action_statement":"Upgrade"}`, 0, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vex := testFile(t, t.TempDir(), "scoped.openvex.json", []byte(header+tc.statements+`]}`))
			args := []string{"image", "--format", "json", "--db", db, "--vex", vex, "--fail-on-vulnerability"}
			if tc.repository != "" {
				args = append(args, "--image-repository", tc.repository)
			}
			var stdout, stderr bytes.Buffer
			if code := run(context.Background(), append(args, image), &stdout, &stderr); code != tc.code {
				t.Fatalf("exit %d, want %d: %s", code, tc.code, &stderr)
			}
			if tc.code == 2 {
				if stdout.Len() != 0 || !strings.Contains(stderr.String(), "conflicting OpenVEX statuses") {
					t.Fatalf("invalid document did not fail closed: %s %s", &stdout, &stderr)
				}
				return
			}
			var result scan.Result
			if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 2 {
				t.Fatalf("missing inventory matches: %s", &stdout)
			}
			applied := 0
			for _, item := range *result.Vulnerabilities {
				if item.VEX != nil {
					applied++
					if item.VEX.Product == "" || !strings.Contains(item.VEX.Product, digest) || (tc.want == 1 && item.Package.Name != "demo") {
						t.Fatalf("assessment leaked scope or omitted OCI product: %+v", item)
					}
				}
			}
			if applied != tc.want {
				t.Fatalf("got %d scoped assessments, want %d: %s", applied, tc.want, &stdout)
			}
		})
	}
}

func TestOpenVEXSBOMSubcomponents(t *testing.T) {
	root := t.TempDir()
	db := testFile(t, root, "db.json", []byte(`{"schema_version":1,"advisories":[{"id":"CVE-TEST","ecosystem":"npm","package":"demo","affected_versions":["1.0.0"],"severity":"high"}]}`))
	vex := testFile(t, root, "sbom.openvex.json", []byte(`{
		"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.test/vex/sbom",
		"author":"Fixture","timestamp":"2026-01-02T03:04:05Z","version":1,
		"statements":[{"vulnerability":{"name":"CVE-TEST"},"status":"fixed","products":[
			{"@id":"pkg:npm/app@2.0.0","subcomponents":[{"@id":"pkg:npm/demo@1.0.0"}]}]}]
	}`))
	const header = `{"bomFormat":"CycloneDX","specVersion":"1.6",`
	const parent = `"metadata":{"component":{"bom-ref":"app","purl":"pkg:npm/app@2.0.0"}},`
	const packages = `"components":[{"bom-ref":"demo","purl":"pkg:npm/demo@1.0.0"},{"bom-ref":"wrapper","purl":"pkg:npm/wrapper@1.0.0"}],`
	const direct = `"dependencies":[{"ref":"app","dependsOn":["demo"]}]`
	const xmlHeader = `<bom xmlns="http://cyclonedx.org/schema/bom/1.6" xmlns:other="https://example.test/other">`
	const xmlParent = `<metadata><component bom-ref="app"><purl>pkg:npm/app@2.0.0</purl></component></metadata>`
	const xmlComponents = `<components><component bom-ref="demo"><purl>pkg:npm/demo@1.0.0</purl></component></components>`
	const xmlDirect = `<dependencies><dependency ref="app"><dependency ref="demo"/></dependency></dependencies>`

	const spdxDescribes = `{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-App"}`
	const spdxDependsOn = `{"spdxElementId":"SPDXRef-App","relationshipType":"DEPENDS_ON","relatedSpdxElement":"SPDXRef-Demo"}`
	spdxBOM := func(relationships string) string {
		return `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[
			{"SPDXID":"SPDXRef-App","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:npm/app@2.0.0"}]},
			{"SPDXID":"SPDXRef-Demo","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:npm/demo@1.0.0"}]}
		],"relationships":[` + relationships + `]}`
	}

	const spdxTag = "SPDXVersion: SPDX-2.3\nSPDXID: SPDXRef-DOCUMENT\n" +
		"PackageName: app\nSPDXID: SPDXRef-App\nExternalRef: PACKAGE-MANAGER purl pkg:npm/app@2.0.0\n" +
		"PackageName: demo\nSPDXID: SPDXRef-Demo\nExternalRef: PACKAGE-MANAGER purl pkg:npm/demo@1.0.0\n" +
		"Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-App\n"

	for _, tc := range []struct {
		name, body string
		applied    bool
	}{
		{"direct", parent + packages + direct, true},
		{"transitive cycle", parent + packages + `"dependencies":[{"ref":"app","dependsOn":["wrapper"]},{"ref":"wrapper","dependsOn":["app","demo"]}]`, true},
		{"no root", packages + direct, false},
		{"wrong root version", strings.Replace(parent, "@2.0.0", "@2.0.1", 1) + packages + direct, false},
		{"missing edge", parent + packages + `"dependencies":[{"ref":"app","dependsOn":["wrapper"]}]`, false},
		{"provides is not membership", parent + packages + `"dependencies":[{"ref":"app","provides":["demo"]}]`, false},
		{"unknown intermediate", parent + packages + `"dependencies":[{"ref":"app","dependsOn":["unknown"]},{"ref":"unknown","dependsOn":["demo"]}]`, false},
		{"duplicate refs", parent + strings.Replace(packages, `"wrapper","purl"`, `"demo","purl"`, 1) + direct, false},
		{"disconnected duplicate identity", parent + strings.Replace(packages, "pkg:npm/wrapper@", "pkg:npm/demo@", 1) + direct, false},
		{"all duplicate identities in scope", parent + strings.Replace(packages, "pkg:npm/wrapper@", "pkg:npm/demo@", 1) + strings.Replace(direct, `["demo"]`, `["demo","wrapper"]`, 1), true},
		{"duplicate dependency declarations", parent + packages + `"dependencies":[{"ref":"app","dependsOn":["demo"]},{"ref":"app","dependsOn":[]}]`, false},
		{"duplicate metadata key", parent + parent + packages + direct, false},
		{"metadata nested inventory", strings.Replace(parent, `"purl":`, `"components":[{"bom-ref":"demo","purl":"pkg:npm/demo@1.0.0"}],"purl":`, 1) + direct, true},
		{"xml direct", xmlHeader + xmlParent + xmlComponents + xmlDirect + "</bom>", true},
		{"xml nested inventory", xmlHeader + strings.Replace(xmlParent, "</component></metadata>", xmlComponents+"</component></metadata>", 1) + xmlDirect + "</bom>", true},
		{"xml unknown ref", xmlHeader + xmlParent + xmlComponents + strings.Replace(xmlDirect, `ref="demo"`, `ref="unknown"`, 1) + "</bom>", false},
		{"xml foreign dependency", xmlHeader + xmlParent + xmlComponents + strings.Replace(xmlDirect, "<dependency ref=\"demo\"/>", "<other:dependency ref=\"demo\"/>", 1) + "</bom>", false},
		{"xml duplicate product PURL", xmlHeader + strings.Replace(xmlParent, "</purl>", "</purl><purl>pkg:npm/app@2.0.0</purl>", 1) + xmlComponents + xmlDirect + "</bom>", false},
		{"xml duplicate edge table", xmlHeader + xmlParent + xmlComponents + xmlDirect + xmlDirect + "</bom>", false},
		{"spdx describes and depends on", spdxBOM(spdxDescribes + "," + spdxDependsOn), true},
		{"spdx described by and dependency of", spdxBOM(`{"spdxElementId":"SPDXRef-App","relationshipType":"DESCRIBED_BY","relatedSpdxElement":"SPDXRef-DOCUMENT"},{"spdxElementId":"SPDXRef-Demo","relationshipType":"DEPENDENCY_OF","relatedSpdxElement":"SPDXRef-App"}`), true},
		{"spdx multiple subjects", spdxBOM(spdxDescribes + "," + spdxDependsOn + `,{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-Demo"}`), false},
		{"spdx unrelated", spdxBOM(spdxDescribes + "," + strings.Replace(spdxDependsOn, "DEPENDS_ON", "CONTAINS", 1)), false},
		{"spdx tag value", spdxTag + "Relationship: SPDXRef-App DEPENDS_ON SPDXRef-Demo\n", true},
		{"spdx tag value wrong direction", spdxTag + "Relationship: SPDXRef-Demo DEPENDS_ON SPDXRef-App\n", false},
		{"spdx tag value ambiguous ID", spdxTag + "SPDXID: SPDXRef-Other\nRelationship: SPDXRef-App DEPENDS_ON SPDXRef-Other\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name, content := "bom.json", header+tc.body+"}"
			if strings.HasPrefix(tc.body, "<") {
				name, content = "bom.xml", tc.body
			} else if strings.HasPrefix(tc.body, "{") {
				content = tc.body
			} else if strings.HasPrefix(tc.body, "SPDXVersion:") {
				name, content = "bom.spdx", tc.body
			}
			bom := testFile(t, t.TempDir(), name, []byte(content))
			var stdout, stderr bytes.Buffer
			want := 1
			if tc.applied {
				want = 0
			}
			if code := run(context.Background(), []string{"sbom", "--format", "json", "--db", db, "--vex", vex, "--fail-on-vulnerability", bom}, &stdout, &stderr); code != want {
				t.Fatalf("exit %d, want %d: %s", code, want, &stderr)
			}
			var result scan.Result
			if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 1 {
				t.Fatalf("missing package finding: %s", &stdout)
			}
			match := (*result.Vulnerabilities)[0]
			if (match.VEX != nil) != tc.applied || (tc.applied && match.VEX.Product != "pkg:npm/app@2.0.0") {
				t.Fatalf("unexpected VEX evidence: %+v", match.VEX)
			}
		})
	}
}

func TestOpenVEXGeneratedSBOMRoundTrip(t *testing.T) {
	root := t.TempDir()
	db := testFile(t, root, "db.json", []byte(`{"schema_version":1,"advisories":[{"id":"CVE-TEST","ecosystem":"npm","package":"demo","affected_versions":["1.0.0"],"severity":"high"}]}`))
	vex := testFile(t, root, "fixture.openvex.json", []byte(`{
		"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.test/vex/roundtrip",
		"author":"Fixture","timestamp":"2026-01-02T03:04:05Z","version":1,
		"statements":[{"vulnerability":{"name":"CVE-TEST"},"status":"fixed","products":[
			{"@id":"pkg:npm/app@2.0.0","subcomponents":[{"@id":"pkg:npm/demo@1.0.0"}]}]}]
	}`))
	const cdx = `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"bom-ref":"app","purl":"pkg:npm/app@2.0.0"}},
		"components":[{"bom-ref":"demo","purl":"pkg:npm/demo@1.0.0"},{"bom-ref":"wrapper","purl":"pkg:npm/wrapper@1.0.0"}%s],
		"dependencies":[{"ref":"app","dependsOn":["wrapper"]},{"ref":"wrapper","dependsOn":["demo"]},{"ref":"demo","dependsOn":["wrapper"]}]}`
	const spdx = "SPDXVersion: SPDX-2.3\nSPDXID: SPDXRef-DOCUMENT\n" +
		"PackageName: app\nSPDXID: SPDXRef-App\nExternalRef: PACKAGE-MANAGER purl pkg:npm/app@2.0.0\n" +
		"PackageName: demo\nSPDXID: SPDXRef-Demo\nExternalRef: PACKAGE-MANAGER purl pkg:npm/demo@1.0.0\n" +
		"Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-App\nRelationship: SPDXRef-Demo DEPENDENCY_OF SPDXRef-App\n"
	scanOutput := func(t *testing.T, input, format string, want int) []byte {
		t.Helper()
		var stdout, stderr bytes.Buffer
		args := []string{"sbom", "--format", format, "--db", db, "--vex", vex, "--fail-on-vulnerability", input}
		if code := run(context.Background(), args, &stdout, &stderr); code != want {
			t.Fatalf("exit %d, want %d: %s", code, want, stderr.String())
		}
		return stdout.Bytes()
	}
	for _, test := range []struct {
		name, input string
		gate        int
	}{
		{"transitive dependency", fmt.Sprintf(cdx, ""), 0},
		{"disconnected occurrence", fmt.Sprintf(cdx, `,{"bom-ref":"elsewhere","purl":"pkg:npm/demo@1.0.0"}`), 1},
		{"SPDX tag-value subject", spdx, 0},
	} {
		for _, format := range []string{"cyclonedx", "spdx"} {
			t.Run(test.name+"/"+format, func(t *testing.T) {
				dir := t.TempDir()
				source := testFile(t, dir, "source.sbom", []byte(test.input))
				file := testFile(t, dir, "export.json", scanOutput(t, source, format, test.gate))
				exported, err := scan.SBOM(file)
				if err != nil {
					t.Fatal(err)
				}
				graph := exported.SBOMGraph()
				if graph == nil || graph.Subject.PURL != "pkg:npm/app@2.0.0" {
					t.Fatalf("export lost its subject: %+v", graph)
				}
				labels := map[string]string{graph.Subject.Ref: graph.Subject.Package.Name}
				for _, node := range graph.Components {
					labels[node.Ref] = node.Package.Name
				}
				edges := make(map[[2]string]int)
				for _, edge := range graph.Dependencies {
					for _, target := range edge.DependsOn {
						edges[[2]string{labels[edge.Ref], labels[target]}]++
					}
				}
				if test.name == "SPDX tag-value subject" {
					if len(edges) != 1 || edges[[2]string{"app", "demo"}] != 1 {
						t.Fatalf("wrong SPDX relationships after export: %+v", edges)
					}
				} else {
					if len(edges) != 3 || edges[[2]string{"app", "wrapper"}] != 1 ||
						edges[[2]string{"wrapper", "demo"}] != 1 || edges[[2]string{"demo", "wrapper"}] != 1 {
						t.Fatalf("export changed the dependency graph: %+v", edges)
					}
				}
				report := scanOutput(t, file, "json", test.gate)
				var result scan.Result
				if err := json.Unmarshal(report, &result); err != nil {
					t.Fatal(err)
				}
				if result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 1 {
					t.Fatalf("expected one finding after round trip: %s", report)
				}
				assessment := (*result.Vulnerabilities)[0].VEX
				if test.gate == 0 && (assessment == nil || assessment.Product != "pkg:npm/app@2.0.0") {
					t.Fatalf("parent scope lost after round trip: %s", report)
				}
				if test.gate == 1 && assessment != nil {
					t.Fatalf("disconnected occurrence suppressed after round trip: %s", report)
				}
			})
		}
	}
}

func TestOpenVEXNPMGeneratedSBOM(t *testing.T) {
	root, fixtures := t.TempDir(), t.TempDir()
	const lock = `{"lockfileVersion":3,"packages":{
		"":{"name":"@example/app","version":"2.0.0","dependencies":{"wrapper":"^1.0.0"}},
		"node_modules/wrapper":{"version":"1.0.0","dependencies":{"demo":"1.0.0","hoisted":"1.0.0"}},
		"node_modules/wrapper/node_modules/demo":{"version":"1.0.0"},
		"node_modules/hoisted":{"version":"1.0.0"},
		"node_modules/demo":{"version":"2.0.0"}
	}}`
	testFile(t, root, "package-lock.json", []byte(lock))
	db := testFile(t, fixtures, "db.json", []byte(`{"schema_version":1,"advisories":[{"id":"CVE-TEST","ecosystem":"npm","package":"demo","affected_versions":["1.0.0","2.0.0"],"severity":"high"}]}`))
	vex := testFile(t, fixtures, "vex.json", []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.test/vex/npm","author":"Fixture","timestamp":"2026-01-02T03:04:05Z","version":1,
		"statements":[{"vulnerability":{"name":"CVE-TEST"},"status":"fixed","products":[
			{"@id":"pkg:npm/%40example/app@2.0.0","subcomponents":[{"@id":"pkg:npm/demo@1.0.0"},{"@id":"pkg:npm/demo@2.0.0"}]}]}]}`))
	for _, format := range []string{"cyclonedx", "spdx"} {
		t.Run(format, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(context.Background(), []string{"fs", "--format", format, root}, &stdout, &stderr); code != 0 {
				t.Fatalf("filesystem scan exit %d: %s", code, &stderr)
			}
			bom := testFile(t, fixtures, format+".json", stdout.Bytes())
			result, err := scan.SBOM(bom)
			if err != nil {
				t.Fatal(err)
			}
			graph := result.SBOMGraph()
			if graph == nil || graph.Subject.Package.Name != "@example/app" || len(graph.Components) != 4 {
				t.Fatalf("missing npm graph or inventory: %+v", graph)
			}
			stdout.Reset()
			stderr.Reset()
			if code := run(context.Background(), []string{"sbom", "--format", "json", "--db", db, "--vex", vex, "--fail-on-vulnerability", bom}, &stdout, &stderr); code != 1 {
				t.Fatalf("round trip should retain the unused copy as active, got %d: %s", code, &stderr)
			}
			if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 2 {
				t.Fatalf("missing npm findings: %s", &stdout)
			}
			for _, item := range *result.Vulnerabilities {
				if (item.VEX != nil) != (item.Package.Version == "1.0.0") {
					t.Fatalf("wrong installed version in product scope: %+v", item)
				}
			}
		})
	}
}

func TestOpenVEXNPMWorkspaceMixedInventory(t *testing.T) {
	root, fixtures := t.TempDir(), t.TempDir()
	const lock = `{"lockfileVersion":3,"packages":{
		"":{"name":"workspace-root","version":"2.0.0","workspaces":["packages/*","!packages/excluded"]},
		"node_modules/@example/member":{"resolved":"packages/member","link":true},
		"node_modules/excluded":{"resolved":"packages/excluded","link":true},
		"node_modules/escape":{"resolved":"../outside","link":true},
		"packages/member":{"name":"@example/member","version":"1.0.0","dependencies":{"demo":"1.0.0","used":"1.0.0"}},
		"packages/excluded":{"version":"1.0.0","dependencies":{"excluded-dependency":"1.0.0"}},
		"packages/member/node_modules/demo":{"version":"1.0.0"},
		"node_modules/used":{"version":"1.0.0"},
		"node_modules/excluded-dependency":{"version":"1.0.0"}
	}}`
	testFile(t, root, "package-lock.json", []byte(lock))
	testFile(t, root, "requirements.txt", []byte("python-demo==1.0.0\n"))
	// Even an identical npm version from a separate inventory must stay active.
	other := filepath.Join(root, "other")
	if err := os.Mkdir(other, 0700); err != nil {
		t.Fatal(err)
	}
	testFile(t, other, "package-lock.json", []byte(`{"lockfileVersion":3,"packages":{"node_modules/demo":{"version":"1.0.0"}}}`))
	db := testFile(t, fixtures, "db.json", []byte(`{"schema_version":1,"advisories":[
		{"id":"CVE-TEST","ecosystem":"npm","package":"demo","affected_versions":["1.0.0"],"severity":"high"},
		{"id":"CVE-TEST","ecosystem":"npm","package":"used","affected_versions":["1.0.0"],"severity":"high"},
		{"id":"CVE-TEST","ecosystem":"npm","package":"excluded-dependency","affected_versions":["1.0.0"],"severity":"high"},
		{"id":"CVE-TEST","ecosystem":"pypi","package":"python-demo","affected_versions":["1.0.0"],"severity":"high"}]}`))
	vex := testFile(t, fixtures, "vex.json", []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.test/vex/workspace","author":"Fixture","timestamp":"2026-01-02T03:04:05Z","version":1,
		"statements":[{"vulnerability":{"name":"CVE-TEST"},"status":"fixed","products":[
			{"@id":"pkg:npm/workspace-root@2.0.0","subcomponents":[{"@id":"pkg:npm/demo@1.0.0"},{"@id":"pkg:npm/used@1.0.0"},{"@id":"pkg:npm/excluded-dependency@1.0.0"},{"@id":"pkg:pypi/python-demo@1.0.0"}]}]}]}`))
	for _, format := range []string{"cyclonedx", "spdx"} {
		t.Run(format, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(context.Background(), []string{"fs", "--format", format, root}, &stdout, &stderr); code != 0 {
				t.Fatalf("filesystem scan exit %d: %s", code, &stderr)
			}
			bom := testFile(t, fixtures, format+".json", stdout.Bytes())
			result, err := scan.SBOM(bom)
			if err != nil {
				t.Fatal(err)
			}
			graph := result.SBOMGraph()
			if graph == nil || graph.Subject.Package.Name != "workspace-root" {
				t.Fatalf("workspace graph missing: %+v", graph)
			}
			names := map[string]string{graph.Subject.Ref: graph.Subject.Package.Name}
			for _, node := range graph.Components {
				names[node.Ref] = node.Package.Name
			}
			edges := make(map[[2]string]int)
			for _, edge := range graph.Dependencies {
				for _, target := range edge.DependsOn {
					edges[[2]string{names[edge.Ref], names[target]}]++
				}
			}
			if len(edges) != 3 || edges[[2]string{"workspace-root", "@example/member"}] != 1 ||
				edges[[2]string{"@example/member", "demo"}] != 1 || edges[[2]string{"@example/member", "used"}] != 1 {
				t.Fatalf("unexpected workspace relationships: %+v", edges)
			}
			stdout.Reset()
			stderr.Reset()
			if code := run(context.Background(), []string{"sbom", "--format", "json", "--db", db, "--vex", vex, "--fail-on-vulnerability", bom}, &stdout, &stderr); code != 1 {
				t.Fatalf("mixed inventory should retain active findings, got %d: %s", code, &stderr)
			}
			if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 4 {
				t.Fatalf("mixed inventory findings lost: %s", &stdout)
			}
			for _, item := range *result.Vulnerabilities {
				if (item.VEX != nil) != (item.Package.Name == "used") {
					t.Fatalf("assessment crossed workspace or inventory boundaries: %+v", item)
				}
			}
		})
	}
}

func TestOpenVEXWorkspaceRepositoryUsesCommittedLock(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is unavailable")
	}
	root, fixtures := t.TempDir(), t.TempDir()
	const lock = `{"lockfileVersion":3,"packages":{
		"":{"name":"workspace-root","version":"2.0.0","workspaces":["packages/*"]},
		"node_modules/member":{"resolved":"packages/member","link":true},
		"packages/member":{"name":"member","version":"1.0.0","dependencies":{"demo":"1.0.0"}},
		"node_modules/demo":{"version":"1.0.0"}
	}}`
	testFile(t, root, "package-lock.json", []byte(lock))
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, output)
		}
	}
	git("init", "-q")
	git("add", "package-lock.json")
	git("-c", "user.name=Sentra", "-c", "user.email=sentra@example.test", "-c", "commit.gpgsign=false", "commit", "-qm", "workspace fixture")
	changed := strings.Replace(lock, "workspace-root", "wrong-parent", 1)
	testFile(t, root, "package-lock.json", []byte(changed))
	db := testFile(t, fixtures, "db.json", []byte(`{"schema_version":1,"advisories":[{"id":"CVE-TEST","ecosystem":"npm","package":"demo","affected_versions":["1.0.0"],"severity":"high"}]}`))
	vex := testFile(t, fixtures, "vex.json", []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.test/vex/committed","author":"Fixture","timestamp":"2026-01-02T03:04:05Z","version":1,
		"statements":[{"vulnerability":{"name":"CVE-TEST"},"status":"fixed","products":[
			{"@id":"pkg:npm/workspace-root@2.0.0","subcomponents":[{"@id":"pkg:npm/demo@1.0.0"}]}]}]}`))
	for _, format := range []string{"cyclonedx", "spdx"} {
		t.Run(format, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(context.Background(), []string{"repo", "--format", format, root}, &stdout, &stderr); code != 0 {
				t.Fatalf("repository scan exit %d: %s", code, &stderr)
			}
			bom := testFile(t, fixtures, format+".json", stdout.Bytes())
			stdout.Reset()
			stderr.Reset()
			if code := run(context.Background(), []string{"sbom", "--format", "json", "--db", db, "--vex", vex, "--fail-on-vulnerability", bom}, &stdout, &stderr); code != 0 {
				t.Fatalf("committed workspace assessment not applied, got %d: %s", code, &stderr)
			}
			var result scan.Result
			if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 1 || (*result.Vulnerabilities)[0].VEX == nil ||
				(*result.Vulnerabilities)[0].VEX.Product != "pkg:npm/workspace-root@2.0.0" {
				t.Fatalf("committed product scope lost: %s", &stdout)
			}
		})
	}
}

func TestOpenVEXGitDiffWorkspaceRoundTrip(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is unavailable")
	}
	root, files := t.TempDir(), t.TempDir()
	const lock = `{"lockfileVersion":3,"packages":{
		"":{"name":"workspace-root","version":"2.0.0","workspaces":["packages/*"]},
		"node_modules/member":{"resolved":"packages/member","link":true},
		"packages/member":{"name":"member","version":"1.0.0","dependencies":{"demo":"1.0.0","other":"1.0.0"}},
		"node_modules/demo":{"version":"1.0.0"},
		"node_modules/other":{"version":"1.0.0"}
	}}`
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, output)
		}
	}
	commit := func(message string) {
		t.Helper()
		git("-c", "user.name=Sentra", "-c", "user.email=sentra@example.test", "-c", "commit.gpgsign=false", "commit", "-qm", message)
	}
	testFile(t, root, "package-lock.json", []byte(lock))
	other := filepath.Join(root, "other")
	if err := os.Mkdir(other, 0700); err != nil {
		t.Fatal(err)
	}
	testFile(t, other, "package-lock.json", []byte(`{"lockfileVersion":3,"packages":{"node_modules/other":{"version":"1.0.0"}}}`))
	testFile(t, root, "requirements.txt", []byte("python-demo==0.9.0\n"))
	git("init", "-q")
	git("add", ".")
	commit("base")
	testFile(t, root, "requirements.txt", []byte("python-demo==1.0.0\n"))
	git("add", "requirements.txt")

	db := testFile(t, files, "db.json", []byte(`{"schema_version":1,"advisories":[
		{"id":"VEX-SCOPED","ecosystem":"npm","package":"demo","affected_versions":["1.0.0"],"severity":"high"},
		{"id":"VEX-OUTSIDE","ecosystem":"npm","package":"other","affected_versions":["1.0.0"],"severity":"high"},
		{"id":"MIXED","ecosystem":"pypi","package":"python-demo","affected_versions":["1.0.0"],"severity":"high"}]}`))
	vex := testFile(t, files, "vex.json", []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.test/vex/git-delta","author":"Fixture","timestamp":"2026-01-02T03:04:05Z","version":1,
		"statements":[{"vulnerability":{"name":"VEX-SCOPED","aliases":["VEX-OUTSIDE","MIXED"]},"status":"fixed","products":[
			{"@id":"pkg:npm/workspace-root@2.0.0","subcomponents":[{"@id":"pkg:npm/demo@1.0.0"},{"@id":"pkg:npm/other@1.0.0"},{"@id":"pkg:pypi/python-demo@1.0.0"}]}]}]}`))
	wrong := strings.ReplaceAll(lock, "workspace-root", "wrong-worktree-parent")
	testFile(t, root, "package-lock.json", []byte(wrong))
	scanCLI := func(t *testing.T, target, format string, args []string) []byte {
		t.Helper()
		var stdout, stderr bytes.Buffer
		flags := append([]string{target, "--format", format, "--db", db, "--vex", vex, "--fail-on-vulnerability"}, args...)
		if code := run(context.Background(), flags, &stdout, &stderr); code != 1 {
			t.Fatalf("%s %s exited %d, want 1: %s", target, format, code, &stderr)
		}
		return stdout.Bytes()
	}
	check := func(t *testing.T, mode string, flags []string) {
		t.Helper()
		var result scan.Result
		data := scanCLI(t, mode, "json", flags)
		if err := json.Unmarshal(data, &result); err != nil {
			t.Fatal(err)
		}
		if result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 1 || (*result.Vulnerabilities)[0].ID != "MIXED" {
			t.Fatalf("unchanged package findings leaked into the delta: %s", data)
		}
		for _, format := range []string{"cyclonedx", "spdx"} {
			bom := testFile(t, files, mode+"-"+format+".json", scanCLI(t, mode, format, flags))
			exported, err := scan.SBOM(bom)
			if err != nil {
				t.Fatal(err)
			}
			graph := exported.SBOMGraph()
			if graph == nil || graph.Subject.Package.Name != "workspace-root" {
				t.Fatalf("graph was not read from the target snapshot: %+v", graph)
			}
			data = scanCLI(t, "sbom", "json", []string{bom})
			if err := json.Unmarshal(data, &result); err != nil {
				t.Fatal(err)
			}
			if result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 3 {
				t.Fatalf("snapshot inventory lost on SBOM round trip: %s", data)
			}
			for _, item := range *result.Vulnerabilities {
				if (item.VEX != nil) != (item.ID == "VEX-SCOPED") {
					t.Fatalf("unexpected round-trip scope: %+v", item)
				}
			}
		}
	}
	t.Run("staged", func(t *testing.T) { check(t, "staged", []string{other}) })
	commit("target")
	// The newer commit has a different parent. The requested target must win.
	git("add", "package-lock.json")
	commit("later")
	t.Run("changes", func(t *testing.T) { check(t, "changes", []string{"--from", "HEAD~2", "--to", "HEAD^", other}) })
	t.Run("staged lockfile uses full snapshot scope", func(t *testing.T) {
		testFile(t, root, "package-lock.json", []byte(lock))
		git("add", "package-lock.json")
		data := scanCLI(t, "staged", "json", []string{root})
		var result scan.Result
		if err := json.Unmarshal(data, &result); err != nil {
			t.Fatal(err)
		}
		if result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 2 {
			t.Fatalf("expected findings only from the staged lock: %s", data)
		}
		for _, item := range *result.Vulnerabilities {
			if (item.VEX != nil) != (item.ID == "VEX-SCOPED") {
				t.Fatalf("assessment crossed the snapshot's product boundary: %+v", item)
			}
		}
	})
}

func TestOpenVEXArtifactWorkspaceRoundTrip(t *testing.T) {
	root, files := t.TempDir(), t.TempDir()
	const lock = `{"lockfileVersion":3,"packages":{
		"":{"name":"artifact-app","version":"2.0.0","workspaces":["packages/*"]},
		"node_modules/member":{"resolved":"packages/member","link":true},
		"packages/member":{"name":"member","version":"1.0.0","dependencies":{"demo":"1.0.0","other":"1.0.0","stale":"1.0.0"}},
		"node_modules/demo":{"version":"1.0.0"},
		"node_modules/other":{"version":"1.0.0"},
		"node_modules/stale":{"version":"1.0.0"}
	}}`
	members := []tarMember{
		{"app/package-lock.json", []byte(lock)},
		{"app/node_modules/demo/package.json", []byte(`{"name":"demo","version":"1.0.0"}`)},
		{"app/node_modules/other/package.json", []byte(`{"name":"other","version":"1.0.0"}`)},
		{"outside/node_modules/other/package.json", []byte(`{"name":"other","version":"1.0.0"}`)},
		{"app/node_modules/stale/package.json", []byte(`{"name":"stale","version":"1.1.0"}`)},
		{"app/requirements.txt", []byte("python-demo==1.0.0\n")},
		{"usr/lib/os-release", []byte("ID=debian\nVERSION_ID=12\n")},
		{"var/lib/dpkg/status", []byte("Package: fixture\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.2.3-1\n\n")},
	}
	for _, member := range members {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, member.name)), 0700); err != nil {
			t.Fatal(err)
		}
		testFile(t, root, member.name, member.data)
	}
	var zipped, cpio bytes.Buffer
	zipWriter := zip.NewWriter(&zipped)
	writeCPIO := func(name string, data []byte) {
		fmt.Fprintf(&cpio, "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
			1, 0100644, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name)+1, 0)
		cpio.WriteString(name)
		cpio.WriteByte(0)
		cpio.Write(make([]byte, (4-cpio.Len()%4)%4))
		cpio.Write(data)
		cpio.Write(make([]byte, (4-cpio.Len()%4)%4))
	}
	for _, member := range members {
		entry, err := zipWriter.Create(member.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write(member.data); err != nil {
			t.Fatal(err)
		}
		writeCPIO(member.name, member.data)
	}
	if err := zipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	writeCPIO("TRAILER!!!", nil)
	tar := testFile(t, files, "artifact.tar", testTar(t, members...))
	zipFile := testFile(t, files, "artifact.zip", zipped.Bytes())
	cpioFile := testFile(t, files, "artifact.cpio", cpio.Bytes())

	db := testFile(t, files, "db.json", []byte(`{"schema_version":1,"advisories":[
		{"id":"SCOPED","ecosystem":"npm","package":"demo","affected_versions":["1.0.0"],"severity":"high"},
		{"id":"DUPLICATE","ecosystem":"npm","package":"other","affected_versions":["1.0.0"],"severity":"high"},
		{"id":"STALE-LOCK","ecosystem":"npm","package":"stale","affected_versions":["1.1.0"],"severity":"high"},
		{"id":"PYTHON","ecosystem":"pypi","package":"python-demo","affected_versions":["1.0.0"],"severity":"high"},
		{"id":"DEBIAN","ecosystem":"deb:debian:12","package":"fixture","affected_versions":["1.2.3-1"],"severity":"high"}]}`))
	vex := testFile(t, files, "vex.json", []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.test/vex/artifact","author":"Fixture","timestamp":"2026-01-02T03:04:05Z","version":1,
		"statements":[{"vulnerability":{"name":"SCOPED","aliases":["DUPLICATE","STALE-LOCK","PYTHON","DEBIAN"]},"status":"fixed","products":[
			{"@id":"pkg:npm/artifact-app@2.0.0","subcomponents":[{"@id":"pkg:npm/demo@1.0.0"},{"@id":"pkg:npm/other@1.0.0"},{"@id":"pkg:npm/stale@1.1.0"},{"@id":"pkg:pypi/python-demo@1.0.0"},{"@id":"pkg:deb/debian/fixture@1.2.3-1?arch=amd64&distro=debian-12"}]}]}]}`))
	for _, target := range []struct{ name, mode, file string }{
		{"rootfs", "rootfs", root}, {"tar", "archive", tar}, {"zip", "archive", zipFile}, {"cpio", "archive", cpioFile},
	} {
		for _, format := range []string{"cyclonedx", "spdx"} {
			t.Run(target.name+"/"+format, func(t *testing.T) {
				var stdout, stderr bytes.Buffer
				if code := run(context.Background(), []string{target.mode, "--format", format, target.file}, &stdout, &stderr); code != 0 {
					t.Fatalf("artifact scan exited %d: %s", code, &stderr)
				}
				bom := testFile(t, t.TempDir(), "export.json", stdout.Bytes())
				graphResult, err := scan.SBOM(bom)
				if err != nil {
					t.Fatal(err)
				}
				graph := graphResult.SBOMGraph()
				if graph == nil || graph.Subject.Package.Name != "artifact-app" {
					t.Fatalf("artifact lost its workspace graph: %+v", graph)
				}
				occurrences := map[string]int{}
				for _, node := range graph.Components {
					occurrences[node.Package.Name]++
				}
				if occurrences["demo"] != 1 || occurrences["other"] != 2 || occurrences["stale"] != 2 {
					t.Fatalf("unexpected installed occurrence reconciliation: %v", occurrences)
				}
				stdout.Reset()
				stderr.Reset()
				if code := run(context.Background(), []string{"sbom", "--format", "json", "--db", db, "--vex", vex, "--fail-on-vulnerability", bom}, &stdout, &stderr); code != 1 {
					t.Fatalf("expected mixed inventory to remain active, got %d: %s", code, &stderr)
				}
				var result scan.Result
				if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
					t.Fatal(err)
				}
				if result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 5 {
					t.Fatalf("artifact inventory was lost: %s", &stdout)
				}
				for _, item := range *result.Vulnerabilities {
					if (item.VEX != nil) != (item.ID == "SCOPED") {
						t.Fatalf("unexpected artifact VEX scope: %+v", item)
					}
				}
			})
		}
	}
}

func TestOpenVEXImageWorkspaceRoundTrip(t *testing.T) {
	dir := t.TempDir()
	const lock = `{"lockfileVersion":3,"packages":{
		"":{"name":"image-app","version":"2.0.0","workspaces":["packages/*"]},
		"node_modules/member":{"resolved":"packages/member","link":true},
		"packages/member":{"name":"member","version":"1.0.0","dependencies":{"demo":"1.0.0","duplicate":"1.0.0"}},
		"node_modules/demo":{"version":"1.0.0"},
		"node_modules/duplicate":{"version":"1.0.0"}
	}}`
	lower := testTar(t,
		tarMember{"app/package-lock.json", []byte(strings.Replace(lock, "image-app", "old-app", 1))},
		tarMember{"app/node_modules/demo/package.json", []byte(`{"name":"demo","version":"1.0.0"}`)},
		tarMember{"app/node_modules/duplicate/package.json", []byte(`{"name":"duplicate","version":"1.0.0"}`)},
		tarMember{"elsewhere/node_modules/duplicate/package.json", []byte(`{"name":"duplicate","version":"1.0.0"}`)},
		tarMember{"app/requirements.txt", []byte("python-demo==1.0.0\n")},
		tarMember{"usr/lib/os-release", []byte("ID=debian\nVERSION_ID=12\n")},
		tarMember{"var/lib/dpkg/status", []byte("Package: fixture\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.2.3-1\n\n")},
	)
	db := testFile(t, dir, "db.json", []byte(`{"schema_version":1,"advisories":[
		{"id":"DEMO","ecosystem":"npm","package":"demo","affected_versions":["1.0.0"],"severity":"high"},
		{"id":"OTHER-COPY","ecosystem":"npm","package":"duplicate","affected_versions":["1.0.0"],"severity":"high"},
		{"id":"PYTHON","ecosystem":"pypi","package":"python-demo","affected_versions":["1.0.0"],"severity":"high"},
		{"id":"DEBIAN","ecosystem":"deb:debian:12","package":"fixture","affected_versions":["1.2.3-1"],"severity":"high"}]}`))
	vex := testFile(t, dir, "vex.json", []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.test/vex/image","author":"Fixture","timestamp":"2026-01-02T03:04:05Z","version":1,
		"statements":[{"vulnerability":{"name":"DEMO","aliases":["OTHER-COPY","PYTHON","DEBIAN"]},"status":"fixed","products":[
			{"@id":"pkg:npm/image-app@2.0.0","subcomponents":[{"@id":"pkg:npm/demo@1.0.0"},{"@id":"pkg:npm/duplicate@1.0.0"},{"@id":"pkg:pypi/python-demo@1.0.0"},{"@id":"pkg:deb/debian/fixture@1.2.3-1?arch=amd64&distro=debian-12"}]}]}]}`))
	makeImage := func(t *testing.T, kind string, upper []byte) (string, string) {
		t.Helper()
		if kind == "docker" {
			archive := testTar(t, tarMember{"lower.tar", lower}, tarMember{"upper.tar", upper},
				tarMember{"manifest.json", []byte(`[{"RepoTags":["workspace:test"],"Layers":["lower.tar","upper.tar"]}]`)})
			return testFile(t, t.TempDir(), "docker.tar", archive), ""
		}
		var members []tarMember
		descriptor := func(kind string, content []byte) (string, string) {
			digest := fmt.Sprintf("%x", sha256.Sum256(content))
			members = append(members, tarMember{"blobs/sha256/" + digest, content})
			return fmt.Sprintf(`{"mediaType":%q,"digest":"sha256:%s","size":%d}`, "application/vnd.oci.image."+kind, digest, len(content)), "sha256:" + digest
		}
		base, _ := descriptor("layer.v1.tar", lower)
		top, _ := descriptor("layer.v1.tar", upper)
		config, _ := descriptor("config.v1+json", []byte("{}"))
		manifest, digest := descriptor("manifest.v1+json", []byte(fmt.Sprintf(
			`{"schemaVersion":2,"config":%s,"layers":[%s,%s]}`, config, base, top)))
		members = append(members,
			tarMember{"oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`)},
			tarMember{"index.json", []byte(fmt.Sprintf(`{"schemaVersion":2,"manifests":[%s]}`, manifest))},
		)
		return testFile(t, t.TempDir(), "oci.tar", testTar(t, members...)), digest
	}
	for _, kind := range []string{"docker", "oci"} {
		for _, test := range []struct {
			name  string
			upper []byte
			graph bool
		}{
			{"replace", testTar(t, tarMember{"app/package-lock.json", []byte(lock)}), true},
			{"delete", testTar(t, tarMember{"app/.wh.package-lock.json", nil}), false},
			{"opaque", testTar(t, tarMember{"app/.wh..wh..opq", nil},
				tarMember{"app/node_modules/demo/package.json", []byte(`{"name":"demo","version":"1.0.0"}`)}), false},
		} {
			t.Run(kind+"/"+test.name, func(t *testing.T) {
				image, digest := makeImage(t, kind, test.upper)
				for _, format := range []string{"cyclonedx", "spdx"} {
					t.Run(format, func(t *testing.T) {
						var stdout, stderr bytes.Buffer
						args := []string{"image", "--format", format}
						if digest != "" {
							args = append(args, "--image-repository", "registry.example.test/team/app")
						}
						if code := run(context.Background(), append(args, image), &stdout, &stderr); code != 0 {
							t.Fatalf("image scan exited %d: %s", code, &stderr)
						}
						bom := testFile(t, t.TempDir(), "export.json", stdout.Bytes())
						exported, err := scan.SBOM(bom)
						if err != nil {
							t.Fatal(err)
						}
						graph := exported.SBOMGraph()
						if (graph != nil) != test.graph || (test.graph && graph.Subject.Package.Name != "image-app") {
							t.Fatalf("unexpected graph after applying layers: %+v", graph)
						}
						if digest != "" {
							found := false
							for _, pkg := range exported.Packages {
								found = found || (pkg.Version == digest && pkg.Name == "registry.example.test/team/app")
							}
							if !found {
								t.Fatal("OCI digest identity lost on export")
							}
						}
						stdout.Reset()
						stderr.Reset()
						if code := run(context.Background(), []string{"sbom", "--format", "json", "--db", db, "--vex", vex, "--fail-on-vulnerability", bom}, &stdout, &stderr); code != 1 {
							t.Fatalf("mixed inventory should remain active, got %d: %s", code, &stderr)
						}
						var result scan.Result
						if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
							t.Fatal(err)
						}
						want := 4
						if test.name == "opaque" {
							want = 3
						}
						if result.Vulnerabilities == nil || len(*result.Vulnerabilities) != want {
							t.Fatalf("missing inventory findings: %s", &stdout)
						}
						for _, item := range *result.Vulnerabilities {
							if (item.VEX != nil) != (item.ID == "DEMO" && test.graph) {
								t.Fatalf("unexpected image VEX scope: %+v", item)
							}
						}
					})
				}
			})
		}
	}
}

func TestSPDXMixedGraphRetainsRPMModule(t *testing.T) {
	root := t.TempDir()
	const purl = "pkg:rpm/rhel/nodejs@18.1.0-1?arch=x86_64&distro=rhel-9.7"
	const module = "nodejs:18:42:abc"
	source := testFile(t, root, "source.json", []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6",
		"metadata":{"component":{"bom-ref":"app","purl":"pkg:npm/app@2.0.0"}},
		"components":[{"bom-ref":"dep","purl":"pkg:npm/dep@1.0.0"},{"bom-ref":"rpm","purl":"`+purl+`","properties":[{"name":"sentra:package:rpm_module","value":"`+module+`"}]}],
		"dependencies":[{"ref":"app","dependsOn":["dep"]}]}`))
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"sbom", "--format", "spdx", source}, &stdout, &stderr); code != 0 {
		t.Fatalf("SPDX export failed with exit %d: %s", code, &stderr)
	}
	for _, test := range []struct {
		name, body string
		wantModule bool
	}{
		{"json", stdout.String(), true},
		{"tag-value", "SPDXVersion: SPDX-2.3\nSPDXID: SPDXRef-DOCUMENT\nPackageName: nodejs\nSPDXID: SPDXRef-Package\nExternalRef: PACKAGE-MANAGER purl " + purl + "\nExternalRef: OTHER " + scan.RPMModuleSPDXReference + " " + module + "\n", true},
		{"invalid module", strings.Replace(stdout.String(), module, "invalid", 1), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			filename := testFile(t, root, test.name+".sbom", []byte(test.body))
			result, err := scan.SBOM(filename)
			if err != nil {
				t.Fatal(err)
			}
			var rpms int
			for _, pkg := range result.Packages {
				if pkg.Ecosystem == "rpm:rhel:9.7" {
					rpms++
					if pkg.RPMModule != module || pkg.Architecture != "x86_64" {
						t.Fatalf("RPM identity changed: %+v", pkg)
					}
				}
			}
			if (rpms == 1) != test.wantModule {
				t.Fatalf("unexpected modular RPM inventory: %+v", result.Packages)
			}
		})
	}
}

func TestOpenVEXPartitionedVMWorkspaceRoundTrip(t *testing.T) {
	for _, tool := range []string{"/usr/sbin/mke2fs", "/usr/sbin/debugfs", "/usr/sbin/sfdisk"} {
		if _, err := os.Stat(tool); err != nil {
			t.Skipf("requires %s", tool)
		}
	}
	first, second, fixtures := t.TempDir(), t.TempDir(), t.TempDir()
	write := func(root, name, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0700); err != nil {
			t.Fatal(err)
		}
		testFile(t, root, name, []byte(content))
	}
	write(first, "app/package-lock.json", `{"lockfileVersion":3,"packages":{
		"":{"name":"vm-app","version":"2.0.0","workspaces":["packages/*"]},
		"node_modules/member":{"resolved":"packages/member","link":true},
		"packages/member":{"name":"member","version":"1.0.0","dependencies":{"demo":"1.0.0","duplicate":"1.0.0"}},
		"node_modules/demo":{"version":"1.0.0"},
		"node_modules/duplicate":{"version":"1.0.0"}
	}}`)
	write(first, "app/node_modules/demo/package.json", `{"name":"demo","version":"1.0.0"}`)
	write(first, "app/node_modules/duplicate/package.json", `{"name":"duplicate","version":"1.0.0"}`)
	write(second, "node_modules/duplicate/package.json", `{"name":"duplicate","version":"1.0.0"}`)
	write(second, "usr/lib/os-release", "ID=debian\nVERSION_ID=12\n")
	write(second, "var/lib/dpkg/status", "Package: fixture\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.2.3-1\n\n")
	diskPath := filepath.Join(fixtures, "partitioned.raw")
	disk, err := os.Create(diskPath)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	const sectors, sectorSize = 32768, 512
	start := uint32(2048)
	var mbr [sectorSize]byte
	mbr[510], mbr[511] = 0x55, 0xaa
	for index, root := range []string{first, second} {
		filename := filepath.Join(fixtures, fmt.Sprintf("part%d.ext4", index))
		cmd := exec.Command("/usr/sbin/mke2fs", "-q", "-t", "ext4", "-d", root, filename, "16M")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build ext4 fixture: %v: %s", err, output)
		}
		data, err := os.ReadFile(filename)
		if err != nil {
			t.Fatal(err)
		}
		if len(data) != sectors*sectorSize {
			t.Fatalf("unexpected partition size %d", len(data))
		}
		entry := mbr[446+16*index:]
		entry[4] = 0x83
		binary.LittleEndian.PutUint32(entry[8:], start)
		binary.LittleEndian.PutUint32(entry[12:], sectors)
		if _, err := disk.WriteAt(data, int64(start)*sectorSize); err != nil {
			t.Fatal(err)
		}
		start += sectors
	}
	if _, err := disk.WriteAt(mbr[:], 0); err != nil {
		t.Fatal(err)
	}
	db := testFile(t, fixtures, "db.json", []byte(`{"schema_version":1,"advisories":[
		{"id":"DEMO","ecosystem":"npm","package":"demo","affected_versions":["1.0.0"],"severity":"high"},
		{"id":"OTHER-PARTITION","ecosystem":"npm","package":"duplicate","affected_versions":["1.0.0"],"severity":"high"},
		{"id":"DEBIAN","ecosystem":"deb:debian:12","package":"fixture","affected_versions":["1.2.3-1"],"severity":"high"}]}`))
	vex := testFile(t, fixtures, "vex.json", []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.test/vex/disk","author":"Fixture","timestamp":"2026-01-02T03:04:05Z","version":1,
		"statements":[{"vulnerability":{"name":"DEMO","aliases":["OTHER-PARTITION","DEBIAN"]},"status":"fixed","products":[
			{"@id":"pkg:npm/vm-app@2.0.0","subcomponents":[{"@id":"pkg:npm/demo@1.0.0"},{"@id":"pkg:npm/duplicate@1.0.0"},{"@id":"pkg:deb/debian/fixture@1.2.3-1?arch=amd64&distro=debian-12"}]}]}]}`))
	for _, format := range []string{"cyclonedx", "spdx"} {
		t.Run(format, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(context.Background(), []string{"vm", "--format", format, diskPath}, &stdout, &stderr); code != 0 {
				t.Fatalf("VM scan exited %d: %s", code, &stderr)
			}
			bom := testFile(t, fixtures, format+".json", stdout.Bytes())
			stdout.Reset()
			stderr.Reset()
			if code := run(context.Background(), []string{"sbom", "--format", "json", "--db", db, "--vex", vex, "--fail-on-vulnerability", bom}, &stdout, &stderr); code != 1 {
				t.Fatalf("expected cross-partition inventory to stay active, got %d: %s", code, &stderr)
			}
			var result scan.Result
			if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 3 {
				t.Fatalf("missing VM findings: %s", &stdout)
			}
			for _, item := range *result.Vulnerabilities {
				if (item.VEX != nil) != (item.ID == "DEMO") {
					t.Fatalf("assessment crossed the VM partition boundary: %+v", item)
				}
			}
		})
	}
}
