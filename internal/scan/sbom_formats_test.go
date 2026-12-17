package scan

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func TestSPDXJSONPackageInventory(t *testing.T) {
	const contents = `{"SPDXID":"SPDXRef-DOCUMENT","spdxVersion":"SPDX-2.3","packages":[
 {"name":"curl","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:apk/alpine/curl@7.83.0-r0?distro=alpine-3.16&arch=x86"}]},
 {"name":"ambiguous","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:npm/one@1.0.0"},{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:npm/two@1.0.0"}]},
 {"name":"no package URL"}]}`
	filename := filepath.Join(t.TempDir(), "fixture.spdx.json")
	if err := os.WriteFile(filename, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := SBOM(filename)
	want := Package{Ecosystem: "apk:alpine:3.16", Name: "curl", Version: "7.83.0-r0", Source: "fixture.spdx.json", Architecture: "x86"}
	if err != nil || len(result.Packages) != 1 || result.Packages[0] != want || result.SkippedComponents != 2 {
		t.Fatalf("unexpected SPDX inventory: %+v, %v", result, err)
	}
}

func TestSPDXTagValuePackageInventory(t *testing.T) {
	const contents = `# Package test
SPDXVersion: SPDX-2.3
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentName: example
DocumentComment: <text>Embedded document comment
PackageName: fake
ExternalRef: PACKAGE-MANAGER purl pkg:npm/fake@1.0.0
</text>
PackageName: curl
SPDXID: SPDXRef-curl
ExternalRef: PACKAGE-MANAGER purl pkg:apk/alpine/curl@7.83.0-r0?distro=alpine-3.16&arch=x86
FileName: ./bin/curl
SPDXID: SPDXRef-file
PackageName: ambiguous
SPDXID: SPDXRef-ambiguous
ExternalRef: PACKAGE-MANAGER purl pkg:npm/one@1.0.0
ExternalRef: PACKAGE-MANAGER purl pkg:npm/two@1.0.0
PackageName: unversioned
SPDXID: SPDXRef-unversioned
`
	filename := filepath.Join(t.TempDir(), "fixture.spdx")
	if err := os.WriteFile(filename, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := SBOM(filename)
	want := Package{Ecosystem: "apk:alpine:3.16", Name: "curl", Version: "7.83.0-r0", Source: "fixture.spdx", Architecture: "x86"}
	if err != nil || len(result.Packages) != 1 || result.Packages[0] != want || result.SkippedComponents != 2 {
		t.Fatalf("unexpected SPDX tag-value inventory: %+v, %v", result, err)
	}
}

func TestCycloneDXXMLPackageInventory(t *testing.T) {
	const contents = `<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.7" xmlns:alt="https://example.invalid/other">
  <metadata><component type="application"><purl>pkg:npm/metadata@1.0.0</purl></component></metadata>
  <components>
    <component type="library">
      <purl>pkg:apk/alpine/curl@7.83.0-r0?distro=alpine-3.16&amp;arch=x86</purl>
      <alt:purl>pkg:npm/other@1.0.0</alt:purl>
      <components>
        <component type="library">
          <group>@example</group><name>widget</name><version>1.2.3</version>
          <properties><property name="sentra:package:ecosystem">npm</property></properties>
        </component>
      </components>
    </component>
    <alt:component><purl>pkg:npm/foreign@1.0.0</purl></alt:component>
    <component type="library"><name>unversioned</name></component>
  </components>
</bom>`
	filename := filepath.Join(t.TempDir(), "fixture.cdx.xml")
	if err := os.WriteFile(filename, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := SBOM(filename)
	if err != nil || len(result.Packages) != 2 || result.SkippedComponents != 1 {
		t.Fatalf("unexpected CycloneDX XML inventory: %+v, %v", result, err)
	}
	if pkg := result.Packages[0]; pkg.Name != "@example/widget" || pkg.Ecosystem != "npm" || pkg.Version != "1.2.3" {
		t.Fatalf("nested component: %+v", pkg)
	}
	if pkg := result.Packages[1]; pkg.Name != "curl" || pkg.Ecosystem != "apk:alpine:3.16" || pkg.Architecture != "x86" {
		t.Fatalf("outer component: %+v", pkg)
	}
}

func TestCompressedSBOMInventory(t *testing.T) {
	const content = `{"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"purl":"pkg:npm/example@1.2.3"}]}`
	var compressed bytes.Buffer
	encoder := gzip.NewWriter(&compressed)
	if _, err := encoder.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := encoder.Close(); err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(t.TempDir(), "fixture.cdx.json.gz")
	if err := os.WriteFile(filename, compressed.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := SBOM(filename)
	if err != nil || len(got.Packages) != 1 || got.Packages[0].Name != "example" {
		t.Fatalf("compressed inventory: %+v, %v", got, err)
	}
	writer, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	zstdFilename := filepath.Join(filepath.Dir(filename), "fixture.cdx.json.zst")
	if err := os.WriteFile(zstdFilename, writer.EncodeAll([]byte(content), nil), 0600); err != nil {
		t.Fatal(err)
	}
	got, err = SBOM(zstdFilename)
	if err != nil || len(got.Packages) != 1 || got.Packages[0].Name != "example" {
		t.Fatalf("Zstandard inventory: %+v, %v", got, err)
	}
	compressed.Bytes()[compressed.Len()-5] ^= 0x80
	if err := os.WriteFile(filename, compressed.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := SBOM(filename); err == nil {
		t.Fatal("accepted a gzip SBOM with a corrupt checksum")
	}
}

func TestSBOMDeclaredLicenses(t *testing.T) {
	for _, fixture := range []struct {
		name, body, want string
	}{
		{"cyclonedx-expression.json", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"purl":"pkg:npm/demo@1.0.0","licenses":[{"expression":"MIT OR Apache-2.0"}]}]}`, "MIT OR Apache-2.0"},
		{"cyclonedx-license.xml", `<bom xmlns="http://cyclonedx.org/schema/bom/1.5"><components><component><purl>pkg:npm/demo@1.0.0</purl><licenses><license><id>MIT</id></license></licenses></component></components></bom>`, "MIT"},
		{"cyclonedx-expression.xml", `<bom xmlns="http://cyclonedx.org/schema/bom/1.5"><components><component><purl>pkg:npm/demo@1.0.0</purl><licenses><expression>MIT OR Apache-2.0</expression></licenses></component></components></bom>`, "MIT OR Apache-2.0"},
		{"spdx.json", `{"spdxVersion":"SPDX-2.3","packages":[{"licenseDeclared":"BSD-3-Clause","licenseConcluded":"MIT","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:npm/demo@1.0.0"}]}]}`, "BSD-3-Clause"},
		{"spdx.spdx", "SPDXVersion: SPDX-2.3\nPackageName: demo\nPackageLicenseDeclared: ISC\nExternalRef: PACKAGE-MANAGER purl pkg:npm/demo@1.0.0\n", "ISC"},
		{"duplicate.json", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"purl":"pkg:npm/demo@1.0.0","licenses":[{"license":{"id":"ISC"}}]},{"purl":"pkg:npm/demo@1.0.0"},{"purl":"pkg:npm/demo@1.0.0","licenses":[{"license":{"id":"MIT"}}]}]}`, ""},
		{"ambiguous.json", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"purl":"pkg:npm/demo@1.0.0","licenses":[{"license":{"id":"ISC"}},{"license":{"id":"MIT"}}]}]}`, ""},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			filename := filepath.Join(t.TempDir(), fixture.name)
			if err := os.WriteFile(filename, []byte(fixture.body), 0600); err != nil {
				t.Fatal(err)
			}
			result, err := SBOM(filename)
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Packages) != 1 || result.Packages[0].License != fixture.want {
				t.Fatalf("want declared license %q, got %+v", fixture.want, result.Packages)
			}
		})
	}
}
