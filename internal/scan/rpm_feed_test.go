package scan

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVendorRPMFeedSnapshotAndScope(t *testing.T) {
	const document = `<updates><update type="security"><id>ALSA-TEST:0001</id><severity>Important</severity><pkglist>
 <collection><package name="openssl" arch="x86_64" epoch="2" version="3.2" release="10.el9"/></collection>
 <collection><module name="example"/><package name="modular" arch="x86_64" epoch="0" version="3.2" release="10.el9"/></collection>
 </pkglist></update></updates>`
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := io.WriteString(writer, document); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(compressed.Bytes()))
	href := "repodata/" + digest + "-updateinfo.xml.gz"
	index := fmt.Sprintf(`<repomd><data type="updateinfo"><checksum type="sha256">%s</checksum><location href="%s"/><size>%d</size></data></repomd>`, digest, href, compressed.Len())
	badChecksum := false
	client := &http.Client{Transport: feedTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Scheme != "https" || req.URL.Host != "repo.almalinux.org" || !strings.HasPrefix(req.URL.Path, "/almalinux/9/") {
			t.Fatalf("unexpected URL %s", req.URL)
		}
		data := []byte(index)
		if !strings.HasSuffix(req.URL.Path, "/repomd.xml") {
			if !strings.HasSuffix(req.URL.Path, "/"+href) {
				t.Fatalf("unexpected metadata path %s", req.URL.Path)
			}
			data = bytes.Clone(compressed.Bytes())
			if badChecksum {
				data[len(data)-1] ^= 1
			}
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(len(data))}, nil
	})}
	output := filepath.Join(t.TempDir(), "vendor.json")
	opts := SyncOptions{Output: output, RPMVendors: []string{"almalinux:9"}}
	if err := syncAdvisories(context.Background(), opts, client); err != nil {
		t.Fatal(err)
	}
	result := Result{Packages: []Package{
		{Ecosystem: "rpm:almalinux:9.6", Name: "openssl", Version: "2:3.2-2.el9", Architecture: "x86_64"},
		{Ecosystem: "rpm:almalinux:9.6", Name: "openssl", Version: "2:3.2-2.el9", Architecture: "aarch64"},
		{Ecosystem: "rpm:almalinux:9.6", Name: "openssl", Version: "2:3.2-10.el9", Architecture: "x86_64"},
		{Ecosystem: "rpm:almalinux:9.6", Name: "openssl", Version: "2:3.2-2.module_el9", Architecture: "x86_64"},
		{Ecosystem: "rpm:almalinux:9.6", Name: "modular", Version: "2:3.2-2.el9", Architecture: "x86_64"},
		{Ecosystem: "rpm:rocky:9.6", Name: "openssl", Version: "2:3.2-2.el9", Architecture: "x86_64"},
	}}
	if err := MatchAdvisories(&result, AdvisoryOptions{Path: output}); err != nil {
		t.Fatal(err)
	}
	if result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 1 || (*result.Vulnerabilities)[0].Fixed != "2:3.2-10.el9" {
		t.Fatalf("unexpected vendor matches: %+v", result.Vulnerabilities)
	}
	before, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	badChecksum = true
	if err := syncAdvisories(context.Background(), opts, client); err == nil {
		t.Fatal("accepted invalid vendor checksum")
	}
	after, err := os.ReadFile(output)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("failed update changed the snapshot: %v", err)
	}
}

func TestPubLockAndAdvisory(t *testing.T) {
	const lock = `
packages:
  retry:
    source: hosted
    description: {name: retry, url: "https://pub.dev"}
    version: "3.1.2+1"
  private_dep:
    source: hosted
    description: {name: private_dep, url: "https://example.org"}
    version: "1.0.0"
  flutter:
    source: sdk
    description: flutter
    version: "0.0.0"
`
	packages, err := additionalPackages("pubspec.lock", []byte(lock))
	if err != nil || len(packages) != 1 || packages[0].Name != "retry" {
		t.Fatalf("unexpected Pub inventory: %+v, %v", packages, err)
	}
	records, _, _, err := osvRecords([]byte(`{"id":"PUB-TEST","affected":[{"package":{"name":"retry","ecosystem":"Pub"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"3.1.2+2"}]}]}]}`), "Pub")
	if err != nil || len(records) != 1 || len(records[0].PubRanges) != 1 {
		t.Fatalf("unexpected Pub advisory: %+v, %v", records, err)
	}
	result := Result{Packages: packages}
	if err := matchAdvisoryDB(&result, advisoryDB{Advisories: records}, RiskContext{}); err != nil || result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 1 {
		t.Fatalf("unexpected Pub matches: %+v, %v", result.Vulnerabilities, err)
	}
}

func TestDotnetRuntimePackagesUseSelectedTarget(t *testing.T) {
	const manifest = `{
  "runtimeTarget":{"name":"net9/linux-x64"},
  "targets":{"net9/linux-x64":{"App/1.0.0":{},"Newtonsoft.Json/13.0.3":{}},
  "net9/win-x64":{"Other/1.2.3":{}}},
  "libraries":{"App/1.0.0":{"type":"project"},"Newtonsoft.Json/13.0.3":{"type":"package"},"Other/1.2.3":{"type":"package"}}
 }`
	packages, err := additionalPackages("publish/app.deps.json", []byte(manifest))
	if err != nil || len(packages) != 1 || packages[0].Name != "newtonsoft.json" || packages[0].Version != "13.0.3" {
		t.Fatalf("unexpected runtime inventory: %+v, %v", packages, err)
	}
}
