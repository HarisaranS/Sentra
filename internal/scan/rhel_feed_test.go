package scan

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"testing"
)

func TestRedHatOSVProductScoping(t *testing.T) {
	const input = `{"id":"RHSA-2026:1000","affected":[
 {"package":{"name":"curl","ecosystem":"Red Hat:enterprise_linux:9::baseos"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0:8.1-2.el9"}]}]},
 {"package":{"name":"curl","ecosystem":"Red Hat:enterprise_linux:10.2"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0:8.2-2.el10"}]}]},
 {"package":{"name":"curl","ecosystem":"Red Hat:enterprise_linux_eus:10.2"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0:99-1.el10"}]}]},
 {"package":{"name":"nodejs","ecosystem":"Red Hat:enterprise_linux:9::appstream"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0:20.1-2.module+el9"}]}]}
 ]}`
	var archive bytes.Buffer
	w := zip.NewWriter(&archive)
	member, err := w.Create("RHSA-2026:1000.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(member, input); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	items, skipped, err := readRedHatOSV(context.Background(), bytes.NewReader(archive.Bytes()), int64(archive.Len()), map[string]bool{"9": true, "10": true})
	if err != nil || len(items) != 2 || skipped != 1 {
		t.Fatalf("unexpected RHEL imports: %+v, %d skipped, %v", items, skipped, err)
	}
	result := Result{Packages: []Package{
		{Ecosystem: "rpm:rhel:9.7", Name: "curl", Version: "8.1-1.el9", Architecture: "aarch64"},
		{Ecosystem: "rpm:rhel:10.2", Name: "curl", Version: "8.2-1.el10", Architecture: "x86_64"},
		{Ecosystem: "rpm:rhel:10.1", Name: "curl", Version: "8.1-1.el10", Architecture: "x86_64"},
		{Ecosystem: "rpm:rhel:10.2", Name: "curl", Version: "8.2-2.el10", Architecture: "x86_64"},
		{Ecosystem: "rpm:rocky:9.7", Name: "curl", Version: "8.1-1.el9", Architecture: "x86_64"},
	}}
	if err = matchAdvisoryDB(&result, advisoryDB{Advisories: items}, RiskContext{}); err != nil || result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 2 {
		t.Fatalf("unexpected RHEL matches: %+v, %v", result.Vulnerabilities, err)
	}
}

func TestModularRPMContext(t *testing.T) {
	const update = `<updates><update type="security"><id>ALSA-2026:1000</id><severity>Important</severity><pkglist>
 <collection><module name="nodejs" stream="20" version="20260401" context="c123" arch="x86_64"/>
 <package name="nodejs" arch="x86_64" epoch="1" version="20.1" release="2.module+el9"/></collection>
 </pkglist></update></updates>`
	records, skipped, err := parseRPMUpdateInfo(strings.NewReader(update), "rpm:almalinux:9")
	if err != nil || len(records) != 1 || skipped != 0 || records[0].RPMModule != "nodejs:20:c123" {
		t.Fatalf("unexpected modular records: %+v, %d skipped, %v", records, skipped, err)
	}
	var rows strings.Builder
	for _, label := range []string{"nodejs:20:20260101:c123", "nodejs:20:20260101:other", "nodejs:22:20260101:c123", "(none)"} {
		fmt.Fprintf(&rows, "nodejs\t1\t20.1\t1.module+el9\tx86_64\tMIT\t%s\n", label)
	}
	packages, err := parseRPMPackages([]byte(rows.String()), "var/lib/rpm/rpmdb.sqlite", "almalinux", "9.7")
	if err != nil || len(packages) != 4 {
		t.Fatalf("unexpected installed packages: %+v, %v", packages, err)
	}
	result := Result{Packages: packages}
	if err = matchAdvisoryDB(&result, advisoryDB{Advisories: records}, RiskContext{}); err != nil || result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 1 || (*result.Vulnerabilities)[0].Package.RPMModule != "nodejs:20:20260101:c123" {
		t.Fatalf("unexpected modular matches: %+v, %v", result.Vulnerabilities, err)
	}
}

func TestDenoLockfilePins(t *testing.T) {
	const fixture = `{"version":"5","npm":{
 "@scope/example@1.2.3_peer@4.5.6":{"integrity":"sha512-abc"},
 "@scope/example@1.2.3_peer@4.5.7":{"integrity":"sha512-abc"},
 "private@1.0.0":{"integrity":"sha512-abc","tarball":"https://example.org/private.tgz"}
 },"jsr":{"@std/path@1.0.0":{"integrity":"abc"}}}`
	packages, err := additionalPackages("deno.lock", []byte(fixture))
	if err != nil || len(packages) != 2 || packages[0].Name != "@std/path" || packages[0].Ecosystem != "jsr" ||
		packages[1].Name != "@scope/example" || packages[1].Version != "1.2.3" || packages[1].Ecosystem != "npm" {
		t.Fatalf("unexpected Deno inventory: %+v, %v", packages, err)
	}
}

func TestRedHatCVSS3Base(t *testing.T) {
	for _, fixture := range []struct {
		vector string
		want   float64
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8},
		{"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0},
	} {
		if got, ok := cvss3Base(fixture.vector); !ok || got != fixture.want {
			t.Fatalf("CVSS score %s: got %v, want %v", fixture.vector, got, fixture.want)
		}
	}
	if _, ok := cvss3Base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H"); ok {
		t.Fatal("accepted incomplete vector")
	}
}
