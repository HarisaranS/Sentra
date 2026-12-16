package scan

import "testing"

func TestRPMInventoryAndExactAdvisory(t *testing.T) {
	raw := []byte("kernel\t2\t6.11.4\t100.fc41\tx86_64\tGPL-2.0-only\n" + "gpg-pubkey\t0\t1234\t5678\t(none)\t(none)\n" + "tool\t0\t1.2\t3.fc41\tnoarch\tMIT\n")
	packages, err := parseRPMPackages(raw, "usr/lib/sysimage/rpm/rpmdb.sqlite", "fedora", "41")
	if err != nil || len(packages) != 2 || packages[0].Version != "2:6.11.4-100.fc41" || packages[0].Architecture != "x86_64" || packages[0].License != "GPL-2.0-only" {
		t.Fatalf("unexpected RPM inventory: %+v, %v", packages, err)
	}
	result := Result{Packages: packages}
	db := advisoryDB{Advisories: []advisory{
		{ID: "CVE-2025-99998", Package: "tool", Ecosystem: "rpm:fedora:41", Severity: "high", Versions: []string{"0:1.2-3.fc41"}},
		{ID: "CVE-2025-99999", Package: "tool", Ecosystem: "rpm:fedora:42", Severity: "high", Versions: []string{"1.2-3.fc41"}},
	}}
	if err := matchAdvisoryDB(&result, db, RiskContext{}); err != nil || result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 1 || (*result.Vulnerabilities)[0].ID != "CVE-2025-99998" {
		t.Fatalf("unexpected RPM advisory result: %+v, %v", result.Vulnerabilities, err)
	}
}

func TestRPMFromPURL(t *testing.T) {
	pkg, ok := packageURLIdentity("pkg:rpm/fedora/tool@1.2-3.fc41?arch=noarch&distro=fedora-41&epoch=2")
	if !ok || pkg.Ecosystem != "rpm:fedora:41" || pkg.Name != "tool" || pkg.Version != "2:1.2-3.fc41" || pkg.Architecture != "noarch" {
		t.Fatalf("unexpected RPM identity: %+v", pkg)
	}
}

func TestSwiftAndPoetryLockfiles(t *testing.T) {
	swift := []byte(`{"version":3,"pins":[{"kind":"remoteSourceControl","location":"https://github.com/Example/Library.git","state":{"version":"1.2.3"}},{"kind":"remoteSourceControl","location":"https://github.com/Example/Other","state":{"revision":"deadbeef"}}]}`)
	packages, err := additionalPackages("Package.resolved", swift)
	if err != nil || len(packages) != 1 || packages[0].Name != "https://github.com/example/library" || packages[0].Version != "1.2.3" {
		t.Fatalf("unexpected Swift inventory: %+v, %v", packages, err)
	}
	records, _, _, err := osvRecords([]byte(`{"id":"CVE-2025-99999","affected":[{"package":{"name":"https://github.com/Example/Library.git","ecosystem":"SwiftURL"},"versions":["v1.2.3"],"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]}]}`), "")
	if err != nil || len(records) != 1 || records[0].Package != packages[0].Name || records[0].Versions[0] != packages[0].Version || len(records[0].SwiftRanges) != 1 {
		t.Fatalf("unexpected Swift advisory: %+v, %v", records, err)
	}
	poetry := []byte(`
[[package]]
name="requests"
version="2.32.5"
[[package]]
name="fork"
version="1.0.0"
[package.source]
type="git"
url="https://github.com/example/fork"
[metadata]
lock-version="2.1"
`)
	packages, err = additionalPackages("poetry.lock", poetry)
	if err != nil || len(packages) != 1 || packages[0].Name != "requests" {
		t.Fatalf("unexpected Poetry inventory: %+v, %v", packages, err)
	}
}

func TestRPMVersionOrderingAndRanges(t *testing.T) {
	for _, pair := range [][2]string{
		{"1.0~rc1-1", "1.0-1"}, {"1.0-1", "1.0^20250101-1"}, {"1.0^20250101-1", "1.0.1-1"},
		{"1.0-2.fc41", "1.0-10.fc41"}, {"0:9.9-1", "1:1.0-1"}, {"1.0a-1", "1.0.1-1"},
	} {
		a, okA := parseRPMEVR(pair[0])
		b, okB := parseRPMEVR(pair[1])
		if !okA || !okB || a.compare(b) >= 0 || b.compare(a) <= 0 {
			t.Fatalf("unexpected RPM order for %q and %q", pair[0], pair[1])
		}
	}
	pkg := Package{Ecosystem: "rpm:fedora:41", Name: "tool", Version: "2:1.0-2.fc41"}
	candidate := advisory{ID: "CVE-2025-99999", Ecosystem: pkg.Ecosystem, Package: pkg.Name, Severity: "high", RPMRanges: []advisoryRange{{Introduced: "0", Fixed: "2:1.0-10.fc41"}}}
	result := Result{Packages: []Package{pkg, {Ecosystem: pkg.Ecosystem, Name: pkg.Name, Version: "2:1.0-10.fc41"}}}
	err := matchAdvisoryDB(&result, advisoryDB{Advisories: []advisory{candidate}}, RiskContext{})
	if err != nil || result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 1 || (*result.Vulnerabilities)[0].Fixed != "2:1.0-10.fc41" {
		t.Fatalf("unexpected RPM range matches: %+v, %v", result.Vulnerabilities, err)
	}
}
