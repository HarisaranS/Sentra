package scan

import (
	"fmt"
	"testing"
)

func TestNativeVersionOrdering(t *testing.T) {
	tests := []struct {
		kind     string
		versions []string
	}{
		{"pypi", []string{"1.0.dev1", "1.0a1.dev1", "1.0a1", "1.0b1", "1.0rc1", "1.0", "1.0+local", "1.0+4", "1.0.post1.dev1", "1.0-post1", "1!0"}},
		{"nuget", []string{"1.0.0.1-beta.2", "1.0.0.1-beta.10", "1.0.0.1-rc.1", "1.0.0.1", "1.0.0.2"}},
		{"rubygems", []string{"1.0.a.0.b", "1.0.a", "1.0.a.1", "1.0-b", "1.0", "1.0.1", "1.1"}},
	}
	for _, fixture := range tests {
		parse := nativeEcosystemParser(fixture.kind)
		for i := 1; i < len(fixture.versions); i++ {
			left, right := fixture.versions[i-1], fixture.versions[i]
			a, validA := parse(left)
			b, validB := parse(right)
			if !validA || !validB || compareEcosystemVersions(a, b) >= 0 {
				t.Fatalf("%s: expected %s < %s", fixture.kind, left, right)
			}
		}
	}
}

func TestNativeOSVRangesMatchOffline(t *testing.T) {
	for _, fixture := range []struct {
		ecosystem, installed, fixed, before, after string
	}{
		{"PyPI", "1.4rc2", "1.4", "1.3.post2", "1.4+downstream"},
		{"RubyGems", "1.4.pre.2", "1.4", "1.3.9", "1.4.0"},
		{"NuGet", "1.4.0.1-rc.2", "1.4.0.1", "1.4.0", "1.4.0.1+build"},
	} {
		payload := fmt.Sprintf(`{"id":"RANGE-1","affected":[{"package":{"ecosystem":%q,"name":"example"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":%q},{"fixed":%q}]},{"type":"GIT","events":[{"introduced":"0"}]}]}]}`, fixture.ecosystem, fixture.installed, fixture.fixed)
		items, _, skipped, err := osvRecords([]byte(payload), fixture.ecosystem)
		if err != nil || len(items) != 1 || skipped != 1 {
			t.Fatalf("%s: importer produced %d rows and %d skips: %v", fixture.ecosystem, len(items), skipped, err)
		}
		kind := items[0].Ecosystem
		result := Result{Packages: []Package{
			{Ecosystem: kind, Name: "example", Version: fixture.before},
			{Ecosystem: kind, Name: "example", Version: fixture.installed},
			{Ecosystem: kind, Name: "example", Version: fixture.after},
		}}
		if err := matchAdvisoryDB(&result, advisoryDB{Advisories: items}, RiskContext{}); err != nil || result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 1 || (*result.Vulnerabilities)[0].Package.Version != fixture.installed || (*result.Vulnerabilities)[0].Fixed != fixture.fixed {
			t.Fatalf("%s: incorrect match: %+v, %v", fixture.ecosystem, result.Vulnerabilities, err)
		}
	}
}

func TestRHELOSVMultiInterval(t *testing.T) {
	ranges, valid := redHatRanges("ECOSYSTEM", []map[string]string{
		{"introduced": "0"}, {"last_affected": "0:1.2-1.el9"},
		{"introduced": "0:2.0-1.el9"}, {"limit": "0:3.0-1.el9"},
	})
	if !valid || len(ranges) != 2 || ranges[0].Last != "1.2-1.el9" || ranges[1].Limit != "3.0-1.el9" {
		t.Fatalf("unexpected RHEL range import: %+v", ranges)
	}
	for installed, want := range map[string]bool{"1.2-1.el9": true, "1.9-1.el9": false, "2.0-1.el9": true, "3.0-1.el9": false} {
		version, _ := parseRPMEVR(installed)
		got := false
		for _, item := range ranges {
			bounds, ok := parseRPMBounds(item)
			got = got || (ok && bounds.matches(version))
		}
		if got != want {
			t.Fatalf("RHEL range coverage for %s is %v, want %v", installed, got, want)
		}
	}
}
