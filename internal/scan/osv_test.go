package scan

import "testing"

func TestOSVVersionLimits(t *testing.T) {
	ranges, err := osvRanges([]map[string]string{
		{"limit": "3.0.0"}, {"introduced": "2.0.0"}, {"fixed": "1.1.0"},
		{"introduced": "0"}, {"limit": "2.1.0"},
	}, compareSemver)
	if err != nil || len(ranges) != 2 {
		t.Fatalf("unexpected ranges: %+v, %v", ranges, err)
	}
	for _, item := range []struct {
		version string
		want    bool
	}{
		{"1.0.0", true}, {"1.1.0", false}, {"1.9.9", false},
		{"2.1.1", true}, {"3.0.0-rc.1", true}, {"3.0.0", false},
	} {
		version, valid := parseSemver(item.version)
		got := false
		for _, bounds := range ranges {
			interval, ok := bounds.parse()
			if !ok {
				t.Fatalf("invalid normalized interval: %+v", bounds)
			}
			got = got || interval.matches(version, valid)
		}
		if got != item.want {
			t.Errorf("version %s matched = %t, want %t", item.version, got, item.want)
		}
	}
}
