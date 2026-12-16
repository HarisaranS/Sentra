package scan

import (
	"cmp"
	"regexp"
	"strings"
)

var pep440Version = regexp.MustCompile(`(?i)^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d*))?(?:(?:-(\d+))|(?:[-_.]?(post|rev|r)[-_.]?(\d*)))?(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$`)
var gemVersion = regexp.MustCompile(`^[0-9]+(?:\.[0-9A-Za-z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)
var versionTokens = regexp.MustCompile(`[0-9]+|[A-Za-z]+`)

type ecosystemVersion struct {
	epoch, pre, post, dev string
	stage                 int
	release, local, gem   []string
	dotNet                bool
}

func parsePEP440(value string) (ecosystemVersion, bool) {
	var version ecosystemVersion
	if len(value) > 4096 {
		return version, false
	}
	parts := pep440Version.FindStringSubmatch(strings.TrimSpace(value))
	if parts == nil {
		return version, false
	}
	version.epoch = cleanVersionNumber(parts[1])
	version.release = strings.Split(parts[2], ".")
	version.stage = 4
	switch strings.ToLower(parts[3]) {
	case "a", "alpha":
		version.stage = 1
	case "b", "beta":
		version.stage = 2
	case "c", "rc", "pre", "preview":
		version.stage = 3
	}
	version.pre = cleanVersionNumber(parts[4])
	if parts[5] != "" {
		version.post = cleanVersionNumber(parts[5])
	} else if parts[6] != "" {
		version.post = cleanVersionNumber(parts[7])
	}
	if parts[8] != "" {
		version.dev = cleanVersionNumber(parts[9])
		if parts[3] == "" && version.post == "" {
			version.stage = 0
		}
	}
	version.local = strings.FieldsFunc(strings.ToLower(parts[10]), func(char rune) bool { return strings.ContainsRune(".-_", char) })
	return version, true
}

func parseRubyGemsVersion(value string) (ecosystemVersion, bool) {
	if len(value) > 4096 || !gemVersion.MatchString(value) {
		return ecosystemVersion{}, false
	}
	parts := versionTokens.FindAllString(strings.ReplaceAll(value, "-", ".pre."), -1)
	prerelease := 0
	for prerelease < len(parts) && numeric(parts[prerelease]) {
		prerelease++
	}
	canonical := append(make([]string, 0, len(parts)), trimVersionZeros(parts[:prerelease])...)
	canonical = append(canonical, trimVersionZeros(parts[prerelease:])...)
	return ecosystemVersion{gem: canonical}, true
}

func parseNuGetRangeVersion(value string) (ecosystemVersion, bool) {
	if len(value) > 4096 {
		return ecosystemVersion{}, false
	}
	canonical, valid := canonicalNuGet(value)
	if !valid {
		return ecosystemVersion{}, false
	}
	release, label, _ := strings.Cut(canonical, "-")
	version := ecosystemVersion{dotNet: true, release: strings.Split(release, ".")}
	if label != "" {
		version.local = strings.Split(label, ".")
		for _, part := range version.local {
			if part == "" {
				return ecosystemVersion{}, false
			}
		}
	}
	return version, true
}

func cleanVersionNumber(value string) string {
	if trimmed := strings.TrimLeft(value, "0"); trimmed != "" {
		return trimmed
	}
	return "0"
}

func trimVersionZeros(parts []string) []string {
	end := len(parts)
	for end > 0 && cleanVersionNumber(parts[end-1]) == "0" {
		end--
	}
	return parts[:end]
}

func compareEcosystemVersions(a, b ecosystemVersion) int {
	if a.gem != nil || b.gem != nil {
		return compareEcosystemSegments(a.gem, b.gem, true)
	}
	if a.dotNet || b.dotNet {
		if order := compareEcosystemSegments(a.release, b.release, true); order != 0 {
			return order
		}
		if (len(a.local) == 0) != (len(b.local) == 0) {
			return cmp.Compare(len(b.local), len(a.local))
		}
		return compareVersionIdentifiers(a.local, b.local)
	}
	if order := compareNumeric(a.epoch, b.epoch); order != 0 {
		return order
	}
	if order := compareEcosystemSegments(a.release, b.release, true); order != 0 {
		return order
	}
	if order := cmp.Compare(a.stage, b.stage); order != 0 {
		return order
	}
	if order := compareNumeric(a.pre, b.pre); order != 0 {
		return order
	}
	if order := compareNumeric(a.post, b.post); order != 0 {
		return order
	}
	if (a.dev == "") != (b.dev == "") {
		return cmp.Compare(len(b.dev), len(a.dev))
	}
	if order := compareNumeric(a.dev, b.dev); order != 0 {
		return order
	}
	return compareEcosystemSegments(a.local, b.local, false)
}

func compareEcosystemSegments(a, b []string, zeroPad bool) int {
	count := min(len(a), len(b))
	if zeroPad {
		count = max(len(a), len(b))
	}
	for i := 0; i < count; i++ {
		x, y := "0", "0"
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		xNumeric, yNumeric := numeric(x), numeric(y)
		switch {
		case xNumeric && yNumeric:
			if order := compareNumeric(cleanVersionNumber(x), cleanVersionNumber(y)); order != 0 {
				return order
			}
		case xNumeric:
			return 1
		case yNumeric:
			return -1
		default:
			if order := strings.Compare(x, y); order != 0 {
				return order
			}
		}
	}
	if zeroPad {
		return 0
	}
	return cmp.Compare(len(a), len(b))
}

func nativeEcosystemParser(ecosystem string) func(string) (ecosystemVersion, bool) {
	switch ecosystem {
	case "pypi":
		return parsePEP440
	case "rubygems":
		return parseRubyGemsVersion
	case "nuget":
		return parseNuGetRangeVersion
	default:
		return nil
	}
}
