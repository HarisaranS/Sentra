package scan

import (
	"cmp"
	"regexp"
	"strings"
)

var semverPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)

type semver struct {
	core  [3]string
	pre   []string
	build []string
}

func parseSemver(value string) (semver, bool) {
	match := semverPattern.FindStringSubmatch(value)
	if match == nil {
		return semver{}, false
	}
	version := semver{core: [3]string{match[1], match[2], match[3]}}
	if match[4] != "" {
		version.pre = strings.Split(match[4], ".")
		for _, id := range version.pre {
			if len(id) > 1 && id[0] == '0' && numeric(id) {
				return semver{}, false
			}
		}
	}
	if _, build, found := strings.Cut(value, "+"); found {
		version.build = strings.Split(build, ".")
	}
	return version, true
}

func numeric(id string) bool {
	return strings.Trim(id, "0123456789") == ""
}

func compareNumeric(a, b string) int {
	if order := cmp.Compare(len(a), len(b)); order != 0 {
		return order
	}
	return strings.Compare(a, b)
}

func compareSemver(a, b semver) int {
	for i, part := range a.core {
		if order := compareNumeric(part, b.core[i]); order != 0 {
			return order
		}
	}
	switch {
	case len(a.pre) == 0 && len(b.pre) == 0:
		return 0
	case len(a.pre) == 0:
		return 1
	case len(b.pre) == 0:
		return -1
	}
	return compareVersionIdentifiers(a.pre, b.pre)
}

func comparePubVersion(a, b semver) int {
	if order := compareSemver(a, b); order != 0 {
		return order
	}
	return compareVersionIdentifiers(a.build, b.build)
}

func compareVersionIdentifiers(a, b []string) int {
	for i := 0; i < min(len(a), len(b)); i++ {
		left, right := a[i], b[i]
		switch ln, rn := numeric(left), numeric(right); {
		case ln && rn:
			if order := compareNumeric(strings.TrimLeft(left, "0"), strings.TrimLeft(right, "0")); order != 0 {
				return order
			}
		case ln:
			return -1
		case rn:
			return 1
		default:
			if order := strings.Compare(left, right); order != 0 {
				return order
			}
		}
	}
	return cmp.Compare(len(a), len(b))
}

type advisoryRange struct {
	Introduced string `json:"introduced"`
	Fixed      string `json:"fixed,omitempty"`
	Last       string `json:"last_affected,omitempty"`
	Limit      string `json:"limit,omitempty"`
}

type versionRange = orderedRange[semver]

type orderedRange[T any] struct {
	start, end *T
	inclusive  bool
	fixed      string
	compare    func(T, T) int
}

func (r advisoryRange) parse() (versionRange, bool) {
	return r.parseOrdered(compareSemver)
}

func (r advisoryRange) parseOrdered(compare func(semver, semver) int) (versionRange, bool) {
	return parseOrderedRange(r, parseSemver, compare)
}

func parseOrderedRange[T any](r advisoryRange, parse func(string) (T, bool), compare func(T, T) int) (orderedRange[T], bool) {
	if r.Introduced == "" || (r.Fixed != "" && (r.Last != "" || r.Limit != "")) || (r.Last != "" && r.Limit != "") {
		return orderedRange[T]{}, false
	}
	bounds := orderedRange[T]{inclusive: r.Last != "", fixed: r.Fixed, compare: compare}
	if r.Introduced != "0" {
		start, valid := parse(r.Introduced)
		if !valid {
			return orderedRange[T]{}, false
		}
		bounds.start = &start
	}
	end := r.Fixed
	if r.Limit != "" {
		end = r.Limit
	}
	if bounds.inclusive {
		end = r.Last
	}
	if end != "" {
		parsed, valid := parse(end)
		if !valid || (bounds.start != nil && !bounds.matches(parsed, true)) {
			return orderedRange[T]{}, false
		}
		bounds.end = &parsed
		if bounds.start != nil && !bounds.inclusive && compare(*bounds.start, parsed) == 0 {
			return orderedRange[T]{}, false
		}
	}
	return bounds, true
}

func (r orderedRange[T]) matches(version T, valid bool) bool {
	if !valid || (r.start != nil && r.compare(version, *r.start) < 0) {
		return false
	}
	if r.end == nil {
		return true
	}
	order := r.compare(version, *r.end)
	return order < 0 || (order == 0 && r.inclusive)
}
