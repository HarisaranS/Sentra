package scan

import (
	"cmp"
	"strconv"
	"strings"
)

type rpmEVR struct {
	epoch            uint32
	version, release string
}

func parseRPMEVR(value string) (rpmEVR, bool) {
	var result rpmEVR
	if epoch, rest, ok := strings.Cut(value, ":"); ok {
		number, err := strconv.ParseUint(epoch, 10, 32)
		if err != nil {
			return result, false
		}
		result.epoch = uint32(number)
		value = rest
	}
	result.version, result.release, _ = strings.Cut(value, "-")
	return result, rpmVersion.MatchString(result.version) && rpmVersion.MatchString(result.release)
}

func (a rpmEVR) compare(b rpmEVR) int {
	if c := cmp.Compare(a.epoch, b.epoch); c != 0 {
		return c
	}
	if c := compareRPMPart(a.version, b.version); c != 0 {
		return c
	}
	return compareRPMPart(a.release, b.release)
}

type rpmToken uint8

const (
	rpmSeparator rpmToken = iota
	rpmTilde
	rpmEnd
	rpmCaret
	rpmAlpha
	rpmNumeric
)

func rpmTokenKind(c byte) rpmToken {
	switch {
	case c == '~':
		return rpmTilde
	case c == '^':
		return rpmCaret
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		return rpmAlpha
	case c >= '0' && c <= '9':
		return rpmNumeric
	default:
		return rpmSeparator
	}
}

func nextRPMToken(value string) (rpmToken, string, string) {
	for len(value) > 0 && rpmTokenKind(value[0]) == rpmSeparator {
		value = value[1:]
	}
	if len(value) == 0 {
		return rpmEnd, "", ""
	}
	kind := rpmTokenKind(value[0])
	end := 1
	if kind == rpmAlpha || kind == rpmNumeric {
		for end < len(value) && rpmTokenKind(value[end]) == kind {
			end++
		}
	}
	return kind, value[:end], value[end:]
}

// RPM compares typed segments. Tilde sorts before the base and caret after the base.
func compareRPMPart(a, b string) int {
	for {
		ak, av, ar := nextRPMToken(a)
		bk, bv, br := nextRPMToken(b)
		if c := cmp.Compare(ak, bk); c != 0 {
			return c
		}
		if ak == rpmEnd {
			return 0
		}
		if ak == rpmNumeric {
			av, bv = strings.TrimLeft(av, "0"), strings.TrimLeft(bv, "0")
			if c := cmp.Compare(len(av), len(bv)); c != 0 {
				return c
			}
		}
		if c := strings.Compare(av, bv); c != 0 {
			return c
		}
		a, b = ar, br
	}
}

type rpmBounds struct {
	lower, upper                  rpmEVR
	hasLower, hasUpper, inclusive bool
	fixed                         string
}

func parseRPMBounds(interval advisoryRange) (rpmBounds, bool) {
	var bounds rpmBounds
	if interval.Introduced == "" || (interval.Limit != "" && (interval.Last != "" || interval.Fixed != "")) {
		return bounds, false
	}
	if interval.Introduced != "0" {
		var ok bool
		bounds.lower, ok = parseRPMEVR(interval.Introduced)
		if !ok {
			return bounds, false
		}
		bounds.hasLower = true
	}
	if interval.Fixed != "" && interval.Last != "" {
		return bounds, false
	}
	upper := interval.Fixed
	if interval.Limit != "" {
		upper = interval.Limit
	}
	if interval.Last != "" {
		upper = interval.Last
		bounds.inclusive = true
	}
	if upper != "" {
		var ok bool
		bounds.upper, ok = parseRPMEVR(upper)
		if !ok {
			return bounds, false
		}
		bounds.hasUpper = true
	}
	if bounds.hasLower && bounds.hasUpper {
		c := bounds.lower.compare(bounds.upper)
		if c > 0 || (c == 0 && !bounds.inclusive) {
			return bounds, false
		}
	}
	bounds.fixed = interval.Fixed
	return bounds, true
}

func (r rpmBounds) matches(version rpmEVR) bool {
	if r.hasLower && version.compare(r.lower) < 0 {
		return false
	}
	if !r.hasUpper {
		return true
	}
	cmp := version.compare(r.upper)
	return cmp < 0 || (cmp == 0 && r.inclusive)
}
