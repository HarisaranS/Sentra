package scan

import (
	"errors"
	"slices"
	"strings"
	"unicode"
)

const maxIgnoreBytes = 1 << 20

type ignoreKey struct {
	kind string
	id   string
}

// ApplyIgnoreFile removes findings explicitly excluded by trusted local policy.
func ApplyIgnoreFile(result *Result, filename string) error {
	data, err := readLocal(filename, maxIgnoreBytes)
	if err != nil {
		return err
	}

	ignored := make(map[ignoreKey]struct{})
	for line := range strings.SplitSeq(string(data), "\n") {
		entry, _, _ := strings.Cut(line, "#")
		fields := strings.Fields(entry)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 2 || strings.ContainsFunc(fields[1], unicode.IsControl) {
			return errors.New("ignore file entries require a finding kind and an exact ID")
		}
		switch fields[0] {
		case "vulnerability", "misconfiguration", "secret":
			ignored[ignoreKey{fields[0], fields[1]}] = struct{}{}
		default:
			return errors.New("unknown finding kind in ignore file")
		}
	}
	matches := func(kind, id string) bool {
		_, ok := ignored[ignoreKey{kind, id}]
		return ok
	}
	result.Findings = slices.DeleteFunc(result.Findings, func(f Finding) bool {
		return matches("secret", f.Rule)
	})
	result.Misconfigurations = slices.DeleteFunc(result.Misconfigurations, func(f Misconfiguration) bool {
		return matches("misconfiguration", f.Rule)
	})
	if result.Vulnerabilities != nil {
		*result.Vulnerabilities = slices.DeleteFunc(*result.Vulnerabilities, func(f Vulnerability) bool {
			return matches("vulnerability", f.ID)
		})
	}
	return nil
}
