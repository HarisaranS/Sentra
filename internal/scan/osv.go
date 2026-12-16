package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type osvRecord struct {
	SchemaVersion string                         `json:"schema_version"`
	ID            string                         `json:"id"`
	Withdrawn     string                         `json:"withdrawn"`
	Severity      []struct{ Type, Score string } `json:"severity"`
	Affected      []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Versions []string `json:"versions"`
		Ranges   []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
}

// ImportOSV converts npm and Go version records from a local OSV export.
func ImportOSV(ctx context.Context, directory string) ([]byte, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	if len(entries) > maxEntries {
		return nil, errors.New("too many OSV directory entries")
	}
	db := advisoryDB{SchemaVersion: 1, Advisories: []advisory{}}
	seen := make(map[string]bool)
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !entry.Type().IsRegular() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		raw, err := readLocal(filepath.Join(directory, entry.Name()), maxSourceBytes)
		if err != nil {
			return nil, err
		}
		records, id, skipped, err := osvRecords(raw, "")
		db.UnsupportedRanges += skipped
		if err != nil {
			return nil, fmt.Errorf("OSV file %q: %w", entry.Name(), err)
		}
		if len(records) == 0 {
			continue
		}
		if seen[id] {
			return nil, fmt.Errorf("duplicate OSV advisory %q", id)
		}
		seen[id] = true
		db.Advisories = append(db.Advisories, records...)
	}
	if len(db.Advisories) == 0 {
		return nil, errors.New("no usable advisories for supported ecosystems found in the OSV directory")
	}
	data, err := json.Marshal(db)
	if len(data) >= maxAdvisoryBytes {
		return nil, errors.New("imported advisory database exceeds the size limit")
	}
	return append(data, '\n'), err
}

func osvRecords(raw []byte, only string) ([]advisory, string, int, error) {
	var record osvRecord
	if json.Unmarshal(raw, &record) != nil || !advisoryID.MatchString(record.ID) {
		return nil, "", 0, errors.New("invalid OSV JSON or advisory ID")
	}
	if record.SchemaVersion != "" {
		_, valid := parseSemver(record.SchemaVersion)
		if !valid || !strings.HasPrefix(record.SchemaVersion, "1.") {
			return nil, "", 0, errors.New("unsupported OSV schema version")
		}
	}
	if record.Withdrawn != "" {
		return nil, record.ID, 0, nil
	}
	severity := strings.ToLower(record.DatabaseSpecific.Severity)
	switch severity {
	case "critical", "high", "medium", "low":
	case "moderate":
		severity = "medium"
	default:
		severity = "unknown"
	}
	skipped := 0
	byName := map[[2]string]*advisory{}
	names := [][2]string{}
	for _, affected := range record.Affected {
		ecosystem := affected.Package.Ecosystem
		if (ecosystem != "npm" && ecosystem != "Go" && ecosystem != "crates.io" && ecosystem != "PyPI" && ecosystem != "Packagist" && ecosystem != "NuGet" && ecosystem != "RubyGems" && ecosystem != "Maven" && ecosystem != "SwiftURL" && ecosystem != "Pub" && ecosystem != "JSR") || (only != "" && ecosystem != only) {
			continue
		}
		name := affected.Package.Name
		if ecosystem == "JSR" && !jsrPackageName.MatchString(name) {
			return nil, "", 0, errors.New("invalid JSR package name")
		}
		if ecosystem == "Pub" && !pubName.MatchString(name) {
			return nil, "", 0, errors.New("invalid Pub package name")
		}
		if ecosystem == "SwiftURL" {
			normalized, valid := swiftRepository(name)
			if !valid {
				continue
			}
			name = normalized
		}
		if ecosystem == "NuGet" {
			name = strings.ToLower(name)
		}
		if name == "" {
			return nil, "", 0, errors.New("missing OSV package name")
		}
		key := [2]string{ecosystem, name}
		item := byName[key]
		if item == nil {
			item = &advisory{ID: record.ID, Ecosystem: strings.ToLower(ecosystem), Package: name, Severity: severity}
			byName[key] = item
			names = append(names, key)
		}
		for _, version := range affected.Versions {
			if version == "" {
				return nil, "", 0, errors.New("empty OSV version")
			}
			if ecosystem == "Go" || ecosystem == "Packagist" || ecosystem == "SwiftURL" {
				version = strings.TrimPrefix(version, "v")
			}
			if ecosystem == "NuGet" {
				var valid bool
				version, valid = canonicalNuGet(version)
				if !valid {
					skipped++
					continue
				}
			}
			if ecosystem == "JSR" {
				if _, valid := parseSemver(version); !valid {
					skipped++
					continue
				}
			}
			item.Versions = append(item.Versions, version)
		}
		for _, interval := range affected.Ranges {
			if parse := nativeEcosystemParser(item.Ecosystem); parse != nil {
				if interval.Type != "ECOSYSTEM" {
					skipped++
					continue
				}
				ranges, err := osvOrderedRanges(interval.Events, parse, compareEcosystemVersions)
				if err != nil || len(ranges) == 0 {
					skipped++
					continue
				}
				item.EcosystemRanges = append(item.EcosystemRanges, ranges...)
				continue
			}
			if (interval.Type != "SEMVER" && interval.Type != "ECOSYSTEM") || ecosystem == "Packagist" || ecosystem == "Maven" {
				skipped++
				continue
			}
			events := interval.Events
			if interval.Type == "ECOSYSTEM" {
				events = normalizeEcosystemEvents(events)
			}
			compare := compareSemver
			if ecosystem == "Pub" {
				compare = comparePubVersion
			}
			ranges, err := osvRanges(events, compare)
			if err != nil {
				skipped++
				continue
			}
			switch ecosystem {
			case "Go":
				item.GoRanges = append(item.GoRanges, ranges...)
			case "crates.io":
				item.CrateRanges = append(item.CrateRanges, ranges...)
			case "npm":
				item.Ranges = append(item.Ranges, ranges...)
			case "SwiftURL":
				item.SwiftRanges = append(item.SwiftRanges, ranges...)
			case "Pub":
				item.PubRanges = append(item.PubRanges, ranges...)
			case "JSR":
				item.JSRRanges = append(item.JSRRanges, ranges...)
			}
		}
	}
	var result []advisory
	for _, name := range names {
		item := byName[name]
		if len(item.Versions)+len(item.Ranges)+len(item.GoRanges)+len(item.CrateRanges)+len(item.SwiftRanges)+len(item.PubRanges)+len(item.JSRRanges)+len(item.EcosystemRanges) == 0 {
			continue
		}
		slices.Sort(item.Versions)
		item.Versions = slices.Compact(item.Versions)
		result = append(result, *item)
	}
	return result, record.ID, skipped, nil
}

func normalizeEcosystemEvents(events []map[string]string) []map[string]string {
	normalized := make([]map[string]string, 0, len(events))
	for _, event := range events {
		values := make(map[string]string, len(event))
		for key, value := range event {
			if value != "0" && value != "*" {
				value = strings.TrimPrefix(value, "v")
				core := value
				if index := strings.IndexAny(value, "-+"); index >= 0 {
					core = value[:index]
				}
				parts := strings.Split(core, ".")
				if len(parts) < 3 {
					if slices.IndexFunc(parts, func(part string) bool { return part == "" || !numeric(part) }) < 0 {
						value = core + strings.Repeat(".0", 3-len(parts)) + value[len(core):]
					}
				}
			}
			values[key] = value
		}
		normalized = append(normalized, values)
	}
	return normalized
}

func osvRanges(events []map[string]string, compare func(semver, semver) int) ([]advisoryRange, error) {
	return osvOrderedRanges(events, parseSemver, compare)
}

func osvOrderedRanges[T any](events []map[string]string, parse func(string) (T, bool), compare func(T, T) int) ([]advisoryRange, error) {
	type versionEvent struct {
		kind, value string
		version     T
	}
	timeline := make([]versionEvent, 0, len(events))
	var limit string
	var limitVersion T
	unlimited := false
	for _, event := range events {
		if len(event) != 1 {
			return nil, errors.New("invalid OSV range event")
		}
		for kind, value := range event {
			if kind == "limit" && value == "*" {
				unlimited = true
				continue
			}
			version, valid := parse(value)
			if !valid && (kind != "introduced" || value != "0") {
				return nil, errors.New("invalid version in OSV range")
			}
			switch kind {
			case "limit":
				if limit == "" || compare(version, limitVersion) > 0 {
					limit, limitVersion = value, version
				}
			case "introduced", "fixed", "last_affected":
				timeline = append(timeline, versionEvent{kind, value, version})
			default:
				return nil, errors.New("unsupported OSV range event")
			}
		}
	}
	slices.SortStableFunc(timeline, func(a, b versionEvent) int {
		if (a.kind == "introduced" && a.value == "0") != (b.kind == "introduced" && b.value == "0") {
			if a.kind == "introduced" && a.value == "0" {
				return -1
			}
			return 1
		}
		return compare(a.version, b.version)
	})
	var result []advisoryRange
	var start string
	introduced := false
	for _, event := range timeline {
		if !unlimited && limit != "" && !(event.kind == "introduced" && event.value == "0") && compare(event.version, limitVersion) >= 0 {
			break
		}
		switch event.kind {
		case "introduced":
			introduced = true
			if start == "" {
				start = event.value
			}
		case "fixed", "last_affected":
			if start == "" {
				continue
			}
			item := advisoryRange{Introduced: start}
			if event.kind == "fixed" {
				item.Fixed = event.value
			} else {
				item.Last = event.value
			}
			if _, valid := parseOrderedRange(item, parse, compare); valid {
				result = append(result, item)
			}
			start = ""
		}
	}
	if start != "" {
		item := advisoryRange{Introduced: start}
		if !unlimited {
			item.Limit = limit
		}
		if _, valid := parseOrderedRange(item, parse, compare); valid {
			result = append(result, item)
		}
	}
	if !introduced || len(result) == 0 {
		return nil, errors.New("empty OSV version timeline")
	}
	return result, nil
}
