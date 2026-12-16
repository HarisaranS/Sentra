package scan

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"regexp"
	"strings"
)

const maxRedHatArchive = 128 << 20
const redHatOSVArchive = "https://storage.googleapis.com/osv-vulnerabilities/Red%20Hat/all.zip"

var redHatErratum = regexp.MustCompile(`^RHSA-[0-9]{4}:[0-9]{1,8}$`)
var rhelMinor = regexp.MustCompile(`^10\.[0-9]{1,2}$`)

func rhelOSVEcosystem(value string) (scope, release string) {
	product, ok := strings.CutPrefix(value, "Red Hat:enterprise_linux:")
	if !ok {
		return "", ""
	}
	switch product {
	case "8::appstream", "8::baseos":
		return "rpm:rhel:8", "8"
	case "9::appstream", "9::baseos":
		return "rpm:rhel:9", "9"
	}
	release, channel, qualified := strings.Cut(product, "::")
	if rhelMinor.MatchString(release) && (!qualified || channel == "baseos" || channel == "appstream") {
		return "rpm:rhel:" + release, "10"
	}
	return "", ""
}

func isRHELVendorScope(value string) bool {
	release, ok := strings.CutPrefix(value, "rpm:rhel:")
	return ok && (release == "8" || release == "9" || rhelMinor.MatchString(release))
}

func fetchRedHatOSV(ctx context.Context, client *http.Client, releases map[string]bool) ([]advisory, feedSource, error) {
	raw, err := vendorDownload(ctx, client, redHatOSVArchive, maxRedHatArchive)
	if err != nil {
		return nil, feedSource{}, err
	}
	return normalizeRedHatArchive(ctx, raw, releases)
}

func normalizeRedHatArchive(ctx context.Context, raw []byte, releases map[string]bool) ([]advisory, feedSource, error) {
	items, skipped, err := readRedHatOSV(ctx, bytes.NewReader(raw), int64(len(raw)), releases)
	return items, feedSource{Ecosystem: "Red Hat OSV/BaseOS+AppStream", SHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), UnsupportedRanges: skipped}, err
}

func readRedHatOSV(ctx context.Context, archive io.ReaderAt, size int64, releases map[string]bool) ([]advisory, int, error) {
	zipfile, err := zip.NewReader(archive, size)
	if err != nil {
		return nil, 0, err
	}
	if len(zipfile.File) > maxFeedEntries {
		return nil, 0, errors.New("too many Red Hat OSV records")
	}
	type identity struct {
		Id, Scope, Name string
		Range           advisoryRange
	}
	seen := make(map[identity]bool)
	seenFiles := make(map[string]bool)
	covered := make(map[string]bool)
	var result []advisory
	var skipped int
	var expanded uint64
	for _, entry := range zipfile.File {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		name := strings.TrimSuffix(path.Base(entry.Name), ".json")
		if !redHatErratum.MatchString(name) || path.Ext(entry.Name) != ".json" {
			continue
		}
		if !entry.Mode().IsRegular() || seenFiles[name] || entry.UncompressedSize64 > maxLockBytes || expanded+entry.UncompressedSize64 > 1<<30 {
			return nil, 0, errors.New("invalid or oversized Red Hat OSV archive member")
		}
		expanded += entry.UncompressedSize64
		seenFiles[name] = true
		reader, err := entry.Open()
		if err != nil {
			return nil, 0, err
		}
		raw, err := io.ReadAll(io.LimitReader(reader, maxLockBytes+1))
		reader.Close()
		if err != nil || len(raw) > maxLockBytes {
			return nil, 0, fmt.Errorf("invalid Red Hat OSV record %q", name)
		}
		var record osvRecord
		if json.Unmarshal(raw, &record) != nil || record.ID != name {
			return nil, 0, fmt.Errorf("invalid Red Hat OSV advisory identity %q", name)
		}
		if record.Withdrawn != "" {
			continue
		}
		severity := "unknown"
		var cvss *float64
		for _, entry := range record.Severity {
			if entry.Type != "CVSS_V3" {
				continue
			}
			if score, valid := cvss3Base(entry.Score); valid && (cvss == nil || score > *cvss) {
				cvss = &score
				severity = cvssSeverity(score)
			}
		}
		for _, affected := range record.Affected {
			scope, release := rhelOSVEcosystem(affected.Package.Ecosystem)
			if scope == "" || !releases[release] {
				continue
			}
			if !rpmIdentity.MatchString(affected.Package.Name) {
				skipped += len(affected.Ranges)
				continue
			}
			for _, rangeInfo := range affected.Ranges {
				intervals, ok := redHatRanges(rangeInfo.Type, rangeInfo.Events)
				if !ok {
					skipped++
					continue
				}
				for _, interval := range intervals {
					key := identity{name, scope, affected.Package.Name, interval}
					if seen[key] {
						continue
					}
					if len(result) >= maxFeedEntries {
						return nil, 0, errors.New("too many normalized Red Hat advisories")
					}
					seen[key] = true
					covered[release] = true
					result = append(result, advisory{ID: name, Ecosystem: scope, Package: affected.Package.Name, Severity: severity, CVSS: cvss,
						RPMRanges: []advisoryRange{interval}, VendorRPM: true})
				}
			}
		}
	}
	for release := range releases {
		if !covered[release] {
			return nil, 0, fmt.Errorf("no usable RHEL %s advisories in the Red Hat OSV archive", release)
		}
	}
	return result, skipped, nil
}

func redHatRanges(kind string, events []map[string]string) ([]advisoryRange, bool) {
	if kind != "ECOSYSTEM" {
		return nil, false
	}
	normalized := make([]map[string]string, 0, len(events))
	for _, event := range events {
		values := make(map[string]string, len(event))
		for key, value := range event {
			value = strings.TrimPrefix(value, "0:")
			// This feed carries modular build releases without stream identity.
			if strings.Contains(value, ".module") {
				return nil, false
			}
			values[key] = value
		}
		normalized = append(normalized, values)
	}
	ranges, err := osvOrderedRanges(normalized, parseRPMEVR, rpmEVR.compare)
	return ranges, err == nil && len(ranges) != 0
}
