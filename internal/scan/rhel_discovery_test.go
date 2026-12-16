package scan

import (
	"context"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRedHatChangeIndexSelectsRecentSafeIDs(t *testing.T) {
	const index = `"2023/rhsa-2022_8832.json","2026-12-15T10:00:00+00:00"
"2026/rhba-2026_1234.json","2026-12-16T08:00:00+00:00"
"2026/rhsa-2026_7890.json","2026-12-16T06:00:00+00:00"
"2026/rhsa-2026_9999.json","2026-12-16T09:00:00+00:00"
`
	active := map[string]bool{"2023/rhsa-2022_8832.json": true, "2026/rhsa-2026_7890.json": true}
	ids, err := parseCSAFChanges([]byte(index), active, "advisories", 2)
	if err != nil || len(ids) != 2 || ids[0].id != "RHSA-2026:7890" || ids[1].path != "advisories/2023/rhsa-2022_8832.json" {
		t.Fatalf("unexpected discovered IDs %v, %v", ids, err)
	}
	for _, record := range []string{
		"2026/../2026/cve-2026-12345.json,2026-12-16T06:00:00Z",
		"2025/cve-2026-12345.json,2026-12-16T06:00:00Z",
		"https://example.org/2026/cve-2026-12345.json,2026-12-16T06:00:00Z",
	} {
		if _, err = parseCSAFChanges([]byte(record), nil, "vex-feed", 1); err == nil {
			t.Fatalf("accepted invalid record %q", record)
		}
	}
}

func TestRedHatDiscoversBothVendorIndexes(t *testing.T) {
	seen := make(map[string]bool)
	client := &http.Client{Transport: feedTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Scheme != "https" || req.URL.Host != "security.access.redhat.com" {
			t.Fatal(req.URL)
		}
		seen[req.URL.Path] = true
		var text string
		switch req.URL.Path {
		case "/data/csaf/v2/advisories/changes.csv":
			text = "2026/rhsa-2026_12345.json,2026-12-16T06:00:00Z"
		case "/data/csaf/v2/advisories/index.txt":
			text = "2026/rhsa-2026_12345.json\n"
		case "/data/csaf/v2/vex-feed/index.txt":
			text = "2026/cve-2026-54321.json\n"
		case "/data/csaf/v2/vex-feed/changes.csv":
			text = "2026/cve-2026-54321.json,2026-12-16T06:00:00Z"
		default:
			t.Fatal(req.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(text))}, nil
	})}
	ids, digest, err := discoverRHELCSAF(context.Background(), client, 1)
	if err != nil || len(seen) != 4 || len(digest) != 64 || len(ids) != 2 || ids[0].id != "RHSA-2026:12345" || ids[1].id != "CVE-2026-54321" {
		t.Fatalf("unexpected Red Hat discovery %v, digest %q, %v", ids, digest, err)
	}
}

func TestRefreshLoopContinuesAfterFailedAttempt(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var attempts, failures int
	err := runRefreshLoop(ctx, time.Millisecond, func(ctx context.Context) error {
		attempts++
		if attempts == 1 {
			return context.DeadlineExceeded
		}
		cancel()
		return nil
	}, func(err error) { failures++ })
	if err != nil || attempts != 2 || failures != 1 {
		t.Fatalf("unexpected refresh attempts=%d failures=%d error=%v", attempts, failures, err)
	}
}

func TestDiscoveryCannotRunInArchiveMode(t *testing.T) {
	err := validateSyncOptions(SyncOptions{Output: filepath.Join(t.TempDir(), "out.json"), ArchiveDir: t.TempDir(), RHELCSAFDiscover: 3})
	if err == nil {
		t.Fatal("offline config enabled online discovery")
	}
}
