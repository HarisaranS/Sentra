package scan

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestStreamedAdvisorySnapshotRoundTrip(t *testing.T) {
	file := filepath.Join(t.TempDir(), "snapshot.json")
	ctx := context.Background()
	db := advisoryDB{
		SchemaVersion: 1, UnsupportedRanges: 4,
		Advisories: []advisory{{ID: "TEST-1", Ecosystem: "npm", Package: "example", Versions: []string{"1.0.0"}, Severity: "high"}},
	}
	if err := replaceSnapshotWith(file, func(output *os.File) error {
		return writeAdvisorySnapshot(ctx, output, db)
	}, nil); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	result := Result{Packages: []Package{{Ecosystem: "npm", Name: "example", Version: "1.0.0"}}}
	if err := MatchAdvisoriesContext(ctx, &result, AdvisoryOptions{Path: file}); err != nil {
		t.Fatal(err)
	}
	if result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 1 || result.UnsupportedAdvisoryRanges != 4 ||
		result.AdvisoryDigest != fmt.Sprintf("%x", sha256.Sum256(raw)) {
		t.Fatalf("unexpected streamed matches: %+v", result)
	}
	if err := os.WriteFile(file, append(raw, '{'), 0600); err != nil {
		t.Fatal(err)
	}
	result.Vulnerabilities = nil
	if err := MatchAdvisoriesContext(ctx, &result, AdvisoryOptions{Path: file}); err == nil || result.Vulnerabilities != nil {
		t.Fatalf("invalid snapshot changed the result: %v", err)
	}
}
