package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"sentra/internal/scan"
)

func TestOpenVEXImport(t *testing.T) {
	root, files := t.TempDir(), t.TempDir()
	testFile(t, root, "package-lock.json", []byte(`{"lockfileVersion":3,"packages":{"node_modules/demo":{"version":"1.0.0"},"node_modules/other":{"version":"1.0.0"}}}`))
	db := testFile(t, files, "db.json", []byte(`{"schema_version":1,"advisories":[
		{"id":"GHSA-DEMO","ecosystem":"npm","package":"demo","affected_versions":["1.0.0"],"severity":"high"},
		{"id":"GHSA-OTHER","ecosystem":"npm","package":"other","affected_versions":["1.0.0"],"severity":"high"}]}`))
	const header = `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.test/vex/fixture","author":"Fixture","timestamp":"2026-01-02T03:04:05Z","version":1,"statements":[`
	const demo = `{"vulnerability":{"name":"CVE-2026-12345","aliases":["GHSA-DEMO"]},"products":[{"@id":"pkg:npm/demo@1.0.0"}],"status":"not_affected","justification":"vulnerable_code_not_present"}`
	const other = `{"vulnerability":{"name":"GHSA-OTHER"},"products":[{"identifiers":{"purl":"pkg:npm/other@1.0.0"}}],"status":"fixed"}`

	scanCLI := func(t *testing.T, statements, format string, want int) []byte {
		t.Helper()
		path := testFile(t, files, "fixture.openvex.json", []byte(header+statements+`]}`))
		var stdout, stderr bytes.Buffer
		args := []string{"fs", "--format", format, "--db", db, "--vex", path, "--fail-on-vulnerability", root}
		if code := run(context.Background(), args, &stdout, &stderr); code != want {
			t.Fatalf("exit %d, want %d: %s", code, want, stderr.String())
		}
		return stdout.Bytes()
	}

	for _, tc := range []struct {
		name, statements    string
		status, assessments int
	}{
		{"one package", demo, 1, 1},
		{"both packages", demo + "," + other, 0, 2},
		{"other version", strings.Replace(demo, "demo@1.0.0", "demo@2.0.0", 1), 1, 0},
		{"versionless", strings.Replace(demo, "demo@1.0.0", "demo", 1), 1, 0},
		{"qualified", strings.Replace(demo, "demo@1.0.0", "demo@1.0.0?repository_url=internal.example.test", 1), 1, 0},
		{"subpath", strings.Replace(demo, "demo@1.0.0", "demo@1.0.0#lib", 1), 1, 0},
		{"subcomponent", strings.Replace(demo, `"pkg:npm/demo@1.0.0"`, `"pkg:npm/demo@1.0.0","subcomponents":[{"@id":"pkg:npm/other@1.0.0"}]`, 1), 1, 0},
		{"unverified hash", strings.Replace(demo, `"pkg:npm/demo@1.0.0"`, `"pkg:npm/demo@1.0.0","hashes":{"sha-256":"abcd"}`, 1), 1, 0},
		{"under investigation", strings.Replace(other, "fixed", "under_investigation", 1), 1, 1},
		{"missing justification", strings.Replace(demo, `,"justification":"vulnerable_code_not_present"`, "", 1), 2, 0},
		{"duplicate key", strings.Replace(demo, `"status":`, `"Status":"affected","status":`, 1), 2, 0},
		{"conflicting status", demo + "," + strings.Replace(demo, "not_affected", "fixed", 1), 2, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := scanCLI(t, tc.statements, "json", tc.status)
			if tc.status == 2 {
				if len(data) > 0 {
					t.Fatal("invalid VEX produced a report")
				}
				return
			}
			var result scan.Result
			if err := json.Unmarshal(data, &result); err != nil {
				t.Fatal(err)
			}
			if result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 2 {
				t.Fatalf("advisory matches were lost: %s", data)
			}
			var assessments int
			for _, item := range *result.Vulnerabilities {
				if item.VEX != nil {
					assessments++
					if item.VEX.Author != "Fixture" || item.VEX.Timestamp.IsZero() {
						t.Fatalf("VEX provenance missing: %+v", item.VEX)
					}
					if item.Package.Name == "other" && item.VEX.Status == "not_affected" {
						t.Fatal("VEX crossed package boundaries")
					}
				}
			}
			if assessments != tc.assessments {
				t.Fatalf("want %d assessments: %s", tc.assessments, data)
			}
		})
	}

	for format, marker := range map[string]string{"table": "OpenVEX not_affected", "sarif": `"suppressions"`, "cyclonedx": `"state": "resolved"`} {
		t.Run(format, func(t *testing.T) {
			if data := scanCLI(t, demo+","+other, format, 0); !bytes.Contains(data, []byte(marker)) {
				t.Fatalf("missing %q in %s", marker, data)
			}
		})
	}
}
