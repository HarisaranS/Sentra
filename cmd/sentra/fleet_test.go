package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"sentra/internal/runtimeobs"
	"sentra/internal/scan"
)

func TestFleetCorrelationJoinsExactLibraryContents(t *testing.T) {
	directory := t.TempDir()
	first, second, unknown := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	alpha := scan.Package{Ecosystem: "deb:debian:12", Name: "alpha", Version: "1.2.0", Architecture: "amd64"}
	beta := scan.Package{Ecosystem: "deb:debian:12", Name: "beta", Version: "1.2.0", Architecture: "amd64"}
	write := func(name string, data any) string {
		t.Helper()
		raw, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		return testFile(t, directory, name, raw)
	}
	inventory := write("inventory.json", scan.LibraryInventory{
		SchemaVersion: 1,
		Libraries:     map[string][]scan.Package{first: {alpha}, second: {alpha, beta}},
	})
	now := time.Now().Add(-time.Second).UTC()
	capture := func(host string, mode string, digests ...string) string {
		t.Helper()
		var events *uint64
		if mode == "ebpf" {
			value := uint64(2)
			events = &value
		}
		return write(host+".json", runtimeobs.FleetCapture{
			SchemaVersion: 1, Host: host, CapturedAt: now, Observations: []runtimeobs.Observation{{
				SchemaVersion: 1, Mode: mode, StartedAt: now.Add(-time.Second), FinishedAt: now,
				ExecutableSHA256: first, LibrarySHA256: digests, MmapEvents: events,
			}},
		})
	}
	nodeA := capture("node-a", "ebpf", first, second, unknown)
	nodeB := capture("node-b", "proc", second)
	database := testFile(t, directory, "advisories.json", []byte(`{"schema_version":1,"advisories":[
	 {"id":"TEST-1","ecosystem":"deb:debian:12","package":"alpha","affected_versions":["1.2.0"],"severity":"low"},
	 {"id":"TEST-2","ecosystem":"deb:debian:12","package":"beta","affected_versions":["1.2.0"],"severity":"high"}
	]}`))
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"runtime-correlate", "--inventory", inventory, "--db", database, nodeA, nodeB}, &stdout, &stderr); code != 0 {
		t.Fatalf("runtime-correlate exited %d: %s", code, &stderr)
	}
	var report scan.FleetReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Hosts) != 2 || report.Hosts[0].Unmatched != 1 || report.Hosts[0].EBPFProcesses != 1 ||
		len(report.Observed) != 3 || len(report.Packages) != 1 || report.Packages[0].Name != "alpha" ||
		report.Vulnerabilities == nil || len(*report.Vulnerabilities) != 1 || (*report.Vulnerabilities)[0].Risk.Score != 22 {
		t.Fatalf("incorrect fleet report: %s", &stdout)
	}
	stdout.Reset()
	if code := run(context.Background(), []string{"runtime-correlate", "--max-age", "1ns", "--inventory", inventory, nodeA}, &stdout, &stderr); code != 2 || stdout.Len() != 0 {
		t.Fatalf("stale runtime observation was accepted: %d, %s", code, &stdout)
	}
}
