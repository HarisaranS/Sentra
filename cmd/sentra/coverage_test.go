package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"sentra/internal/scan"
)

func TestBroaderPackageAndIaCCoverage(t *testing.T) {
	root := t.TempDir()
	write := func(filename, data string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, filename)), 0700); err != nil {
			t.Fatal(err)
		}
		testFile(t, root, filename, []byte(data))
	}
	write("usr/lib/os-release", "ID=alpine\nVERSION_ID=3.20.3\n")
	write("lib/apk/db/installed", "P:busybox\nV:1.36.1-r1\nL:GPL-2.0-only\n")
	write("vendor/modules.txt", "# example.com/old v1.2.0 => example.com/fork v1.3.0\n## explicit\nexample.com/old\n# example.com/local v1.1.0 => ../local\n")
	write("lib/site-packages/demo-2.0.dist-info/METADATA", "Metadata-Version: 2.4\nName: Demo_Name\nVersion: 2.0\nLicense-Expression: MIT\n\n")
	write("package-lock.json", `{"lockfileVersion":1,"dependencies":{"alias":{"version":"npm:@scope/real@1.2.3"},"parent":{"version":"2.0.0","dependencies":{"nested":{"version":"3.0.0"}}}}}`)
	write("workload.yaml", `apiVersion: v1
kind: ConfigMap
metadata: {name: demo}
---
apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: Pod
    spec:
      hostNetwork: true
      containers:
        - name: demo
          securityContext: {privileged: true}
`)
	write("plan.json", `{"format_version":"1.2","planned_values":{"root_module":{"child_modules":[{"resources":[
		{"mode":"managed","type":"aws_db_instance","values":{"publicly_accessible":true,"storage_encrypted":null}},
		{"mode":"data","type":"aws_ebs_volume","values":{"encrypted":false}}
	]}]}}}`)
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"rootfs", "--format", "json", "--fail-on-misconfig", root}, &stdout, &stderr); code != 1 {
		t.Fatalf("exit %d: %s", code, &stderr)
	}
	var result scan.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"apk:alpine:3.20/busybox": "1.36.1-r1", "go/example.com/fork": "1.3.0",
		"pypi/demo-name": "2.0", "npm/@scope/real": "1.2.3", "npm/parent": "2.0.0", "npm/nested": "3.0.0",
	}
	for _, pkg := range result.Packages {
		key := pkg.Ecosystem + "/" + pkg.Name
		if want[key] != pkg.Version {
			t.Errorf("unexpected package: %+v", pkg)
		}
		delete(want, key)
	}
	if len(want) > 0 || len(result.Misconfigurations) != 3 {
		t.Fatalf("missing packages %v or unexpected findings %+v", want, result.Misconfigurations)
	}
	if result.Misconfigurations[1].Document != 2 || result.Misconfigurations[1].Pointer != "/items/0/spec/hostNetwork" {
		t.Fatalf("unexpected YAML location: %+v", result.Misconfigurations[1])
	}
}

func TestActiveWaiverPreservesFindingAndExpiredWaiverFailsGate(t *testing.T) {
	root := t.TempDir()
	testFile(t, root, "pod.json", []byte(`{"apiVersion":"v1","kind":"Pod","spec":{"hostPID":true,"containers":[]}}`))
	policyDir := t.TempDir()
	for _, test := range []struct {
		name string
		date time.Time
		code int
	}{
		{"active", time.Now().Add(time.Hour), 0},
		{"expired", time.Now().Add(-time.Hour), 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			data := []byte(`{"schema_version":1,"waivers":[{"id":"WAIVER-1","approved_by":"team","reason":"Temporary exception",
			"expires_at":"` + test.date.UTC().Format(time.RFC3339) + `","target":{
			"kind":"misconfiguration","rule":"k8s-host-namespace","path":"pod.json","pointer":"/spec/hostPID"}}]}`)
			policy := testFile(t, policyDir, test.name+".json", data)
			var stdout, stderr bytes.Buffer
			if code := run(context.Background(), []string{"fs", "--format", "json", "--waivers", policy, "--fail-on-misconfig", root}, &stdout, &stderr); code != test.code {
				t.Fatalf("exit %d, want %d: %s", code, test.code, &stderr)
			}
			var result scan.Result
			if err := json.Unmarshal(stdout.Bytes(), &result); err != nil || len(result.Misconfigurations) != 1 {
				t.Fatalf("finding was lost: %s (%v)", &stdout, err)
			}
			if (result.Misconfigurations[0].Waiver != nil) != (test.code == 0) {
				t.Fatalf("wrong waiver state: %s", &stdout)
			}
		})
	}
}

func TestGoBinaryInventory(t *testing.T) {
	filename, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"binary", "--format", "json", filename}, &stdout, &stderr); code != 0 {
		t.Fatalf("binary scan exited %d: %s", code, &stderr)
	}
	var result scan.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Packages) == 0 || result.Packages[0].Name != "stdlib" || result.Packages[0].Version == "" {
		t.Fatalf("Go standard library missing: %s", &stdout)
	}
}

func TestSBOMDiffDistinguishesAddedRemovedAndUpdatedMatches(t *testing.T) {
	root := t.TempDir()
	bom := testFile(t, root, "bom.json", []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[
		{"type":"library","name":"demo","version":"0.9.0","purl":"pkg:golang/example.com/demo@v0.9.0"}
	]}`))
	previous := testFile(t, root, "before.json", []byte(`{"schema_version":1,"advisories":[
		{"id":"OLD","ecosystem":"go","package":"example.com/demo","affected_versions":["0.9.0"],"severity":"low"},
		{"id":"KEPT","ecosystem":"go","package":"example.com/demo","affected_versions":["0.9.0"],"severity":"low"}
	]}`))
	now := testFile(t, root, "after.json", []byte(`{"schema_version":1,"advisories":[
		{"id":"NEW","ecosystem":"go","package":"example.com/demo","affected_versions":["0.9.0"],"severity":"high"},
		{"id":"KEPT","ecosystem":"go","package":"example.com/demo","affected_versions":["0.9.0"],"severity":"medium","fixed_version":"1.0.0"}
	]}`))
	var stdout, stderr bytes.Buffer
	args := []string{"sbom-diff", "--before-db", previous, "--after-db", now, "--fail-on-added", bom}
	if code := run(context.Background(), args, &stdout, &stderr); code != 1 {
		t.Fatalf("exit %d: %s", code, &stderr)
	}
	var result scan.AdvisoryDelta
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Added) != 1 || result.Added[0].ID != "NEW" ||
		len(result.Removed) != 1 || result.Removed[0].ID != "OLD" ||
		len(result.Changed) != 1 || result.Changed[0].After.Fixed != "1.0.0" {
		t.Fatalf("unexpected advisory delta: %s", &stdout)
	}
}
