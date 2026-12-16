package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	"sentra/internal/scan"
)

func TestLockfileEcosystemsAndPythonAST(t *testing.T) {
	root := t.TempDir()
	testFile(t, root, "Cargo.lock", []byte(`version = 4
[[package]]
name = "demo-crate"
version = "1.2.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "local"
version = "1.0.0"
`))
	testFile(t, root, "composer.lock", []byte(`{"packages":[{"name":"sample/demo","version":"v2.1.0"}],"packages-dev":[]}`))
	testFile(t, root, "pylock.toml", []byte(`lock-version = "1.0"
[[packages]]
name = "Example_Package"
version = "3.1.2"
`))
	testFile(t, root, "main.py", []byte("from example import convert as fn\nfn()\n"))
	database := testFile(t, t.TempDir(), "advisories.json", []byte(`{
	 "schema_version":1,"advisories":[
	 {"id":"RUST-TEST","ecosystem":"crates.io","package":"demo-crate","crate_ranges":[{"introduced":"0","fixed":"1.3.0"}],"severity":"high"},
	 {"id":"PHP-TEST","ecosystem":"packagist","package":"sample/demo","affected_versions":["2.1.0"],"severity":"medium"},
	 {"id":"PY-TEST","ecosystem":"pypi","package":"example-package","affected_versions":["3.1.2"],"python_symbols":["example.convert"],"severity":"low"}
	 ]}`))
	args := []string{"fs", "--format", "json", "--db", database}
	pythonTool, err := exec.LookPath("python3")
	if err == nil {
		args = append(args, "--python-reachability", pythonTool)
	}
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), append(args, root), &stdout, &stderr); code != 0 {
		t.Fatalf("scan failed: %d %s", code, &stderr)
	}
	var report scan.Result
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil || len(report.Packages) != 3 ||
		report.Vulnerabilities == nil || len(*report.Vulnerabilities) != 3 {
		t.Fatalf("unexpected report: %s %v", &stdout, err)
	}
	if pythonTool != "" {
		for _, finding := range *report.Vulnerabilities {
			if finding.ID == "PY-TEST" && (finding.Reachability == nil || finding.Reachability.Line != 2 || finding.Reachability.Symbol != "example.convert") {
				t.Fatalf("direct Python call evidence missing: %+v", finding)
			}
		}
	}
}

func TestRemediationChangesOnlyReviewedKubernetesValues(t *testing.T) {
	root := t.TempDir()
	original := "{\n  \"apiVersion\": \"v1\", \"kind\": \"Pod\",\n  \"spec\": {\"hostPID\": true, \"containers\": [{\"name\": \"app\", \"securityContext\": {\"privileged\": true, \"runAsUser\": 0}}]}\n}\n"
	target := testFile(t, root, "pod.json", []byte(original))
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"remediation-plan", root}, &stdout, &stderr); code != 0 {
		t.Fatalf("plan failed: %d %s", code, &stderr)
	}
	plan := testFile(t, t.TempDir(), "plan.json", stdout.Bytes())
	if code := run(context.Background(), []string{"remediation-apply", "--plan", plan, "--file", "pod.json", root}, &stdout, &stderr); code != 0 {
		t.Fatalf("apply failed: %d %s", code, &stderr)
	}
	patched, err := os.ReadFile(target)
	if err != nil || string(patched) != strings.ReplaceAll(original, ": true", ": false") {
		t.Fatalf("unexpected rewrite: %s, %v", patched, err)
	}
	if code := run(context.Background(), []string{"remediation-apply", "--plan", plan, "--file", "pod.json", root}, &stdout, &stderr); code != 2 {
		t.Fatal("stale remediation plan was applied")
	}
}
