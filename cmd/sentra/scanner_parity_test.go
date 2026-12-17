package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"

	"sentra/internal/scan"
)

func TestBlueprintScannerParity(t *testing.T) {
	root, fixtures := t.TempDir(), t.TempDir()
	lock := []byte(`{"lockfileVersion":3,"packages":{"node_modules/demo":{"version":"1.0.0","license":"MIT"}}}`)
	pod := []byte(`{"apiVersion":"v1","kind":"Pod","spec":{"hostPID":true,"containers":[]}}`)
	secret := []byte("PARITY_FIXTURE_TOKEN\n")
	testFile(t, root, "package-lock.json", lock)
	podFile := testFile(t, root, "pod.json", pod)
	testFile(t, root, "config.env", secret)

	db := testFile(t, fixtures, "db.json", []byte(`{"schema_version":1,"advisories":[{"id":"TEST-1","ecosystem":"npm","package":"demo","affected_versions":["1.0.0"],"severity":"high"}]}`))
	rules := testFile(t, fixtures, "rules.json", []byte(`{"rules":[{"id":"parity-token","pattern":"PARITY_FIXTURE_TOKEN","path_pattern":"[.]env$"}]}`))
	layer := testTar(t, tarMember{"package-lock.json", lock}, tarMember{"pod.json", pod}, tarMember{"config.env", secret})
	archive := testFile(t, fixtures, "root.tar", layer)
	image := testFile(t, fixtures, "image.tar", testTar(t,
		tarMember{"layer.tar", layer},
		tarMember{"manifest.json", []byte(`[{"RepoTags":["demo:test"],"Layers":["layer.tar"]}]`)},
	))
	bom := testFile(t, fixtures, "bom.json", []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"demo","version":"1.0.0","purl":"pkg:npm/demo@1.0.0","licenses":[{"license":{"id":"MIT"}}]}]}`))

	scanCLI := func(t *testing.T, want int, args ...string) []byte {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), args, &stdout, &stderr); code != want {
			t.Fatalf("exit %d, want %d: %s", code, want, stderr.String())
		}
		return stdout.Bytes()
	}
	readReport := func(t *testing.T, data []byte) scan.Result {
		t.Helper()
		var result scan.Result
		if err := json.Unmarshal(data, &result); err != nil {
			t.Fatal(err)
		}
		return result
	}

	for _, target := range []struct {
		name, command, input               string
		packages, misconfiguration, secret bool
	}{
		{"fs", "fs", root, true, true, true},
		{"rootfs", "rootfs", root, true, true, true},
		{"image", "image", image, true, true, true},
		{"archive", "archive", archive, true, true, true},
		{"repo", "repo", root, true, true, true},
		{"kubernetes", "kubernetes", podFile, false, true, false},
		{"iac", "iac", root, false, true, false},
		{"iac-file", "iac", podFile, false, true, false},
		{"sbom", "sbom", bom, true, false, false},
	} {
		t.Run(target.name, func(t *testing.T) {
			if target.name == "repo" {
				if _, err := exec.LookPath("git"); err != nil {
					t.Skip("git is unavailable")
				}
				for _, args := range [][]string{{"init", "-q"}, {"add", "."}, {"-c", "user.name=Sentra", "-c", "user.email=sentra@example.test", "-c", "commit.gpgsign=false", "commit", "-qm", "fixture"}} {
					cmd := exec.Command("git", args...)
					cmd.Dir = root
					if output, err := cmd.CombinedOutput(); err != nil {
						t.Fatalf("git %v: %v (%s)", args, err, output)
					}
				}
			}
			args := []string{target.command, "--format", "json", "--db", db}
			if target.secret {
				args = append(args, "--secret-rules", rules)
			}
			result := readReport(t, scanCLI(t, 0, append(args, target.input)...))
			if target.packages {
				if len(result.Packages) != 1 || result.Packages[0].Name != "demo" || result.Packages[0].License != "MIT" ||
					result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 1 || (*result.Vulnerabilities)[0].ID != "TEST-1" {
					t.Errorf("want demo inventory, license and offline advisory, got %+v", result)
				}
			} else if len(result.Packages) != 0 {
				t.Errorf("unexpected packages: %+v", result.Packages)
			}
			if target.misconfiguration && (len(result.Misconfigurations) != 1 || result.Misconfigurations[0].Rule != "k8s-host-namespace" || result.Misconfigurations[0].Control == nil) {
				t.Errorf("want mapped Kubernetes finding, got %+v", result.Misconfigurations)
			} else if !target.misconfiguration && len(result.Misconfigurations) != 0 {
				t.Errorf("unexpected misconfigurations: %+v", result.Misconfigurations)
			}
			if target.secret && (len(result.Findings) != 1 || result.Findings[0].Rule != "parity-token") {
				t.Errorf("want custom secret finding, got %+v", result.Findings)
			} else if !target.secret && len(result.Findings) != 0 {
				t.Errorf("unexpected secret findings: %+v", result.Findings)
			}
		})
	}

	t.Run("terraform file", func(t *testing.T) {
		file := testFile(t, fixtures, "main.tf", []byte(`resource "aws_ebs_encryption_by_default" "demo" {
			enabled = false
		}`))
		result := readReport(t, scanCLI(t, 1, "iac", "--format", "json", "--fail-on-misconfig", file))
		if len(result.Misconfigurations) != 1 || result.Misconfigurations[0].Rule != "terraform-ebs-default-encryption-disabled" ||
			result.Misconfigurations[0].Path != "main.tf" || result.Misconfigurations[0].Control == nil {
			t.Fatalf("want mapped Terraform finding scoped to main.tf: %+v", result.Misconfigurations)
		}
		invalid := testFile(t, fixtures, "unsupported.txt", nil)
		if report := scanCLI(t, 2, "iac", "--format", "json", invalid); len(report) != 0 {
			t.Fatalf("unsupported IaC target produced a report: %s", report)
		}
	})

	t.Run("formats", func(t *testing.T) {
		for format, marker := range map[string]string{"table": "demo", "json": "schema_version", "sarif": "2.1.0", "cyclonedx": "CycloneDX", "spdx": "SPDX-2.3", "template": "demo@1.0.0"} {
			args := []string{"fs", "--format", format, "--db", db}
			if format == "template" {
				template := testFile(t, fixtures, "report.tmpl", []byte(`{{range .Packages}}{{.Name}}@{{.Version}}{{end}}`))
				args = append(args, "--template-file", template)
			}
			report := scanCLI(t, 0, append(args, root)...)
			if !strings.Contains(string(report), marker) {
				t.Errorf("%s report lacks %q: %s", format, marker, report)
			}
		}
	})

	t.Run("ignore file", func(t *testing.T) {
		args := []string{"fs", "--format", "json", "--db", db, "--secret-rules", rules,
			"--fail-on-secret", "--fail-on-misconfig", "--fail-on-vulnerability"}
		testFile(t, root, ".sentraignore", []byte("vulnerability TEST-1\nmisconfiguration k8s-host-namespace\nsecret parity-token\n"))
		scanCLI(t, 1, append(args, root)...)
		partial := testFile(t, fixtures, "partial.ignore", []byte("vulnerability TEST-1\nsecret k8s-host-namespace\nsecret parity-token-other\n"))
		result := readReport(t, scanCLI(t, 1, append(args, "--ignore-file", partial, root)...))
		if len(*result.Vulnerabilities) != 0 || len(result.Misconfigurations) != 1 || len(result.Findings) != 1 {
			t.Fatalf("ignore crossed kinds or matched a partial ID: %+v", result)
		}
		all := testFile(t, fixtures, "all.ignore", []byte("# Review separately\r\nvulnerability TEST-1\r\nmisconfiguration k8s-host-namespace\r\nsecret parity-token # fixture\r\n"))
		result = readReport(t, scanCLI(t, 0, append(args, "--ignore-file", all, root)...))
		if len(*result.Vulnerabilities) != 0 || len(result.Misconfigurations) != 0 || len(result.Findings) != 0 || len(result.Packages) != 1 {
			t.Fatalf("unexpected filtered result: %+v", result)
		}
		bad := testFile(t, fixtures, "bad.ignore", []byte("unknown TEST-1\n"))
		if report := scanCLI(t, 2, append(args, "--ignore-file", bad, root)...); len(report) != 0 {
			t.Fatalf("invalid ignore file produced a report: %s", report)
		}
	})
}
