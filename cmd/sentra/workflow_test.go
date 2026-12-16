package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"sentra/internal/scan"
)

func TestOSVImportAndSBOMRematch(t *testing.T) {
	root, advisories := t.TempDir(), t.TempDir()
	testFile(t, root, "package-lock.json", []byte(`{"lockfileVersion":3,"packages":{
		"node_modules/@demo/test":{"version":"2.0.0-beta.10"},
		"node_modules/other/node_modules/@demo/test":{"version":"2.0.0"}
	}}`))
	testFile(t, advisories, "test.json", []byte(`{
		"id":"TEST-OSV", "database_specific":{"severity":"HIGH"},
		"affected":[{"package":{"ecosystem":"npm","name":"@demo/test"},"ranges":[
			{"type":"SEMVER","events":[{"fixed":"2.0.0"},{"introduced":"2.0.0-beta.2"}]}
		]}]
	}`))
	runCLI := func(code int, args ...string) []byte {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if actual := run(context.Background(), args, &stdout, &stderr); actual != code {
			t.Fatalf("exit %d, wanted %d: %s", actual, code, &stderr)
		}
		return stdout.Bytes()
	}
	db := testFile(t, advisories, "sentra.json", runCLI(0, "import-osv", advisories))
	bom := testFile(t, advisories, "bom.json", runCLI(0, "fs", "--format", "cyclonedx", root))
	raw := runCLI(1, "sbom", "--db", db, "--fail-on-vulnerability", "--internet-facing", "--format", "json", bom)
	var report scan.Result
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	if report.Vulnerabilities == nil || len(*report.Vulnerabilities) != 1 {
		t.Fatalf("unexpected matches: %s", raw)
	}
	match := (*report.Vulnerabilities)[0]
	if match.Package.Version != "2.0.0-beta.10" || match.Fixed != "2.0.0" || match.Risk.Score != 62 {
		t.Fatalf("unexpected affected package: %+v", match)
	}
}

func TestStagedUsesIndexContent(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("requires Git")
	}
	root := t.TempDir()
	command := func(args ...string) {
		t.Helper()
		if output, err := exec.Command(git, append([]string{"-C", root}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("Git fixture: %v: %s", err, output)
		}
	}
	command("init", "-q")
	testFile(t, root, "not committed.env", []byte("-----BEGIN PRIVATE KEY-----\n"))
	command("add", "--", "not committed.env")
	testFile(t, root, "not committed.env", []byte("unrelated working tree change\n"))

	var stdout, stderr bytes.Buffer
	args := []string{"staged", "--format", "json", "--fail-on-secret", root}
	if result := run(context.Background(), args, &stdout, &stderr); result != 1 {
		t.Fatalf("exit %d: %s", result, &stderr)
	}
	if !strings.Contains(stdout.String(), "not committed.env") {
		t.Fatalf("missing staged finding: %s", &stdout)
	}
}

func TestAttestationBindsReportBytes(t *testing.T) {
	root := t.TempDir()
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	privatePath := testFile(t, root, "private.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}))
	publicPath := testFile(t, root, "public.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}))
	report := testFile(t, root, "scan.json", []byte("{}\n"))
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"attest", "--key", privatePath, report}, &stdout, &stderr); code != 0 {
		t.Fatalf("attest exit %d: %s", code, &stderr)
	}
	attestation := testFile(t, root, "proof.json", stdout.Bytes())
	args := []string{"verify-attestation", "--key", publicPath, "--attestation", attestation, report}
	if code := run(context.Background(), args, &stdout, &stderr); code != 0 {
		t.Fatalf("verification exit %d: %s", code, &stderr)
	}
	testFile(t, root, filepath.Base(report), []byte("{ }\n"))
	if code := run(context.Background(), args, &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "report digest") {
		t.Fatalf("changed report accepted: %d %s", code, &stderr)
	}
}

func TestKubernetesAndLicenseScan(t *testing.T) {
	root := t.TempDir()
	testFile(t, root, "workload.json", []byte(`{
		"apiVersion":"apps/v1",
		"kind":"Deployment",
		"spec":{"template":{"spec":{"hostPID":true,"containers":[
			{"name":"app","securityContext":{"privileged":true,"runAsUser":0}}
		]}}}
	}`))
	testFile(t, root, "package-lock.json", []byte(`{"lockfileVersion":3,"packages":{
		"node_modules/example":{"version":"1.0.0","license":"MIT"}
	}}`))
	var stdout, stderr bytes.Buffer
	args := []string{"fs", "--format", "json", "--fail-on-misconfig", root}
	if code := run(context.Background(), args, &stdout, &stderr); code != 1 {
		t.Fatalf("exit %d: %s", code, &stderr)
	}
	var report scan.Result
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Packages) != 1 || report.Packages[0].License != "MIT" || len(report.Misconfigurations) != 3 {
		t.Fatalf("unexpected scan result: %s", &stdout)
	}
	if report.Misconfigurations[1].Pointer != "/spec/template/spec/containers/0/securityContext/privileged" {
		t.Fatalf("wrong configuration path: %+v", report.Misconfigurations)
	}
}
