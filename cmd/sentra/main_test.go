package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sentra/internal/scan"
)

func TestFilesystemScan(t *testing.T) {
	root := t.TempDir()
	token := "ghp_" + strings.Repeat("A", 36)
	write := func(name, body string) {
		t.Helper()
		target := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("config.env", "setting=value\nTOKEN="+token+"\n")
	write(".git/ignored", token)
	write("node_modules/ignored", token)
	write("package-lock.json", `{"lockfileVersion":3,"packages":{"":{},"node_modules/@scope/lib":{"version":"1.2.3"},"node_modules/x/node_modules/@scope/lib":{"version":"1.2.3"}}}`)
	outside := filepath.Join(t.TempDir(), "outside.env")
	if err := os.WriteFile(outside, []byte(token), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "link.env")); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"fs", "--format", "json", "--fail-on-secret", root}, &stdout, &stderr); code != 1 {
		t.Fatalf("exit status = %d, stderr = %s", code, &stderr)
	}
	if bytes.Contains(stdout.Bytes(), []byte(token)) || bytes.Contains(stderr.Bytes(), []byte(token)) {
		t.Fatal("scan output exposed the detected token")
	}
	var result scan.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Packages) != 1 || result.Packages[0].Name != "@scope/lib" {
		t.Fatalf("unexpected inventory: %+v", result.Packages)
	}
	if len(result.Findings) != 1 || result.Findings[0].Path != "config.env" || result.Findings[0].Line != 2 {
		t.Fatalf("unexpected findings: %+v", result.Findings)
	}
}

func TestMalformedLockfileFailsWithoutPartialReport(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "package-lock.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"fs", "--format", "json", root}, &stdout, &stderr)
	if code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "invalid npm lockfile") {
		t.Fatalf("unexpected exit or output: %d, %q, %q", code, stdout.String(), stderr.String())
	}
}
