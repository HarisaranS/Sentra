package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"sentra/internal/evidence"
	"sentra/internal/scan"
)

func TestSignedWASMPluginGate(t *testing.T) {
	// (func (export "sentra_policy_v1") (param i32 i32 i32 i32) (result i32)
	//   local.get 0 i32.eqz)
	wasm, err := hex.DecodeString("0061736d0100000001090160047f7f7f7f017f030201000714011073656e7472615f706f6c6963795f763100000a070105002000450b")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, body []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, body, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	plugin := write("no-secrets.wasm", wasm)
	raw := []byte(fmt.Sprintf(`{"schema_version":1,"plugins":{"no-secrets":"%x"}}`, sha256.Sum256(wasm)))
	catalog := write("catalog.json", raw)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	key := write("publisher.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	var proof bytes.Buffer
	if err := evidence.SignBytes(&proof, "catalog.json", raw, priv, time.Now()); err != nil {
		t.Fatal(err)
	}
	attestation := write("catalog.dsse", proof.Bytes())
	for _, fixture := range []struct {
		report  scan.Result
		allowed bool
	}{
		{report: scan.Result{}, allowed: true},
		{report: scan.Result{Findings: []scan.Finding{{Rule: "fixture"}}}},
	} {
		allowed, err := runSignedPlugin(context.Background(), "no-secrets", catalog, key, attestation, fixture.report)
		if err != nil || allowed != fixture.allowed {
			t.Fatalf("policy returned %v, %v", allowed, err)
		}
	}
	target := t.TempDir()
	args := []string{"fs", "--format", "json", "--plugin", "no-secrets", "--plugin-catalog", catalog,
		"--plugin-key", key, "--plugin-attestation", attestation, target}
	var stdout, stderr bytes.Buffer
	if status := run(context.Background(), args, &stdout, &stderr); status != 0 {
		t.Fatalf("CLI allow: %d %s", status, stderr.String())
	}
	if err := os.WriteFile(filepath.Join(target, "certificate.txt"), []byte("-----BEGIN PRIVATE KEY-----"), 0600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if status := run(context.Background(), args, &stdout, &stderr); status != 1 || stdout.Len() == 0 {
		t.Fatalf("CLI denial did not emit a report: %d %s", status, stderr.String())
	}
	wasm[len(wasm)-2] = 0x01
	if err := os.WriteFile(plugin, wasm, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := runSignedPlugin(context.Background(), "no-secrets", catalog, key, attestation, scan.Result{}); err == nil {
		t.Fatal("plugin with a different digest was accepted")
	}
}
