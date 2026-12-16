package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sentra/internal/scan"
)

type marketTestTransport struct {
	handler http.Handler
}

func (test marketTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	recorder := httptest.NewRecorder()
	test.handler.ServeHTTP(recorder, req)
	return recorder.Result(), nil
}

func TestPluginMarketplaceReleaseRoundTrip(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		filename := filepath.Join(dir, name)
		if err := os.WriteFile(filename, data, 0600); err != nil {
			t.Fatal(err)
		}
		return filename
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	privateFile := write("private.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	der, err = x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	publicFile := write("public.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	source := filepath.Join(dir, "source")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	wasm, err := hex.DecodeString("0061736d0100000001090160047f7f7f7f017f030201000714011073656e7472615f706f6c6963795f763100000a070105002000450b")
	if err != nil {
		t.Fatal(err)
	}
	write("source/no-secrets.wasm", wasm)
	marketplace := filepath.Join(dir, "market")
	var stdout, stderr bytes.Buffer
	if code := run(ctx, []string{"plugin-market", "publish", "--root", marketplace, "--publisher", "example", "--release", "1.0.0", "--source", source, "--key", privateFile}, &stdout, &stderr); code != 0 {
		t.Fatalf("publish exit %d: %s", code, stderr.String())
	}
	pin := strings.TrimSpace(stdout.String())
	if !marketDigest.MatchString(pin) {
		t.Fatalf("invalid published digest: %q", pin)
	}
	if _, err := publishPluginRelease(ctx, marketplace, source, privateFile, "example", "1.0.0"); err == nil {
		t.Fatal("existing release was overwritten")
	}
	root, err := os.OpenRoot(marketplace)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	client := &http.Client{Transport: marketTestTransport{handler: pluginMarketHandler(root)}}
	const base = "https://market.example.test"
	response, err := client.Get(base + "/v1/releases")
	if err != nil {
		t.Fatal(err)
	}
	var listings []string
	err = json.NewDecoder(response.Body).Decode(&listings)
	response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK || len(listings) != 1 || listings[0] != "example/1.0.0" {
		t.Fatalf("invalid listings: %v, %v", listings, err)
	}
	destination := filepath.Join(dir, "installed")
	if err := fetchPluginRelease(ctx, client, base, "example", "1.0.0", publicFile, pin, "no-secrets", destination, io.Discard); err != nil {
		t.Fatal(err)
	}
	allowed, err := runSignedPlugin(ctx, "no-secrets", filepath.Join(destination, "catalog.json"), publicFile,
		filepath.Join(destination, "catalog.dsse"), scan.Result{})
	if err != nil || !allowed {
		t.Fatalf("installed policy returned %t, %v", allowed, err)
	}
	releasePath := filepath.Join(marketplace, "example", "1.0.0")
	if err := os.Rename(releasePath, filepath.Join(marketplace, "example", "2.0.0")); err != nil {
		t.Fatal(err)
	}
	if err := fetchPluginRelease(ctx, client, base, "example", "2.0.0", publicFile, pin, "", "", io.Discard); err == nil {
		t.Fatal("signed catalog was accepted under a different release")
	}
	if err := os.Rename(filepath.Join(marketplace, "example", "2.0.0"), releasePath); err != nil {
		t.Fatal(err)
	}
	managed := filepath.Join(dir, "managed")
	fingerprint := fmt.Sprintf("%x", sha256.Sum256(public))
	if err := onboardMarketPublisher(managed, "example", publicFile, strings.Repeat("0", 64)); err == nil {
		t.Fatal("mismatched publisher fingerprint was accepted")
	}
	if err := onboardMarketPublisher(managed, "example", publicFile, fingerprint); err != nil {
		t.Fatal(err)
	}
	if err := onboardMarketPublisher(managed, "example", publicFile, fingerprint); err == nil {
		t.Fatal("onboarded publisher key was overwritten")
	}
	registry, err := os.OpenRoot(managed)
	if err != nil {
		t.Fatal(err)
	}
	defer registry.Close()
	approved, err := registry.OpenRoot(marketApproved)
	if err != nil {
		t.Fatal(err)
	}
	defer approved.Close()
	managedClient := &http.Client{Transport: marketTestTransport{handler: marketHandler(approved, func(publisher, release string) bool {
		return managedMarketVisible(registry, publisher, release)
	})}}
	check := func(release string, status int) {
		t.Helper()
		res, err := managedClient.Get(base + "/v1/example/" + release + "/catalog.json")
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != status {
			t.Fatalf("managed release %s returned %d, want %d", release, res.StatusCode, status)
		}
	}

	check("1.0.0", http.StatusNotFound)
	if _, err := admitMarketRelease(ctx, managed, "unknown", "1.0.0", releasePath); err == nil {
		t.Fatal("release from unknown publisher was admitted")
	}
	if _, err := admitMarketRelease(ctx, managed, "example", "2.0.0", releasePath); err == nil {
		t.Fatal("release substitution was admitted")
	}
	if actual, err := admitMarketRelease(ctx, managed, "example", "1.0.0", releasePath); err != nil || actual != pin {
		t.Fatalf("admit: %q, %v", actual, err)
	}
	check("1.0.0", http.StatusOK)
	if err := markMarketRecord(filepath.Join(managed, marketApproved, "example", "1.0.0"), marketWithdrawn, marketOperation{Reason: "fixture"}); err != nil {
		t.Fatal(err)
	}
	check("1.0.0", http.StatusNotFound)
	if _, err := admitMarketRelease(ctx, managed, "example", "1.0.0", releasePath); err == nil {
		t.Fatal("withdrawn release identifier was reused")
	}
	if _, err := publishPluginRelease(ctx, marketplace, source, privateFile, "example", "2.0.0"); err != nil {
		t.Fatal(err)
	}
	if _, err := admitMarketRelease(ctx, managed, "example", "2.0.0", filepath.Join(marketplace, "example", "2.0.0")); err != nil {
		t.Fatal(err)
	}
	check("2.0.0", http.StatusOK)
	if err := markMarketRecord(filepath.Join(managed, marketPublishers, "example"), marketRevoked, marketOperation{Reason: "fixture"}); err != nil {
		t.Fatal(err)
	}
	check("2.0.0", http.StatusNotFound)

	if err := os.WriteFile(filepath.Join(releasePath, "no-secrets.wasm"), []byte("modified"), 0600); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "tampered")
	if err := fetchPluginRelease(ctx, client, base, "example", "1.0.0", publicFile, pin, "no-secrets", bad, io.Discard); err == nil {
		t.Fatal("tampered module was accepted")
	}
	if _, err := os.Stat(bad); !os.IsNotExist(err) {
		t.Fatalf("failed verification published files: %v", err)
	}
}

func TestMarketplaceHealth(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	handler := pluginMarketHandler(root)
	check := func(path string, expected int) {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != expected || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s status = %d, want %d; headers: %v", path, w.Code, expected, w.Header())
		}
	}
	check("/readyz", http.StatusNoContent)
	check("/livez", http.StatusNoContent)
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	check("/readyz", http.StatusServiceUnavailable)
	check("/livez", http.StatusNoContent)
}
