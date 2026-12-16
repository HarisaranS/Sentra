package ingest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sentra/internal/evidence"
	"sentra/internal/runtimeobs"
)

func TestRuntimeCaptureIsSignedAndTenantScoped(t *testing.T) {
	root := t.TempDir()
	first, second := strings.Repeat("x", 32), strings.Repeat("y", 32)
	tokens := fmt.Sprintf(`{"first":"%x","second":"%x"}`, sha256.Sum256([]byte(first)), sha256.Sum256([]byte(second)))
	repo, err := newRepository(filepath.Join(root, "store"), []byte(tokens))
	if err != nil {
		t.Fatal(err)
	}
	generate := func(label string) (ed25519.PublicKey, string) {
		t.Helper()
		pub, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		data, err := x509.MarshalPKCS8PrivateKey(private)
		if err != nil {
			t.Fatal(err)
		}
		filename := filepath.Join(root, label+".pem")
		if err := os.WriteFile(filename, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: data}), 0600); err != nil {
			t.Fatal(err)
		}
		return pub, filename
	}
	alphaKey, alphaSecret := generate("alpha")
	betaKey, _ := generate("beta")
	repo.runtimeKeys = map[string]map[string]ed25519.PublicKey{
		"first": {"alpha": alphaKey, "beta": betaKey}, "second": {"alpha": betaKey},
	}
	captureAt := time.Now().Add(-time.Second).UTC()
	makeCapture := func(host string) ([]byte, string) {
		t.Helper()
		capture := runtimeobs.FleetCapture{SchemaVersion: 1, Host: host, CapturedAt: captureAt,
			Observations: []runtimeobs.Observation{{SchemaVersion: 1, Mode: "proc",
				StartedAt: captureAt.Add(-time.Second), FinishedAt: captureAt, ExecutableSHA256: strings.Repeat("2", 64)}}}
		data, err := json.Marshal(capture)
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(root, host+".json")
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
		var proof bytes.Buffer
		if err := evidence.Sign(&proof, file, alphaSecret, time.Now()); err != nil {
			t.Fatal(err)
		}
		return data, base64.StdEncoding.EncodeToString(proof.Bytes())
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/runtime-captures", repo.createRuntime)
	mux.HandleFunc("GET /v1/runtime-captures/{id}", repo.getRuntime(false))
	do := func(method, path, token, proof string, data []byte) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, bytes.NewReader(data))
		req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{}}}}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		if proof != "" {
			req.Header.Set("Sentra-Attestation", proof)
		}
		res := httptest.NewRecorder()
		mux.ServeHTTP(res, req)
		return res
	}
	alpha, proof := makeCapture("alpha")
	beta, wrongProof := makeCapture("beta")
	endpoint := "/v1/runtime-captures"
	if got := do("POST", endpoint, first, "", alpha); got.Code != http.StatusBadRequest {
		t.Fatalf("accepted unsigned runtime capture: %d", got.Code)
	}
	if got := do("POST", endpoint, first, wrongProof, beta); got.Code != http.StatusBadRequest {
		t.Fatalf("accepted a capture signed by a different host: %d", got.Code)
	}
	created := do("POST", endpoint, first, proof, alpha)
	if created.Code != http.StatusCreated {
		t.Fatalf("rejected valid runtime capture: %d %s", created.Code, created.Body)
	}
	location := created.Header().Get("Location")
	if got := do("GET", location, first, "", nil); got.Code != http.StatusOK || !bytes.Equal(alpha, got.Body.Bytes()) {
		t.Fatalf("stored runtime capture not available: %d %s", got.Code, got.Body)
	}
	if got := do("GET", location, second, "", nil); got.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant runtime capture leaked: %d", got.Code)
	}
}
