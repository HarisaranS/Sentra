package ingest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sentra/internal/evidence"
)

func TestTenantIsolationAndIdempotentIngestion(t *testing.T) {
	alpha := strings.Repeat("a", 32)
	bravo := strings.Repeat("b", 32)
	tokens := fmt.Sprintf(`{"alpha":"%x","bravo":"%x"}`, sha256.Sum256([]byte(alpha)), sha256.Sum256([]byte(bravo)))
	store, err := newRepository(filepath.Join(t.TempDir(), "store"), []byte(tokens))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/reports", store.create)
	mux.HandleFunc("GET /v1/reports/{id}", store.get)
	request := func(method, path, token, body string, certificate bool) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if certificate {
			req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{}}}}
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, req)
		return response
	}

	path := "/v1/reports"
	body := `{"schema_version":1,"packages":[],"findings":[]}`
	if response := request("POST", path, alpha, body, false); response.Code != http.StatusUnauthorized {
		t.Fatalf("accepted a request without mTLS: %d", response.Code)
	}
	created := request("POST", path, alpha, body, true)
	if created.Code != http.StatusCreated {
		t.Fatalf("creation failed: %d, %s", created.Code, created.Body)
	}
	resource := created.Header().Get("Location")
	if got := request("POST", path, alpha, body, true); got.Code != http.StatusOK || got.Header().Get("Location") != resource {
		t.Fatalf("repeat upload failed: %d, %s", got.Code, got.Body)
	}
	if got := request("GET", resource, bravo, "", true); got.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant access returned %d", got.Code)
	}
	if got := request("GET", resource, alpha, "", true); got.Code != http.StatusOK || got.Body.String() != body {
		t.Fatalf("report was not preserved: %d, %s", got.Code, got.Body)
	}
	if got := request("POST", path, alpha, "{}", true); got.Code != http.StatusBadRequest {
		t.Fatalf("invalid report returned %d", got.Code)
	}
}

func TestTLSRequiresVerifiedClientCertificate(t *testing.T) {
	caKey, ca := testCertificate(t, nil, nil, true, 1)
	serverKey, serverCert := testCertificate(t, caKey, ca, false, 2)
	clientKey, clientCert := testCertificate(t, caKey, ca, false, 3)
	root := t.TempDir()
	write := func(name, kind string, der []byte) string {
		t.Helper()
		filename := filepath.Join(root, name)
		if err := os.WriteFile(filename, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
		return filename
	}
	serverDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	tokens := filepath.Join(root, "tenants.json")
	token := strings.Repeat("x", 32)
	if err := os.WriteFile(tokens, []byte(fmt.Sprintf(`{"test":"%x"}`, sha256.Sum256([]byte(token)))), 0600); err != nil {
		t.Fatal(err)
	}
	server, err := newServer(Config{
		Cert:     write("server.pem", "CERTIFICATE", serverCert.Raw),
		Key:      write("server-key.pem", "PRIVATE KEY", serverDER),
		ClientCA: write("ca.pem", "CERTIFICATE", ca.Raw),
		Tokens:   tokens, Directory: filepath.Join(root, "store"),
	})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	base := &tls.Config{ServerName: "sentra.test", RootCAs: roots, MinVersion: tls.VersionTLS13}

	handshake := func(config *tls.Config) error {
		t.Helper()
		serverSocket, clientSocket := net.Pipe()
		defer serverSocket.Close()
		defer clientSocket.Close()
		deadline := time.Now().Add(3 * time.Second)
		serverSocket.SetDeadline(deadline)
		clientSocket.SetDeadline(deadline)
		srv := tls.Server(serverSocket, server.TLSConfig)
		client := tls.Client(clientSocket, config)
		serverResult := make(chan error, 1)
		go func() { serverResult <- srv.Handshake() }()
		clientErr := client.Handshake()
		if clientErr == nil && len(config.Certificates) == 0 {
			// Drain the server's TLS alert on an unbuffered pipe.
			_, clientErr = client.Read(make([]byte, 1))
		}
		serverErr := <-serverResult
		if serverErr != nil {
			return serverErr
		}
		return clientErr
	}
	valid := base.Clone()
	valid.Certificates = []tls.Certificate{{Certificate: [][]byte{clientCert.Raw}, PrivateKey: clientKey}}
	if err := handshake(valid); err != nil {
		t.Fatalf("trusted client failed TLS handshake: %v", err)
	}
	if err := handshake(base); err == nil || !strings.Contains(err.Error(), "didn't provide a certificate") {
		t.Fatalf("expected missing client certificate rejection, got %v", err)
	}
}

func testCertificate(t *testing.T, parentKey ed25519.PrivateKey, parent *x509.Certificate, ca bool, serial int64) (ed25519.PrivateKey, *x509.Certificate) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "sentra.test"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: ca, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if ca {
		template.KeyUsage |= x509.KeyUsageCertSign
		parent, parentKey = template, key
	} else {
		template.DNSNames = []string{"sentra.test"}
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

func TestSignedIngestionBindsProofToTenantAndBody(t *testing.T) {
	root := t.TempDir()
	alpha := strings.Repeat("a", 32)
	beta := strings.Repeat("b", 32)
	tokens := fmt.Sprintf(`{"alpha":"%x","beta":"%x"}`, sha256.Sum256([]byte(alpha)), sha256.Sum256([]byte(beta)))
	store, err := newRepository(filepath.Join(root, "store"), []byte(tokens))
	if err != nil {
		t.Fatal(err)
	}
	alphaPublic, alphaPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	betaPublic, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	store.reportKeys = map[string]ed25519.PublicKey{"alpha": alphaPublic, "beta": betaPublic}
	body := `{"schema_version":1,"packages":[],"findings":[]}`
	report := filepath.Join(root, "report.json")
	if err := os.WriteFile(report, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(alphaPrivate)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(root, "report-key.pem")
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	var signed bytes.Buffer
	if err := evidence.Sign(&signed, report, key, time.Now()); err != nil {
		t.Fatal(err)
	}
	header := base64.StdEncoding.EncodeToString(signed.Bytes())
	handler := http.NewServeMux()
	handler.HandleFunc("POST /v1/reports", store.create)
	handler.HandleFunc("GET /v1/reports/{id}/attestation", store.getAttestation)
	do := func(method, resource, token, input, proof string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, resource, strings.NewReader(input))
		request.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{}}}}
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		if proof != "" {
			request.Header.Set("Sentra-Attestation", proof)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	for _, attempt := range []struct{ token, content, proof string }{
		{alpha, body, ""}, {alpha, body + " ", header}, {beta, body, header},
	} {
		response := do("POST", "/v1/reports", attempt.token, attempt.content, attempt.proof)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("invalid signed submission was accepted: %d", response.Code)
		}
	}
	response := do("POST", "/v1/reports", alpha, body, header)
	if response.Code != http.StatusCreated {
		t.Fatalf("valid signed submission rejected: %d %s", response.Code, response.Body)
	}
	proofURL := response.Header().Get("Location") + "/attestation"
	if response := do("GET", proofURL, alpha, "", ""); response.Code != http.StatusOK || response.Body.String() != signed.String() {
		t.Fatalf("stored attestation is missing: %d %s", response.Code, response.Body)
	}
	if response := do("GET", proofURL, beta, "", ""); response.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant attestation retrieval returned %d", response.Code)
	}
}
