package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRemoteMarketplaceAuthorizationAndAudit(t *testing.T) {
	root := t.TempDir()
	operator := &x509.Certificate{Raw: []byte("approved certificate fixture")}
	unpinned := &x509.Certificate{Raw: []byte("unpinned certificate fixture")}
	digest := fmt.Sprintf("%x", sha256.Sum256(operator.Raw))
	admin := marketRemoteAdmin{operators: map[string]string{digest: "test-operator"}, admitting: make(chan struct{}, 4)}
	handler := admin.routes(root)
	request := func(method, url, media string, body []byte, cert *x509.Certificate, verified bool) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, url, bytes.NewReader(body))
		req.Header.Set("Content-Type", media)
		if cert != nil {
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
			if verified {
				req.TLS.VerifiedChains = [][]*x509.Certificate{{cert}}
			}
		}
		result := httptest.NewRecorder()
		handler.ServeHTTP(result, req)
		return result
	}
	const publisher = "/admin/v1/publishers/example"
	for _, test := range []struct {
		cert     *x509.Certificate
		verified bool
	}{
		{}, {operator, false}, {unpinned, true},
	} {
		got := request(http.MethodPut, publisher, "application/json", nil, test.cert, test.verified)
		if got.Code != http.StatusForbidden {
			t.Fatalf("unapproved certificate returned %d", got.Code)
		}
	}
	if got := request(http.MethodGet, publisher, "", nil, operator, true); got.Code != http.StatusNotFound {
		t.Fatalf("missing publisher returned %d: %s", got.Code, got.Body.String())
	}
	if got := request(http.MethodPut, publisher, "text/plain", nil, operator, true); got.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("unexpected media type response: %d", got.Code)
	}
	if got := request(http.MethodPost, publisher+"/revoke", "application/json", []byte("null"), operator, true); got.Code != http.StatusBadRequest {
		t.Fatalf("null request returned %d", got.Code)
	}
	key, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{
		"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		"fingerprint":    fmt.Sprintf("%x", sha256.Sum256(key)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := request(http.MethodPut, publisher, "application/json", body, operator, true); got.Code != http.StatusOK {
		t.Fatalf("onboarding failed: %d %s", got.Code, got.Body.String())
	}
	upload, err := json.Marshal(map[string]map[string][]byte{"files": {
		"catalog.json": []byte(`{"plugins":{"demo":"unused"}}`),
		"catalog.dsse": []byte("fixture"), "../escape.wasm": []byte("fixture"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if got := request(http.MethodPut, publisher+"/releases/1", "application/json", upload, operator, true); got.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unsafe upload returned %d", got.Code)
	}
	if got := request(http.MethodPost, publisher+"/revoke", "application/json", []byte(`{"reason":"retired key"}`), operator, true); got.Code != http.StatusOK {
		t.Fatalf("revocation failed: %d %s", got.Code, got.Body.String())
	}
	for _, file := range []string{marketEnrollment, marketRevoked} {
		raw, err := os.ReadFile(filepath.Join(root, marketPublishers, "example", file))
		if err != nil {
			t.Fatal(err)
		}
		var record marketOperation
		if json.Unmarshal(raw, &record) != nil || record.Operator != "test-operator" || record.CertificateSHA256 != digest {
			t.Fatalf("incorrect operator audit record for %s: %s", file, raw)
		}
	}
}

func TestMarketAdminConfigThroughSecretVolume(t *testing.T) {
	root := t.TempDir()
	payload := filepath.Join(root, "..data")
	if err := os.Mkdir(payload, 0700); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, public, private)
	if err != nil {
		t.Fatal(err)
	}
	config := fmt.Sprintf(`{"client_ca":"ca.pem","operators":{"%x":"operator"}}`, sha256.Sum256(der))
	for name, contents := range map[string][]byte{
		"ca.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), "admin.json": []byte(config),
	} {
		if err := os.WriteFile(filepath.Join(payload, name), contents, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("..data", name), filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	admin, err := loadMarketRemoteAdmin(filepath.Join(root, "admin.json"))
	if err != nil || admin.tls.ClientAuth != tls.VerifyClientCertIfGiven || len(admin.operators) != 1 {
		t.Fatalf("could not load projected marketplace credentials: %+v, %v", admin, err)
	}
}
