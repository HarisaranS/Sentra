package ingest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/supatype/saml"
)

func samlFixtureCertificate(t *testing.T, name string) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

func TestSAMLAssertionCreatesCertificateBoundSession(t *testing.T) {
	dir := t.TempDir()
	token := strings.Repeat("p", 32)
	repo, err := newRepository(filepath.Join(dir, "store"), []byte(fmt.Sprintf(`{"demo":{"scim":{"sha256":"%x","role":"provisioner"}}}`, sha256.Sum256([]byte(token)))))
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://sentra.example.test"
	spKey, spCert := samlFixtureCertificate(t, "Sentra SP")
	idpKey, idpCert := samlFixtureCertificate(t, "Test IdP")
	idpMeta, _ := url.Parse("https://idp.example.test/metadata")
	idpSSO, _ := url.Parse("https://idp.example.test/login")
	idp := saml.IdentityProvider{Key: idpKey, Certificate: idpCert, MetadataURL: *idpMeta, SSOURL: *idpSSO}
	meta, err := xml.Marshal(idp.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, body []byte) string {
		t.Helper()
		filename := filepath.Join(dir, name)
		if err := os.WriteFile(filename, body, 0600); err != nil {
			t.Fatal(err)
		}
		return filename
	}
	write("idp.xml", meta)
	write("sp.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: spCert.Raw}))
	write("sp.key", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(spKey)}))
	config, _ := json.Marshal(samlConfig{Tenant: "demo", Origin: origin, Metadata: "idp.xml", Certificate: "sp.crt",
		PrivateKey: "sp.key", SessionKey: strings.Repeat("a", 64)})
	repo.sso, err = repo.loadSAML(write("saml.json", config))
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string) *http.Request {
		req := httptest.NewRequest(method, origin+path, strings.NewReader(body))
		req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{Raw: []byte("client-certificate")}}}}
		return req
	}
	provision := request("POST", "/scim/v2/Users", `{"externalId":"persistent-subject","userName":"Alice"}`)
	provision.Header.Set("Authorization", "Bearer "+token)
	provision.Header.Set("Content-Type", "application/scim+json")
	w := httptest.NewRecorder()
	repo.scim(w, provision)
	if w.Code != 201 {
		t.Fatalf("SCIM provision: %d %s", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	repo.samlLogin(w, request("GET", "/auth/login", ""))
	if w.Code != 303 {
		t.Fatalf("SAML login: %d %s", w.Code, w.Body)
	}
	loginCookie := w.Result().Cookies()[0]
	loginLocation, err := url.Parse(w.Header().Get("Location"))
	if err != nil || !loginCookie.Secure || !loginCookie.HttpOnly || loginCookie.SameSite != http.SameSiteNoneMode ||
		loginLocation.Query().Get("Signature") == "" {
		t.Fatal("missing signed AuthnRequest or cross-site response cookie")
	}
	flow := request("GET", "/auth/login", "")
	flow.AddCookie(loginCookie)
	ticket, ok := repo.sso.readTicket(flow, samlCookie)
	if !ok {
		t.Fatal("missing SAML request binding")
	}
	spDescriptor := repo.sso.saml.Metadata()
	spSSO := &spDescriptor.SPSSODescriptors[0]
	assertionRequest := saml.IdpAuthnRequest{IDP: &idp, HTTPRequest: httptest.NewRequest("GET", idpSSO.String(), nil), Now: time.Now(), RelayState: ticket.Value,
		Request:                 saml.AuthnRequest{ID: ticket.Nonce, IssueInstant: time.Now().Add(-time.Second)},
		ServiceProviderMetadata: spDescriptor, SPSSODescriptor: spSSO, ACSEndpoint: &spSSO.AssertionConsumerServices[0]}
	err = saml.DefaultAssertionMaker{}.MakeAssertion(&assertionRequest, &saml.Session{ID: "session-1",
		NameID: "persistent-subject", NameIDFormat: persistentNameID, CreateTime: time.Now(), ExpireTime: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := assertionRequest.MakeAssertionEl(); err != nil {
		t.Fatal(err)
	}
	form, err := assertionRequest.PostBinding()
	if err != nil {
		t.Fatal(err)
	}
	callback := func(relay string) *httptest.ResponseRecorder {
		req := request("POST", "/auth/saml/acs", url.Values{"SAMLResponse": {form.SAMLResponse}, "RelayState": {relay}}.Encode())
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(loginCookie)
		res := httptest.NewRecorder()
		repo.samlACS(res, req)
		return res
	}
	if result := callback("different"); result.Code != 400 {
		t.Fatalf("wrong RelayState accepted: %d", result.Code)
	}
	w = callback(form.RelayState)
	if w.Code != 303 {
		t.Fatalf("signed response: %d %s", w.Code, w.Body)
	}
	view := request("GET", "/v1/session", "")
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == sessionCookie {
			view.AddCookie(cookie)
		}
	}
	if account, ok := repo.ssoAccount(view); !ok || account.actor != "Alice" {
		t.Fatal("verified assertion did not establish a console session")
	}
	view.TLS.VerifiedChains[0][0] = &x509.Certificate{Raw: []byte("another client certificate")}
	if _, ok := repo.ssoAccount(view); ok {
		t.Fatal("session accepted on a different client certificate")
	}
	if replay := callback(form.RelayState); replay.Code != 401 {
		t.Fatalf("replayed assertion accepted: %d", replay.Code)
	}
}
