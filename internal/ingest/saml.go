package ingest

import (
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/supatype/saml"
)

const samlCookie = "__Host-sentra-saml"
const persistentNameID = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"

type samlConfig struct {
	Tenant      string `json:"tenant"`
	Origin      string `json:"origin"`
	Metadata    string `json:"idp_metadata"`
	Certificate string `json:"sp_certificate"`
	PrivateKey  string `json:"sp_private_key"`
	SessionKey  string `json:"session_key_hex"`
}

type samlReplayStore struct {
	repository repository
	tenant     string
}

func (s samlReplayStore) Consume(id string, expires time.Time) error {
	if id == "" || len(id) > 512 {
		return errors.New("invalid SAML assertion ID")
	}
	digest := sha256.Sum256([]byte(id))
	exists, err := s.repository.store(filepath.Join(s.repository.root, s.tenant), fmt.Sprintf("saml-replay-%x", digest),
		[]byte(expires.UTC().Format(time.RFC3339)))
	if exists {
		return saml.ErrAssertionReplayed
	}
	return err
}

func (r repository) loadSAML(filename string) (*ssoProvider, error) {
	raw, err := readConfig(filename)
	if err != nil {
		return nil, err
	}
	var config samlConfig
	if json.Unmarshal(raw, &config) != nil || !httpsURL(config.Origin) {
		return nil, errors.New("invalid SAML configuration")
	}
	origin, _ := url.Parse(config.Origin)
	key, err := hex.DecodeString(config.SessionKey)
	tenantExists := false
	for _, account := range r.tenants {
		tenantExists = tenantExists || account.name == config.Tenant
	}
	if err != nil || len(key) != 32 || !tenantExists || config.Origin != "https://"+origin.Host ||
		config.Metadata == "" || config.Certificate == "" || config.PrivateKey == "" {
		return nil, errors.New("SAML requires a configured tenant, HTTPS origin, metadata, certificate, signing key, and 32-byte session key")
	}
	resolve := func(value string) string {
		if filepath.IsAbs(value) {
			return value
		}
		return filepath.Join(filepath.Dir(filename), value)
	}
	metadata, err := readConfig(resolve(config.Metadata))
	if err != nil {
		return nil, err
	}
	var idp saml.EntityDescriptor
	if xml.Unmarshal(metadata, &idp) != nil || len(idp.IDPSSODescriptors) == 0 || idp.EntityID == "" {
		return nil, errors.New("invalid trusted SAML IdP metadata")
	}
	pair, err := tls.LoadX509KeyPair(resolve(config.Certificate), resolve(config.PrivateKey))
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	rsaKey, ok := pair.PrivateKey.(*rsa.PrivateKey)
	if err != nil || !ok || rsaKey.N.BitLen() < 2048 {
		return nil, errors.New("SAML requires an RSA signing certificate with at least 2048 bits")
	}
	metadataURL, _ := url.Parse(config.Origin + "/auth/saml/metadata")
	acsURL, _ := url.Parse(config.Origin + "/auth/saml/acs")
	sp := &saml.ServiceProvider{
		EntityID: metadataURL.String(), MetadataURL: *metadataURL, AcsURL: *acsURL, IDPMetadata: &idp,
		Key: rsaKey, Certificate: leaf, AuthnNameIDFormat: saml.NameIDFormat(persistentNameID),
		SignatureMethod: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
		ReplayCache:     samlReplayStore{repository: r, tenant: config.Tenant},
	}
	if !httpsURL(sp.GetSSOBindingLocation(saml.HTTPRedirectBinding)) {
		return nil, errors.New("SAML IdP metadata requires an HTTPS Redirect SSO endpoint")
	}
	return &ssoProvider{config: ssoConfiguration{Tenant: config.Tenant, Origin: config.Origin}, key: key, saml: sp}, nil
}

func (r repository) samlLogin(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	digest := certificateDigest(req)
	state, err := randomAuthValue()
	if digest == "" || err != nil {
		http.Error(w, "could not start SAML sign-in", http.StatusForbidden)
		return
	}
	sp := r.sso.saml
	authn, err := sp.MakeAuthenticationRequest(sp.GetSSOBindingLocation(saml.HTTPRedirectBinding), saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		http.Error(w, "could not prepare SAML sign-in", http.StatusInternalServerError)
		return
	}
	destination, err := authn.Redirect(state, sp)
	if err != nil {
		http.Error(w, "could not sign SAML request", http.StatusInternalServerError)
		return
	}
	r.sso.cookie(w, samlCookie, ssoTicket{Value: state, Nonce: authn.ID, Certificate: digest, Expires: time.Now().Add(5 * time.Minute).Unix()})
	http.Redirect(w, req, destination.String(), http.StatusSeeOther)
}

func (r repository) samlMetadata(w http.ResponseWriter, req *http.Request) {
	body, err := xml.Marshal(r.sso.saml.Metadata())
	if err != nil {
		http.Error(w, "could not encode service provider metadata", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	w.Write(body)
}

func (r repository) samlACS(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	ticket, ok := r.sso.readTicket(req, samlCookie)
	clearAuthCookie(w, samlCookie)
	kind, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	req.Body = http.MaxBytesReader(w, req.Body, 256<<10)
	if !ok || err != nil || kind != "application/x-www-form-urlencoded" || req.URL.RawQuery != "" ||
		req.ParseForm() != nil || len(req.PostForm["SAMLResponse"]) != 1 ||
		len(req.PostForm["RelayState"]) != 1 || len(req.PostForm) != 2 ||
		!hmac.Equal([]byte(ticket.Value), []byte(req.PostForm.Get("RelayState"))) {
		http.Error(w, "invalid SAML sign-in response", http.StatusBadRequest)
		return
	}
	assertion, err := r.sso.saml.ParseResponse(req, []string{ticket.Nonce})
	if err != nil || assertion == nil || len(assertion.AuthnStatements) == 0 || assertion.Subject == nil || assertion.Subject.NameID == nil ||
		assertion.Subject.NameID.Format != persistentNameID {
		http.Error(w, "SAML identity verification failed", http.StatusUnauthorized)
		return
	}
	id := strings.TrimSpace(assertion.Subject.NameID.Value)
	if id == "" || len(id) > 255 || id != assertion.Subject.NameID.Value {
		http.Error(w, "invalid SAML subject", http.StatusUnauthorized)
		return
	}
	expiration := time.Now().Add(time.Hour)
	for _, statement := range assertion.AuthnStatements {
		if statement.SessionNotOnOrAfter != nil && statement.SessionNotOnOrAfter.Before(expiration) {
			expiration = *statement.SessionNotOnOrAfter
		}
	}
	r.finishSSO(w, req, id, ticket.Certificate, expiration.Unix())
}
