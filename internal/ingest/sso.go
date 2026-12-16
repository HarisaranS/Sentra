package ingest

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/supatype/saml"
	"golang.org/x/oauth2"
)

type ssoConfiguration struct {
	Tenant       string `json:"tenant"`
	Issuer       string `json:"issuer"`
	Origin       string `json:"origin"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	SessionKey   string `json:"session_key_hex"`
}

type ssoProvider struct {
	saml   *saml.ServiceProvider
	config ssoConfiguration
	key    []byte
	oauth  oauth2.Config
	verify *oidc.IDTokenVerifier
	client *http.Client
}

const loginCookie = "__Host-sentra-login"
const sessionCookie = "__Host-sentra-session"

type ssoTicket struct {
	Value       string `json:"value"`
	Nonce       string `json:"nonce,omitempty"`
	Version     string `json:"version,omitempty"`
	Verifier    string `json:"verifier,omitempty"`
	Certificate string `json:"certificate"`
	Expires     int64  `json:"exp"`
}

func httpsURL(value string) bool {
	u, err := url.Parse(value)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == "" && u.RawQuery == "" && !u.ForceQuery
}

func (r repository) loadSSO(filename string) (*ssoProvider, error) {
	raw, err := readConfig(filename)
	if err != nil {
		return nil, err
	}
	var config ssoConfiguration
	if json.Unmarshal(raw, &config) != nil || !httpsURL(config.Issuer) || !httpsURL(config.Origin) || config.ClientID == "" || config.ClientSecret == "" {
		return nil, errors.New("invalid OIDC configuration")
	}
	origin, _ := url.Parse(config.Origin)
	if config.Origin != "https://"+origin.Host {
		return nil, errors.New("SSO origin must be an HTTPS origin")
	}
	tenantExists := false
	for _, account := range r.tenants {
		tenantExists = tenantExists || account.name == config.Tenant
	}
	key, err := hex.DecodeString(config.SessionKey)
	if !tenantExists || err != nil || len(key) != 32 {
		return nil, errors.New("SSO requires a configured tenant and a 32-byte session key")
	}
	client := &http.Client{Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	ctx, cancel := context.WithTimeout(oidc.ClientContext(context.Background(), client), 15*time.Second)
	defer cancel()
	provider, err := oidc.NewProvider(ctx, config.Issuer)
	if err != nil {
		return nil, errors.New("OIDC provider discovery failed")
	}
	endpoint := provider.Endpoint()
	var claims struct {
		JWKS string `json:"jwks_uri"`
	}
	if provider.Claims(&claims) != nil || !httpsURL(claims.JWKS) ||
		!httpsURL(endpoint.AuthURL) || !httpsURL(endpoint.TokenURL) {
		return nil, errors.New("OIDC requires HTTPS provider endpoints")
	}
	base := oidc.ClientContext(context.Background(), client)
	verify := oidc.NewVerifier(config.Issuer, oidc.NewRemoteKeySet(base, claims.JWKS),
		&oidc.Config{ClientID: config.ClientID, SupportedSigningAlgs: []string{"RS256", "ES256"}})
	return &ssoProvider{config: config, key: key, verify: verify, client: client, oauth: oauth2.Config{
		ClientID: config.ClientID, ClientSecret: config.ClientSecret, Endpoint: endpoint,
		RedirectURL: config.Origin + "/auth/callback", Scopes: []string{oidc.ScopeOpenID},
	}}, nil
}

func (s *ssoProvider) cookie(w http.ResponseWriter, name string, ticket ssoTicket) {
	raw, _ := json.Marshal(ticket)
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte(name + "\x00"))
	mac.Write(raw)
	http.SetCookie(w, &http.Cookie{Name: name, Value: base64.RawURLEncoding.EncodeToString(raw) + "." +
		hex.EncodeToString(mac.Sum(nil)), Path: "/", HttpOnly: true, Secure: true, SameSite: authSameSite(name),
		Expires: time.Unix(ticket.Expires, 0)})
}

func (s *ssoProvider) readTicket(req *http.Request, name string) (ssoTicket, bool) {
	var out ssoTicket
	cookie, err := req.Cookie(name)
	if err != nil || len(cookie.Value) > 3500 {
		return out, false
	}
	body, sig, found := strings.Cut(cookie.Value, ".")
	raw, err := base64.RawURLEncoding.DecodeString(body)
	signature, sigErr := hex.DecodeString(sig)
	if !found || err != nil || sigErr != nil {
		return out, false
	}
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte(name + "\x00"))
	mac.Write(raw)
	if !hmac.Equal(signature, mac.Sum(nil)) || json.Unmarshal(raw, &out) != nil {
		return out, false
	}
	digest := certificateDigest(req)
	return out, digest != "" && out.Certificate == digest && out.Expires > time.Now().Unix()
}

func authSameSite(name string) http.SameSite {
	if name == samlCookie {
		return http.SameSiteNoneMode
	}
	return http.SameSiteLaxMode
}

func clearAuthCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Path: "/", Secure: true, HttpOnly: true, SameSite: authSameSite(name), MaxAge: -1})
}

func randomAuthValue() (string, error) {
	var data [32]byte
	_, err := rand.Read(data[:])
	return base64.RawURLEncoding.EncodeToString(data[:]), err
}

func (r repository) ssoLogin(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	digest := certificateDigest(req)
	state, stateErr := randomAuthValue()
	nonce, nonceErr := randomAuthValue()
	verifier, verifierErr := randomAuthValue()
	if digest == "" || errors.Join(stateErr, nonceErr, verifierErr) != nil {
		http.Error(w, "could not start SSO", http.StatusForbidden)
		return
	}
	r.sso.cookie(w, loginCookie, ssoTicket{Value: state, Nonce: nonce, Verifier: verifier, Certificate: digest, Expires: time.Now().Add(5 * time.Minute).Unix()})
	http.Redirect(w, req, r.sso.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusSeeOther)
}

func (r repository) ssoCallback(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	ticket, ok := r.sso.readTicket(req, loginCookie)
	clearAuthCookie(w, loginCookie)
	code := req.URL.Query().Get("code")
	if !ok || !hmac.Equal([]byte(ticket.Value), []byte(req.URL.Query().Get("state"))) || code == "" || len(code) > 4096 {
		http.Error(w, "invalid SSO callback", http.StatusBadRequest)
		return
	}
	token, err := r.sso.oauth.Exchange(oidc.ClientContext(req.Context(), r.sso.client), code, oauth2.VerifierOption(ticket.Verifier))
	if err != nil {
		http.Error(w, "SSO code exchange failed", http.StatusUnauthorized)
		return
	}
	raw, _ := token.Extra("id_token").(string)
	if len(raw) > 32<<10 {
		http.Error(w, "invalid identity token", http.StatusUnauthorized)
		return
	}
	identity, err := r.sso.verify.Verify(req.Context(), raw)
	var claims struct {
		AuthorizedParty string `json:"azp"`
	}
	if err != nil || identity.Subject == "" || identity.Nonce != ticket.Nonce || identity.Claims(&claims) != nil ||
		((len(identity.Audience) > 1 || claims.AuthorizedParty != "") && claims.AuthorizedParty != r.sso.config.ClientID) {
		http.Error(w, "SSO identity verification failed", http.StatusUnauthorized)
		return
	}
	r.finishSSO(w, req, identity.Subject, ticket.Certificate, min(time.Now().Add(time.Hour).Unix(), identity.Expiry.Unix()))
}

func (r repository) finishSSO(w http.ResponseWriter, req *http.Request, subject, fingerprint string, expiration int64) {
	id := scimID(subject)
	user, err := r.scimUser(r.sso.config.Tenant, id)
	if err != nil || !user.Active || expiration <= time.Now().Unix() {
		http.Error(w, "SSO account is not provisioned", http.StatusForbidden)
		return
	}
	r.sso.cookie(w, sessionCookie, ssoTicket{Value: id, Version: user.Meta.Version, Certificate: fingerprint, Expires: expiration})
	http.Redirect(w, req, "/", http.StatusSeeOther)
}

func (r repository) ssoAccount(req *http.Request) (tenant, bool) {
	if r.sso == nil || req.Header.Get("Authorization") != "" {
		return tenant{}, false
	}
	if req.Method != http.MethodGet && req.Method != http.MethodHead && req.Header.Get("Origin") != r.sso.config.Origin {
		return tenant{}, false
	}
	ticket, ok := r.sso.readTicket(req, sessionCookie)
	if !ok || !reportID.MatchString(ticket.Value) {
		return tenant{}, false
	}
	name := r.sso.config.Tenant
	user, err := r.scimUser(name, ticket.Value)
	if err != nil || !user.Active || user.Meta.Version != ticket.Version {
		return tenant{}, false
	}
	return tenant{name: name, actor: user.UserName, scope: readData}, true
}

func (r repository) ssoLogout(w http.ResponseWriter, req *http.Request) {
	if req.Header.Get("Origin") != r.sso.config.Origin {
		http.Error(w, "invalid sign-out origin", http.StatusForbidden)
		return
	}
	clearAuthCookie(w, sessionCookie)
	w.WriteHeader(http.StatusNoContent)
}
