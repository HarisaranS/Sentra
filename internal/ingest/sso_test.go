package ingest

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type fixtureTransport func(*http.Request) (*http.Response, error)

func (transport fixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return transport(r)
}

func TestOIDCSSOSCIMLifecycle(t *testing.T) {
	credential := strings.Repeat("p", 32)
	repo, err := newRepository(filepath.Join(t.TempDir(), "store"), []byte(fmt.Sprintf(`{"demo":{"provision":{"sha256":"%x","role":"provisioner"}}}`, sha256.Sum256([]byte(credential)))))
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://sentra.example"
	const issuer = "https://identity.example"
	const subject = "test-subject"
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var nonce, challenge string
	tokenReply := fixtureTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != issuer+"/token" || req.ParseForm() != nil || req.PostForm.Get("code") != "fixture-code" {
			return nil, fmt.Errorf("unexpected token exchange")
		}
		verifier := sha256.Sum256([]byte(req.PostForm.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(verifier[:]) != challenge {
			return nil, fmt.Errorf("wrong PKCE verifier")
		}
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
		claims, _ := json.Marshal(map[string]any{"iss": issuer, "aud": "sentra", "sub": subject, "nonce": nonce, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()})
		input := header + "." + base64.RawURLEncoding.EncodeToString(claims)
		sum := sha256.Sum256([]byte(input))
		signature, err := rsa.SignPKCS1v15(rand.Reader, private, crypto.SHA256, sum[:])
		if err != nil {
			return nil, err
		}
		token, _ := json.Marshal(map[string]string{"access_token": "fixture-access-token", "token_type": "Bearer", "id_token": input + "." + base64.RawURLEncoding.EncodeToString(signature)})
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(string(token)))}, nil
	})
	repo.sso = &ssoProvider{config: ssoConfiguration{Tenant: "demo", Origin: origin}, key: make([]byte, 32),
		client: &http.Client{Transport: tokenReply},
		verify: oidc.NewVerifier(issuer, &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&private.PublicKey}}, &oidc.Config{ClientID: "sentra", SupportedSigningAlgs: []string{"RS256"}}),
		oauth: oauth2.Config{ClientID: "sentra", ClientSecret: "fixture-secret", RedirectURL: origin + "/auth/callback", Endpoint: oauth2.Endpoint{
			AuthURL: issuer + "/authorize", TokenURL: issuer + "/token", AuthStyle: oauth2.AuthStyleInHeader,
		}},
	}
	request := func(method, path, body string, cookie *http.Cookie) *http.Request {
		req := httptest.NewRequest(method, origin+path, strings.NewReader(body)).WithContext(context.Background())
		req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{Raw: []byte("fixture-leaf")}}}}
		req.Header.Set("Content-Type", "application/scim+json")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		return req
	}
	provision := request("POST", "/scim/v2/Users", `{"externalId":"test-subject","userName":"fixture"}`, nil)
	provision.Header.Set("Authorization", "Bearer "+credential)
	reply := httptest.NewRecorder()
	repo.scim(reply, provision)
	if reply.Code != http.StatusCreated {
		t.Fatalf("provision: %d %s", reply.Code, reply.Body)
	}
	reply = httptest.NewRecorder()
	repo.ssoLogin(reply, request("GET", "/auth/login", "", nil))
	location, err := url.Parse(reply.Header().Get("Location"))
	if err != nil || reply.Code != http.StatusSeeOther {
		t.Fatalf("login: %d %v", reply.Code, err)
	}
	query := location.Query()
	nonce, challenge = query.Get("nonce"), query.Get("code_challenge")
	if nonce == "" || challenge == "" || query.Get("code_challenge_method") != "S256" {
		t.Fatal("missing OIDC flow binding")
	}
	cookie := reply.Result().Cookies()[0]
	if !cookie.Secure || !cookie.HttpOnly {
		t.Fatal("insecure login cookie")
	}
	reject := httptest.NewRecorder()
	repo.ssoCallback(reject, request("GET", "/auth/callback?code=fixture-code&state=wrong", "", cookie))
	if reject.Code != http.StatusBadRequest {
		t.Fatal("accepted mismatched state")
	}
	reply = httptest.NewRecorder()
	repo.ssoCallback(reply, request("GET", "/auth/callback?code=fixture-code&state="+url.QueryEscape(query.Get("state")), "", cookie))
	if reply.Code != http.StatusSeeOther {
		t.Fatalf("callback: %d %s", reply.Code, reply.Body)
	}
	var session *http.Cookie
	for _, c := range reply.Result().Cookies() {
		if c.Name == sessionCookie {
			session = c
		}
	}
	if session == nil {
		t.Fatal("session cookie missing")
	}
	check := request("GET", "/v1/session", "", session)
	account, ok := repo.ssoAccount(check)
	if !ok || account.name != "demo" || account.scope != readData {
		t.Fatal("SSO session was not authorized as viewer")
	}
	check.TLS.VerifiedChains[0][0] = &x509.Certificate{Raw: []byte("another-leaf")}
	if _, ok := repo.ssoAccount(check); ok {
		t.Fatal("session accepted with a different client certificate")
	}
	disable := request("PATCH", "/scim/v2/Users/"+scimID(subject), `{"Operations":[{"op":"replace","path":"active","value":false}]}`, nil)
	disable.SetPathValue("id", scimID(subject))
	disable.Header.Set("Authorization", "Bearer "+credential)
	reply = httptest.NewRecorder()
	repo.scim(reply, disable)
	if reply.Code != http.StatusOK {
		t.Fatalf("deactivate: %d %s", reply.Code, reply.Body)
	}
	if _, ok := repo.ssoAccount(request("GET", "/v1/session", "", session)); ok {
		t.Fatal("deactivated user's existing session accepted")
	}
}
