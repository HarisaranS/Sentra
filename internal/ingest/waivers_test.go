package ingest

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sentra/internal/scan"
)

func TestRolesAndWaiverApprovalAreTenantScoped(t *testing.T) {
	analyst, admin, viewer, other := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32), strings.Repeat("d", 32)
	hash := func(token string) [sha256.Size]byte { return sha256.Sum256([]byte(token)) }
	data := fmt.Sprintf(`{"team":{"alice":{"sha256":"%x","role":"analyst"},
		"approver":{"sha256":"%x","role":"admin"},"observer":{"sha256":"%x","role":"viewer"}},"other":"%x"}`,
		hash(analyst), hash(admin), hash(viewer), hash(other))
	store, err := newRepository(filepath.Join(t.TempDir(), "store"), []byte(data))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/waivers", store.requestWaiver)
	mux.HandleFunc("POST /v1/waivers/{id}/decision", store.decideWaiver)
	mux.HandleFunc("GET /v1/waivers/effective", store.effectiveWaivers)
	mux.HandleFunc("GET /v1/waivers/reminders", store.waiverReminders)
	mux.HandleFunc("GET /v1/audit", store.list("audit"))
	mux.HandleFunc("POST /v1/reports", store.create)
	do := func(method, resource, token, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, resource, strings.NewReader(body))
		req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{}}}}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		out := httptest.NewRecorder()
		mux.ServeHTTP(out, req)
		return out
	}
	if response := do("POST", "/v1/reports", viewer, `{"schema_version":1,"packages":[],"findings":[]}`); response.Code != 403 {
		t.Fatalf("viewer could upload a report: %d", response.Code)
	}
	request := fmt.Sprintf(`{"target":{"kind":"misconfiguration","rule":"k8s-host-namespace","path":"pod.json","pointer":"/spec/hostPID"},
		"reason":"Migration window","expires_at":%q}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	post := do("POST", "/v1/waivers", analyst, request)
	if post.Code != 201 {
		t.Fatalf("waiver request rejected: %d %s", post.Code, post.Body)
	}
	var record waiverRecord
	if err := json.Unmarshal(post.Body.Bytes(), &record); err != nil {
		t.Fatal(err)
	}
	decision := "/v1/waivers/" + record.ID + "/decision"
	body := `{"approved":true,"reason":"Reviewed and approved"}`
	for _, attempt := range []struct {
		token string
		want  int
	}{{analyst, 403}, {other, 404}, {admin, 200}} {
		if response := do("POST", decision, attempt.token, body); response.Code != attempt.want {
			t.Fatalf("decision status = %d want %d: %s", response.Code, attempt.want, response.Body)
		}
	}
	policy := do("GET", "/v1/waivers/effective", viewer, "")
	var exported scan.WaiverPolicy
	if err := json.Unmarshal(policy.Body.Bytes(), &exported); err != nil || len(exported.Waivers) != 1 ||
		exported.Waivers[0].ApprovedBy != "approver" {
		t.Fatalf("missing approved waiver: %d %s %v", policy.Code, policy.Body, err)
	}
	for _, check := range []struct {
		token   string
		visible bool
	}{{viewer, true}, {other, false}} {
		response := do("GET", "/v1/waivers/reminders", check.token, "")
		if response.Code != 200 || strings.Contains(response.Body.String(), record.ID) != check.visible ||
			strings.Contains(response.Body.String(), "Migration window") {
			t.Fatalf("unexpected reminder feed: %d %s", response.Code, response.Body)
		}
	}
	if audit := do("GET", "/v1/audit", admin, ""); audit.Code != 200 || !strings.Contains(audit.Body.String(), "waiver-approved") {
		t.Fatalf("missing approval audit record: %s", audit.Body)
	}
}
