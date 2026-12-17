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
)

func governanceFixture(t *testing.T) (repository, func(http.HandlerFunc, string, string, string, string) *httptest.ResponseRecorder) {
	t.Helper()
	token := func(letter string) [32]byte { return sha256.Sum256([]byte(strings.Repeat(letter, 32))) }
	config := fmt.Sprintf(`{"demo":{"author":{"sha256":"%x","role":"admin"},"reviewer":{"sha256":"%x","role":"admin"},
		"scim":{"sha256":"%x","role":"provisioner"},"ci":{"sha256":"%x","role":"scanner"}},"other":"%x"}`,
		token("a"), token("b"), token("p"), token("c"), token("x"))
	repo, err := newRepository(filepath.Join(t.TempDir(), "store"), []byte(config))
	if err != nil {
		t.Fatal(err)
	}
	repo.sso = &ssoProvider{config: ssoConfiguration{Tenant: "demo", Origin: "https://sentra.example"}}
	return repo, func(handler http.HandlerFunc, method, actor, id, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "https://sentra.example/", strings.NewReader(body))
		req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{Raw: []byte("fixture")}}}}
		req.Header.Set("Authorization", "Bearer "+strings.Repeat(actor, 32))
		req.Header.Set("Content-Type", "application/json")
		req.SetPathValue("id", id)
		w := httptest.NewRecorder()
		handler(w, req)
		return w
	}
}

func TestRegoApprovalRequiresIndependentReviewerAndMatchingDigest(t *testing.T) {
	repo, run := governanceFixture(t)
	proposalResponse := run(repo.proposeRego, "POST", "a", "", `{"reason":"Require secret scanning","rules":{"block_secrets":true}}`)
	var proposal regoProposal
	if proposalResponse.Code != 201 || json.Unmarshal(proposalResponse.Body.Bytes(), &proposal) != nil || proposal.Source == "" {
		t.Fatalf("proposal: %d %s", proposalResponse.Code, proposalResponse.Body)
	}
	if w := run(repo.effectiveRego, "GET", "c", "", ""); w.Code != 404 {
		t.Fatal("unreviewed policy was effective")
	}
	decision := fmt.Sprintf(`{"approved":true,"reason":"Reviewed fixed rules","sha256":"%s"}`, proposal.Digest)
	for _, attempt := range []struct {
		actor, body string
		status      int
	}{
		{"a", decision, 403}, {"x", decision, 404}, {"b", strings.Replace(decision, proposal.Digest, strings.Repeat("0", 64), 1), 409}, {"b", decision, 200},
	} {
		w := run(repo.decideRego, "POST", attempt.actor, proposal.ID, attempt.body)
		if w.Code != attempt.status {
			t.Fatalf("decision %s: %d %s", attempt.actor, w.Code, w.Body)
		}
	}
	effective := run(repo.effectiveRego, "GET", "c", "", "")
	if effective.Code != 200 || effective.Body.String() != proposal.Source || effective.Header().Get("ETag") != `"`+proposal.Digest+`"` {
		t.Fatalf("effective policy: %d %s", effective.Code, effective.Body)
	}
}

func TestSCIMGroupMembershipLifecycle(t *testing.T) {
	repo, run := governanceFixture(t)
	userID := scimID("sample-user")
	user := run(repo.scim, "POST", "p", "", `{"externalId":"sample-user","userName":"sample"}`)
	if user.Code != 201 {
		t.Fatalf("create user: %d %s", user.Code, user.Body)
	}
	input := fmt.Sprintf(`{"displayName":"Engineering","externalId":"eng","members":[{"value":"%s"},{"value":"%s"}]}`, userID, userID)
	groups := run(repo.scimGroups, "POST", "p", "", input)
	var group scimGroup
	if groups.Code != 201 || json.Unmarshal(groups.Body.Bytes(), &group) != nil || len(group.Members) != 1 || group.Members[0].Ref != "https://sentra.example/scim/v2/Users/"+userID {
		t.Fatalf("create group: %d %s", groups.Code, groups.Body)
	}
	remove := fmt.Sprintf(`{"Operations":[{"op":"remove","path":%q}]}`, `members[value eq "`+userID+`"]`)
	patch := run(repo.scimGroups, "PATCH", "p", group.ID, remove)
	if patch.Code != 200 || json.Unmarshal(patch.Body.Bytes(), &group) != nil || len(group.Members) != 0 {
		t.Fatalf("patch: %d %s", patch.Code, patch.Body)
	}
	if w := run(repo.scimGroups, "DELETE", "p", group.ID, ""); w.Code != 204 {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	if w := run(repo.scimGroups, "GET", "p", group.ID, ""); w.Code != 404 {
		t.Fatal("deleted group still available")
	}
	if w := run(repo.scimGroups, "POST", "p", "", input); w.Code != 201 {
		t.Fatalf("recreate: %d %s", w.Code, w.Body)
	}
}

func TestAuditReplayUsesAscendingTenantCursor(t *testing.T) {
	repo, run := governanceFixture(t)
	directory := filepath.Join(repo.root, "demo")
	for _, id := range []string{strings.Repeat("b", 64), strings.Repeat("a", 64)} {
		if _, err := repo.store(directory, "audit-"+id, []byte(`{"action":"report-uploaded"}`)); err != nil {
			t.Fatal(err)
		}
	}
	rows, next, err := repo.listObjects(directory, "audit-replay", 1, listRow{})
	if err != nil || len(rows) != 1 || next == "" {
		t.Fatalf("first replay page: %+v cursor=%q err=%v", rows, next, err)
	}
	older := rows[0]
	rows, _, err = repo.listObjects(directory, "audit-replay", 1, older)
	if err != nil || len(rows) != 1 || rows[0].ID == older.ID || rows[0].StoredAt.Before(older.StoredAt) {
		t.Fatalf("next replay page: %+v err=%v", rows, err)
	}
	if response := run(repo.list("audit-replay"), "GET", "p", "", ""); response.Code != 403 {
		t.Fatalf("audit replay allowed a provisioner: %d", response.Code)
	}
}
