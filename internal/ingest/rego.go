package ingest

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type regoRules struct {
	Secrets           bool `json:"block_secrets"`
	Vulnerabilities   bool `json:"block_vulnerabilities"`
	Misconfigurations bool `json:"block_misconfigurations"`
}
type regoProposal struct {
	ID       string        `json:"id"`
	Actor    string        `json:"actor"`
	Rules    regoRules     `json:"rules"`
	Reason   string        `json:"reason"`
	Source   string        `json:"source"`
	Digest   string        `json:"sha256"`
	Created  time.Time     `json:"created_at"`
	Decision *regoDecision `json:"decision,omitempty"`
}
type regoDecision struct {
	Actor    string `json:"actor"`
	Reason   string `json:"reason"`
	Approved *bool  `json:"approved"`
	Digest   string `json:"sha256"`
}

func (rules regoRules) source() string {
	var out strings.Builder
	out.WriteString("package sentra\n\ndefault allow := true\n")
	if rules.Secrets {
		out.WriteString("\nallow := false if {\n    count(object.get(input, \"findings\", [])) > 0\n}\n")
	}
	if rules.Vulnerabilities {
		out.WriteString("\nallow := false if {\n    some finding in object.get(input, \"vulnerabilities\", [])\n    object.get(finding, \"waiver\", null) == null\n}\n")
	}
	if rules.Misconfigurations {
		out.WriteString("\nallow := false if {\n    some finding in object.get(input, \"misconfigurations\", [])\n    object.get(finding, \"waiver\", null) == null\n}\n")
	}
	return out.String()
}

func (r repository) readRego(directory, id string) (regoProposal, error) {
	var proposal regoProposal
	raw, err := r.read(filepath.Join(directory, "rego-"+id))
	if err != nil {
		return proposal, err
	}
	if json.Unmarshal(raw, &proposal) != nil || proposal.ID != id || proposal.Digest != fmt.Sprintf("%x", sha256.Sum256([]byte(proposal.Source))) {
		return proposal, errors.New("invalid stored Rego proposal")
	}
	raw, err = r.read(filepath.Join(directory, "rego-decision-"+id))
	if errors.Is(err, os.ErrNotExist) {
		return proposal, nil
	}
	if err != nil {
		return proposal, err
	}
	var decision regoDecision
	if json.Unmarshal(raw, &decision) != nil || decision.Digest != proposal.Digest || decision.Approved == nil || decision.Actor == proposal.Actor {
		return proposal, errors.New("invalid stored Rego decision")
	}
	proposal.Decision = &decision
	return proposal, nil
}

func (r repository) proposeRego(w http.ResponseWriter, req *http.Request) {
	account, ok := r.authorize(w, req, proposePolicies)
	if !ok {
		return
	}
	var input struct {
		Reason string     `json:"reason"`
		Rules  *regoRules `json:"rules"`
	}
	if readSmallJSON(w, req, &input) != nil || input.Rules == nil || strings.TrimSpace(input.Reason) == "" || len(input.Reason) > 1024 {
		http.Error(w, "expected rules and a review reason", http.StatusBadRequest)
		return
	}
	source := input.Rules.source()
	proposal := regoProposal{Actor: account.actor, Rules: *input.Rules, Reason: strings.TrimSpace(input.Reason), Source: source,
		Digest: fmt.Sprintf("%x", sha256.Sum256([]byte(source))), Created: time.Now().UTC()}
	raw, _ := json.Marshal(proposal)
	proposal.ID = fmt.Sprintf("%x", sha256.Sum256(raw))
	raw, _ = json.Marshal(proposal)
	if _, err := r.store(filepath.Join(r.root, account.name), "rego-"+proposal.ID, raw); err != nil {
		http.Error(w, "could not store policy proposal", http.StatusInternalServerError)
		return
	}
	if r.auditWrite(account, "rego-proposed", proposal.ID) != nil {
		http.Error(w, "could not audit policy proposal", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(proposal)
}

func (r repository) decideRego(w http.ResponseWriter, req *http.Request) {
	account, ok := r.authorize(w, req, approvePolicies)
	if !ok {
		return
	}
	id := req.PathValue("id")
	if !reportID.MatchString(id) {
		http.NotFound(w, req)
		return
	}
	var input struct {
		Reason   string `json:"reason"`
		Digest   string `json:"sha256"`
		Approved *bool  `json:"approved"`
	}
	if readSmallJSON(w, req, &input) != nil || input.Approved == nil || len(input.Reason) > 1024 || strings.TrimSpace(input.Reason) == "" {
		http.Error(w, "expected review decision, digest and reason", http.StatusBadRequest)
		return
	}
	directory := filepath.Join(r.root, account.name)
	proposal, err := r.readRego(directory, id)
	if err != nil {
		runtimeReadError(w, req, err)
		return
	}
	if proposal.Actor == account.actor {
		http.Error(w, "a different actor must review the policy", http.StatusForbidden)
		return
	}
	if input.Digest != proposal.Digest {
		http.Error(w, "policy digest changed", http.StatusConflict)
		return
	}
	decision := regoDecision{Actor: account.actor, Reason: strings.TrimSpace(input.Reason), Digest: input.Digest, Approved: input.Approved}
	if previous := proposal.Decision; previous != nil {
		if previous.Actor != decision.Actor || previous.Reason != decision.Reason || *previous.Approved != *decision.Approved {
			http.Error(w, "policy already reviewed", http.StatusConflict)
			return
		}
	} else {
		raw, _ := json.Marshal(decision)
		exists, err := r.store(directory, "rego-decision-"+id, raw)
		if err != nil {
			http.Error(w, "could not store review", http.StatusInternalServerError)
			return
		}
		if exists {
			http.Error(w, "policy already reviewed", http.StatusConflict)
			return
		}
	}
	action := "rego-rejected"
	if *input.Approved {
		action = "rego-approved"
	}
	if r.auditWrite(account, action, id) != nil {
		http.Error(w, "could not audit review", http.StatusInternalServerError)
		return
	}
	proposal.Decision = &decision
	sendJSON(w, proposal)
}

func (r repository) listRego(w http.ResponseWriter, req *http.Request) {
	account, ok := r.authorize(w, req, readData)
	if !ok {
		return
	}
	limit, cursor, err := listOptions(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	directory := filepath.Join(r.root, account.name)
	rows, err := r.objectPage(directory, "rego-", limit+1, cursor)
	if err != nil {
		http.Error(w, "could not list policy proposals", http.StatusInternalServerError)
		return
	}
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[len(rows)-1]
		next = fmt.Sprintf("%d.%s", last.StoredAt.UnixNano(), last.ID)
	}
	items := make([]regoProposal, 0, len(rows))
	for _, row := range rows {
		proposal, err := r.readRego(directory, row.ID)
		if err != nil {
			http.Error(w, "could not read policy proposal", http.StatusInternalServerError)
			return
		}
		items = append(items, proposal)
	}
	sendJSON(w, map[string]any{"items": items, "next": next})
}

func (r repository) effectiveRego(w http.ResponseWriter, req *http.Request) {
	account, ok := r.authorize(w, req, readData|writeReport)
	if !ok {
		return
	}
	directory := filepath.Join(r.root, account.name)
	var cursor listRow
	for {
		rows, err := r.objectPage(directory, "rego-", 100, cursor)
		if err != nil {
			http.Error(w, "could not list policy proposals", http.StatusInternalServerError)
			return
		}
		for _, row := range rows {
			proposal, err := r.readRego(directory, row.ID)
			if err != nil {
				http.Error(w, "could not read policy proposal", http.StatusInternalServerError)
				return
			}
			if proposal.Decision == nil || !*proposal.Decision.Approved {
				continue
			}
			audit := fmt.Sprintf("audit-%x", sha256.Sum256([]byte("rego-approved:"+proposal.ID)))
			err = r.exists(filepath.Join(directory, audit))
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				http.Error(w, "could not verify approval", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("ETag", `"`+proposal.Digest+`"`)
			fmt.Fprint(w, proposal.Source)
			return
		}
		if len(rows) < 100 {
			http.NotFound(w, req)
			return
		}
		cursor = rows[len(rows)-1]
	}
}
