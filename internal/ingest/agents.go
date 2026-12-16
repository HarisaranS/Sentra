package ingest

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"

	"sentra/internal/runtimeobs"
)

type agentRegistration struct {
	Certificate string `json:"certificate_sha256"`
	SigningKey  string `json:"signing_public_key"`
}

func certificateDigest(req *http.Request) string {
	if req.TLS == nil || len(req.TLS.VerifiedChains) == 0 || len(req.TLS.VerifiedChains[0]) == 0 {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(req.TLS.VerifiedChains[0][0].Raw))
}

func (r repository) agentDirectory(tenant, host string) string {
	return filepath.Join(r.root, tenant, "agent-"+host)
}

func (r repository) registerAgent(w http.ResponseWriter, req *http.Request) {
	account, ok := r.authorize(w, req, manageAgents)
	if !ok {
		return
	}
	host := req.PathValue("host")
	var registration agentRegistration
	if !runtimeobs.ValidHost(host) || readSmallJSON(w, req, &registration) != nil ||
		!reportID.MatchString(registration.Certificate) || !reportID.MatchString(registration.SigningKey) {
		http.Error(w, "expected host, certificate fingerprint and raw Ed25519 public key in hex", http.StatusBadRequest)
		return
	}
	if r.runtimeKeys[account.name][host] != nil {
		http.Error(w, "host already uses a static runtime key", http.StatusConflict)
		return
	}
	directory := r.agentDirectory(account.name, host)
	if err := r.prepareAgentDirectory(directory); err != nil {
		http.Error(w, "could not create agent record", http.StatusInternalServerError)
		return
	}
	body, _ := json.Marshal(registration)
	exists, err := r.store(directory, "registration", body)
	if err != nil {
		http.Error(w, "could not store agent registration", http.StatusInternalServerError)
		return
	}
	if exists {
		old, err := r.read(filepath.Join(directory, "registration"))
		if err != nil || string(old) != string(body) {
			http.Error(w, "agent registration already exists", http.StatusConflict)
			return
		}
	}
	if r.auditWrite(account, "agent-registered", host) != nil {
		http.Error(w, "could not audit agent registration", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (r repository) currentAgentPolicy(directory string) (runtimeobs.ManagedPolicy, error) {
	var policy runtimeobs.ManagedPolicy
	latest, err := r.latestVersion(directory, "policy-", 5)
	if err != nil || latest == "" {
		return policy, err
	}
	body, err := r.read(filepath.Join(directory, latest))
	if err != nil {
		return policy, err
	}
	if json.Unmarshal(body, &policy) != nil || policy.Validate() != nil || latest != fmt.Sprintf("policy-%05d", policy.Revision) {
		return policy, errors.New("invalid stored agent policy")
	}
	return policy, nil
}

func (r repository) prepareAgentDirectory(directory string) error {
	if r.db != nil {
		return nil
	}
	return privateDirectory(directory)
}

func (r repository) setAgentPolicy(w http.ResponseWriter, req *http.Request) {
	account, ok := r.authorize(w, req, manageAgents)
	if !ok {
		return
	}
	host := req.PathValue("host")
	var policy runtimeobs.ManagedPolicy
	if !runtimeobs.ValidHost(host) || readSmallJSON(w, req, &policy) != nil || policy.Validate() != nil {
		http.Error(w, "invalid managed agent policy", http.StatusBadRequest)
		return
	}
	directory := r.agentDirectory(account.name, host)
	if err := r.exists(filepath.Join(directory, "registration")); err != nil {
		runtimeReadError(w, req, err)
		return
	}
	current, err := r.currentAgentPolicy(directory)
	if err != nil {
		runtimeReadError(w, req, err)
		return
	}
	if policy.Revision != current.Revision+1 {
		http.Error(w, "policy revision must increase by one", http.StatusConflict)
		return
	}
	body, _ := json.Marshal(policy)
	exists, err := r.store(directory, fmt.Sprintf("policy-%05d", policy.Revision), body)
	if err != nil {
		http.Error(w, "could not store agent policy", http.StatusInternalServerError)
		return
	}
	if exists {
		http.Error(w, "policy revision already exists", http.StatusConflict)
		return
	}
	if r.auditWrite(account, "agent-policy-updated", fmt.Sprintf("%s/%d", host, policy.Revision)) != nil {
		http.Error(w, "could not audit agent policy", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (r repository) managedIdentity(req *http.Request) (tenant, ed25519.PublicKey, runtimeobs.ManagedPolicy, bool) {
	name, host := req.PathValue("tenant"), req.PathValue("host")
	fingerprint := certificateDigest(req)
	if fingerprint == "" || !tenantID.MatchString(name) || !runtimeobs.ValidHost(host) {
		return tenant{}, nil, runtimeobs.ManagedPolicy{}, false
	}
	directory := r.agentDirectory(name, host)
	body, err := r.read(filepath.Join(directory, "registration"))
	var registration agentRegistration
	if err != nil || json.Unmarshal(body, &registration) != nil || registration.Certificate != fingerprint {
		return tenant{}, nil, runtimeobs.ManagedPolicy{}, false
	}
	key, err := hex.DecodeString(registration.SigningKey)
	policy, policyErr := r.currentAgentPolicy(directory)
	if err != nil || len(key) != ed25519.PublicKeySize || policyErr != nil {
		return tenant{}, nil, runtimeobs.ManagedPolicy{}, false
	}
	return tenant{name: name, actor: "agent:" + host, scope: writeRuntime}, ed25519.PublicKey(key), policy, true
}

func (r repository) getAgentPolicy(w http.ResponseWriter, req *http.Request) {
	_, _, policy, ok := r.managedIdentity(req)
	if !ok {
		http.Error(w, "agent enrollment required", http.StatusForbidden)
		return
	}
	if policy.Revision == 0 {
		http.Error(w, "policy has not been published", http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(policy)
}

func (r repository) createManagedRuntime(w http.ResponseWriter, req *http.Request) {
	account, key, policy, ok := r.managedIdentity(req)
	if !ok || !policy.Enabled {
		http.Error(w, "agent enrollment and active policy required", http.StatusForbidden)
		return
	}
	r.storeRuntime(w, req, account, map[string]ed25519.PublicKey{req.PathValue("host"): key})
}

func (r repository) inspectAgent(w http.ResponseWriter, req *http.Request) {
	account, ok := r.authorize(w, req, manageAgents)
	if !ok {
		return
	}
	host := req.PathValue("host")
	if !runtimeobs.ValidHost(host) {
		http.NotFound(w, req)
		return
	}
	directory := r.agentDirectory(account.name, host)
	body, err := r.read(filepath.Join(directory, "registration"))
	if err != nil {
		runtimeReadError(w, req, err)
		return
	}
	var registration agentRegistration
	if json.Unmarshal(body, &registration) != nil {
		http.Error(w, "invalid stored agent registration", http.StatusInternalServerError)
		return
	}
	policy, err := r.currentAgentPolicy(directory)
	if err != nil {
		runtimeReadError(w, req, err)
		return
	}
	var published *runtimeobs.ManagedPolicy
	if policy.Revision > 0 {
		published = &policy
	}
	sendJSON(w, struct {
		Host         string                    `json:"host"`
		Registration agentRegistration         `json:"registration"`
		Policy       *runtimeobs.ManagedPolicy `json:"policy"`
	}{host, registration, published})
}
