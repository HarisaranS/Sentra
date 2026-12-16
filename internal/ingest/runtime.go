package ingest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"sentra/internal/evidence"
	"sentra/internal/runtimeobs"
)

func (r *repository) loadRuntimeKeys(filename string) error {
	raw, err := readConfig(filename)
	if err != nil {
		return err
	}
	var configured map[string]map[string]string
	if json.Unmarshal(raw, &configured) != nil || len(configured) == 0 {
		return errors.New("expected a JSON object mapping runtime tenant and host identities to public keys")
	}
	keys := make(map[string]map[string]ed25519.PublicKey)
	validTenants := make(map[string]bool)
	for _, tenant := range r.tenants {
		validTenants[tenant.name] = true
	}
	for tenant, hosts := range configured {
		if !validTenants[tenant] || len(hosts) == 0 || len(hosts) > 1024 {
			return fmt.Errorf("invalid runtime host key set for tenant %q", tenant)
		}
		keys[tenant] = make(map[string]ed25519.PublicKey, len(hosts))
		seen := make(map[[ed25519.PublicKeySize]byte]bool)
		for host, path := range hosts {
			if !runtimeobs.ValidHost(host) || path == "" {
				return errors.New("invalid runtime host or public key path")
			}
			if !filepath.IsAbs(path) {
				path = filepath.Join(filepath.Dir(filename), path)
			}
			key, err := evidence.ReadReportPublicKey(path)
			if err != nil {
				return fmt.Errorf("read runtime key for %q: %w", host, err)
			}
			keyID := [ed25519.PublicKeySize]byte(key)
			if seen[keyID] {
				return errors.New("runtime hosts within a tenant must have distinct signing keys")
			}
			seen[keyID] = true
			keys[tenant][host] = key
		}
	}
	r.runtimeKeys = keys
	return nil
}

func verifiedAttestation(req *http.Request, digest string, key ed25519.PublicKey) ([]byte, error) {
	headers := req.Header.Values("Sentra-Attestation")
	if len(headers) != 1 || len(headers[0]) > 12000 {
		return nil, errors.New("a bounded Sentra attestation is required")
	}
	proof, err := base64.StdEncoding.DecodeString(headers[0])
	if err != nil || evidence.VerifyReportEnvelope(digest, proof, key) != nil {
		return nil, errors.New("invalid Sentra attestation")
	}
	return proof, nil
}

func (r repository) createRuntime(w http.ResponseWriter, req *http.Request) {
	account, ok := r.authorize(w, req, writeRuntime)
	if !ok {
		return
	}
	r.storeRuntime(w, req, account, r.runtimeKeys[account.name])
}

func (r repository) storeRuntime(w http.ResponseWriter, req *http.Request, account tenant, keys map[string]ed25519.PublicKey) {
	tenant := account.name
	if len(keys) == 0 {
		http.Error(w, "runtime capture ingestion is disabled for this tenant", http.StatusForbidden)
		return
	}
	kind, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil || kind != "application/json" {
		http.Error(w, "expected application/json", http.StatusUnsupportedMediaType)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, 2<<20))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "runtime capture exceeds size limit", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "could not read runtime capture", http.StatusBadRequest)
		}
		return
	}
	var capture runtimeobs.FleetCapture
	if json.Unmarshal(body, &capture) != nil || runtimeobs.ValidateCapture(capture, time.Now(), 24*time.Hour) != nil {
		http.Error(w, "invalid or stale runtime capture", http.StatusBadRequest)
		return
	}
	key := keys[capture.Host]
	if key == nil {
		http.Error(w, "unknown runtime host", http.StatusForbidden)
		return
	}
	id := fmt.Sprintf("%x", sha256.Sum256(body))
	proof, err := verifiedAttestation(req, id, key)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	directory := filepath.Join(r.root, tenant)
	if _, err := r.store(directory, "runtime-"+id+".dsse", proof); err != nil {
		http.Error(w, "could not store runtime attestation", http.StatusInternalServerError)
		return
	}
	existed, err := r.store(directory, "runtime-"+id, body)
	if err != nil {
		http.Error(w, "could not store runtime capture", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := r.auditWrite(account, "runtime-uploaded", id); err != nil {
		http.Error(w, "could not record runtime upload", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Location", "/v1/runtime-captures/"+id)
	if !existed {
		w.WriteHeader(http.StatusCreated)
	}
	json.NewEncoder(w).Encode(map[string]string{"id": id})
}

func (r repository) getRuntime(proof bool) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		account, ok := r.authorize(w, req, readData)
		if !ok {
			return
		}
		tenant := account.name
		id := req.PathValue("id")
		if !reportID.MatchString(id) {
			http.NotFound(w, req)
			return
		}
		name := filepath.Join(r.root, tenant, "runtime-"+id)
		if proof {
			if err := r.exists(name); err != nil {
				runtimeReadError(w, req, err)
				return
			}
			name += ".dsse"
		}
		data, err := r.read(name)
		if err != nil {
			runtimeReadError(w, req, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.ServeContent(w, req, filepath.Base(name), time.Time{}, bytes.NewReader(data))
	}
}

func runtimeReadError(w http.ResponseWriter, req *http.Request, err error) {
	if errors.Is(err, os.ErrNotExist) {
		http.NotFound(w, req)
	} else {
		http.Error(w, "could not read runtime capture", http.StatusInternalServerError)
	}
}
