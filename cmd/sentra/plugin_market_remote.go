package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const marketAdminJSONLimit int64 = 24 << 20

type marketRemoteAdmin struct {
	tls       *tls.Config
	operators map[string]string
	admitting chan struct{}
}

func loadMarketRemoteAdmin(filename string) (*marketRemoteAdmin, error) {
	raw, err := readMarketAdminFile(filename, 64<<10)
	if err != nil {
		return nil, err
	}
	var config struct {
		ClientCA  string            `json:"client_ca"`
		Operators map[string]string `json:"operators"`
	}
	if json.Unmarshal(raw, &config) != nil || config.ClientCA == "" || len(config.Operators) == 0 || len(config.Operators) > 256 {
		return nil, errors.New("marketplace admin config requires a client CA and 1 to 256 operator certificate pins")
	}
	for fingerprint, operator := range config.Operators {
		if !marketDigest.MatchString(fingerprint) || !pluginID.MatchString(operator) {
			return nil, errors.New("invalid operator certificate SHA-256 or operator ID")
		}
	}
	caPath := config.ClientCA
	if !filepath.IsAbs(caPath) {
		caPath = filepath.Join(filepath.Dir(filename), caPath)
	}
	ca, err := readMarketAdminFile(caPath, 256<<10)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("marketplace client CA contains no valid certificates")
	}
	return &marketRemoteAdmin{
		tls:       &tls.Config{MinVersion: tls.VersionTLS13, ClientCAs: pool, ClientAuth: tls.VerifyClientCertIfGiven},
		operators: config.Operators, admitting: make(chan struct{}, 4),
	}, nil
}

// Admin files are operator-configured paths. Resolve Kubernetes Secret volume
// symlinks before applying the bounded regular-file reader.
func readMarketAdminFile(name string, limit int64) ([]byte, error) {
	resolved, err := filepath.EvalSymlinks(name)
	if err != nil {
		return nil, err
	}
	return readPublisherFile(resolved, limit, false)
}

func (admin *marketRemoteAdmin) routes(root string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/v1/publishers/{publisher}", admin.authorized("status", root))
	mux.HandleFunc("PUT /admin/v1/publishers/{publisher}", admin.authorized("onboard", root))
	mux.HandleFunc("PUT /admin/v1/publishers/{publisher}/releases/{release}", admin.authorized("admit", root))
	mux.HandleFunc("POST /admin/v1/publishers/{publisher}/revoke", admin.authorized("revoke", root))
	mux.HandleFunc("POST /admin/v1/publishers/{publisher}/releases/{release}/withdraw", admin.authorized("withdraw", root))
	return mux
}

func (admin *marketRemoteAdmin) authorized(action, root string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "operator client certificate required", http.StatusForbidden)
			return
		}
		fingerprint := fmt.Sprintf("%x", sha256.Sum256(r.TLS.PeerCertificates[0].Raw))
		operator, ok := admin.operators[fingerprint]
		if !ok {
			http.Error(w, "operator certificate is not approved", http.StatusForbidden)
			return
		}
		publisher, release := r.PathValue("publisher"), r.PathValue("release")
		if !pluginID.MatchString(publisher) ||
			((action == "admit" || action == "withdraw") && !marketRelease.MatchString(release)) {
			http.Error(w, "invalid marketplace identifier", http.StatusBadRequest)
			return
		}
		if r.Method != http.MethodGet {
			media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || media != "application/json" {
				http.Error(w, "application/json required", http.StatusUnsupportedMediaType)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		var result any = struct {
			Status string `json:"status"`
		}{"ok"}
		audit := marketOperation{Operator: operator, CertificateSHA256: fingerprint}
		var err error
		switch action {
		case "status":
			var status marketStatus
			status, err = readMarketPublisherStatus(root, publisher)
			if errors.Is(err, os.ErrNotExist) {
				http.Error(w, "publisher not found", http.StatusNotFound)
				return
			}
			result = status
		case "onboard":
			var body struct {
				PublicKey   string `json:"public_key_pem"`
				Fingerprint string `json:"fingerprint"`
			}
			if !decodeMarketAdminJSON(w, r, 16<<10, &body) {
				return
			}
			err = onboardRemoteMarketPublisher(root, publisher, []byte(body.PublicKey), body.Fingerprint, audit)
		case "admit":
			select {
			case admin.admitting <- struct{}{}:
				defer func() { <-admin.admitting }()
			default:
				http.Error(w, "marketplace admission is busy", http.StatusServiceUnavailable)
				return
			}
			var body struct {
				Files map[string][]byte `json:"files"`
			}
			if !decodeMarketAdminJSON(w, r, marketAdminJSONLimit, &body) {
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			defer cancel()
			var digest string
			digest, err = admitRemoteMarketRelease(ctx, root, publisher, release, body.Files, audit)
			result = struct {
				Digest string `json:"catalog_sha256"`
			}{digest}
		case "withdraw", "revoke":
			var body struct {
				Reason string `json:"reason"`
			}
			if !decodeMarketAdminJSON(w, r, 4096, &body) {
				return
			}
			if len(body.Reason) > 1024 {
				http.Error(w, "reason exceeds the length limit", http.StatusBadRequest)
				return
			}
			audit.Reason = body.Reason
			if action == "withdraw" {
				err = markMarketRecord(filepath.Join(root, marketApproved, publisher, release), marketWithdrawn, audit)
			} else {
				err = markMarketRecord(filepath.Join(root, marketPublishers, publisher), marketRevoked, audit)
			}
		}
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				http.Error(w, "marketplace record already exists", http.StatusConflict)
			} else {
				http.Error(w, "marketplace operation rejected", http.StatusUnprocessableEntity)
			}
			return
		}
		_ = json.NewEncoder(w).Encode(result)
	}
}

func decodeMarketAdminJSON[T any](w http.ResponseWriter, r *http.Request, limit int64, dst *T) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var value *T
	if err := decoder.Decode(&value); err != nil || value == nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "marketplace request exceeds size limit", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "invalid marketplace JSON request", http.StatusBadRequest)
		}
		return false
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		http.Error(w, "expected one marketplace JSON object", http.StatusBadRequest)
		return false
	}
	*dst = *value
	return true
}

func onboardRemoteMarketPublisher(root, publisher string, pemBytes []byte, fingerprint string, audit marketOperation) error {
	stage, err := os.MkdirTemp(root, ".market-upload-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	key := filepath.Join(stage, marketPublicKey)
	if err := os.WriteFile(key, pemBytes, 0600); err != nil {
		return err
	}
	return onboardMarketPublisherWithAudit(root, publisher, key, fingerprint, audit)
}

func admitRemoteMarketRelease(ctx context.Context, root, publisher, release string, files map[string][]byte, audit marketOperation) (string, error) {
	if len(files) < 3 || len(files) > 258 || len(files["catalog.json"]) == 0 || len(files["catalog.dsse"]) == 0 {
		return "", errors.New("invalid marketplace submission")
	}
	var index pluginCatalog
	if json.Unmarshal(files["catalog.json"], &index) != nil || len(index.Plugins)+2 != len(files) {
		return "", errors.New("submission files must match the catalog")
	}
	for name, contents := range files {
		limit := int64(pluginModuleLimit)
		switch name {
		case "catalog.json":
			limit = pluginCatalogLimit
		case "catalog.dsse":
			limit = pluginProofLimit
		default:
			if id, wasm := strings.CutSuffix(name, ".wasm"); !wasm || !pluginID.MatchString(id) {
				return "", errors.New("invalid marketplace submission filename")
			}
		}
		if len(contents) == 0 || int64(len(contents)) > limit {
			return "", errors.New("invalid marketplace submission file size")
		}
	}
	stage, err := os.MkdirTemp(root, ".market-upload-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(stage)
	for name, contents := range files {
		if err := os.WriteFile(filepath.Join(stage, name), contents, 0600); err != nil {
			return "", err
		}
	}
	// Admission verifies the signed catalog and publishes only its named modules.
	return admitMarketReleaseWithAudit(ctx, root, publisher, release, stage, audit)
}
