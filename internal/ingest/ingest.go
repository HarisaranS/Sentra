// Package ingest provides a tenant-scoped API for storing scan reports.
package ingest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"sentra/internal/evidence"
)

const maxReportBytes = 16 << 20

type Config struct {
	Listen          string
	Cert            string
	Key             string
	ClientCA        string
	Tokens          string
	Directory       string
	PostgresDSNFile string
	SSOFile         string
	SAMLFile        string
	ProjectsFile    string
	ProjectObjects  string
	TrendDSNFile    string
	TrendTimescale  bool
	ProjectS3       string
	ReportKeys      string
	RuntimeKeys     string
}

var (
	tenantID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	reportID = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

type repository struct {
	root           string
	db             *sql.DB
	projects       map[string]organization
	objects        string
	trendDB        *sql.DB
	trendTimescale bool
	s3Objects      *projectS3
	sso            *ssoProvider
	tenants        []tenant
	reportKeys     map[string]ed25519.PublicKey
	runtimeKeys    map[string]map[string]ed25519.PublicKey
}

func Serve(ctx context.Context, config Config) error {
	if config.TrendTimescale && config.TrendDSNFile == "" {
		return errors.New("--trend-timescale requires --trend-postgres-dsn-file")
	}
	var db *sql.DB
	var err error
	if config.PostgresDSNFile != "" {
		db, err = openDatabase(config.PostgresDSNFile)
		if err != nil {
			return err
		}
		defer db.Close()
	}
	var trend *sql.DB
	if config.TrendDSNFile != "" {
		if db == nil || config.ProjectsFile == "" {
			return errors.New("trend database requires PostgreSQL project inventory")
		}
		trend, err = openTrendBackend(ctx, config.TrendDSNFile, config.TrendTimescale)
		if err != nil {
			return err
		}
		defer trend.Close()
	}
	server, err := newServerWithStorage(config, db, trend)
	if err != nil {
		return err
	}
	closed := make(chan struct{})
	defer close(closed)
	go func() {
		select {
		case <-ctx.Done():
			deadline, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if server.Shutdown(deadline) != nil {
				server.Close()
			}
		case <-closed:
		}
	}()
	err = server.ListenAndServeTLS("", "")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func newServer(config Config) (*http.Server, error) {
	return newServerWithStorage(config, nil, nil)
}

func newServerWithStorage(config Config, db, trend *sql.DB) (*http.Server, error) {
	certificate, err := tls.LoadX509KeyPair(config.Cert, config.Key)
	if err != nil {
		return nil, fmt.Errorf("load TLS certificate: %w", err)
	}
	rawCA, err := readConfig(config.ClientCA)
	if err != nil {
		return nil, err
	}
	ca := x509.NewCertPool()
	if !ca.AppendCertsFromPEM(rawCA) {
		return nil, errors.New("client CA file contains no certificates")
	}
	rawTokens, err := readConfig(config.Tokens)
	if err != nil {
		return nil, err
	}
	var storage repository
	if db == nil {
		storage, err = newRepository(config.Directory, rawTokens)
	} else {
		storage.tenants, err = parseTenants(rawTokens)
		storage.root, storage.db = "sentra", db
	}
	if err != nil {
		return nil, err
	}
	if config.ReportKeys != "" {
		if err := storage.loadReportKeys(config.ReportKeys); err != nil {
			return nil, err
		}
	}
	if config.RuntimeKeys != "" {
		if err := storage.loadRuntimeKeys(config.RuntimeKeys); err != nil {
			return nil, err
		}
	}
	if config.SSOFile != "" {
		storage.sso, err = storage.loadSSO(config.SSOFile)
		if err != nil {
			return nil, err
		}
	}
	if config.SAMLFile != "" {
		if storage.sso != nil {
			return nil, errors.New("configure either SAML or OIDC")
		}
		storage.sso, err = storage.loadSAML(config.SAMLFile)
		if err != nil {
			return nil, err
		}
	}
	if config.ProjectsFile != "" {
		if err := storage.configureProjects(config.ProjectsFile); err != nil {
			return nil, err
		}
	}
	for _, account := range storage.tenants {
		if len(account.projects) > 0 && storage.projects == nil {
			return nil, errors.New("project credentials require --projects")
		}
	}
	if config.ProjectObjects != "" {
		if storage.projects == nil {
			return nil, errors.New("project object storage requires --projects")
		}
		if err := privateDirectory(config.ProjectObjects); err != nil {
			return nil, err
		}
		for org := range storage.projects {
			if err := privateDirectory(filepath.Join(config.ProjectObjects, org)); err != nil {
				return nil, err
			}
		}
		storage.objects = config.ProjectObjects
	}
	if config.ProjectS3 != "" {
		if storage.projects == nil {
			return nil, errors.New("S3 object storage requires --projects")
		}
		storage.s3Objects, err = loadProjectS3(config.ProjectS3)
		if err != nil {
			return nil, err
		}
	}
	storage.trendDB = trend
	storage.trendTimescale = config.TrendTimescale
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/reports", storage.create)
	mux.HandleFunc("GET /v1/reports/{id}", storage.get)
	mux.HandleFunc("GET /v1/reports/{id}/attestation", storage.getAttestation)
	mux.HandleFunc("POST /v1/runtime-captures", storage.createRuntime)
	mux.HandleFunc("GET /v1/runtime-captures/{id}", storage.getRuntime(false))
	mux.HandleFunc("GET /v1/runtime-captures/{id}/attestation", storage.getRuntime(true))
	mux.HandleFunc("GET /v1/reports", storage.list("report"))
	mux.HandleFunc("GET /v1/runtime-captures", storage.list("runtime"))
	mux.HandleFunc("GET /v1/audit", storage.list("audit"))
	mux.HandleFunc("GET /v1/audit/replay", storage.list("audit-replay"))
	mux.HandleFunc("GET /v1/waivers", storage.list("waiver"))
	mux.HandleFunc("GET /v1/waivers/effective", storage.effectiveWaivers)
	mux.HandleFunc("GET /v1/waivers/reminders", storage.waiverReminders)
	mux.HandleFunc("POST /v1/waivers", storage.requestWaiver)
	mux.HandleFunc("POST /v1/waivers/{id}/decision", storage.decideWaiver)
	mux.HandleFunc("GET /v1/rego-policies", storage.listRego)
	mux.HandleFunc("POST /v1/rego-policies", storage.proposeRego)
	mux.HandleFunc("POST /v1/rego-policies/{id}/decision", storage.decideRego)
	mux.HandleFunc("GET /v1/rego-policies/effective", storage.effectiveRego)
	mux.HandleFunc("GET /v1/session", storage.session)
	mux.HandleFunc("GET /v1/agents/{host}", storage.inspectAgent)
	mux.HandleFunc("PUT /v1/agents/{host}", storage.registerAgent)
	mux.HandleFunc("PUT /v1/agents/{host}/policy", storage.setAgentPolicy)
	mux.HandleFunc("GET /v1/managed/{tenant}/{host}/policy", storage.getAgentPolicy)
	mux.HandleFunc("POST /v1/managed/{tenant}/{host}/runtime-captures", storage.createManagedRuntime)
	mux.HandleFunc("GET /auth/options", func(w http.ResponseWriter, req *http.Request) {
		sendJSON(w, map[string]bool{"sso": storage.sso != nil})
	})
	if storage.sso != nil {
		if storage.sso.saml != nil {
			mux.HandleFunc("GET /auth/login", storage.samlLogin)
			mux.HandleFunc("GET /auth/saml/metadata", storage.samlMetadata)
			mux.HandleFunc("POST /auth/saml/acs", storage.samlACS)
		} else {
			mux.HandleFunc("GET /auth/login", storage.ssoLogin)
			mux.HandleFunc("GET /auth/callback", storage.ssoCallback)
		}
		mux.HandleFunc("POST /auth/logout", storage.ssoLogout)
		mux.HandleFunc("GET /scim/v2/ServiceProviderConfig", storage.scimProviderConfig)
		for _, resource := range []string{"Schemas", "ResourceTypes"} {
			mux.HandleFunc("GET /scim/v2/"+resource, storage.scimDiscovery)
			mux.HandleFunc("GET /scim/v2/"+resource+"/{id}", storage.scimDiscovery)
		}
		for _, method := range []string{"GET", "POST"} {
			mux.HandleFunc(method+" /scim/v2/Users", storage.scim)
			mux.HandleFunc(method+" /scim/v2/Groups", storage.scimGroups)
		}
		for _, method := range []string{"GET", "PUT", "PATCH", "DELETE"} {
			mux.HandleFunc(method+" /scim/v2/Users/{id}", storage.scim)
			mux.HandleFunc(method+" /scim/v2/Groups/{id}", storage.scimGroups)
		}
	}
	if storage.projects != nil {
		mux.HandleFunc("GET /v1/organization", storage.projectHierarchy)
		base := "/v1/teams/{team}/projects/{project}/assets"
		mux.HandleFunc("GET "+base, storage.projectAssets)
		mux.HandleFunc("PUT "+base+"/{asset}", storage.putProjectAsset)
		scans := base + "/{asset}/scans"
		mux.HandleFunc("GET "+scans, storage.projectScans)
		mux.HandleFunc("GET "+scans+"/trend", storage.projectTrend)
		mux.HandleFunc("POST "+scans, storage.uploadProjectScan)
		mux.HandleFunc("GET "+scans+"/{scan}", storage.getProjectScan(false))
		mux.HandleFunc("GET "+scans+"/{scan}/attestation", storage.getProjectScan(true))
		mux.HandleFunc("GET "+scans+"/{scan}/findings", storage.projectFindings)
	}
	mountConsole(mux)
	return &http.Server{
		Addr: config.Listen, Handler: mux,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 16 << 10,
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{certificate},
			ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: ca,
		},
	}, nil
}

func readConfig(filename string) ([]byte, error) {
	info, err := os.Stat(filename)
	if err != nil {
		return nil, err
	}
	const limit = 1 << 20
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("ingestion config must be a regular file under 1 MiB")
	}
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() || opened.Size() > limit || !os.SameFile(info, opened) {
		return nil, errors.New("ingestion config changed during open or exceeds 1 MiB")
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err == nil && len(raw) > limit {
		err = errors.New("ingestion config exceeds 1 MiB")
	}
	return raw, err
}

func newRepository(root string, raw []byte) (repository, error) {
	tenants, err := parseTenants(raw)
	if err != nil {
		return repository{}, err
	}
	store := repository{root: root, tenants: tenants}
	if err := privateDirectory(root); err != nil {
		return repository{}, err
	}
	for _, item := range store.tenants {
		if err := privateDirectory(filepath.Join(root, item.name)); err != nil {
			return repository{}, err
		}
	}
	return store, nil
}

func (r *repository) loadReportKeys(filename string) error {
	raw, err := readConfig(filename)
	if err != nil {
		return err
	}
	var paths map[string]string
	names := make(map[string]bool)
	for _, account := range r.tenants {
		names[account.name] = true
	}
	if json.Unmarshal(raw, &paths) != nil || len(paths) != len(names) {
		return errors.New("expected exactly one report verification key for each tenant")
	}
	keys := make(map[string]ed25519.PublicKey)
	for name := range names {
		path := paths[name]
		if path == "" {
			return fmt.Errorf("missing report verification key for tenant %q", name)
		}
		if !filepath.IsAbs(path) {
			path = filepath.Join(filepath.Dir(filename), path)
		}
		key, err := evidence.ReadReportPublicKey(path)
		if err != nil {
			return fmt.Errorf("read report key for tenant %q: %w", name, err)
		}
		keys[name] = key
	}
	r.reportKeys = keys
	return nil
}

func privateDirectory(dir string) error {
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("storage directory %q must be a private directory (0700)", dir)
	}
	return nil
}

func (r repository) create(w http.ResponseWriter, req *http.Request) {
	account, ok := r.authorize(w, req, writeReport)
	if !ok {
		return
	}
	name := account.name
	if kind := req.Header.Get("Content-Type"); !strings.EqualFold(strings.TrimSpace(strings.SplitN(kind, ";", 2)[0]), "application/json") {
		http.Error(w, "expected application/json", http.StatusUnsupportedMediaType)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxReportBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "report exceeds size limit", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "could not read report", http.StatusBadRequest)
		}
		return
	}
	var shape struct {
		SchemaVersion int               `json:"schema_version"`
		Packages      []json.RawMessage `json:"packages"`
		Findings      []json.RawMessage `json:"findings"`
	}
	if json.Unmarshal(body, &shape) != nil || shape.SchemaVersion != 1 || shape.Packages == nil || shape.Findings == nil {
		http.Error(w, "expected a Sentra JSON report with schema version 1", http.StatusBadRequest)
		return
	}
	id := fmt.Sprintf("%x", sha256.Sum256(body))
	directory := filepath.Join(r.root, name)
	if r.reportKeys != nil {
		proof, err := verifiedAttestation(req, id, r.reportKeys[name])
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if _, err := r.store(directory, id+".dsse", proof); err != nil {
			http.Error(w, "could not store report attestation", http.StatusInternalServerError)
			return
		}
	} else if len(req.Header.Values("Sentra-Attestation")) != 0 {
		http.Error(w, "this server is not configured to verify report attestations", http.StatusBadRequest)
		return
	}
	existed, err := r.store(directory, id, body)
	if err != nil {
		http.Error(w, "could not store report", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := r.auditWrite(account, "report-uploaded", id); err != nil {
		http.Error(w, "could not record report upload", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Location", "/v1/reports/"+id)
	if !existed {
		w.WriteHeader(http.StatusCreated)
	}
	json.NewEncoder(w).Encode(map[string]string{"id": id})
}

func persist(directory, id string, body []byte) (bool, error) {
	destination := filepath.Join(directory, id)
	temp, err := os.CreateTemp(directory, ".report-")
	if err != nil {
		return false, err
	}
	defer os.Remove(temp.Name())
	_, writeErr := temp.Write(body)
	syncErr := temp.Sync()
	closeErr := temp.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return false, err
	}
	if err := os.Link(temp.Name(), destination); errors.Is(err, os.ErrExist) {
		return true, nil
	} else if err != nil {
		return false, err
	}
	dir, err := os.Open(directory)
	if err != nil {
		return false, err
	}
	defer dir.Close()
	return false, dir.Sync()
}

func (r repository) get(w http.ResponseWriter, req *http.Request) {
	account, ok := r.authorize(w, req, readData)
	if !ok {
		return
	}
	name := account.name
	id := req.PathValue("id")
	if !reportID.MatchString(id) {
		http.NotFound(w, req)
		return
	}
	content, err := r.read(filepath.Join(r.root, name, id))
	if errors.Is(err, os.ErrNotExist) {
		http.NotFound(w, req)
		return
	}
	if err != nil {
		http.Error(w, "could not read report", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, req, id, time.Time{}, bytes.NewReader(content))
}

func (r repository) getAttestation(w http.ResponseWriter, req *http.Request) {
	account, ok := r.authorize(w, req, readData)
	if !ok {
		return
	}
	name := account.name
	id := req.PathValue("id")
	if !reportID.MatchString(id) {
		http.NotFound(w, req)
		return
	}
	filename := filepath.Join(r.root, name, id)
	if err := r.exists(filename); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			http.NotFound(w, req)
		} else {
			http.Error(w, "could not read report metadata", http.StatusInternalServerError)
		}
		return
	}
	content, err := r.read(filename + ".dsse")
	if errors.Is(err, os.ErrNotExist) {
		http.NotFound(w, req)
		return
	}
	if err != nil {
		http.Error(w, "could not read report attestation", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, req, id+".dsse", time.Time{}, bytes.NewReader(content))
}
