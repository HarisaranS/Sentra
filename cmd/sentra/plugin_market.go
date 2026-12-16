package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"sentra/internal/evidence"
)

const (
	pluginCatalogLimit = 128 << 10
	pluginProofLimit   = 16 << 10
	pluginModuleLimit  = 1 << 20
)

var marketDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)
var marketRelease = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

type pluginCatalog struct {
	Schema    int               `json:"schema_version"`
	Publisher string            `json:"publisher,omitempty"`
	Release   string            `json:"release,omitempty"`
	Plugins   map[string]string `json:"plugins"`
}

func runPluginMarket(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(stdout, "Usage: sentra plugin-market <publish|serve|inspect|install|fingerprint|onboard|admit|withdraw|revoke|status> [options]")
		if len(args) != 0 {
			return 0
		}
		return 2
	}
	command := args[0]
	switch command {
	case "fingerprint", "onboard", "admit", "withdraw", "revoke", "status":
		return runPluginMarketAdmin(ctx, command, args[1:], stdout, stderr)
	}
	flags := flag.NewFlagSet("sentra plugin-market "+command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	var root, publisher, release, address, key, source, digest, id, destination, cert, origin string
	var managed bool
	var adminConfig string
	if command == "publish" || command == "serve" {
		flags.StringVar(&root, "root", "", "local marketplace directory")
	}
	if command != "serve" {
		flags.StringVar(&publisher, "publisher", "", "publisher identifier")
		flags.StringVar(&release, "release", "", "release identifier")
	}
	switch command {
	case "publish":
		flags.StringVar(&source, "source", "", "directory containing policy WASM modules")
		flags.StringVar(&key, "key", "", "publisher Ed25519 private PEM key")
	case "serve":
		flags.BoolVar(&managed, "managed", false, "serve only operator-admitted releases from active publishers")
		flags.StringVar(&adminConfig, "admin-config", "", "enable remote administration with a client CA and pinned operator certificates")
		flags.StringVar(&address, "listen", "127.0.0.1:8444", "HTTPS listen address")
		flags.StringVar(&cert, "tls-cert", "", "TLS certificate")
		flags.StringVar(&key, "tls-key", "", "TLS private key")
	case "install", "inspect":
		flags.StringVar(&origin, "url", "", "marketplace HTTPS base URL")
		flags.StringVar(&key, "key", "", "trusted publisher Ed25519 public PEM key")
		flags.StringVar(&digest, "catalog-sha256", "", "expected SHA-256 of the signed catalog")
		if command == "install" {
			flags.StringVar(&id, "plugin", "", "plugin identifier to install")
			flags.StringVar(&destination, "destination", "", "new local plugin directory")
		}
	default:
		fmt.Fprintln(stderr, "Unknown plugin-market command.")
		return 2
	}

	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 || key == "" {
		fmt.Fprintln(stderr, "Expected a key and named options.")
		return 2
	}
	if command != "serve" && (!pluginID.MatchString(publisher) || !marketRelease.MatchString(release)) {
		fmt.Fprintln(stderr, "Invalid plugin publisher or release identifier.")
		return 2
	}

	var err error
	switch command {
	case "publish":
		if root == "" || source == "" {
			err = errors.New("publication requires a marketplace root and source directory")
			break
		}
		var pin string
		pin, err = publishPluginRelease(ctx, root, source, key, publisher, release)
		if err == nil {
			_, err = fmt.Fprintln(stdout, pin)
		}
	case "serve":
		if root == "" || cert == "" {
			err = errors.New("serving requires a marketplace root and TLS certificate")
			break
		}
		err = servePluginMarket(ctx, root, address, cert, key, managed, adminConfig)
	case "inspect", "install":
		if command == "install" && (!marketDigest.MatchString(digest) || !pluginID.MatchString(id) || destination == "") {
			err = errors.New("installation requires a catalog SHA-256, plugin ID, and new destination directory")
			break
		}
		client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
		err = fetchPluginRelease(ctx, client, origin, publisher, release, key, digest, id, destination, stdout)
	}
	if err != nil {
		fmt.Fprintf(stderr, "sentra: %q\n", err.Error())
		return 2
	}
	return 0
}

func publishPluginRelease(ctx context.Context, root, source, keyFile, publisher, release string) (pin string, err error) {
	key, err := evidence.ReadReportPrivateKey(keyFile)
	if err != nil {
		return "", err
	}
	defer clear(key)
	directory, err := os.Open(source)
	if err != nil {
		return "", err
	}
	defer directory.Close()
	entries, err := directory.ReadDir(257)
	if err != nil && err != io.EOF {
		return "", err
	}
	if len(entries) == 0 || len(entries) > 256 {
		return "", errors.New("plugin release source must contain 1 to 256 WASM modules")
	}
	parent := filepath.Join(root, publisher)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return "", err
	}
	err = stagePluginDirectory(filepath.Join(parent, release), func(stage string) error {
		index := pluginCatalog{Schema: 1, Publisher: publisher, Release: release, Plugins: make(map[string]string)}
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			name := entry.Name()
			id, ok := strings.CutSuffix(name, ".wasm")
			if !ok || !pluginID.MatchString(id) || !entry.Type().IsRegular() {
				return errors.New("plugin source must contain only regular ID.wasm files")
			}
			module, err := readPublisherFile(filepath.Join(source, name), pluginModuleLimit, false)
			if err != nil {
				return err
			}
			if _, err := evaluateWASM(ctx, module, [4]uint64{}); err != nil {
				return fmt.Errorf("plugin %q: %w", id, err)
			}
			index.Plugins[id] = fmt.Sprintf("%x", sha256.Sum256(module))
			if err := os.WriteFile(filepath.Join(stage, name), module, 0600); err != nil {
				return err
			}
		}
		raw, err := json.Marshal(index)
		if err != nil {
			return err
		}
		var proof bytes.Buffer
		if err := evidence.SignBytes(&proof, "catalog.json", raw, key, time.Now()); err != nil {
			return err
		}
		pin = fmt.Sprintf("%x", sha256.Sum256(raw))
		return writePluginCatalog(stage, raw, proof.Bytes())
	})
	return pin, err
}

func stagePluginDirectory(destination string, write func(string) error) error {
	if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
		return errors.New("plugin destination must not already exist")
	}
	stage, err := os.MkdirTemp(filepath.Dir(destination), ".sentra-plugin-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err := write(stage); err != nil {
		return err
	}
	return os.Rename(stage, destination)
}

func writePluginCatalog(directory string, catalog, proof []byte) error {
	if err := os.WriteFile(filepath.Join(directory, "catalog.json"), catalog, 0600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(directory, "catalog.dsse"), proof, 0600)
}

func fetchPluginRelease(ctx context.Context, client *http.Client, address, publisher, release, keyFile, pin, id, destination string, stdout io.Writer) error {
	base, err := url.Parse(address)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" || base.User != nil ||
		base.Fragment != "" || base.RawQuery != "" || base.ForceQuery || base.RawPath != "" {
		return errors.New("marketplace URL must be HTTPS without credentials, query, or fragment")
	}
	if pin != "" && !marketDigest.MatchString(pin) {
		return errors.New("invalid catalog SHA-256")
	}
	key, err := evidence.ReadReportPublicKey(keyFile)
	if err != nil {
		return err
	}
	releaseURL := base.JoinPath("v1", publisher, release)
	raw, err := readMarketObject(ctx, client, releaseURL.JoinPath("catalog.json"), pluginCatalogLimit)
	if err != nil {
		return err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	if pin != "" && pin != digest {
		return errors.New("plugin catalog SHA-256 does not match its pin")
	}
	proof, err := readMarketObject(ctx, client, releaseURL.JoinPath("catalog.dsse"), pluginProofLimit)
	if err != nil {
		return err
	}
	index, err := verifiedMarketCatalog(raw, proof, key, digest, publisher, release)
	if err != nil {
		return err
	}
	if id != "" {
		if index.Plugins[id] == "" {
			return errors.New("plugin is outside the signed release")
		}
		filename := id + ".wasm"
		module, err := readMarketObject(ctx, client, releaseURL.JoinPath(filename), pluginModuleLimit)
		if err != nil {
			return err
		}
		if fmt.Sprintf("%x", sha256.Sum256(module)) != index.Plugins[id] {
			return errors.New("downloaded plugin does not match signed catalog digest")
		}
		if _, err := evaluateWASM(ctx, module, [4]uint64{}); err != nil {
			return err
		}
		if err := stagePluginDirectory(destination, func(stage string) error {
			if err := writePluginCatalog(stage, raw, proof); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(stage, filename), module, 0600)
		}); err != nil {
			return err
		}
	}
	return json.NewEncoder(stdout).Encode(struct {
		Digest  string        `json:"catalog_sha256"`
		Catalog pluginCatalog `json:"catalog"`
	}{digest, index})
}

func verifiedMarketCatalog(raw, proof []byte, key ed25519.PublicKey, digest, publisher, release string) (pluginCatalog, error) {
	if err := evidence.VerifyReportEnvelope(digest, proof, key); err != nil {
		return pluginCatalog{}, errors.New("marketplace catalog signature did not verify")
	}
	var index pluginCatalog
	if json.Unmarshal(raw, &index) != nil || index.Schema != 1 || index.Publisher != publisher ||
		index.Release != release || len(index.Plugins) == 0 || len(index.Plugins) > 256 {
		return pluginCatalog{}, errors.New("signed catalog does not match the requested publisher and release")
	}
	for plugin, hash := range index.Plugins {
		if !pluginID.MatchString(plugin) || !marketDigest.MatchString(hash) {
			return pluginCatalog{}, errors.New("invalid signed plugin identity or digest")
		}
	}
	return index, nil
}

func readMarketObject(ctx context.Context, client *http.Client, address *url.URL, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address.String(), nil)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.ContentLength > limit {
		return nil, fmt.Errorf("marketplace object unavailable or oversized (HTTP %d)", response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || len(raw) == 0 || int64(len(raw)) > limit {
		return nil, errors.New("could not read bounded marketplace object")
	}
	return raw, nil
}

func servePluginMarket(ctx context.Context, directory, address, cert, key string, managed bool, adminConfig string) error {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13}
	var admin *marketRemoteAdmin
	if adminConfig != "" {
		if !managed {
			return errors.New("remote administration requires --managed")
		}
		var err error
		admin, err = loadMarketRemoteAdmin(adminConfig)
		if err != nil {
			return err
		}
		tlsConfig = admin.tls
	}
	if managed {
		for _, name := range []string{marketApproved, marketPublishers} {
			if err := os.MkdirAll(filepath.Join(directory, name), 0700); err != nil {
				return err
			}
		}
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer root.Close()
	handler := pluginMarketHandler(root)
	if managed {
		approved, err := root.OpenRoot(marketApproved)
		if err != nil {
			return err
		}
		defer approved.Close()
		handler = marketHandler(approved, func(publisher, release string) bool {
			return managedMarketVisible(root, publisher, release)
		})
	}
	writeTimeout := 15 * time.Second
	if admin != nil {
		writeTimeout = 30 * time.Second
		mux := http.NewServeMux()
		mux.Handle("/admin/", admin.routes(directory))
		mux.Handle("/", handler)
		handler = mux
	}
	server := http.Server{Addr: address, Handler: handler, TLSConfig: tlsConfig,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second, WriteTimeout: writeTimeout, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	shutdown := make(chan error, 1)
	stop := context.AfterFunc(ctx, func() {
		deadline, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		err := server.Shutdown(deadline)
		if err != nil {
			_ = server.Close()
		}
		shutdown <- err
	})
	defer stop()
	err = server.ListenAndServeTLS(cert, key)
	if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
		return <-shutdown
	}
	return err
}

func pluginMarketHandler(root *os.Root) http.Handler {
	return marketHandler(root, func(_, _ string) bool { return true })
}

func marketHandler(root *os.Root, visible func(string, string) bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		directory, err := root.Open(".")
		if err == nil {
			defer directory.Close()
			_, err = directory.ReadDir(1)
		}
		if err != nil && !errors.Is(err, io.EOF) {
			http.Error(w, "marketplace storage unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /v1/releases", func(w http.ResponseWriter, r *http.Request) {
		releases, err := listMarketReleases(root, visible)
		if err != nil {
			http.Error(w, "marketplace listing unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(releases)
	})
	mux.HandleFunc("GET /v1/{publisher}/{release}/{object}", func(w http.ResponseWriter, r *http.Request) {
		publisher, release, object := r.PathValue("publisher"), r.PathValue("release"), r.PathValue("object")
		if !pluginID.MatchString(publisher) || !marketRelease.MatchString(release) || !visible(publisher, release) {
			http.NotFound(w, r)
			return
		}
		var limit int64
		switch object {
		case "catalog.json":
			limit = pluginCatalogLimit
		case "catalog.dsse":
			limit = pluginProofLimit
		default:
			id, wasm := strings.CutSuffix(object, ".wasm")
			if !wasm || !pluginID.MatchString(id) {
				http.NotFound(w, r)
				return
			}
			limit = pluginModuleLimit
		}
		name := path.Join(publisher, release, object)
		info, err := root.Lstat(name)
		if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
			http.NotFound(w, r)
			return
		}
		file, err := root.Open(name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer file.Close()
		current, err := file.Stat()
		if err != nil || !os.SameFile(info, current) || current.Size() != info.Size() {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.ServeContent(w, r, object, current.ModTime(), io.NewSectionReader(file, 0, current.Size()))
	})
	return mux
}

func listMarketReleases(root *os.Root, visible func(string, string) bool) ([]string, error) {
	list := []string{}
	publishers, err := marketDirectories(root, ".", 256)
	if err != nil {
		return nil, err
	}
	for _, publisher := range publishers {
		if !pluginID.MatchString(publisher) {
			continue
		}
		releases, err := marketDirectories(root, publisher, 256)
		if err != nil {
			return nil, err
		}
		for _, release := range releases {
			if !marketRelease.MatchString(release) || !visible(publisher, release) {
				continue
			}
			if len(list) >= 4096 {
				return nil, errors.New("marketplace listing exceeds release limit")
			}
			list = append(list, publisher+"/"+release)
		}
	}
	slices.Sort(list)
	return list, nil
}

func marketDirectories(root *os.Root, name string, limit int) ([]string, error) {
	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	entries, err := file.ReadDir(limit + 1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(entries) > limit {
		return nil, errors.New("marketplace directory exceeds listing limit")
	}
	var directories []string
	for _, entry := range entries {
		if entry.IsDir() {
			directories = append(directories, entry.Name())
		}
	}
	return directories, nil
}
