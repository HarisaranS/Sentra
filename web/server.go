// Package web serves the local Sentra report viewer and scan dashboard.
package web

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"sentra/internal/report"
	"sentra/internal/scan"
)

//go:embed index.html viewer.css viewer.js
var assets embed.FS

var githubRepository = regexp.MustCompile(`^https://github\.com/([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9_.-]{1,100})/?$`)

func repositoryURL(input string) (string, bool) {
	parts := githubRepository.FindStringSubmatch(strings.TrimSpace(input))
	if parts == nil {
		return "", false
	}
	name := strings.TrimSuffix(parts[2], ".git")
	if name == "" || name == "." || name == ".." {
		return "", false
	}
	return "https://github.com/" + parts[1] + "/" + name + ".git", true
}

// Serve listens on a fixed loopback origin. The database path is supplied by the
// local operator and cannot be changed through browser requests.
type scanRunner func(context.Context, []string, io.Writer, io.Writer) int

func Serve(ctx context.Context, db string, output io.Writer, run scanRunner) error {
	const addr = "127.0.0.1:8765"
	server := &http.Server{
		Addr: addr, Handler: handler(addr, db, run), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 6 * time.Minute, IdleTimeout: 30 * time.Second,
		BaseContext: func(_ net.Listener) context.Context { return ctx },
	}
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	fmt.Fprintf(output, "Sentra dashboard: http://%s\n", addr)
	if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func handler(addr, db string, run scanRunner) http.Handler {
	mux := http.NewServeMux()
	for _, path := range []string{"/viewer.css", "/viewer.js"} {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			http.ServeFileFS(w, r, assets, strings.TrimPrefix(path, "/"))
		})
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, assets, "index.html")
	})
	slot := make(chan struct{}, 1)
	mux.HandleFunc("POST /api/scan", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != "http://"+addr || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "Open the dashboard at its local address to run a scan.", http.StatusForbidden)
			return
		}
		var input scanRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF {
			http.Error(w, "Invalid scan request.", http.StatusBadRequest)
			return
		}
		args, repo, err := input.arguments(db)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		select {
		case slot <- struct{}{}:
			defer func() { <-slot }()
		default:
			http.Error(w, "A scan is already running.", http.StatusTooManyRequests)
			return
		}
		timeout := 2 * time.Minute
		if isDockerScan(input.Kind) {
			timeout = 5 * time.Minute
		}
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		if repo != "" {
			clone, cleanup, err := cloneRepository(ctx, repo)
			if err != nil {
				writeScanError(w, ctx, err.Error())
				return
			}
			defer cleanup()
			args[len(args)-1] = clone
		}
		if isDockerScan(input.Kind) {
			archive, cleanup, err := exportDockerImage(ctx, args[len(args)-1], input.Kind == "docker-pull")
			if err != nil {
				writeScanError(w, ctx, err.Error())
				return
			}
			defer cleanup()
			args[len(args)-1] = archive
		}
		var output, diagnostic bytes.Buffer
		if run(ctx, args, &output, &diagnostic) != 0 {
			message := strings.TrimSpace(diagnostic.String())
			if message == "" {
				message = "Sentra could not complete the scan."
			}
			writeScanError(w, ctx, message)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = output.WriteTo(w)

	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		if r.Host != addr {
			http.Error(w, "Unrecognized dashboard address.", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func writeScanError(w http.ResponseWriter, ctx context.Context, message string) {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		http.Error(w, "The scan timed out.", http.StatusGatewayTimeout)
		return
	}
	http.Error(w, message, http.StatusUnprocessableEntity)
}

type scanRequest struct {
	Kind          string `json:"kind"`
	Target        string `json:"target"`
	Ref           string `json:"ref"`
	From          string `json:"from"`
	To            string `json:"to"`
	Platform      string `json:"platform"`
	Namespace     string `json:"namespace"`
	AllNamespaces bool   `json:"allNamespaces"`
}

func (input scanRequest) arguments(db string) ([]string, string, error) {
	target := strings.TrimSpace(input.Target)
	if target == "" || strings.ContainsAny(target, "\x00\r\n") {
		return nil, "", errors.New("Enter a valid scan target.")
	}

	command := input.Kind
	var repo string
	var options []string
	add := func(flag, value string) {
		if value != "" {
			options = append(options, flag+"="+value)
		}
	}
	switch input.Kind {
	case "github":
		var ok bool
		repo, ok = repositoryURL(target)
		if !ok {
			return nil, "", errors.New("Enter a public HTTPS GitHub repository URL.")
		}
		command = "repo"
	case "repo":
		add("--ref", input.Ref)
	case "changes":
		if input.From == "" {
			return nil, "", errors.New("Enter the base Git revision.")
		}
		add("--from", input.From)
		add("--to", input.To)
	case "docker-local", "docker-pull":
		if len(target) > 400 || !dockerReference.MatchString(target) {
			return nil, "", errors.New("Enter a Docker image reference such as frikky/shuffle:app_sdk.")
		}
		command = "image"
	case "image":
		add("--ref", input.Ref)
		add("--platform", input.Platform)
	case "kubernetes-live":
		if input.AllNamespaces && input.Namespace != "" {
			return nil, "", errors.New("Choose a namespace or all namespaces.")
		}
		command = "kubernetes"
		options = append(options, "--live")
		add("--namespace", input.Namespace)
		if input.AllNamespaces {
			options = append(options, "--all-namespaces")
		}
	case "fs", "staged", "rootfs", "vm", "archive", "rpm", "mobile", "binary", "iac", "kubernetes", "sbom":
	default:
		return nil, "", errors.New("Choose a supported scan type.")
	}
	if repo == "" && input.Kind != "kubernetes-live" && !isDockerScan(input.Kind) && !filepath.IsAbs(target) {
		return nil, "", errors.New("Enter an absolute path on the machine running Sentra.")
	}
	add("--db", db)
	args := append([]string{command, "--format=cyclonedx"}, options...)
	return append(args, "--", target), repo, nil
}

func cloneRepository(ctx context.Context, repo string) (string, func(), error) {
	dir, err := os.MkdirTemp("", "sentra-dashboard-")
	if err != nil {
		return "", nil, errors.New("Could not create temporary scan storage.")
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	clone := filepath.Join(dir, "repository.git")
	git := exec.CommandContext(ctx, "git", "-c", "http.followRedirects=false",
		"-c", "credential.helper=", "clone", "--bare", "--depth=1", "--template=", "--", repo, clone)
	git.Dir = dir
	git.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL=https"}
	git.WaitDelay = 2 * time.Second
	if err := git.Run(); err != nil {
		cleanup()
		return "", nil, errors.New("Could not clone the public GitHub repository. Check the URL and network access.")
	}
	return clone, cleanup, nil
}

// WriteScanReport writes a report and SBOM generated from the same scan result.
func WriteScanReport(w io.Writer, _ string, result scan.Result) error {
	var bom bytes.Buffer
	if err := report.Write(&bom, "cyclonedx", result); err != nil {
		return err
	}
	return json.NewEncoder(w).Encode(struct {
		Report scan.Result     `json:"report"`
		SBOM   json.RawMessage `json:"sbom"`
	}{result, bom.Bytes()})
}
