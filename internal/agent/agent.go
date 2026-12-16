// Package agent manages continuous collection and delivery for a single enrolled host.
package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"sentra/internal/evidence"
	"sentra/internal/runtimeobs"
)

const (
	maxQueue   = 32
	maxCapture = 2 << 20
	maxEvent   = 2 * maxCapture
	maxAge     = 24 * time.Hour
)

type Config struct {
	ManagedTenant string   `json:"managed_tenant,omitempty"`
	Host          string   `json:"host"`
	Server        string   `json:"server"`
	CA            string   `json:"ca"`
	ClientCert    string   `json:"client_cert"`
	ClientKey     string   `json:"client_key"`
	TokenFile     string   `json:"token_file"`
	SigningKey    string   `json:"signing_key"`
	Spool         string   `json:"spool"`
	Mode          string   `json:"mode"`
	CaptureSec    int      `json:"capture_seconds"`
	IntervalSec   int      `json:"interval_seconds"`
	Targets       []Target `json:"targets"`
}

type Target struct {
	PIDFile string `json:"pid_file"`
	Digest  string `json:"executable_sha256"`
}

type event struct {
	CapturedAt time.Time `json:"captured_at"`
	Body       []byte    `json:"body"`
	Proof      []byte    `json:"proof"`
}

func LoadConfig(filename string) (Config, error) {
	raw, err := readRegular(filename, 64<<10)
	if err != nil {
		return Config{}, err
	}
	var config Config
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&config) != nil || decoder.Decode(new(any)) != io.EOF {
		return Config{}, errors.New("invalid runtime agent configuration")
	}
	base := filepath.Dir(filename)
	resolve := func(path *string) {
		if *path != "" && !filepath.IsAbs(*path) {
			*path = filepath.Join(base, *path)
		}
	}
	for _, path := range []*string{&config.CA, &config.ClientCert, &config.ClientKey, &config.TokenFile, &config.SigningKey, &config.Spool} {
		resolve(path)
	}
	for i := range config.Targets {
		resolve(&config.Targets[i].PIDFile)
	}
	return config, config.validate()
}

var managedTenantID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

func (config Config) validate() error {
	if !runtimeobs.ValidHost(config.Host) || (config.Mode != "ebpf" && config.Mode != "proc") ||
		config.CaptureSec < 1 || config.CaptureSec > 300 || config.IntervalSec < config.CaptureSec ||
		config.IntervalSec > 3600 || len(config.Targets) == 0 || len(config.Targets) > 16 {
		return errors.New("expected a valid host, mode, capture and polling intervals, and 1 to 16 targets")
	}
	for _, target := range config.Targets {
		if target.PIDFile == "" || !runtimeobs.ValidDigest(target.Digest) {
			return errors.New("each managed target needs a PID file and a pinned executable SHA-256")
		}
	}
	_, err := endpoint(config.Server)
	if err != nil {
		return err
	}
	if config.CA == "" || config.ClientCert == "" || config.ClientKey == "" ||
		(config.ManagedTenant == "" && config.TokenFile == "") || config.SigningKey == "" || config.Spool == "" {
		return errors.New("agent requires CA, client credentials, signing key, spool directory, and a token for static mode")
	}
	if config.ManagedTenant != "" && (!managedTenantID.MatchString(config.ManagedTenant) || config.TokenFile != "") {
		return errors.New("managed mode requires a valid tenant and certificate-only authentication")
	}
	return nil
}

func endpoint(server string) (string, error) {
	parsed, err := url.Parse(server)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil ||
		parsed.Fragment != "" || parsed.RawQuery != "" || parsed.ForceQuery || (parsed.Path != "" && parsed.Path != "/") {
		return "", errors.New("server must be an HTTPS origin without credentials, path, query, or fragment")
	}
	parsed.Path = "/v1/runtime-captures"
	return parsed.String(), nil
}

func Run(ctx context.Context, config Config, once bool, logger *slog.Logger) error {
	addr, err := endpoint(config.Server)
	if err != nil {
		return err
	}
	if err := config.validate(); err != nil {
		return err
	}
	lease, err := lockSpool(config.Spool)
	if err != nil {
		return err
	}
	defer lease.Close()
	client, err := newClient(config)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	key, err := evidence.ReadReportPrivateKey(config.SigningKey)
	if err != nil {
		return err
	}
	defer clear(key)
	var policyURL string
	if config.ManagedTenant != "" {
		base := strings.TrimSuffix(addr, "/v1/runtime-captures") + "/v1/managed/" + config.ManagedTenant + "/" + config.Host
		addr, policyURL = base+"/runtime-captures", base+"/policy"
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		active := config
		if policyURL != "" {
			policy, policyErr := fetchPolicy(ctx, client, policyURL)
			if policyErr == nil {
				active, policyErr = narrowConfig(config, policy)
			}
			if policyErr != nil || !policy.Enabled {
				if policyErr != nil {
					logger.Warn("managed collection suspended", "error", policyErr)
				}
				if once {
					return policyErr
				}
				if err := waitInterval(ctx, active.IntervalSec); err != nil {
					return err
				}
				continue
			}
		}
		var published int
		var retryErr error
		if published, retryErr = flush(ctx, client, addr, config, logger); retryErr != nil {
			logger.Warn("runtime delivery deferred", "error", retryErr)
		}
		queue, err := queued(config.Spool)
		if err != nil {
			return err
		}
		var cycleErr error
		if len(queue) >= maxQueue {
			cycleErr = errors.New("runtime queue is full; collecting pauses until delivery succeeds")
		} else {
			capture, err := collect(ctx, active)
			if err != nil {
				logger.Warn("runtime collection was partial or unavailable", "error", err)
			}
			if len(capture.Observations) == 0 {
				cycleErr = err
			} else {
				body, err := json.Marshal(capture)
				if err != nil {
					return err
				}
				var proof bytes.Buffer
				if err := evidence.SignBytes(&proof, "runtime-capture.json", body, key, time.Now()); err != nil {
					return err
				}
				if err := enqueue(config.Spool, event{CapturedAt: capture.CapturedAt, Body: body, Proof: proof.Bytes()}); err != nil {
					return err
				}
				if retryErr == nil {
					var sent int
					sent, retryErr = flush(ctx, client, addr, config, logger)
					published += sent
				}
				if err := ctx.Err(); err != nil {
					return err
				}
			}
		}
		if published > 0 {
			logger.Info("runtime captures delivered", "count", published)
		}
		if once {
			return errors.Join(cycleErr, retryErr)
		}
		if cycleErr != nil {
			logger.Warn("runtime collection deferred", "error", cycleErr)
		}
		if err := waitInterval(ctx, active.IntervalSec); err != nil {
			return err
		}
	}
}

func waitInterval(ctx context.Context, seconds int) error {
	timer := time.NewTimer(time.Duration(seconds) * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func narrowConfig(config Config, policy runtimeobs.ManagedPolicy) (Config, error) {
	config.IntervalSec = max(config.IntervalSec, policy.Interval)
	if !policy.Enabled {
		return config, nil
	}
	targets := make([]Target, 0, len(config.Targets))
	for _, target := range config.Targets {
		if slices.Contains(policy.Digests, target.Digest) {
			targets = append(targets, target)
		}
	}
	if len(targets) == 0 {
		return config, errors.New("managed policy selects no locally pinned runtime targets")
	}
	config.Targets = targets
	return config, nil
}

func fetchPolicy(ctx context.Context, client *http.Client, address string) (runtimeobs.ManagedPolicy, error) {
	var policy runtimeobs.ManagedPolicy
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return policy, err
	}
	response, err := client.Do(req)
	if err != nil {
		return policy, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return policy, fmt.Errorf("managed policy endpoint returned HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, (16<<10)+1))
	if err != nil || len(body) > 16<<10 || json.Unmarshal(body, &policy) != nil {
		return policy, errors.New("invalid managed policy response")
	}
	return policy, policy.Validate()
}

func newClient(config Config) (*http.Client, error) {
	cert, err := tls.LoadX509KeyPair(config.ClientCert, config.ClientKey)
	if err != nil {
		return nil, err
	}
	pem, err := readRegular(config.CA, 1<<20)
	if err != nil {
		return nil, err
	}
	ca := x509.NewCertPool()
	if !ca.AppendCertsFromPEM(pem) {
		return nil, errors.New("agent CA file contains no certificates")
	}
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: ca, Certificates: []tls.Certificate{cert}},
			TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 15 * time.Second,
		},
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func collect(ctx context.Context, config Config) (runtimeobs.FleetCapture, error) {
	var pids []int
	var failures []error
	pins := make(map[int]string)
	for _, target := range config.Targets {
		raw, err := readRegular(target.PIDFile, 64)
		value, parseErr := strconv.Atoi(strings.TrimSpace(string(raw)))
		if err != nil || parseErr != nil || value <= 0 || pins[value] != "" {
			failures = append(failures, fmt.Errorf("unavailable, invalid, or duplicate PID from %q", target.PIDFile))
			continue
		}
		pids = append(pids, value)
		pins[value] = target.Digest
	}
	if len(pids) == 0 {
		return runtimeobs.FleetCapture{}, errors.Join(failures...)
	}
	capture, err := runtimeobs.CaptureFleetNode(ctx, config.Host, pids, runtimeobs.Options{
		Mode: config.Mode, Duration: time.Duration(config.CaptureSec) * time.Second, ExecutablePins: pins,
	})
	capture.Failed += len(failures)
	return capture, errors.Join(err, errors.Join(failures...))
}

func queued(directory string) ([]string, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, entry := range entries {
		if entry.Type().IsRegular() && strings.HasSuffix(entry.Name(), ".capture") {
			paths = append(paths, filepath.Join(directory, entry.Name()))
		}
	}
	slices.Sort(paths)
	return paths, nil
}

func enqueue(directory string, item event) error {
	raw, err := json.Marshal(item)
	if err != nil || len(raw) > maxEvent || len(item.Body) > maxCapture {
		return errors.New("runtime event exceeds the spool record size limit")
	}
	id := sha256.Sum256(item.Body)
	final := filepath.Join(directory, fmt.Sprintf("%020d-%x.capture", item.CapturedAt.UnixNano(), id))
	file, err := os.CreateTemp(directory, ".pending-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(raw)
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := os.Link(file.Name(), final); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return syncDirectory(directory)
}

func flush(ctx context.Context, client *http.Client, addr string, config Config, logger *slog.Logger) (int, error) {
	paths, err := queued(config.Spool)
	if err != nil {
		return 0, err
	}
	if len(paths) == 0 {
		return 0, nil
	}
	var token string
	if config.ManagedTenant == "" {
		tokenBytes, err := readRegular(config.TokenFile, 4096)
		if err != nil {
			return 0, err
		}
		defer clear(tokenBytes)
		token = strings.TrimSpace(string(tokenBytes))
		if len(token) < 32 || len(token) > 256 || strings.ContainsAny(token, " \r\n\t") {
			return 0, errors.New("runtime token file contains an invalid bearer token")
		}
	}
	sent := 0
	for _, filename := range paths {
		raw, err := readRegular(filename, maxEvent)
		if err != nil {
			return sent, err
		}
		var item event
		if json.Unmarshal(raw, &item) != nil || item.CapturedAt.IsZero() || len(item.Body) == 0 || len(item.Body) > maxCapture ||
			len(item.Proof) == 0 || len(item.Proof) > 9000 {
			return sent, errors.New("invalid runtime event in the local spool")
		}
		if time.Since(item.CapturedAt) >= maxAge-time.Minute {
			logger.Warn("expired runtime capture removed from the delivery queue")
		} else {
			if err := send(ctx, client, addr, token, item); err != nil {
				return sent, err
			}
			sent++
		}
		if err := os.Remove(filename); err != nil {
			return sent, err
		}
		if err := syncDirectory(config.Spool); err != nil {
			return sent, err
		}
	}
	return sent, nil
}

func send(ctx context.Context, client *http.Client, addr, token string, item event) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, addr, bytes.NewReader(item.Body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	request.Header.Set("Sentra-Attestation", base64.StdEncoding.EncodeToString(item.Proof))
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusCreated && response.StatusCode != http.StatusOK {
		return fmt.Errorf("runtime endpoint returned HTTP %d", response.StatusCode)
	}
	var acknowledged struct {
		ID string `json:"id"`
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, 4096))
	if decoder.Decode(&acknowledged) != nil || acknowledged.ID != fmt.Sprintf("%x", sha256.Sum256(item.Body)) {
		return errors.New("runtime endpoint did not acknowledge the exact capture digest")
	}
	return nil
}

func readRegular(filename string, maximum int64) ([]byte, error) {
	info, err := os.Stat(filename)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maximum {
		return nil, errors.New("expected a bounded regular agent input file")
	}
	file, err := openAgentInput(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	final, err := file.Stat()
	if err != nil || !final.Mode().IsRegular() || !os.SameFile(info, final) {
		return nil, errors.New("agent input changed during open")
	}
	raw, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if int64(len(raw)) > maximum {
		return nil, errors.New("agent input exceeds size limit")
	}
	return raw, err
}

func syncDirectory(directory string) error {
	file, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer file.Close()
	return file.Sync()
}
