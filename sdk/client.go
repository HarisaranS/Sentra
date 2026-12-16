// Package sdk implements Sentra's mutual-TLS project inventory API.
package sdk

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const maxReportBytes = 16 << 20

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
var scanPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

type Client struct {
	origin string
	token  string
	http   *http.Client
}

type Project struct{ Team, ID string }

type Team struct {
	Name     string            `json:"name"`
	Projects map[string]string `json:"projects"`
}

type Organization struct {
	ID    string          `json:"id"`
	Name  string          `json:"name"`
	Teams map[string]Team `json:"teams"`
}

type Asset struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Reference string `json:"reference"`
}

type Scan struct {
	ID         string    `json:"id"`
	Asset      string    `json:"asset"`
	Actor      string    `json:"actor"`
	RecordedAt time.Time `json:"recorded_at"`
}

type Finding struct {
	Position int    `json:"position"`
	Kind     string `json:"kind"`
	Rule     string `json:"rule"`
	Path     string `json:"path"`
	Locator  string `json:"locator"`
	Severity string `json:"severity"`
	Risk     *int   `json:"risk"`
	Waiver   string `json:"waiver"`
}

type Page[T any, Cursor string | int] struct {
	Items []T    `json:"items"`
	Next  Cursor `json:"next"`
}

// NewClient constructs a client with a trusted TLS configuration and client certificate.
func NewClient(origin, token string, config *tls.Config) (*Client, error) {
	address, err := url.Parse(origin)
	if err != nil || address.Scheme != "https" || address.Hostname() == "" || address.User != nil ||
		(address.Path != "" && address.Path != "/") || address.RawQuery != "" || address.ForceQuery || address.Fragment != "" ||
		len(token) < 32 || len(token) > 256 || strings.ContainsAny(token, " \r\n\t") ||
		config == nil || config.InsecureSkipVerify || (len(config.Certificates) == 0 && config.GetClientCertificate == nil) {
		return nil, errors.New("Sentra SDK requires an HTTPS origin, bearer token, and verified mutual TLS configuration")
	}
	tlsConfig := config.Clone()
	tlsConfig.MinVersion = max(tlsConfig.MinVersion, tls.VersionTLS13)
	transport := &http.Transport{TLSClientConfig: tlsConfig, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 20 * time.Second}
	return &Client{origin: "https://" + address.Host, token: token, http: &http.Client{
		Transport: transport, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (c *Client) Close() { c.http.CloseIdleConnections() }

func projectPath(project Project, asset, scan string) (string, error) {
	if !idPattern.MatchString(project.Team) || !idPattern.MatchString(project.ID) ||
		(asset != "" && !idPattern.MatchString(asset)) || (scan != "" && !scanPattern.MatchString(scan)) {
		return "", errors.New("invalid team, project, asset, or scan ID")
	}
	path := "/v1/teams/" + project.Team + "/projects/" + project.ID + "/assets"
	if asset != "" {
		path += "/" + asset + "/scans"
	}
	if scan != "" {
		path += "/" + scan
	}
	return path, nil
}

func (c *Client) json(ctx context.Context, method, path string, body []byte, proof []byte, destination any) error {
	if len(body) > maxReportBytes || len(proof) > 9000 {
		return errors.New("Sentra upload exceeds size limit")
	}
	req, err := http.NewRequestWithContext(ctx, method, c.origin+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if len(proof) > 0 {
		req.Header.Set("Sentra-Attestation", base64.StdEncoding.EncodeToString(proof))
	}
	response, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != 200 && response.StatusCode != 201 {
		return fmt.Errorf("Sentra returned HTTP %d", response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxReportBytes+1))
	if err != nil || len(raw) > maxReportBytes || json.Unmarshal(raw, destination) != nil {
		return errors.New("invalid or oversized Sentra JSON response")
	}
	return nil
}

func (c *Client) Organization(ctx context.Context) (Organization, error) {
	var result Organization
	err := c.json(ctx, http.MethodGet, "/v1/organization", nil, nil, &result)
	return result, err
}

func (c *Client) Assets(ctx context.Context, project Project, after string) (Page[Asset, string], error) {
	var result Page[Asset, string]
	path, err := projectPath(project, "", "")
	if err != nil {
		return result, err
	}
	err = c.json(ctx, http.MethodGet, path+"?"+url.Values{"after": {after}}.Encode(), nil, nil, &result)
	return result, err
}

func (c *Client) PutAsset(ctx context.Context, project Project, asset Asset) (Asset, error) {
	var result Asset
	path, err := projectPath(project, "", "")
	if err != nil || !idPattern.MatchString(asset.ID) {
		return result, errors.New("invalid project or asset")
	}
	body, err := json.Marshal(asset)
	if err != nil {
		return result, err
	}
	err = c.json(ctx, http.MethodPut, path+"/"+asset.ID, body, nil, &result)
	return result, err
}

func (c *Client) Scans(ctx context.Context, project Project, asset, after string) (Page[Scan, string], error) {
	var result Page[Scan, string]
	path, err := projectPath(project, asset, "")
	if err != nil || asset == "" {
		return result, errors.New("invalid project or asset")
	}
	err = c.json(ctx, http.MethodGet, path+"?"+url.Values{"after": {after}}.Encode(), nil, nil, &result)
	return result, err
}

func (c *Client) Upload(ctx context.Context, project Project, asset string, report, attestation []byte) (string, error) {
	path, err := projectPath(project, asset, "")
	if err != nil || asset == "" || len(report) == 0 {
		return "", errors.New("invalid project, asset, or report")
	}
	var result struct {
		ID string `json:"id"`
	}
	err = c.json(ctx, http.MethodPost, path, report, attestation, &result)
	return result.ID, err
}

func (c *Client) Findings(ctx context.Context, project Project, asset, scan, kind string, after int) (Page[Finding, int], error) {
	var result Page[Finding, int]
	path, err := projectPath(project, asset, scan)
	if err != nil || asset == "" || scan == "" {
		return result, errors.New("invalid project, asset, or scan")
	}
	query := url.Values{"after": {strconv.Itoa(after)}, "kind": {kind}}
	err = c.json(ctx, http.MethodGet, path+"/findings?"+query.Encode(), nil, nil, &result)
	return result, err
}
