package scan

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type feedTransport func(*http.Request) (*http.Response, error)

func (f feedTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func feedZIP(t *testing.T, content string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	entry, err := writer.Create("TEST.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(entry, content); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func TestSyncSnapshotAndFailedRefresh(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "db.json")
	goZIP := feedZIP(t, `{"id":"GO-TEST-01","affected":[{"package":{"ecosystem":"Go","name":"example.com/module"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.1.0"}]}]}]}`)
	npmZIP := feedZIP(t, `{"id":"NPM-TEST-01","affected":[{"package":{"ecosystem":"npm","name":"demo"},"versions":["1.0.0"]}]}`)
	failGo := false
	client := &http.Client{Transport: feedTransport(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "storage.googleapis.com" || request.URL.Scheme != "https" {
			t.Fatalf("unexpected advisory URL: %s", request.URL)
		}
		var data []byte
		switch request.URL.Path {
		case "/osv-vulnerabilities/Go/all.zip":
			if failGo {
				return nil, errors.New("upstream unavailable")
			}
			data = goZIP
		case "/osv-vulnerabilities/npm/all.zip":
			data = npmZIP
		default:
			t.Fatalf("unexpected advisory path: %s", request.URL.Path)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(len(data))}, nil
	})}
	options := SyncOptions{Output: filename, Ecosystems: []string{"npm", "Go"}}
	if err := syncAdvisories(context.Background(), options, client); err != nil {
		t.Fatal(err)
	}
	result := Result{Packages: []Package{
		{Ecosystem: "npm", Name: "demo", Version: "1.0.0"},
		{Ecosystem: "go", Name: "example.com/module", Version: "v1.0.0"},
		{Ecosystem: "go", Name: "example.com/module", Version: "1.1.0"},
	}}
	if err := MatchAdvisories(&result, AdvisoryOptions{Path: filename, MaxAge: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 2 || result.AdvisorySyncedAt == nil {
		t.Fatalf("unexpected report: %+v", result)
	}
	before, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	failGo = true
	if err := syncAdvisories(context.Background(), options, client); err == nil {
		t.Fatal("expected refresh failure")
	}
	after, err := os.ReadFile(filename)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("failed refresh changed the active snapshot: %v", err)
	}
	if err := matchAdvisoryData(&Result{}, []byte(`{"schema_version":1,"advisories":[],"synced_at":"2000-01-01T00:01:00Z"}`), AdvisoryOptions{MaxAge: time.Hour}); err == nil || !strings.Contains(err.Error(), "older") {
		t.Fatalf("stale snapshot was not rejected: %v", err)
	}
}
