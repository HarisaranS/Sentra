package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestJSRHTTPSRefreshIsAtomic(t *testing.T) {
	raw := feedZIP(t, `{"id":"JSR-FEED-01","affected":[{"package":{"name":"@std/path","ecosystem":"JSR"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.2"}]}]}]}`)
	filename := filepath.Join(t.TempDir(), "db.json")
	url := "https://advisories.example/JSR.zip"
	opts := SyncOptions{Output: filename, JSRFeedURL: url, JSRFeedSHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}
	corrupt := false
	client := &http.Client{Transport: feedTransport(func(request *http.Request) (*http.Response, error) {
		if request.URL.String() != url {
			t.Fatal(request.URL)
		}
		data := raw
		if corrupt {
			data = []byte("corrupt")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(len(data))}, nil
	})}
	if err := syncAdvisories(context.Background(), opts, client); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	result := Result{Packages: []Package{{Ecosystem: "jsr", Name: "@std/path", Version: "1.0.1"}}}
	if err = matchAdvisoryData(&result, before, AdvisoryOptions{}); err != nil || len(*result.Vulnerabilities) != 1 || result.AdvisorySyncedAt == nil {
		t.Fatalf("unexpected JSR snapshot: %+v %v", result, err)
	}
	corrupt = true
	if err = syncAdvisories(context.Background(), opts, client); err == nil {
		t.Fatal("accepted corrupted feed")
	}
	after, err := os.ReadFile(filename)
	if err != nil || !bytes.Equal(after, before) {
		t.Fatalf("failed JSR refresh changed snapshot: %v", err)
	}
}
