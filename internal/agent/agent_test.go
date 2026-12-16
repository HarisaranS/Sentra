package agent

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testTransport func(*http.Request) (*http.Response, error)

func (f testTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestDurableSpoolWaitsForExactAcknowledgement(t *testing.T) {
	root := t.TempDir()
	token := strings.Repeat("s", 32)
	tokenFile := filepath.Join(root, "token")
	if err := os.WriteFile(tokenFile, []byte(token), 0600); err != nil {
		t.Fatal(err)
	}
	spool := filepath.Join(root, "spool")
	if err := os.Mkdir(spool, 0700); err != nil {
		t.Fatal(err)
	}
	config := Config{Spool: spool, TokenFile: tokenFile}
	body := []byte(`{"host":"node"}`)
	if err := enqueue(spool, event{time.Now(), body, []byte("fake-signed-envelope")}); err != nil {
		t.Fatal(err)
	}
	status := http.StatusServiceUnavailable
	reply := "{}"
	client := &http.Client{Transport: testTransport(func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("Authorization") != "Bearer "+token || req.Header.Get("Sentra-Attestation") == "" {
			t.Fatal("expected scoped token and signed envelope")
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(reply))}, nil
	})}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	const endpoint = "https://example.test/v1/runtime-captures"
	if _, err := flush(context.Background(), client, endpoint, config, logger); err == nil {
		t.Fatal("the transient HTTP failure was hidden")
	}
	status = http.StatusCreated
	if _, err := flush(context.Background(), client, endpoint, config, logger); err == nil {
		t.Fatal("a response without exact digest was accepted")
	}
	if paths, err := queued(spool); err != nil || len(paths) != 1 {
		t.Fatalf("pending event was lost: %v %v", paths, err)
	}
	reply = fmt.Sprintf(`{"id":"%x"}`, sha256.Sum256(body))
	if sent, err := flush(context.Background(), client, endpoint, config, logger); err != nil || sent != 1 {
		t.Fatalf("could not deliver pending event: %d %v", sent, err)
	}
	if paths, err := queued(spool); err != nil || len(paths) != 0 {
		t.Fatalf("acknowledged event still queued: %v %v", paths, err)
	}
}
