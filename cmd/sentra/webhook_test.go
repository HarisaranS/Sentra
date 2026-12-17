package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type webhookTestTransport func(*http.Request) (*http.Response, error)

func (f webhookTestTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestWaiverWebhookSignsMinimalStablePayload(t *testing.T) {
	key := make([]byte, 32)
	ids := make(chan string, 2)
	client := &http.Client{Transport: webhookTestTransport(func(req *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(req.Body)
		signature := hmac.New(sha256.New, key)
		signature.Write(body)
		if err != nil || req.Method != http.MethodPost || strings.Contains(string(body), "private context") ||
			req.Header.Get("X-Sentra-Signature") != "sha256="+hex.EncodeToString(signature.Sum(nil)) {
			t.Error("unexpected webhook request")
		}
		ids <- req.Header.Get("Idempotency-Key")
		return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
	})}
	data := []byte(fmt.Sprintf(`{"reminders":[{"id":%q,"expires_at":%q,"reason":"private context"}]}`,
		strings.Repeat("a", 64), time.Now().Add(time.Hour).UTC().Format(time.RFC3339)))
	for range 2 {
		if err := publishWaiverReminders(context.Background(), client, "https://receiver.example.test", key, data); err != nil {
			t.Fatal(err)
		}
	}
	first, second := <-ids, <-ids
	if len(first) != 64 || first != second {
		t.Fatalf("unstable webhook key: %q and %q", first, second)
	}
	if err := publishWaiverReminders(context.Background(), client, "http://example.test", key, data); err == nil {
		t.Fatal("plaintext endpoint accepted")
	}
}

func TestWebhookDispatchRoutesOnlySubscribedEvents(t *testing.T) {
	root := t.TempDir()
	key := filepath.Join(root, "key")
	config := filepath.Join(root, "config")
	event := filepath.Join(root, "event")
	for name, data := range map[string]string{
		key: strings.Repeat("a", 64),
		config: fmt.Sprintf(`{"subscriptions":[
			{"url":"https://unused.example.test","key_file":"/missing","events":["waiver.expiring"]},
			{"url":"https://selected.example.test/path","key_file":%q,"events":["scan.completed"]}
		]}`, key),
		event: `{"type":"scan.completed","id":"scan-1","data":{"status":"complete"}}`,
	} {
		if err := os.WriteFile(name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	calls := 0
	client := webhookHTTPClient(webhookTestTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		body, err := io.ReadAll(req.Body)
		if err != nil || req.URL.Hostname() != "selected.example.test" ||
			!strings.Contains(string(body), `"type":"scan.completed"`) || req.Header.Get("Authorization") != "" {
			t.Fatalf("unexpected webhook: %s %s", req.URL, body)
		}
		return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
	}))
	if err := dispatchWebhook(context.Background(), client, config, event); err != nil || calls != 1 {
		t.Fatalf("unexpected dispatch result: calls=%d err=%v", calls, err)
	}
	if err := os.WriteFile(event, []byte(`{"type":"scan.completed","id":"1","data":{},"url":"https://injected.example.test"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := dispatchWebhook(context.Background(), client, config, event); err == nil || calls != 1 {
		t.Fatalf("event overrode subscription routing: calls=%d err=%v", calls, err)
	}
}
