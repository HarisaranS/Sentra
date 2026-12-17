package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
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
