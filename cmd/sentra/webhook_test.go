package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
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

func TestSlackChatWebhookFormatsEventsWithoutGenericSignature(t *testing.T) {
	target, err := url.Parse("https://hooks.slack.com/services/test")
	if err != nil {
		t.Fatal(err)
	}
	client := webhookHTTPClient(webhookTestTransport(func(req *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(req.Body)
		if err != nil || req.Method != http.MethodPost || req.Header.Get("Content-Type") != "application/json" ||
			req.Header.Get("X-Sentra-Signature") != "" || req.Header.Get("Idempotency-Key") != "" ||
			!strings.Contains(string(body), `"text":"Sentra event: scan.completed\nID: scan-123\u0026lt;!channel\u0026gt;"`) ||
			!strings.Contains(string(body), `"mrkdwn":false`) || strings.Contains(string(body), "not forwarded") {
			t.Errorf("unexpected Slack request: headers=%v body=%s", req.Header, body)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	}))
	if err := sendChatEvent(context.Background(), client, target, "slack",
		[]byte(`{"type":"scan.completed","id":"scan-123<!channel>","data":{"secret":"not forwarded"}}`)); err != nil {
		t.Fatal(err)
	}
}

func TestScheduledWaiverDeliveryHTTPS(t *testing.T) {
	listen := func() net.Listener {
		t.Helper()
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Skipf("loopback listener unavailable: %v", err)
		}
		return listener
	}
	feed := &httptest.Server{Listener: listen(), TLS: &tls.Config{ClientAuth: tls.RequireAnyClientCert},
		Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/waivers/reminders" || r.Header.Get("Authorization") != "Bearer tenant-fixture" || len(r.TLS.PeerCertificates) != 1 {
				t.Error("missing feed endpoint or tenant credentials")
			}
			fmt.Fprintf(w, `{"reminders":[{"id":%q,"expires_at":%q}]}`, strings.Repeat("a", 64), time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
		})}}
	feed.StartTLS()
	defer feed.Close()
	received := make(chan string, 1)
	receiver := &httptest.Server{Listener: listen(), Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("tenant credentials leaked to receiver")
		}
		body, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, make([]byte, 32))
		mac.Write(body)
		if r.Header.Get("X-Sentra-Signature") != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
			t.Error("invalid reminder signature")
		}
		received <- string(body)
		w.WriteHeader(http.StatusNoContent)
	})}}
	receiver.StartTLS()
	defer receiver.Close()

	root := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	pair := feed.TLS.Certificates[0]
	cert := write("cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}))
	keyDER, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	clientKey := write("key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	config := write("config.json", []byte(fmt.Sprintf(`{"subscriptions":[{"url":%q,"key_file":%q,"events":["waiver.expiring"]}],"waiver_feed":{
		"url":%q,"token_file":%q,"client_certificate":%q,"client_key":%q,"ca_file":%q}}`,
		receiver.URL, write("signing.key", []byte(strings.Repeat("0", 64))),
		feed.URL+"/v1/waivers/reminders", write("tenant.token", []byte("tenant-fixture")), cert, clientKey, cert)))
	if err := dispatchWebhook(context.Background(), webhookHTTPClient(receiver.Client().Transport), config, ""); err != nil {
		t.Fatal(err)
	}
	if body := <-received; !strings.Contains(body, `"type":"waiver.expiring"`) {
		t.Fatalf("unexpected reminder payload: %s", body)
	}
}

func TestAuditWebhookLookback(t *testing.T) {
	now := time.Now().UTC()
	calls := 0
	events, err := recentAuditEvents(now, func(query url.Values) ([]byte, error) {
		calls++
		if calls == 1 {
			return []byte(fmt.Sprintf(`{"items":[{"id":%q,"stored_at":%q,"audit":{"action":"report-uploaded","actor":"private"}}],"next":"page-two"}`, strings.Repeat("a", 64), now.Format(time.RFC3339Nano))), nil
		}
		if query.Get("after") != "page-two" {
			t.Fatalf("unexpected cursor: %v", query)
		}
		return []byte(fmt.Sprintf(`{"items":[{"id":%q,"stored_at":%q,"audit":{"action":"runtime-uploaded"}}],"next":""}`, strings.Repeat("b", 64), now.Add(-2*time.Hour).Format(time.RFC3339Nano))), nil
	})
	if err != nil || calls != 2 || len(events) != 1 || events[0].Audit.Action != "report-uploaded" {
		t.Fatalf("incorrect lookback results: %+v %v", events, err)
	}
}
