package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"sentra/internal/evidence"
)

type webhookSubscription struct {
	URL      string   `json:"url"`
	Key      string   `json:"key_file"`
	Provider string   `json:"provider"`
	Events   []string `json:"events"`
}

type webhookFeedConfig struct {
	URL         string `json:"url"`
	Token       string `json:"token_file"`
	Certificate string `json:"client_certificate"`
	Key         string `json:"client_key"`
	CA          string `json:"ca_file"`
}

type webhookDispatchConfig struct {
	Subscriptions []webhookSubscription `json:"subscriptions"`
	WaiverFeed    *webhookFeedConfig    `json:"waiver_feed"`
	AuditFeed     *webhookFeedConfig    `json:"audit_feed"`
}

var webhookEventType = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}(\.[a-z][a-z0-9-]{0,31}){1,3}$`)

func runWebhookDispatch(ctx context.Context, args []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("sentra webhook-dispatch", flag.ContinueOnError)
	flags.SetOutput(stderr)
	state := flags.String("state", "", "private audit replay checkpoint path")
	audit := flags.Bool("audit", false, "deliver recent durable server audit events")
	config := flags.String("config", "", "trusted operator subscription file")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *config == "" || flags.NArg() > 1 || *audit && flags.NArg() != 0 || !*audit && *state != "" {
		fmt.Fprintln(stderr, "expected --config and optionally one local JSON event")
		return 2
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	var err error
	if *audit {
		err = dispatchAuditWebhooks(ctx, webhookHTTPClient(nil), *config, *state, time.Now())
	} else {
		err = dispatchWebhook(ctx, webhookHTTPClient(nil), *config, flags.Arg(0))
	}
	if err != nil {
		fmt.Fprintln(stderr, "sentra:", err)
		return 2
	}
	return 0
}

func httpsWebhookURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return nil, errors.New("webhook and feed URLs require HTTPS without credentials or fragments")
	}
	return parsed, nil
}

func decodeWebhookDocument(data []byte, out any) error {
	if err := evidence.ValidateUniqueJSON(data); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(out)
}

func dispatchWebhook(ctx context.Context, client *http.Client, configFile, eventFile string) error {
	raw, err := readPublisherFile(configFile, 64<<10, true)
	if err != nil {
		return err
	}
	var config webhookDispatchConfig
	if decodeWebhookDocument(raw, &config) != nil || len(config.Subscriptions) == 0 || len(config.Subscriptions) > 32 {
		return errors.New("expected one to 32 operator webhook subscriptions")
	}
	eventType := "waiver.expiring"
	var payload []byte
	if eventFile != "" {
		var event struct {
			Type string          `json:"type"`
			ID   string          `json:"id"`
			Data json.RawMessage `json:"data"`
		}
		raw, err := readPublisherFile(eventFile, 256<<10, false)
		if err != nil {
			return err
		}
		if decodeWebhookDocument(raw, &event) != nil || !webhookEventType.MatchString(event.Type) ||
			event.Type == eventType || event.ID == "" || len(event.ID) > 128 || len(event.Data) == 0 {
			return errors.New("invalid local webhook event")
		}
		eventType = event.Type
		payload, err = json.Marshal(event)
		if err != nil {
			return err
		}
	}
	type destination struct {
		url      *url.URL
		key      []byte
		provider string
	}
	var selected []destination
	for _, sub := range config.Subscriptions {
		target, err := httpsWebhookURL(sub.URL)
		if err != nil || len(sub.Events) == 0 || len(sub.Events) > 32 {
			return errors.New("invalid webhook subscription")
		}
		for _, topic := range sub.Events {
			if !webhookEventType.MatchString(topic) {
				return errors.New("invalid webhook subscription event type")
			}
		}
		if !slices.Contains(sub.Events, eventType) {
			continue
		}
		provider := sub.Provider
		if provider == "" {
			provider = "webhook"
		}
		var key []byte
		if provider == "webhook" {
			rawKey, err := readPublisherFile(sub.Key, 128, true)
			if err != nil {
				return err
			}
			key, err = hex.DecodeString(string(bytes.TrimSpace(rawKey)))
			if err != nil || len(key) != 32 {
				return errors.New("expected a 32-byte hex signing key")
			}
		} else if provider != "slack" && provider != "teams" || sub.Key != "" {
			return errors.New("subscription provider must be webhook, slack, or teams")
		}
		selected = append(selected, destination{target, key, provider})
	}
	if len(selected) == 0 {
		return errors.New("no subscription matches the event type")
	}
	if eventFile == "" {
		payload, err = config.fetchWaiverFeed(ctx)
		if err != nil {
			return err
		}
	}
	var failures error
	for _, destination := range selected {
		var err error
		if eventFile == "" {
			if destination.provider == "webhook" {
				err = publishWaiverReminders(ctx, client, destination.url.String(), destination.key, payload)
			} else {
				err = publishChatWaiverReminders(ctx, client, destination.url, destination.provider, payload)
			}
		} else {
			if destination.provider == "webhook" {
				err = sendSignedWebhook(ctx, client, destination.url, destination.key, payload)
			} else {
				err = sendChatEvent(ctx, client, destination.url, destination.provider, payload)
			}
		}
		failures = errors.Join(failures, err)
	}
	return failures
}

func webhookHTTPClient(transport http.RoundTripper) *http.Client {
	return &http.Client{Transport: transport, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func sendChatEvent(ctx context.Context, client *http.Client, target *url.URL, provider string, body []byte) error {
	var event struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	}
	if evidence.ValidateUniqueJSON(body) != nil || json.Unmarshal(body, &event) != nil ||
		!webhookEventType.MatchString(event.Type) || event.ID == "" || len(event.ID) > 128 {
		return errors.New("invalid event for chat delivery")
	}
	return sendChatMessage(ctx, client, target, provider,
		fmt.Sprintf("Sentra event: %s\nID: %s", event.Type, event.ID))
}

func sendChatMessage(ctx context.Context, client *http.Client, target *url.URL, provider, message string) error {
	var payload any
	switch provider {
	case "slack":
		// Slack treats angle-bracket sequences as mentions and links.
		text := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(message)
		payload = struct {
			Text        string `json:"text"`
			Markdown    bool   `json:"mrkdwn"`
			UnfurlLinks bool   `json:"unfurl_links"`
			UnfurlMedia bool   `json:"unfurl_media"`
		}{Text: text}
	case "teams":
		payload = struct {
			Type    string `json:"@type"`
			Context string `json:"@context"`
			Summary string `json:"summary"`
			Title   string `json:"title"`
			Text    string `json:"text"`
		}{"MessageCard", "http://schema.org/extensions", "Sentra security notification", "Sentra", message}
	default:
		return errors.New("unsupported chat provider")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return errors.New("could not encode chat notification")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return errors.New("could not build chat request")
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return errors.New("chat delivery failed")
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("chat provider returned HTTP %d", response.StatusCode)
	}
	return nil
}

func publishChatWaiverReminders(ctx context.Context, client *http.Client, target *url.URL, provider string, data []byte) error {
	var feed struct {
		Reminders []waiverReminderEvent `json:"reminders"`
	}
	if evidence.ValidateUniqueJSON(data) != nil || json.Unmarshal(data, &feed) != nil || feed.Reminders == nil || len(feed.Reminders) > 1000 {
		return errors.New("expected a waiver reminder feed with at most 1000 events")
	}
	for _, reminder := range feed.Reminders {
		decoded, err := hex.DecodeString(reminder.ID)
		if err != nil || len(decoded) != 32 || hex.EncodeToString(decoded) != reminder.ID || reminder.ExpiresAt.IsZero() {
			return errors.New("invalid waiver ID or expiry in reminder feed")
		}
	}
	for _, reminder := range feed.Reminders {
		if !reminder.ExpiresAt.After(time.Now()) {
			continue
		}
		message := fmt.Sprintf("Sentra waiver expiring\nWaiver: %s\nExpires: %s", reminder.ID, reminder.ExpiresAt.UTC().Format(time.RFC3339))
		if err := sendChatMessage(ctx, client, target, provider, message); err != nil {
			return err
		}
	}
	return nil
}

func (config webhookDispatchConfig) fetchWaiverFeed(ctx context.Context) ([]byte, error) {
	feed := config.WaiverFeed
	if feed == nil {
		return nil, errors.New("scheduled delivery requires waiver_feed configuration")
	}
	return feed.fetch(ctx, "/v1/waivers/reminders", nil)
}

func (feed webhookFeedConfig) fetch(ctx context.Context, endpoint string, query url.Values) ([]byte, error) {
	target, err := httpsWebhookURL(feed.URL)
	if err != nil || (target.Path != endpoint && !(endpoint == "/v1/audit/replay" && target.Path == "/v1/audit")) || target.RawQuery != "" {
		return nil, fmt.Errorf("feed URL must address %s without a query", endpoint)
	}
	target.Path, target.RawPath = endpoint, ""
	target.RawQuery = query.Encode()
	token, err := readPublisherFile(feed.Token, 4096, true)
	if err != nil {
		return nil, err
	}
	bearer := strings.TrimSpace(string(token))
	if bearer == "" || strings.ContainsAny(bearer, " \t\r\n") {
		return nil, errors.New("invalid waiver feed bearer token")
	}
	cert, err := tls.LoadX509KeyPair(feed.Certificate, feed.Key)
	if err != nil {
		return nil, errors.New("could not load waiver feed client certificate")
	}
	settings := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	if feed.CA != "" {
		data, err := readPublisherFile(feed.CA, 1<<20, false)
		settings.RootCAs = x509.NewCertPool()
		if err != nil || !settings.RootCAs.AppendCertsFromPEM(data) {
			return nil, errors.New("could not load waiver feed CA")
		}
	}
	transport := &http.Transport{TLSClientConfig: settings}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, errors.New("could not build waiver feed request")
	}
	request.Header.Set("Authorization", "Bearer "+bearer)
	response, err := webhookHTTPClient(transport).Do(request)
	if err != nil {
		return nil, errors.New("waiver feed request failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("waiver feed returned HTTP %d", response.StatusCode)
	}
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || len(data) > limit {
		return nil, errors.New("could not read bounded waiver feed")
	}
	return data, nil
}
