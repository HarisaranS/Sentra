package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"sentra/internal/evidence"
)

type waiverReminderEvent struct {
	ID        string    `json:"id"`
	ExpiresAt time.Time `json:"expires_at"`
}

func runWebhook(ctx context.Context, args []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("sentra webhook-publish", flag.ContinueOnError)
	flags.SetOutput(stderr)
	endpoint := flags.String("url", "", "operator-selected HTTPS receiver")
	keyFile := flags.String("key", "", "owner-only file containing a 32-byte hex signing key")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "sentra:", err)
		return 2
	}
	if flags.NArg() != 1 || *keyFile == "" {
		return fail(errors.New("expected --url, --key and one waiver reminder feed"))
	}
	keyData, err := readPublisherFile(*keyFile, 128, true)
	if err != nil {
		return fail(err)
	}
	key, err := hex.DecodeString(string(bytes.TrimSpace(keyData)))
	if err != nil || len(key) != 32 {
		return fail(errors.New("expected a 32-byte hex signing key"))
	}
	data, err := readPublisherFile(flags.Arg(0), 1<<20, false)
	if err != nil {
		return fail(err)
	}
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if err := publishWaiverReminders(ctx, client, *endpoint, key, data); err != nil {
		return fail(err)
	}
	return 0
}

func publishWaiverReminders(ctx context.Context, client *http.Client, endpoint string, key, data []byte) error {
	target, err := url.Parse(endpoint)
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil || target.Fragment != "" {
		return errors.New("webhook receiver must be an HTTPS URL without credentials or a fragment")
	}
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
		reminder.ExpiresAt = reminder.ExpiresAt.UTC()
		body, err := json.Marshal(struct {
			Type   string              `json:"type"`
			Waiver waiverReminderEvent `json:"waiver"`
		}{"waiver.expiring", reminder})
		if err != nil {
			return err
		}
		if err := sendSignedWebhook(ctx, client, target, key, body); err != nil {
			return err
		}
	}
	return nil
}

func sendSignedWebhook(ctx context.Context, client *http.Client, target *url.URL, key, body []byte) error {

	sum := sha256.Sum256(body)
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return errors.New("could not build webhook request")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", hex.EncodeToString(sum[:]))
	request.Header.Set("X-Sentra-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	response, err := client.Do(request)
	if err != nil {
		return errors.New("webhook request failed")
	}
	response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("webhook receiver returned HTTP %d", response.StatusCode)
	}
	return nil
}
