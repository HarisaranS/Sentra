package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

type auditWebhookRow struct {
	ID       string    `json:"id"`
	StoredAt time.Time `json:"stored_at"`
	Audit    *struct {
		Action string `json:"action"`
	} `json:"audit"`
}

func dispatchAuditWebhooks(ctx context.Context, client *http.Client, configFile, stateFile string, now time.Time) error {
	raw, err := readPublisherFile(configFile, 64<<10, true)
	if err != nil {
		return err
	}
	var config webhookDispatchConfig
	if decodeWebhookDocument(raw, &config) != nil || config.AuditFeed == nil || len(config.Subscriptions) == 0 || len(config.Subscriptions) > 32 {
		return errors.New("expected audit_feed and one to 32 subscriptions")
	}
	if stateFile != "" {
		return withAuditCheckpoint(stateFile, raw, func(cursor string, save func(string) error) error {
			return replayAuditPages(cursor, func(query url.Values) ([]byte, error) {
				return config.AuditFeed.fetch(ctx, "/v1/audit/replay", query)
			}, func(events []auditWebhookRow) error {
				return sendAuditWebhooks(ctx, client, config.Subscriptions, events)
			}, save)
		})
	}
	events, err := recentAuditEvents(now, func(query url.Values) ([]byte, error) {
		return config.AuditFeed.fetch(ctx, "/v1/audit", query)
	})
	if err != nil {
		return err
	}
	return sendAuditWebhooks(ctx, client, config.Subscriptions, events)
}

// recentAuditEvents uses the tenant audit log as the source of truth. An
// overlapping lookback lets the receiver deduplicate retries by event ID.
func recentAuditEvents(now time.Time, fetch func(url.Values) ([]byte, error)) ([]auditWebhookRow, error) {
	cutoff := now.Add(-time.Hour)
	query := url.Values{"limit": {"100"}}
	seen := make(map[string]bool)
	var events []auditWebhookRow
	for range 10 {
		data, err := fetch(query)
		if err != nil {
			return nil, err
		}
		var page struct {
			Items []auditWebhookRow `json:"items"`
			Next  string            `json:"next"`
		}
		if json.Unmarshal(data, &page) != nil || len(page.Items) > 100 {
			return nil, errors.New("invalid audit feed response")
		}
		for _, event := range page.Items {
			decoded, err := hex.DecodeString(event.ID)
			if err != nil || len(decoded) != 32 || event.Audit == nil || event.StoredAt.IsZero() ||
				!webhookEventType.MatchString("audit."+event.Audit.Action) {
				return nil, errors.New("invalid audit event")
			}
			if event.StoredAt.Before(cutoff) {
				slices.Reverse(events)
				return events, nil
			}
			events = append(events, event)
		}
		if page.Next == "" {
			slices.Reverse(events)
			return events, nil
		}
		if len(page.Next) > 128 || seen[page.Next] {
			return nil, errors.New("invalid audit pagination cursor")
		}
		seen[page.Next] = true
		query.Set("after", page.Next)
	}
	return nil, errors.New("audit webhook lookback exceeds 1000 events")
}

func sendAuditWebhooks(ctx context.Context, client *http.Client, subscriptions []webhookSubscription, events []auditWebhookRow) error {
	type destination struct {
		url      *url.URL
		key      []byte
		provider string
		topics   []string
	}
	var destinations []destination
	for _, sub := range subscriptions {
		var auditTopics []string
		for _, topic := range sub.Events {
			if strings.HasPrefix(topic, "audit.") && webhookEventType.MatchString(topic) {
				auditTopics = append(auditTopics, topic)
			}
		}
		if len(auditTopics) == 0 {
			continue
		}
		target, err := httpsWebhookURL(sub.URL)
		if err != nil || len(auditTopics) > 32 {
			return errors.New("invalid audit webhook subscription")
		}
		provider := sub.Provider
		if provider == "" {
			provider = "webhook"
		}
		var key []byte
		if provider == "webhook" {
			raw, err := readPublisherFile(sub.Key, 128, true)
			if err != nil {
				return err
			}
			key, err = hex.DecodeString(string(bytes.TrimSpace(raw)))
			if err != nil || len(key) != 32 {
				return errors.New("expected a 32-byte hex signing key")
			}
		} else if provider != "slack" && provider != "teams" || sub.Key != "" {
			return errors.New("subscription provider must be webhook, slack, or teams")
		}
		destinations = append(destinations, destination{target, key, provider, auditTopics})
	}
	if len(destinations) == 0 {
		return errors.New("no audit webhook subscriptions configured")
	}
	var failures error
	for _, event := range events {
		topic := "audit." + event.Audit.Action
		body, err := json.Marshal(struct {
			Type       string    `json:"type"`
			ID         string    `json:"id"`
			RecordedAt time.Time `json:"recorded_at"`
		}{topic, event.ID, event.StoredAt.UTC()})
		if err != nil {
			return err
		}
		for _, destination := range destinations {
			if slices.Contains(destination.topics, topic) {
				var err error
				if destination.provider == "webhook" {
					err = sendSignedWebhook(ctx, client, destination.url, destination.key, body)
				} else {
					err = sendChatEvent(ctx, client, destination.url, destination.provider, body)
				}
				if err != nil {
					failures = errors.Join(failures, err)
				}
			}
		}
	}
	return failures
}
