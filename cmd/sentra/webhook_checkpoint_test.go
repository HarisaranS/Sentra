//go:build unix

package main

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuditReplayResumesAfterFailedDelivery(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "cursor.json")
	config := []byte("test configuration")
	old := time.Now().Add(-48 * time.Hour).UTC()
	first, second := strings.Repeat("a", 64), strings.Repeat("b", 64)
	firstCursor := fmt.Sprintf("%d.%s", old.UnixNano(), first)
	page := func(id, next string) []byte {
		return []byte(fmt.Sprintf(`{"items":[{"id":%q,"stored_at":%q,"audit":{"action":"report-uploaded"}}],"next":%q}`, id, old.Format(time.RFC3339Nano), next))
	}
	retryError := errors.New("receiver unavailable")
	var delivered []string
	run := func(fail bool) error {
		return withAuditCheckpoint(path, config, func(cursor string, save func(string) error) error {
			return replayAuditPages(cursor, func(query url.Values) ([]byte, error) {
				if query.Get("after") == "" {
					return page(first, firstCursor), nil
				}
				if query.Get("after") != firstCursor {
					t.Fatalf("unexpected cursor: %v", query)
				}
				return page(second, ""), nil
			}, func(events []auditWebhookRow) error {
				if fail && events[0].ID == second {
					return retryError
				}
				delivered = append(delivered, events[0].ID)
				return nil
			}, save)
		})
	}
	if err := run(true); !errors.Is(err, retryError) {
		t.Fatalf("expected delivery failure: %v", err)
	}
	if err := run(false); err != nil || len(delivered) != 2 || delivered[0] != first || delivered[1] != second {
		t.Fatalf("unexpected replay deliveries: %v (%v)", delivered, err)
	}
	if err := withAuditCheckpoint(path, []byte("different configuration"), func(string, func(string) error) error {
		t.Fatal("reused an unrelated checkpoint")
		return nil
	}); err == nil {
		t.Fatal("accepted a checkpoint for another configuration")
	}
}
