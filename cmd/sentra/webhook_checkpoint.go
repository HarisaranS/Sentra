//go:build unix

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type auditCheckpoint struct {
	Config string `json:"config_sha256"`
	Cursor string `json:"cursor"`
}

func withAuditCheckpoint(name string, config []byte, run func(string, func(string) error) error) error {
	dir := filepath.Dir(name)
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("audit checkpoint requires a private state directory")
	}
	fd, err := unix.Open(name+".lock", unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CREAT|unix.O_RDWR, 0600)
	if err != nil {
		return err
	}
	lock := os.NewFile(uintptr(fd), name+".lock")
	defer lock.Close()
	if info, err := lock.Stat(); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return errors.New("invalid audit replay lock file")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("could not lock audit checkpoint: %w", err)
	}
	state := auditCheckpoint{Config: fmt.Sprintf("%x", sha256.Sum256(config))}
	if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		raw, err := readPublisherFile(name, 4096, true)
		if err != nil {
			return err
		}
		var saved auditCheckpoint
		if decodeWebhookDocument(raw, &saved) != nil || saved.Config != state.Config || !validAuditCursor(saved.Cursor) {
			return errors.New("checkpoint is invalid or belongs to a different configuration")
		}
		state = saved
	}
	return run(state.Cursor, func(cursor string) error {
		state.Cursor = cursor
		raw, err := json.Marshal(state)
		if err != nil {
			return err
		}
		temp, err := os.CreateTemp(dir, ".audit-checkpoint-*")
		if err != nil {
			return err
		}
		defer os.Remove(temp.Name())
		_, writeErr := temp.Write(raw)
		if err := errors.Join(writeErr, temp.Sync(), temp.Close()); err != nil {
			return err
		}
		if err := os.Rename(temp.Name(), name); err != nil {
			return err
		}
		parent, err := os.Open(dir)
		if err != nil {
			return err
		}
		defer parent.Close()
		return parent.Sync()
	})
}

func replayAuditPages(cursor string, fetch func(url.Values) ([]byte, error), send func([]auditWebhookRow) error, save func(string) error) error {
	for range 10 {
		query := url.Values{"limit": {"100"}}
		if cursor != "" {
			query.Set("after", cursor)
		}
		raw, err := fetch(query)
		if err != nil {
			return err
		}
		var page struct {
			Items []auditWebhookRow `json:"items"`
			Next  string            `json:"next"`
		}
		if json.Unmarshal(raw, &page) != nil || len(page.Items) > 100 || (page.Next != "" && len(page.Items) == 0) {
			return errors.New("invalid audit replay page")
		}
		last := cursor
		for _, item := range page.Items {
			next := fmt.Sprintf("%d.%s", item.StoredAt.UnixNano(), item.ID)
			if !validAuditCursor(next) || !auditCursorAfter(next, last) || item.Audit == nil || !webhookEventType.MatchString("audit."+item.Audit.Action) {
				return errors.New("invalid or out-of-order audit replay event")
			}
			last = next
		}
		if page.Next != "" && page.Next != last {
			return errors.New("invalid audit replay continuation")
		}
		if len(page.Items) == 0 {
			return nil
		}
		if err := send(page.Items); err != nil {
			return err
		}
		if err := save(last); err != nil {
			return err
		}
		cursor = last
		if page.Next == "" {
			return nil
		}
	}
	return nil
}

func validAuditCursor(cursor string) bool {
	stamp, id, found := strings.Cut(cursor, ".")
	decoded, err := hex.DecodeString(id)
	return found && err == nil && len(decoded) == 32 && hex.EncodeToString(decoded) == id && validAuditTimestamp(stamp)
}

func validAuditTimestamp(stamp string) bool {
	nanos, err := strconv.ParseInt(stamp, 10, 64)
	return err == nil && nanos > 0
}

func auditCursorAfter(next, previous string) bool {
	if previous == "" {
		return true
	}
	aTime, aID, _ := strings.Cut(next, ".")
	bTime, bID, _ := strings.Cut(previous, ".")
	a, _ := strconv.ParseInt(aTime, 10, 64)
	b, _ := strconv.ParseInt(bTime, 10, 64)
	return a > b || a == b && aID > bID
}
