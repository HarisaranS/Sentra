//go:build !unix

package main

import (
	"errors"
	"net/url"
)

func withAuditCheckpoint(string, []byte, func(string, func(string) error) error) error {
	return errors.New("durable audit webhook replay requires a Unix filesystem")
}

func replayAuditPages(string, func(url.Values) ([]byte, error), func([]auditWebhookRow) error, func(string) error) error {
	return errors.New("durable audit webhook replay requires a Unix filesystem")
}
