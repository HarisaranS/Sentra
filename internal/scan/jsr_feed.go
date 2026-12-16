package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

const maxJSRFeedBytes = 32 << 20

func validateJSRFeed(address, digest string) error {
	if address == "" {
		if digest != "" {
			return errors.New("a JSR checksum requires a JSR feed URL")
		}
		return nil
	}
	endpoint, err := url.Parse(address)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.Fragment != "" ||
		endpoint.RawQuery != "" || endpoint.ForceQuery || !strings.HasSuffix(endpoint.Path, ".zip") {
		return errors.New("expected a trusted HTTPS URL for a JSR advisory ZIP without credentials, query, or fragment")
	}
	if digest != "" {
		expected, err := hex.DecodeString(digest)
		if err != nil || len(expected) != sha256.Size {
			return errors.New("expected a hex SHA-256 digest for the JSR feed")
		}
	}
	return nil
}

func fetchJSRFeed(ctx context.Context, client *http.Client, address, digest string) ([]advisory, feedSource, error) {
	if err := validateJSRFeed(address, digest); err != nil {
		return nil, feedSource{}, err
	}
	if address == "" {
		return nil, feedSource{}, errors.New("missing JSR feed URL")
	}
	raw, err := vendorDownload(ctx, client, address, maxJSRFeedBytes)
	if err != nil {
		return nil, feedSource{}, err
	}
	checksum := fmt.Sprintf("%x", sha256.Sum256(raw))
	if digest != "" && !strings.EqualFold(checksum, digest) {
		return nil, feedSource{}, errors.New("JSR feed SHA-256 mismatch")
	}
	items, skipped, err := readOSVZip(ctx, bytes.NewReader(raw), int64(len(raw)), "JSR")
	return items, feedSource{Ecosystem: "JSR", SHA256: checksum, UnsupportedRanges: skipped}, err
}
