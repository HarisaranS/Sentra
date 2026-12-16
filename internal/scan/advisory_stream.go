package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

func matchAdvisoryStream(ctx context.Context, result *Result, options AdvisoryOptions) error {
	file, err := openRegular(options.Path)
	if err != nil {
		return fmt.Errorf("read advisory database: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxAdvisoryBytes {
		return errors.New("read advisory database: expected a regular file within the snapshot size limit")
	}
	digest := sha256.New()
	limited := &io.LimitedReader{R: contextReader{ctx, file}, N: maxAdvisoryBytes + 1}
	decoder := json.NewDecoder(io.TeeReader(limited, digest))
	decoder.DisallowUnknownFields()
	header := advisoryDB{}
	rows, err := advisoryRows(decoder, &header)
	if err != nil {
		return err
	}
	candidate := *result
	if err := matchAdvisoryRows(&candidate, options.RiskContext, options.RHELProductCPEs, func() (*advisory, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return rows()
	}); err != nil {
		return err
	}
	if limited.N == 0 {
		return errors.New("advisory database exceeds the snapshot size limit")
	}
	if err := checkAdvisoryAge(header.SyncedAt, options.MaxAge); err != nil {
		return err
	}
	candidate.AdvisoryDigest = hex.EncodeToString(digest.Sum(nil))
	candidate.AdvisorySyncedAt = header.SyncedAt
	candidate.UnsupportedAdvisoryRanges = header.UnsupportedRanges
	*result = candidate
	return nil
}

func advisoryRows(decoder *json.Decoder, header *advisoryDB) (func() (*advisory, error), error) {
	invalid := errors.New("invalid advisory database, expected schema version 1")
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, invalid
	}
	seen := make(map[string]bool)
	inRows := false
	return func() (*advisory, error) {
		for {
			if inRows {
				if decoder.More() {
					item := new(advisory)
					if err := decoder.Decode(item); err != nil {
						return nil, fmt.Errorf("%w: %v", invalid, err)
					}
					return item, nil
				}
				if token, err := decoder.Token(); err != nil || token != json.Delim(']') {
					return nil, invalid
				}
				inRows = false
			}
			if !decoder.More() {
				if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
					return nil, invalid
				}
				_, end := decoder.Token()
				if header.SchemaVersion != 1 || !seen["advisories"] || end != io.EOF {
					return nil, invalid
				}
				return nil, io.EOF
			}
			token, err := decoder.Token()
			field, ok := token.(string)
			if err != nil || !ok || seen[field] {
				return nil, invalid
			}
			seen[field] = true
			var target any
			switch field {
			case "advisories":
				if token, err := decoder.Token(); err != nil || token != json.Delim('[') {
					return nil, invalid
				}
				inRows = true
				continue
			case "schema_version":
				target = &header.SchemaVersion
			case "sources":
				target = &header.Sources
			case "synced_at":
				target = &header.SyncedAt
			case "unsupported_ranges":
				target = &header.UnsupportedRanges
			default:
				return nil, fmt.Errorf("%w: unknown field %q", invalid, field)
			}
			if err := decoder.Decode(target); err != nil {
				return nil, fmt.Errorf("%w: %v", invalid, err)
			}
		}
	}, nil
}
