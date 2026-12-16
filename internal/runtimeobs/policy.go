package runtimeobs

import "errors"

// ManagedPolicy can narrow collection on an enrolled host. It contains no local paths.
type ManagedPolicy struct {
	Revision uint64   `json:"revision"`
	Enabled  bool     `json:"enabled"`
	Interval int      `json:"interval_seconds"`
	Digests  []string `json:"executable_sha256"`
}

func (p ManagedPolicy) Validate() error {
	if p.Revision == 0 || p.Revision > 10000 || p.Interval < 1 || p.Interval > 3600 || len(p.Digests) > 16 || (p.Enabled && len(p.Digests) == 0) {
		return errors.New("invalid managed policy revision, interval, or target count")
	}
	seen := make(map[string]bool)
	for _, digest := range p.Digests {
		if !ValidDigest(digest) || seen[digest] {
			return errors.New("invalid or duplicate managed policy digest")
		}
		seen[digest] = true
	}
	return nil
}
