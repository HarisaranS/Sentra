package runtimeobs

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

var hostID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

type FleetCapture struct {
	SchemaVersion int           `json:"schema_version"`
	Host          string        `json:"host"`
	CapturedAt    time.Time     `json:"captured_at"`
	Observations  []Observation `json:"observations"`
	Failed        int           `json:"failed"`
}

func ValidHost(value string) bool { return hostID.MatchString(value) }

// CaptureFleetNode collects observations for an operator's explicit process allowlist.
func CaptureFleetNode(ctx context.Context, host string, pids []int, options Options) (FleetCapture, error) {
	if !ValidHost(host) || len(pids) == 0 || len(pids) > 16 {
		return FleetCapture{}, errors.New("expected a host identifier and 1 to 16 explicitly selected PIDs")
	}
	seen := make(map[int]bool)
	for _, pid := range pids {
		if pid <= 0 || seen[pid] {
			return FleetCapture{}, errors.New("PIDs must be positive and unique")
		}
		seen[pid] = true
	}
	type outcome struct {
		obs Observation
		err error
	}
	results := make([]outcome, len(pids))
	var group sync.WaitGroup
	for worker := 0; worker < min(4, len(pids)); worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for index := worker; index < len(pids); index += min(4, len(pids)) {
				if err := ctx.Err(); err != nil {
					results[index].err = err
					continue
				}
				request := options
				request.PID = pids[index]
				request.HashLibraries = true
				obs, err := Observe(ctx, request)
				results[index] = outcome{obs, err}
			}
		}()
	}
	group.Wait()
	if err := ctx.Err(); err != nil {
		return FleetCapture{}, err
	}
	result := FleetCapture{SchemaVersion: 1, Host: host, CapturedAt: time.Now().UTC(), Observations: []Observation{}}
	var failures []error
	for index, item := range results {
		if item.err != nil {
			result.Failed++
			failures = append(failures, fmt.Errorf("PID %d: %w", pids[index], item.err))
		} else {
			item.obs.MappingFingerprints = nil
			result.Observations = append(result.Observations, item.obs)
		}
	}
	return result, errors.Join(failures...)
}

// ValidateCapture checks that a capture provides recent, bounded observations and valid digests.
func ValidateCapture(capture FleetCapture, now time.Time, maxAge time.Duration) error {
	if capture.SchemaVersion != 1 || !ValidHost(capture.Host) || len(capture.Observations) == 0 ||
		capture.Failed < 0 || capture.Failed > 16 || len(capture.Observations)+capture.Failed > 16 ||
		capture.CapturedAt.IsZero() || capture.CapturedAt.After(now.Add(time.Minute)) || now.Sub(capture.CapturedAt) > maxAge {
		return errors.New("invalid or stale fleet capture")
	}
	for _, obs := range capture.Observations {
		if obs.SchemaVersion != 1 || obs.StartedAt.IsZero() || obs.FinishedAt.Before(obs.StartedAt) ||
			obs.FinishedAt.After(capture.CapturedAt) || now.Sub(obs.FinishedAt) > maxAge ||
			(obs.Mode != "ebpf" && obs.Mode != "proc") || (obs.Mode == "ebpf") != (obs.MmapEvents != nil) ||
			len(obs.LibrarySHA256) > 512 || obs.UnreadableLibraries < 0 || obs.UnreadableLibraries > 512 ||
			len(obs.MappingFingerprints) != 0 || !ValidDigest(obs.ExecutableSHA256) {
			return errors.New("invalid or stale process observation")
		}
		for _, digest := range obs.LibrarySHA256 {
			if !ValidDigest(digest) {
				return errors.New("invalid observed library digest")
			}
		}
	}
	return nil
}

func ValidDigest(digest string) bool {
	raw, err := hex.DecodeString(digest)
	return err == nil && len(raw) == 32 && strings.ToLower(digest) == digest
}
