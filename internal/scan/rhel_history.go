package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const maxCSAFHistorySize = 192 << 20
const maxCSAFManifestSize = 64 << 20

type csafHistoryDocument struct {
	Path    string    `json:"path"`
	Updated time.Time `json:"updated"`
	SHA256  string    `json:"sha256"`
	Data    []byte    `json:"document,omitempty"`
}

type csafHistory struct {
	Version   int                            `json:"version"`
	Since     map[string]time.Time           `json:"since"`
	Documents map[string]csafHistoryDocument `json:"documents"`
}

type csafHistoryStats struct {
	cached, fetched, pending, withdrawn, backfilled, pendingBackfill int
	backfillActive, backfillCached                                   int
	nextState                                                        []byte
}

func readCSAFHistory(filename string) (csafHistory, error) {
	raw, err := readLocal(filename, maxCSAFHistorySize)
	if errors.Is(err, os.ErrNotExist) {
		return csafHistory{Version: 2, Since: make(map[string]time.Time), Documents: make(map[string]csafHistoryDocument)}, nil
	}
	if err != nil {
		return csafHistory{}, err
	}
	var state csafHistory
	if json.Unmarshal(raw, &state) != nil || (state.Version != 1 && state.Version != 2) || state.Since == nil || state.Documents == nil || len(state.Documents) > maxFeedEntries {
		return csafHistory{}, errors.New("invalid Red Hat CSAF history")
	}
	if len(state.Since) != 2 || state.Since["advisories"].IsZero() || state.Since["vex-feed"].IsZero() {
		return csafHistory{}, errors.New("invalid Red Hat CSAF history starting points")
	}
	for id, doc := range state.Documents {
		family, name, ok := strings.Cut(doc.Path, "/")
		expected, err := csafIndexIdentity(name, family)
		if !ok || err != nil || expected != id || doc.Updated.IsZero() || !validCSAFBlobDigest(doc.SHA256) ||
			(state.Version == 1 && (len(doc.Data) == 0 || len(doc.Data) > maxCSAFDocumentBytes || fmt.Sprintf("%x", sha256.Sum256(doc.Data)) != doc.SHA256)) ||
			(state.Version == 2 && len(doc.Data) != 0) {
			return csafHistory{}, fmt.Errorf("invalid Red Hat CSAF history document %q", id)
		}
	}
	return state, nil
}

func refreshCSAFHistory(ctx context.Context, client *http.Client, filename string, budget, backfillYear, backfillBudget, liveBudget int, batch *csafBatch, skipExplicit map[string]string) (csafHistoryStats, error) {
	var stats csafHistoryStats
	state, err := readCSAFHistory(filename)
	if err != nil {
		return stats, err
	}
	catalogs, digest, err := readCSAFCatalogs(ctx, client, maxFeedEntries)
	if err != nil {
		return stats, err
	}
	fmt.Fprintf(batch.digest, "change-indexes\x00%s\n", digest)
	changed := state.Version == 1
	directory := filename + ".documents"
	if err := os.Mkdir(directory, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return stats, err
	}
	if info, err := os.Lstat(directory); err != nil || !info.IsDir() {
		return stats, errors.New("expected a regular Red Hat history document directory")
	}
	if changed {
		for id, doc := range state.Documents {
			if err := writeCSAFBlob(directory, doc.SHA256, doc.Data); err != nil {
				return stats, err
			}
			doc.Data = nil
			state.Documents[id] = doc
		}
		state.Version = 2
	}
	if liveBudget == 0 {
		liveBudget = budget
	}
	if backfillBudget == 0 {
		backfillBudget = budget
	}
	for _, catalog := range catalogs {
		floor, initialized := state.Since[catalog.family]
		if !initialized {
			floor = catalog.changes[min(budget, len(catalog.changes))-1].updated
			state.Since[catalog.family] = floor
			changed = true
		}
		candidates := make(map[string]csafChange)
		for id, doc := range state.Documents {
			if !strings.HasPrefix(doc.Path, catalog.family+"/") {
				continue
			}
			current, active := catalog.active[id]
			if !active {
				delete(state.Documents, id)
				stats.withdrawn++
				changed = true
			} else if current != doc.Path {
				candidates[id] = csafChange{id: id, path: current, updated: doc.Updated}
			}
		}
		for _, entry := range catalog.changes {
			existing, tracked := state.Documents[entry.id]
			if !tracked && entry.updated.Before(floor) {
				continue
			}
			if tracked && entry.path == existing.Path && entry.updated.Equal(existing.Updated) {
				continue
			}
			candidates[entry.id] = entry
		}
		queue := make([]csafChange, 0, len(candidates))
		for _, item := range candidates {
			queue = append(queue, item)
		}
		slices.SortFunc(queue, func(a, b csafChange) int {
			if result := a.updated.Compare(b.updated); result != 0 {
				if !initialized {
					return -result
				}
				return result
			}
			return strings.Compare(a.id, b.id)
		})
		stats.pending += max(0, len(queue)-liveBudget)
		liveCount := min(len(queue), liveBudget)
		queue = queue[:liveCount]
		if backfillYear != 0 {
			liveSelected := make(map[string]bool, liveCount)
			for _, item := range queue {
				liveSelected[item.id] = true
			}
			historical := historicalCSAFCandidates(catalog, state, liveSelected, backfillYear)
			missingCount := len(historical)
			prefix := csafYearPrefix(catalog.family, backfillYear)
			for id, item := range candidates {
				if _, cached := state.Documents[id]; cached && !liveSelected[id] && strings.HasPrefix(id, prefix) {
					historical = append(historical, item)
				}
			}
			slices.SortFunc(historical[missingCount:], func(a, b csafChange) int { return strings.Compare(a.id, b.id) })
			historicalCount := min(len(historical), backfillBudget)
			stats.pendingBackfill += len(historical) - max(historicalCount, missingCount)
			stats.backfilled += historicalCount
			for _, item := range historical[:historicalCount] {
				if _, queued := candidates[item.id]; queued {
					stats.pending--
				}
			}
			queue = append(queue, historical[:historicalCount]...)
		}
		for start := 0; start < len(queue); start += 8 {
			batch := queue[start:min(start+8, len(queue))]
			documents, err := downloadCSAFHistoryBatch(ctx, client, directory, batch)
			if err != nil {
				return stats, err
			}
			for i, item := range batch {
				state.Documents[item.id] = documents[i]
			}
			changed = true
			stats.fetched += len(batch)
		}
		if backfillYear != 0 {
			prefix := csafYearPrefix(catalog.family, backfillYear)
			for id := range catalog.active {
				if strings.HasPrefix(id, prefix) {
					stats.backfillActive++
					if _, cached := state.Documents[id]; cached {
						stats.backfillCached++
					}
				}
			}
		}
	}
	stats.pendingBackfill += stats.backfillActive - stats.backfillCached
	if len(state.Documents) > maxFeedEntries {
		return stats, errors.New("Red Hat CSAF history exceeds the document limit")
	}
	if err := addCSAFHistoryDocuments(ctx, directory, state, batch, skipExplicit); err != nil {
		return stats, err
	}
	if changed {
		encoded, err := json.Marshal(state)
		if err != nil {
			return stats, err
		}
		if len(encoded) >= maxCSAFManifestSize {
			return stats, errors.New("Red Hat CSAF history exceeds the storage limit")
		}
		if err := ctx.Err(); err != nil {
			return stats, err
		}
		stats.nextState = append(encoded, '\n')
	}
	stats.cached = len(state.Documents)
	return stats, nil
}

func addCSAFHistoryDocuments(ctx context.Context, directory string, state csafHistory, batch *csafBatch, skipExplicit map[string]string) error {
	keys := make([]string, 0, len(state.Documents))
	for id := range state.Documents {
		keys = append(keys, id)
	}
	slices.Sort(keys)
	for _, id := range keys {
		if err := ctx.Err(); err != nil {
			return err
		}
		doc := state.Documents[id]
		raw := doc.Data
		var err error
		if state.Version == 2 {
			raw, err = readLocal(filepath.Join(directory, doc.SHA256), maxCSAFDocumentBytes)
		}
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != doc.SHA256 {
			return fmt.Errorf("Red Hat history document %q is missing or corrupt", id)
		}
		if err := batch.addVerified(doc.Path, id, doc.SHA256, raw); err != nil {
			return err
		}
		delete(skipExplicit, id)
	}
	return nil
}

func publishCSAFHistory(filename string, contents []byte) error {
	if err := syncCSAFDirectory(filename + ".documents"); err != nil {
		return err
	}
	if err := replaceSnapshot(filename, contents); err != nil {
		return err
	}
	return syncCSAFDirectory(filepath.Dir(filename))
}

func syncCSAFDirectory(path string) error {
	folder, err := os.Open(path)
	if err != nil {
		return err
	}
	defer folder.Close()
	return folder.Sync()
}

func validCSAFBlobDigest(digest string) bool {
	raw, err := hex.DecodeString(digest)
	return err == nil && len(raw) == sha256.Size && strings.ToLower(digest) == digest
}

func writeCSAFBlob(directory, digest string, raw []byte) error {
	return replaceSnapshot(filepath.Join(directory, digest), raw)
}

func downloadCSAFHistoryBatch(ctx context.Context, client *http.Client, directory string, queue []csafChange) ([]csafHistoryDocument, error) {
	documents := make([]csafHistoryDocument, len(queue))
	failures := make([]error, len(queue))
	var group sync.WaitGroup
	for i, item := range queue {
		group.Go(func() {
			digest, err := cacheCSAFDownload(ctx, client, directory, item)
			documents[i] = csafHistoryDocument{Path: item.path, Updated: item.updated, SHA256: digest}
			if err != nil {
				failures[i] = fmt.Errorf("download CSAF %q: %w", item.id, err)
			}
		})
	}
	group.Wait()
	return documents, errors.Join(failures...)
}

// A receipt survives an interrupted batch. Its key binds the publisher path
// and change timestamp, while the blob digest binds the received bytes.
func cacheCSAFDownload(ctx context.Context, client *http.Client, directory string, item csafChange) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	requestKey := item.path + "\x00" + item.updated.Format(time.RFC3339Nano)
	receipt := filepath.Join(directory, fmt.Sprintf("receipt-%x", sha256.Sum256([]byte(requestKey))))
	// Documents without a publisher change timestamp are refreshed on retry,
	// because the same path can have changed in the meantime.
	dated := !item.updated.Equal(time.Unix(0, 0))
	if dated {
		if recorded, err := readLocal(receipt, 64); err == nil && validCSAFBlobDigest(string(recorded)) {
			if raw, err := readLocal(filepath.Join(directory, string(recorded)), maxCSAFDocumentBytes); err == nil && fmt.Sprintf("%x", sha256.Sum256(raw)) == string(recorded) {
				return string(recorded), nil
			}
		}
	}
	raw, err := fetchCSAFWithRetry(ctx, client, item)
	if err != nil {
		return "", err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	if err := writeCSAFBlob(directory, digest, raw); err != nil {
		return "", err
	}
	if dated {
		if err := replaceSnapshot(receipt, []byte(digest)); err != nil {
			return "", err
		}
	}
	return digest, nil
}

func fetchCSAFWithRetry(ctx context.Context, client *http.Client, item csafChange) ([]byte, error) {
	var last error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt != 0 {
			timer := time.NewTimer(time.Duration(attempt) * time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
		raw, _, err := fetchRHELCSAFDocumentAt(ctx, client, item.id, item.path)
		if err == nil {
			return raw, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var status vendorHTTPStatus
		var network net.Error
		transient := (errors.As(err, &status) && (status == 429 || status >= 500 && status <= 599)) ||
			(errors.As(err, &network) && network.Timeout()) || errors.Is(err, io.ErrUnexpectedEOF)
		if !transient {
			return nil, err
		}
		last = err
	}
	return nil, last
}
