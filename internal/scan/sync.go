package scan

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const maxFeedBytes = 512 << 20
const maxFeedEntries = 500_000

type feedSource struct {
	Ecosystem           string        `json:"ecosystem"`
	SHA256              string        `json:"archive_sha256"`
	CSAFCoverage        *csafCoverage `json:"csaf_coverage,omitempty"`
	UnsupportedRanges   int           `json:"unsupported_ranges,omitempty"`
	CachedDocuments     int           `json:"cached_documents,omitempty"`
	FetchedDocuments    int           `json:"fetched_documents,omitempty"`
	BackfilledDocuments int           `json:"backfilled_documents,omitempty"`
	BackfillYear        int           `json:"backfill_year,omitempty"`
	BackfillActive      int           `json:"backfill_active_documents,omitempty"`
	BackfillCached      int           `json:"backfill_cached_documents,omitempty"`
	PendingBackfill     int           `json:"pending_backfill,omitempty"`
	PendingDocuments    int           `json:"pending_documents,omitempty"`
	WithdrawnDocuments  int           `json:"withdrawn_documents,omitempty"`
}

type SyncOptions struct {
	Output                string   `json:"output"`
	Ecosystems            []string `json:"ecosystems,omitempty"`
	ArchiveDir            string   `json:"archive_dir,omitempty"`
	RPMVendors            []string `json:"rpm_vendors,omitempty"`
	RHELCSAFDir           string   `json:"rhel_csaf_dir,omitempty"`
	RHELCSAFIDs           []string `json:"rhel_csaf_ids,omitempty"`
	RHELCSAFLiveBatch     int      `json:"rhel_csaf_live_batch,omitempty"`
	RHELCSAFDiscover      int      `json:"rhel_csaf_discover,omitempty"`
	RHELCSAFBackfillBatch int      `json:"rhel_csaf_backfill_batch,omitempty"`
	RHELCSAFBackfillYear  int      `json:"rhel_csaf_backfill_year,omitempty"`
	RHELCSAFReplay        bool     `json:"rhel_csaf_replay,omitempty"`
	RHELCSAFHistory       string   `json:"rhel_csaf_history,omitempty"`
	JSRFeedURL            string   `json:"jsr_feed_url,omitempty"`
	JSRFeedSHA256         string   `json:"jsr_feed_sha256,omitempty"`
}

// ReadSyncConfig reads one trusted JSON configuration with no implicit feeds.
func ReadSyncConfig(filename string) (SyncOptions, error) {
	var options SyncOptions
	raw, err := readLocal(filename, maxSourceBytes)
	if err != nil {
		return options, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&options); err != nil {
		return options, err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return options, errors.New("expected one advisory sync configuration")
	}
	return options, validateSyncOptions(options)
}

func SyncAdvisories(ctx context.Context, options SyncOptions) error {
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment, TLSHandshakeTimeout: 10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second, DisableCompression: true,
		MaxIdleConnsPerHost: 8,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport, Timeout: 3 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("advisory feed redirects are disabled") },
	}
	return syncAdvisories(ctx, options, client)
}

// RefreshAdvisories syncs immediately, then waits between completed attempts.
// A failed attempt is reported and the previously committed snapshot stays active.
func RefreshAdvisories(ctx context.Context, options SyncOptions, interval time.Duration, failed func(error)) error {
	if interval <= 0 {
		return errors.New("advisory refresh interval must be positive")
	}
	if err := validateSyncOptions(options); err != nil {
		return err
	}
	return runRefreshLoop(ctx, interval, func(ctx context.Context) error { return SyncAdvisories(ctx, options) }, failed)
}

func runRefreshLoop(ctx context.Context, interval time.Duration, refresh func(context.Context) error, failed func(error)) error {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
			if ctx.Err() != nil {
				return nil
			}
			err := refresh(ctx)
			if ctx.Err() != nil {
				return nil
			}
			if err != nil && failed != nil {
				failed(err)
			}
			timer.Reset(interval)
		}
	}
}

func validateSyncOptions(options SyncOptions) error {
	if options.RHELCSAFReplay && (options.RHELCSAFHistory == "" || options.RHELCSAFDiscover != 0 || options.RHELCSAFLiveBatch != 0 || options.RHELCSAFBackfillYear != 0 || options.RHELCSAFDir != "" || len(options.RHELCSAFIDs) != 0) {
		return errors.New("Red Hat replay requires a history path and cannot be combined with discovery, backfill, explicit IDs, or a CSAF directory")
	}
	if batch := options.RHELCSAFLiveBatch; batch != 0 && (batch < 1 || batch > 8192 || options.RHELCSAFHistory == "") {
		return errors.New("Red Hat live batch must be between 1 and 8192 and requires a history path")
	}
	if batch := options.RHELCSAFBackfillBatch; batch != 0 && (batch < 1 || batch > 8192 || options.RHELCSAFBackfillYear == 0) {
		return errors.New("Red Hat backfill batch must be between 1 and 8192 and requires a backfill year")
	}
	if year := options.RHELCSAFBackfillYear; year != 0 && (year < 1999 || year > 9999 || options.RHELCSAFHistory == "") {
		return errors.New("Red Hat backfill requires a history path and a four-digit identifier year of 1999 or later")
	}
	if options.RHELCSAFHistory != "" {
		if options.RHELCSAFDiscover == 0 && !options.RHELCSAFReplay {
			return errors.New("Red Hat history requires CSAF/VEX discovery")
		}
		output, err := resolvedParentPath(options.Output)
		if err != nil {
			return err
		}
		history, err := resolvedParentPath(options.RHELCSAFHistory)
		if err != nil {
			return err
		}
		if output == history || output == history+".lock" || output == history+".documents" ||
			strings.HasPrefix(output, history+".documents"+string(filepath.Separator)) {
			return errors.New("advisory output and Red Hat history must use separate paths")
		}
	}
	if options.RHELCSAFDiscover < 0 || options.RHELCSAFDiscover > maxCSAFDiscover {
		return fmt.Errorf("Red Hat discovery limit must be between 0 and %d per index", maxCSAFDiscover)
	}
	if options.Output == "" || (len(options.Ecosystems) == 0 && len(options.RPMVendors) == 0 && options.RHELCSAFDir == "" && len(options.RHELCSAFIDs) == 0 && options.RHELCSAFDiscover == 0 && !options.RHELCSAFReplay && options.JSRFeedURL == "") {
		return errors.New("expected an output path and at least one advisory feed")
	}
	if err := validateJSRFeed(options.JSRFeedURL, options.JSRFeedSHA256); err != nil {
		return err
	}
	if options.ArchiveDir != "" {
		if options.JSRFeedURL != "" {
			return errors.New("network JSR feeds cannot be used with --archive-dir")
		}
		if len(options.RHELCSAFIDs) > 0 || options.RHELCSAFDiscover > 0 {
			return errors.New("online CSAF selections cannot be used with --archive-dir")
		}
		for _, name := range options.RPMVendors {
			if !strings.HasPrefix(name, "rhel:") {
				return errors.New("RPM repository feeds require a network sync; Red Hat OSV supports local archives")
			}
		}
	}
	seen := make(map[string]bool)
	for _, ecosystem := range options.Ecosystems {
		switch ecosystem {
		case "npm", "Go", "crates.io", "PyPI", "Packagist", "NuGet", "RubyGems", "Maven", "SwiftURL", "Pub":
		case "JSR":
			if options.ArchiveDir == "" && options.JSRFeedURL == "" {
				return errors.New("JSR sync requires a configured feed URL or local archive directory")
			}
		default:
			return fmt.Errorf("unsupported OSV ecosystem %q", ecosystem)
		}
		if seen[ecosystem] {
			return fmt.Errorf("duplicate OSV ecosystem %q", ecosystem)
		}
		seen[ecosystem] = true
	}
	for _, name := range options.RPMVendors {
		if _, ok := parseVendorFeed(name); !ok || seen[name] {
			return fmt.Errorf("unsupported or duplicate vendor RPM feed %q", name)
		}
		seen[name] = true
	}
	if len(options.RHELCSAFIDs) > 128 {
		return errors.New("at most 128 explicit Red Hat CSAF IDs per sync")
	}
	for _, id := range options.RHELCSAFIDs {
		if !(redHatErratum.MatchString(id) || csafCVE.MatchString(id)) || seen[id] {
			return fmt.Errorf("invalid or duplicate Red Hat CSAF ID %q", id)
		}
		seen[id] = true
	}
	return nil
}

func resolvedParentPath(name string) (string, error) {
	absolute, err := filepath.Abs(name)
	if err != nil {
		return "", err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(absolute))
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(absolute)), nil
}

func syncAdvisories(ctx context.Context, options SyncOptions, client *http.Client) error {
	if err := validateSyncOptions(options); err != nil {
		return err
	}
	if options.RHELCSAFHistory != "" && !options.RHELCSAFReplay {
		unlock, err := lockCSAFHistory(options.RHELCSAFHistory)
		if err != nil {
			return err
		}
		defer unlock()
	}
	if options.JSRFeedURL != "" && !slices.Contains(options.Ecosystems, "JSR") {
		options.Ecosystems = append(slices.Clone(options.Ecosystems), "JSR")
	}

	db := advisoryDB{SchemaVersion: 1, Advisories: []advisory{}}
	for _, ecosystem := range options.Ecosystems {
		var items []advisory
		var source feedSource
		var err error
		if ecosystem == "JSR" && options.JSRFeedURL != "" {
			items, source, err = fetchJSRFeed(ctx, client, options.JSRFeedURL, options.JSRFeedSHA256)
		} else if options.ArchiveDir == "" {
			items, source, err = fetchOSV(ctx, client, ecosystem)
		} else {
			items, source, err = readLocalOSV(ctx, options.ArchiveDir, ecosystem)
		}
		if err != nil {
			return fmt.Errorf("sync OSV %s: %w", ecosystem, err)
		}
		db.Advisories = append(db.Advisories, items...)
		db.Sources = append(db.Sources, source)
		db.UnsupportedRanges += source.UnsupportedRanges
	}
	rhelReleases := make(map[string]bool)
	for _, name := range options.RPMVendors {
		feed, _ := parseVendorFeed(name)
		if release, ok := strings.CutPrefix(name, "rhel:"); ok {
			rhelReleases[release] = true
			continue
		}
		items, sources, err := fetchVendorRPM(ctx, client, feed)
		if err != nil {
			return fmt.Errorf("sync RPM %s: %w", name, err)
		}
		db.Advisories = append(db.Advisories, items...)
		db.Sources = append(db.Sources, sources...)
		for _, source := range sources {
			db.UnsupportedRanges += source.UnsupportedRanges
		}
	}
	if len(rhelReleases) > 0 {
		var items []advisory
		var source feedSource
		var err error
		if options.ArchiveDir == "" {
			items, source, err = fetchRedHatOSV(ctx, client, rhelReleases)
		} else {
			var raw []byte
			raw, err = readLocal(filepath.Join(options.ArchiveDir, "Red Hat.zip"), maxRedHatArchive)
			if err == nil {
				items, source, err = normalizeRedHatArchive(ctx, raw, rhelReleases)
			}
		}
		if err != nil {
			return fmt.Errorf("sync Red Hat OSV: %w", err)
		}
		db.Advisories = append(db.Advisories, items...)
		db.Sources = append(db.Sources, source)
		db.UnsupportedRanges += source.UnsupportedRanges
	}
	var historyUpdate []byte
	if options.RHELCSAFDir != "" || len(options.RHELCSAFIDs) > 0 || options.RHELCSAFDiscover > 0 || options.RHELCSAFReplay {
		items, source, err := readRHELCSAF(ctx, client, options.RHELCSAFDir, options.RHELCSAFIDs, options.RHELCSAFDiscover, options.RHELCSAFHistory, options.RHELCSAFBackfillYear, options.RHELCSAFBackfillBatch, options.RHELCSAFLiveBatch, &historyUpdate)
		if err != nil {
			return fmt.Errorf("sync Red Hat CSAF/VEX: %w", err)
		}
		if len(db.Advisories) == 0 {
			db.Advisories = items
		} else {
			db.Advisories = append(db.Advisories, items...)
		}
		db.Sources = append(db.Sources, source)
		db.UnsupportedRanges += source.UnsupportedRanges
	}
	if options.ArchiveDir == "" && options.RHELCSAFDir == "" && !options.RHELCSAFReplay && !slices.ContainsFunc(db.Sources, func(source feedSource) bool { return source.PendingDocuments > 0 || source.PendingBackfill > 0 }) {
		now := time.Now().UTC()
		db.SyncedAt = &now
	}
	if len(db.Advisories) == 0 {
		return errors.New("selected feeds produced no usable advisories")
	}
	if err := matchAdvisoryDB(&Result{}, db, RiskContext{}); err != nil {
		return fmt.Errorf("validate normalized advisory database: %w", err)
	}
	return replaceSnapshotWith(options.Output, func(file *os.File) error {
		return writeAdvisorySnapshot(ctx, file, db)
	}, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if historyUpdate != nil {
			if err := publishCSAFHistory(options.RHELCSAFHistory, historyUpdate); err != nil {
				return fmt.Errorf("write Red Hat CSAF history: %w", err)
			}
		}
		return nil
	})
}

func fetchOSV(ctx context.Context, client *http.Client, ecosystem string) ([]advisory, feedSource, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://storage.googleapis.com/osv-vulnerabilities/"+ecosystem+"/all.zip", nil)
	if err != nil {
		return nil, feedSource{}, err
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, feedSource{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, feedSource{}, fmt.Errorf("unexpected HTTP status %d", response.StatusCode)
	}
	if response.ContentLength > maxFeedBytes {
		return nil, feedSource{}, errors.New("feed exceeds the download limit")
	}
	archive, err := os.CreateTemp("", "sentra-osv-*.zip")
	if err != nil {
		return nil, feedSource{}, err
	}
	defer os.Remove(archive.Name())
	defer archive.Close()
	sum := sha256.New()
	size, err := io.Copy(io.MultiWriter(archive, sum), io.LimitReader(response.Body, maxFeedBytes+1))
	if err != nil {
		return nil, feedSource{}, err
	}
	if size > maxFeedBytes {
		return nil, feedSource{}, errors.New("feed exceeds the download limit")
	}
	items, skipped, err := readOSVZip(ctx, archive, size, ecosystem)
	return items, feedSource{Ecosystem: ecosystem, SHA256: hex.EncodeToString(sum.Sum(nil)), UnsupportedRanges: skipped}, err
}

func readLocalOSV(ctx context.Context, directory, ecosystem string) ([]advisory, feedSource, error) {
	file, err := openRegular(filepath.Join(directory, ecosystem+".zip"))
	if err != nil {
		return nil, feedSource{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, feedSource{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxFeedBytes {
		return nil, feedSource{}, errors.New("feed archive must be a regular file within the size limit")
	}
	sum := sha256.New()
	reader := io.NewSectionReader(file, 0, info.Size())
	if _, err := io.Copy(sum, contextReader{ctx, reader}); err != nil {
		return nil, feedSource{}, err
	}
	items, skipped, err := readOSVZip(ctx, file, info.Size(), ecosystem)
	return items, feedSource{Ecosystem: ecosystem, SHA256: hex.EncodeToString(sum.Sum(nil)), UnsupportedRanges: skipped}, err
}

func readOSVZip(ctx context.Context, input io.ReaderAt, size int64, ecosystem string) ([]advisory, int, error) {
	reader, err := zip.NewReader(input, size)
	if err != nil {
		return nil, 0, err
	}
	maxRecords, maxExpanded := maxFeedEntries, uint64(4<<30)
	if ecosystem == "JSR" {
		maxRecords, maxExpanded = 100000, 128<<20
	}
	if len(reader.File) > maxRecords {
		return nil, 0, errors.New("too many OSV ZIP entries")
	}
	var result []advisory
	var skipped int
	seen := make(map[string]bool)
	var expanded uint64
	for _, file := range reader.File {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		if file.FileInfo().IsDir() {
			continue
		}
		if path.Ext(file.Name) != ".json" || !file.Mode().IsRegular() {
			return nil, 0, errors.New("unexpected non-record member in OSV ZIP")
		}
		if file.UncompressedSize64 > maxLockBytes || expanded+file.UncompressedSize64 > maxExpanded {
			return nil, 0, errors.New("expanded OSV records exceed the size limit")
		}
		expanded += file.UncompressedSize64
		record, err := file.Open()
		if err != nil {
			return nil, 0, err
		}
		raw, readErr := io.ReadAll(io.LimitReader(record, maxLockBytes+1))
		record.Close()
		if readErr != nil || len(raw) > maxLockBytes {
			return nil, 0, fmt.Errorf("invalid OSV ZIP record %q", file.Name)
		}
		items, id, unsupported, err := osvRecords(raw, ecosystem)
		skipped += unsupported
		if err != nil {
			return nil, 0, fmt.Errorf("OSV ZIP record %q: %w", file.Name, err)
		}
		if seen[id] {
			return nil, 0, fmt.Errorf("duplicate OSV advisory %q", id)
		}
		seen[id] = true
		result = append(result, items...)
	}
	if len(result) == 0 {
		return nil, 0, fmt.Errorf("no usable %s records in OSV ZIP", ecosystem)
	}
	return result, skipped, nil
}

func replaceSnapshot(output string, contents []byte) error {
	return replaceSnapshotWith(output, func(file *os.File) error {
		_, err := file.Write(contents)
		return err
	}, nil)
}

func replaceSnapshotWith(output string, write func(*os.File) error, beforePublish func() error) error {
	filename := filepath.Clean(output)
	if info, err := os.Lstat(filename); err == nil && !info.Mode().IsRegular() {
		return errors.New("snapshot output must be absent or a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(filename)
	temp, err := os.CreateTemp(dir, ".sentra-db-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if err := write(temp); err != nil {
		_ = temp.Close()
		return err
	}
	if err := errors.Join(temp.Sync(), temp.Close()); err != nil {
		return err
	}
	if beforePublish != nil {
		if err := beforePublish(); err != nil {
			return err
		}
	}
	return os.Rename(temp.Name(), filename)
}
