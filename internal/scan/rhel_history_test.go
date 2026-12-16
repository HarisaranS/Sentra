//go:build linux

package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestIncrementalCSAFSync(t *testing.T) {
	const base = "/data/csaf/v2/"
	const old = "2026/rhsa-2026_1000.json"
	const current = "2026/rhsa-2026_1001.json"
	const next = "2026/rhsa-2026_1002.json"
	const vex = "2026/cve-2026-1000.json"
	const oldTime = "2026-12-10T00:00:00Z"
	const nextTime = "2026-12-11T00:00:00Z"
	const latestTime = "2026-12-12T00:00:00Z"

	doc := func(id string) string {
		return fmt.Sprintf(`{"document":{"category":"csaf_vex","csaf_version":"2.0","publisher":{"namespace":"https://www.redhat.com","category":"vendor"},"tracking":{"id":%q,"status":"final"}},
"product_tree":{"full_product_names":[
{"product_id":"rhel","product_identification_helper":{"cpe":"cpe:/a:redhat:enterprise_linux:9::appstream"}},
{"product_id":"rpm","product_identification_helper":{"purl":"pkg:rpm/redhat/example@2.0-1.el9?arch=x86_64"}}
],"relationships":[{"category":"default_component_of","product_reference":"rpm","relates_to_product_reference":"rhel","full_product_name":{"product_id":"installed"}}]},
"vulnerabilities":[{"cve":"CVE-2026-1000","product_status":{"fixed":["installed"]}}]}`, id)
	}
	payloads := map[string]string{
		"advisories/index.txt":   old + "\n" + current + "\n",
		"advisories/changes.csv": old + "," + oldTime + "\n" + current + "," + oldTime + "\n",
		"advisories/" + old:      doc("RHSA-2026:1000"),
		"advisories/" + current:  doc("RHSA-2026:1001"),
		"advisories/" + next:     doc("RHSA-2026:1002"),
		"vex-feed/index.txt":     vex + "\n",
		"vex-feed/changes.csv":   vex + "," + oldTime + "\n",
		"vex-feed/" + vex:        doc("CVE-2026-1000"),
	}
	var fetched atomic.Int64
	failChecksum := false
	client := &http.Client{Transport: feedTransport(func(req *http.Request) (*http.Response, error) {
		key := strings.TrimPrefix(req.URL.Path, base)
		document, checksum := strings.CutSuffix(key, ".sha256")
		body, ok := payloads[document]
		if !ok {
			return nil, fmt.Errorf("unexpected request %s", req.URL)
		}
		if checksum {
			body = fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(body)), filepath.Base(document))
			if failChecksum {
				body = strings.Repeat("0", 64) + "  " + filepath.Base(document)
			}
		} else if strings.HasSuffix(key, ".json") {
			fetched.Add(1)
		}
		return &http.Response{StatusCode: 200, ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	directory := t.TempDir()
	options := SyncOptions{Output: filepath.Join(directory, "snapshot.json"), RHELCSAFHistory: filepath.Join(directory, "history.json"), RHELCSAFDiscover: 1}
	read := func(name string) []byte {
		t.Helper()
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	wantBackfilled, wantPendingBackfill := 0, 0
	sync := func(wantFetched, wantCached, wantPending, wantWithdrawn int) {
		t.Helper()
		fetched.Store(0)
		if err := syncAdvisories(context.Background(), options, client); err != nil {
			t.Fatal(err)
		}
		var db advisoryDB
		if err := json.Unmarshal(read(options.Output), &db); err != nil {
			t.Fatal(err)
		}
		source := db.Sources[0]
		if fetched.Load() != int64(wantFetched) || source.FetchedDocuments != wantFetched || source.CachedDocuments != wantCached ||
			source.PendingDocuments != wantPending || source.WithdrawnDocuments != wantWithdrawn || source.BackfilledDocuments != wantBackfilled || source.PendingBackfill != wantPendingBackfill ||
			(db.SyncedAt == nil) != (wantPending+wantPendingBackfill > 0) {
			t.Fatalf("unexpected refresh counts: downloads=%d source=%+v synced=%v", fetched.Load(), source, db.SyncedAt)
		}
	}
	sync(2, 2, 1, 0)
	sync(1, 3, 0, 0)
	sync(0, 3, 0, 0)

	payloads["advisories/index.txt"] = current + "\n" + next + "\n"
	payloads["advisories/changes.csv"] = current + "," + latestTime + "\n" + next + "," + nextTime + "\n"
	beforeOutput, beforeHistory := read(options.Output), read(options.RHELCSAFHistory)
	failChecksum = true
	if err := syncAdvisories(context.Background(), options, client); err == nil {
		t.Fatal("expected a checksum error")
	}
	if !bytes.Equal(beforeOutput, read(options.Output)) || !bytes.Equal(beforeHistory, read(options.RHELCSAFHistory)) {
		t.Fatal("failed refresh changed durable state")
	}
	failChecksum = false
	sync(1, 3, 1, 1)
	sync(1, 3, 0, 0)

	state, err := readCSAFHistory(options.RHELCSAFHistory)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := state.Documents["RHSA-2026:1000"]; exists || state.Documents["RHSA-2026:1001"].Updated.Format("2006-01-02") != "2026-12-12" {
		t.Fatalf("withdrawal or revision was lost")
	}

	// Simulate a v1 cache installed by an earlier release and migrate it.
	state.Version = 1
	for id, cached := range state.Documents {
		cached.Data = read(filepath.Join(options.RHELCSAFHistory+".documents", cached.SHA256))
		state.Documents[id] = cached
	}
	legacy, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(options.RHELCSAFHistory, legacy, 0600); err != nil {
		t.Fatal(err)
	}
	sync(0, 3, 0, 0)
	upgraded, err := readCSAFHistory(options.RHELCSAFHistory)
	if err != nil || upgraded.Version != 2 || len(upgraded.Documents) != 3 {
		t.Fatalf("history did not migrate: version=%d count=%d err=%v", upgraded.Version, len(upgraded.Documents), err)
	}

	// Historical documents can be absent from changes.csv or stored under a
	// directory year different from the identifier year.
	const historicalA = "2026/rhsa-2025_1000.json"
	const historicalB = "2025/rhsa-2025_1001.json"
	const historicalVEX = "2025/cve-2025-1000.json"
	payloads["advisories/index.txt"] += historicalA + "\n" + historicalB + "\n"
	payloads["vex-feed/index.txt"] += historicalVEX + "\n"
	payloads["advisories/"+historicalA] = doc("RHSA-2025:1000")
	payloads["advisories/"+historicalB] = doc("RHSA-2025:1001")
	payloads["vex-feed/"+historicalVEX] = doc("CVE-2025-1000")
	options.RHELCSAFBackfillYear = 2025
	wantBackfilled, wantPendingBackfill = 2, 1
	sync(2, 5, 0, 0)
	wantBackfilled, wantPendingBackfill = 1, 0
	sync(1, 6, 0, 0)
	wantBackfilled = 0
	sync(0, 6, 0, 0)

	// Revisions to the selected year can use the historical budget even when
	// they also appear in the incremental queue.
	payloads["advisories/changes.csv"] += historicalA + "," + latestTime + "\n" + historicalB + "," + latestTime + "\n"
	wantBackfilled = 1
	sync(2, 6, 0, 0)

	// Backfilled documents continue receiving changes after backfill is disabled.
	options.RHELCSAFBackfillYear = 0
	wantBackfilled = 0
	payloads["advisories/changes.csv"] += historicalA + ",2026-12-13T00:00:00Z\n"
	sync(1, 6, 0, 0)
	payloads["vex-feed/index.txt"] = vex + "\n"
	sync(0, 5, 0, 1)

	options.RHELCSAFLiveBatch = 2
	payloads["advisories/changes.csv"] += current + ",2026-12-14T00:00:00Z\n" + next + ",2026-12-14T00:00:00Z\n"
	sync(2, 5, 0, 0)

	replay := options
	replay.RHELCSAFReplay = true
	replay.RHELCSAFDiscover, replay.RHELCSAFLiveBatch = 0, 0
	replay.Output = filepath.Join(directory, "replayed.json")
	noNetwork := &http.Client{Transport: feedTransport(func(req *http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("unexpected online replay request to %s", req.URL)
	})}
	historyBeforeReplay := read(options.RHELCSAFHistory)
	if err := syncAdvisories(context.Background(), replay, noNetwork); err != nil {
		t.Fatal(err)
	}
	var replayed advisoryDB
	if err := json.Unmarshal(read(replay.Output), &replayed); err != nil || replayed.SyncedAt != nil ||
		len(replayed.Sources) != 1 || replayed.Sources[0].CachedDocuments != 5 {
		t.Fatalf("incorrect offline history replay: %+v, %v", replayed.Sources, err)
	}
	if !bytes.Equal(historyBeforeReplay, read(options.RHELCSAFHistory)) {
		t.Fatal("offline replay changed the live history")
	}

	// A manifest with a corrupted document must never publish a replacement DB.
	state, err = readCSAFHistory(options.RHELCSAFHistory)
	if err != nil {
		t.Fatal(err)
	}
	cached := state.Documents["RHSA-2025:1000"]
	if err := os.WriteFile(filepath.Join(options.RHELCSAFHistory+".documents", cached.SHA256), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	snapshot := read(options.Output)
	if err := syncAdvisories(context.Background(), options, client); err == nil || !strings.Contains(err.Error(), "missing or corrupt") {
		t.Fatalf("expected cache integrity failure, got %v", err)
	}
	if !bytes.Equal(snapshot, read(options.Output)) {
		t.Fatal("corrupt cache replaced last known snapshot")
	}

}

func TestCSAFBatchCanExceed128MiB(t *testing.T) {
	const document = `{"document":{"category":"csaf_vex","csaf_version":"2.0","publisher":{"namespace":"https://www.redhat.com","category":"vendor"},"tracking":{"id":"CVE-2022-1000","status":"final"}}}`
	raw := make([]byte, 15<<20)
	copy(raw, document)
	for i := len(document); i < len(raw); i++ {
		raw[i] = ' '
	}
	batch := csafBatch{digest: sha256.New()}
	for i := 0; i < 9; i++ {
		if err := batch.add("vex-feed/2022/cve-2022-1000.json", "CVE-2022-1000", raw); err != nil {
			t.Fatal(err)
		}
	}
}
