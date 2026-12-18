package ingest

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestProjectObjectAndTrendPostgreSQL(t *testing.T) {
	dsn := os.Getenv("SENTRA_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("requires a disposable PostgreSQL database")
	}
	repo, run := governanceFixture(t)
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	db, err := openDatabase(write("dsn", dsn))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	repo.db = db
	config := write("projects.json", `{"demo":{"name":"Integration","teams":{"team":{"name":"Team","projects":{"project":"Project"}}}}}`)
	if err := repo.configureProjects(config); err != nil {
		t.Fatal(err)
	}
	repo.objects = filepath.Join(dir, "objects")
	if err := os.MkdirAll(filepath.Join(repo.objects, "demo"), 0700); err != nil {
		t.Fatal(err)
	}
	scoped := func(handler http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, req *http.Request) {
			req.SetPathValue("team", "team")
			req.SetPathValue("project", "project")
			req.SetPathValue("asset", "asset")
			req.SetPathValue("scan", req.PathValue("id"))
			handler(w, req)
		}
	}
	if w := run(scoped(repo.putProjectAsset), "PUT", "a", "", `{"kind":"repo","reference":"fixture"}`); w.Code != 200 {
		t.Fatalf("asset: %d %s", w.Code, w.Body)
	}
	body := `{"schema_version":1,"packages":[],"findings":[{"rule":"fixture","path":"test","line":1}]}`
	id := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
	for _, want := range []int{201, 200} {
		w := run(scoped(repo.uploadProjectScan), "POST", "a", "", body)
		if w.Code != want {
			t.Fatalf("upload: %d %s", w.Code, w.Body)
		}
	}
	row := repo.db.QueryRowContext(context.Background(), `SELECT octet_length(report) FROM sentra_scans_v1 WHERE id=$1`, id)
	var length int
	if err := row.Scan(&length); err != nil || length != 0 {
		t.Fatalf("report retained in DB: %d %v", length, err)
	}
	w := run(scoped(repo.getProjectScan(false)), "GET", "a", id, "")
	if w.Code != 200 || w.Body.String() != body {
		t.Fatalf("read: %d %s", w.Code, w.Body)
	}
	w = run(scoped(repo.projectTrend), "GET", "a", "", "")
	var trend struct{ Items []trendDay }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &trend) != nil || len(trend.Items) != 1 || trend.Items[0].Scans != 1 || trend.Items[0].Unwaived != 1 {
		t.Fatalf("trend: %d %s", w.Code, w.Body)
	}
	for _, backend := range []struct {
		env       string
		timescale bool
	}{
		{"SENTRA_TEST_TREND_POSTGRES_DSN", false},
		{"SENTRA_TEST_TREND_TIMESCALE_DSN", true},
	} {
		secondary := os.Getenv(backend.env)
		if secondary == "" {
			continue
		}
		trendDB, err := openTrendBackend(context.Background(), write(backend.env, secondary), backend.timescale)
		if err != nil {
			t.Fatal(err)
		}
		defer trendDB.Close()
		repo.trendDB = trendDB
		repo.trendTimescale = backend.timescale
		for range 2 {
			w := run(scoped(repo.projectTrend), "GET", "a", "", "")
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &trend) != nil || len(trend.Items) != 1 || trend.Items[0].Scans != 1 {
				t.Fatalf("secondary trend: %d %s", w.Code, w.Body)
			}
		}
		var count int
		if err := trendDB.QueryRow("SELECT count(*) FROM "+repo.trendTable()+" WHERE scan=$1", id).Scan(&count); err != nil || count != 1 {
			t.Fatalf("secondary sample count: %d %v", count, err)
		}
		if backend.timescale {
			var hypertable bool
			err := trendDB.QueryRow(`SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables
                WHERE hypertable_name=$1 AND hypertable_schema=current_schema())`, repo.trendTable()).Scan(&hypertable)
			if err != nil || !hypertable {
				t.Fatalf("TimescaleDB hypertable: %t %v", hypertable, err)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(repo.objects, "demo", id), []byte("corrupted"), 0600); err != nil {
		t.Fatal(err)
	}
	w = run(scoped(repo.getProjectScan(false)), "GET", "a", id, "")
	if w.Code != 500 {
		t.Fatalf("unexpected corrupt object response: %d", w.Code)
	}
}

func TestPostgreSQLAuditReplay(t *testing.T) {
	dsn := os.Getenv("SENTRA_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("requires a disposable PostgreSQL database")
	}
	repo, run := governanceFixture(t)
	config := filepath.Join(t.TempDir(), "dsn")
	if err := os.WriteFile(config, []byte(dsn), 0600); err != nil {
		t.Fatal(err)
	}
	db, err := openDatabase(config)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	repo.db = db
	namespace := filepath.Join(repo.root, "demo")
	first := fmt.Sprintf("%064x", 1)
	second := fmt.Sprintf("%064x", 2)
	third := fmt.Sprintf("%064x", 3)
	now := time.Now().UTC().Truncate(time.Second)
	for _, row := range []struct {
		id    string
		hours int
	}{{third, 24}, {second, 48}, {first, 48}} {
		if _, err := db.Exec(`INSERT INTO sentra_objects_v1(namespace,name,body,stored_at)
			VALUES ($1,$2,$3,$4)`,
			namespace, "audit-"+row.id, []byte(`{"action":"report-uploaded"}`), now.Add(-time.Duration(row.hours)*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if response := run(repo.list("audit-replay"), "GET", "p", "", ""); response.Code != 403 {
		t.Fatalf("replay requires audit-read permission: %d", response.Code)
	}
	var cursor listRow
	for _, want := range []string{first, second, third} {
		items, _, err := repo.listObjects(namespace, "audit-replay", 1, cursor)
		if err != nil || len(items) != 1 || items[0].ID != want || items[0].Audit.Action != "report-uploaded" {
			t.Fatalf("unexpected replay page for %s: %+v (%v)", want, items, err)
		}
		cursor = items[0]
	}
	items, next, err := repo.listObjects(namespace, "audit-replay", 1, cursor)
	if err != nil || len(items) != 0 || next != "" {
		t.Fatalf("checkpoint did not exhaust replay: %+v %q (%v)", items, next, err)
	}
}
