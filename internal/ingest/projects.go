package ingest

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"sentra/internal/scan"
)

type organization struct {
	Label string                 `json:"name"`
	Teams map[string]projectTeam `json:"teams"`
}

type projectTeam struct {
	Label    string            `json:"name"`
	Projects map[string]string `json:"projects"`
}

type projectScope struct {
	org, team, project string
	account            tenant
}

type projectAsset struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Reference string `json:"reference"`
}

type projectScan struct {
	ID         string    `json:"id"`
	Asset      string    `json:"asset"`
	Actor      string    `json:"actor"`
	RecordedAt time.Time `json:"recorded_at"`
}

type indexedFinding struct {
	Control    *scan.ControlReference  `json:"control,omitempty"`
	Benchmarks []scan.ControlReference `json:"benchmarks,omitempty"`
	Position   int                     `json:"position"`
	Kind       string                  `json:"kind"`
	Rule       string                  `json:"rule"`
	Path       string                  `json:"path"`
	Locator    string                  `json:"locator,omitempty"`
	Severity   string                  `json:"severity"`
	Risk       *int                    `json:"risk,omitempty"`
	Waiver     string                  `json:"waiver,omitempty"`
}

func (r *repository) configureProjects(filename string) error {
	if r.db == nil {
		return errors.New("project inventory requires PostgreSQL storage")
	}
	raw, err := readConfig(filename)
	if err != nil {
		return err
	}
	configured := map[string]organization{}
	if json.Unmarshal(raw, &configured) != nil || len(configured) == 0 {
		return errors.New("invalid organization and team configuration")
	}
	accounts := make(map[string]bool)
	for _, account := range r.tenants {
		accounts[account.name] = true
	}
	validLabel := func(value string) bool { return strings.TrimSpace(value) != "" && len(value) <= 120 }
	for id, org := range configured {
		if !accounts[id] || !validLabel(org.Label) || len(org.Teams) == 0 {
			return errors.New("invalid configured organization")
		}
		for id, team := range org.Teams {
			if !tenantID.MatchString(id) || !validLabel(team.Label) || len(team.Projects) == 0 {
				return errors.New("invalid configured team")
			}
			for id, name := range team.Projects {
				if !tenantID.MatchString(id) || !validLabel(name) {
					return errors.New("invalid configured project")
				}
			}
		}
	}
	for _, account := range r.tenants {
		for _, grant := range account.projects {
			team, project, _ := strings.Cut(grant, "/")
			scoped, ok := configured[account.name].Teams[team]
			if !ok || (project != "*" && scoped.Projects[project] == "") {
				return errors.New("project credential references an unconfigured team or project")
			}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(246153931468323)`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS sentra_organizations_v1 (id text PRIMARY KEY, label text NOT NULL);
		CREATE TABLE IF NOT EXISTS sentra_teams_v1 (
			org text REFERENCES sentra_organizations_v1(id), id text, label text NOT NULL, PRIMARY KEY(org,id));
		CREATE TABLE IF NOT EXISTS sentra_projects_v1 (
			org text, team text, id text, label text NOT NULL, PRIMARY KEY(org,team,id),
			FOREIGN KEY(org,team) REFERENCES sentra_teams_v1(org,id));
		CREATE TABLE IF NOT EXISTS sentra_assets_v1 (
			org text, team text, project text, id text, kind text NOT NULL, reference text NOT NULL,
			PRIMARY KEY(org,team,project,id), FOREIGN KEY(org,team,project) REFERENCES sentra_projects_v1(org,team,id));
		CREATE TABLE IF NOT EXISTS sentra_scans_v1 (
			org text, team text, project text, asset text, id text, actor text NOT NULL, report bytea NOT NULL, proof bytea,
			recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(), PRIMARY KEY(org,team,project,asset,id),
			FOREIGN KEY(org,team,project,asset) REFERENCES sentra_assets_v1(org,team,project,id));
		ALTER TABLE sentra_scans_v1 ADD COLUMN IF NOT EXISTS external_report boolean NOT NULL DEFAULT false;
 ALTER TABLE sentra_scans_v1 ADD COLUMN IF NOT EXISTS s3_report boolean NOT NULL DEFAULT false;
 CREATE INDEX IF NOT EXISTS sentra_scans_v1_asset_time ON sentra_scans_v1(org,team,project,asset,recorded_at);
 CREATE TABLE IF NOT EXISTS sentra_findings_v1 (
			org text, team text, project text, asset text, scan text, position integer, kind text NOT NULL, rule text NOT NULL,
			path text NOT NULL, locator text NOT NULL, severity text NOT NULL, risk integer, waiver text NOT NULL,
			PRIMARY KEY(org,team,project,asset,scan,position),
			FOREIGN KEY(org,team,project,asset,scan) REFERENCES sentra_scans_v1(org,team,project,asset,id),
			CHECK (risk BETWEEN 0 AND 100));
	`); err != nil {
		return err
	}
	if err := initializeProjectMetrics(ctx, tx); err != nil {
		return err
	}

	for orgID, org := range configured {
		if _, err := tx.ExecContext(ctx, `INSERT INTO sentra_organizations_v1 VALUES($1,$2)
			ON CONFLICT(id) DO UPDATE SET label=EXCLUDED.label`, orgID, org.Label); err != nil {
			return err
		}
		for teamID, team := range org.Teams {
			if _, err := tx.ExecContext(ctx, `INSERT INTO sentra_teams_v1 VALUES($1,$2,$3)
				ON CONFLICT(org,id) DO UPDATE SET label=EXCLUDED.label`, orgID, teamID, team.Label); err != nil {
				return err
			}
			for projectID, label := range team.Projects {
				if _, err := tx.ExecContext(ctx, `INSERT INTO sentra_projects_v1 VALUES($1,$2,$3,$4)
					ON CONFLICT(org,team,id) DO UPDATE SET label=EXCLUDED.label`, orgID, teamID, projectID, label); err != nil {
					return err
				}
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	r.projects = configured
	return nil
}

func (a tenant) canReadProject(team, project string) bool {
	return a.scope&readData != 0 || a.projectGrant(team, project)
}

func (a tenant) projectGrant(team, project string) bool {
	return slices.Contains(a.projects, team+"/"+project) || slices.Contains(a.projects, team+"/*")
}

func (r repository) authorizeProject(w http.ResponseWriter, req *http.Request, operation permission) (projectScope, bool) {
	account, ok := r.authorize(w, req, operation)
	if !ok {
		return projectScope{}, false
	}
	scope := projectScope{org: account.name, team: req.PathValue("team"), project: req.PathValue("project"), account: account}
	if r.projects[scope.org].Teams[scope.team].Projects[scope.project] == "" {
		http.NotFound(w, req)
		return projectScope{}, false
	}
	if len(account.projects) != 0 && !account.projectGrant(scope.team, scope.project) {
		http.NotFound(w, req)
		return projectScope{}, false
	}
	return scope, true
}

func (r repository) projectHierarchy(w http.ResponseWriter, req *http.Request) {
	account, ok := r.authorize(w, req, readData|readProject|writeProject)
	if !ok {
		return
	}
	org, configured := r.projects[account.name]
	if !configured {
		http.NotFound(w, req)
		return
	}
	out := organization{Label: org.Label, Teams: make(map[string]projectTeam)}
	for id, team := range org.Teams {
		view := projectTeam{Label: team.Label, Projects: make(map[string]string)}
		for project, label := range team.Projects {
			if account.canReadProject(id, project) {
				view.Projects[project] = label
			}
		}
		if len(view.Projects) > 0 {
			out.Teams[id] = view
		}
	}
	sendJSON(w, struct {
		ID string `json:"id"`
		organization
	}{account.name, out})
}

func (r repository) putProjectAsset(w http.ResponseWriter, req *http.Request) {
	scope, ok := r.authorizeProject(w, req, manageProject)
	if !ok {
		return
	}
	var asset projectAsset
	id := req.PathValue("asset")
	if !tenantID.MatchString(id) || readSmallJSON(w, req, &asset) != nil || (asset.ID != "" && asset.ID != id) ||
		!slices.Contains([]string{"repo", "image", "cluster", "vm", "filesystem", "sbom"}, asset.Kind) ||
		strings.TrimSpace(asset.Reference) == "" || len(asset.Reference) > 512 || strings.ContainsAny(asset.Reference, "\x00\r\n") {
		http.Error(w, "invalid asset identity or reference", http.StatusBadRequest)
		return
	}
	result, err := r.db.ExecContext(req.Context(), `INSERT INTO sentra_assets_v1 AS old VALUES($1,$2,$3,$4,$5,$6)
		ON CONFLICT (org,team,project,id) DO UPDATE SET reference=EXCLUDED.reference WHERE old.kind=EXCLUDED.kind AND old.reference=EXCLUDED.reference`,
		scope.org, scope.team, scope.project, id, asset.Kind, asset.Reference)
	if err != nil {
		http.Error(w, "could not store asset", http.StatusInternalServerError)
		return
	}
	rows, err := result.RowsAffected()
	if err != nil || rows != 1 {
		http.Error(w, "asset ID already represents a different artifact", http.StatusConflict)
		return
	}
	asset.ID = id
	sendJSON(w, asset)
}

func (r repository) projectAssets(w http.ResponseWriter, req *http.Request) {
	scope, ok := r.authorizeProject(w, req, readData|readProject)
	if !ok {
		return
	}
	rows, err := r.db.QueryContext(req.Context(), `SELECT id,kind,reference FROM sentra_assets_v1
		WHERE org=$1 AND team=$2 AND project=$3 AND id COLLATE "C" > $4 ORDER BY id COLLATE "C" LIMIT 101`,
		scope.org, scope.team, scope.project, req.URL.Query().Get("after"))
	if err != nil {
		projectDatabaseError(w)
		return
	}
	defer rows.Close()
	items := []projectAsset{}
	for rows.Next() {
		var item projectAsset
		if rows.Scan(&item.ID, &item.Kind, &item.Reference) != nil {
			projectDatabaseError(w)
			return
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		projectDatabaseError(w)
		return
	}
	next := ""
	if len(items) > 100 {
		items = items[:100]
		next = items[99].ID
	}
	sendJSON(w, map[string]any{"items": items, "next": next})
}

func projectDatabaseError(w http.ResponseWriter) {
	http.Error(w, "could not access project inventory", http.StatusInternalServerError)
}

func normalizeFindings(report scan.Result) ([]indexedFinding, error) {
	var vulnerabilities []scan.Vulnerability
	if report.Vulnerabilities != nil {
		vulnerabilities = *report.Vulnerabilities
	}
	count := len(report.Findings) + len(report.Misconfigurations) + len(vulnerabilities)
	if count > 50000 {
		return nil, errors.New("project report exceeds finding limit")
	}
	out := make([]indexedFinding, 0, count)
	waiverID := func(waiver *scan.Waiver) string {
		if waiver == nil {
			return ""
		}
		return waiver.ID
	}
	for _, item := range report.Findings {
		if item.Line < 1 {
			return nil, errors.New("invalid secret finding line")
		}
		out = append(out, indexedFinding{Kind: "secret", Rule: item.Rule, Path: item.Path, Locator: strconv.Itoa(item.Line), Severity: "unknown"})
	}
	for _, item := range report.Misconfigurations {
		locator := item.Pointer
		if item.Document > 0 {
			locator = fmt.Sprintf("document %d %s", item.Document, item.Pointer)
		}
		out = append(out, indexedFinding{Kind: "misconfiguration", Rule: item.Rule, Path: item.Path, Locator: locator, Severity: item.Severity, Waiver: waiverID(item.Waiver)})
	}
	for _, item := range vulnerabilities {
		out = append(out, indexedFinding{Kind: "vulnerability", Rule: item.ID, Path: item.Package.Source, Locator: item.Package.Ecosystem + ":" + item.Package.Name + "@" + item.Package.Version,
			Severity: item.Severity, Risk: &item.Risk.Score, Waiver: waiverID(item.Waiver)})
	}
	for index := range out {
		entry := &out[index]
		entry.Position = index + 1
		if entry.Rule == "" || len(entry.Rule) > 256 || len(entry.Path) > 2048 || len(entry.Locator) > 2048 || len(entry.Waiver) > 128 ||
			(entry.Risk != nil && (*entry.Risk < 0 || *entry.Risk > 100)) {
			return nil, errors.New("invalid project finding")
		}
		for _, value := range []string{entry.Rule, entry.Path, entry.Locator, entry.Severity, entry.Waiver} {
			if strings.ContainsRune(value, 0) {
				return nil, errors.New("invalid project finding text")
			}
		}
		entry.Severity = strings.ToLower(entry.Severity)
		if !slices.Contains([]string{"critical", "high", "medium", "low", "informational", "unknown"}, entry.Severity) {
			entry.Severity = "unknown"
		}
	}
	return out, nil
}

func (r repository) uploadProjectScan(w http.ResponseWriter, req *http.Request) {
	scope, ok := r.authorizeProject(w, req, manageProject|writeProject)
	if !ok {
		return
	}
	asset := req.PathValue("asset")
	media, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if !tenantID.MatchString(asset) || err != nil || media != "application/json" {
		http.Error(w, "expected an asset ID and a JSON scan", http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxReportBytes))
	if err != nil {
		http.Error(w, "could not read bounded report", http.StatusBadRequest)
		return
	}
	var report scan.Result
	if json.Unmarshal(body, &report) != nil || report.SchemaVersion != 1 || report.Findings == nil || report.Packages == nil {
		http.Error(w, "expected a Sentra schema version 1 report", http.StatusBadRequest)
		return
	}
	findings, err := normalizeFindings(report)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	id := fmt.Sprintf("%x", sha256.Sum256(body))
	var proof []byte
	if r.reportKeys != nil {
		proof, err = verifiedAttestation(req, id, r.reportKeys[scope.org])
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	} else if len(req.Header.Values("Sentra-Attestation")) != 0 {
		http.Error(w, "this server is not configured to verify report attestations", http.StatusBadRequest)
		return
	}
	created, exists, err := r.storeProjectScan(req.Context(), scope, asset, id, body, proof, findings)
	if err != nil {
		projectDatabaseError(w)
		return
	}
	if !exists {
		http.NotFound(w, req)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if created {
		w.WriteHeader(http.StatusCreated)
	}
	json.NewEncoder(w).Encode(map[string]string{"id": id})
}

func (r repository) storeProjectScan(ctx context.Context, s projectScope, asset, id string, body, proof []byte, items []indexedFinding) (bool, bool, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return false, false, err
	}
	defer tx.Rollback()
	var exists bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sentra_assets_v1 WHERE org=$1 AND team=$2 AND project=$3 AND id=$4)`,
		s.org, s.team, s.project, asset).Scan(&exists)
	if err != nil || !exists {
		return false, false, err
	}
	external := r.objects != "" || r.s3Objects != nil
	storedBody := body
	if external {
		storedBody = []byte{}
	}

	result, err := tx.ExecContext(ctx, `INSERT INTO sentra_scans_v1(org,team,project,asset,id,actor,report,proof,external_report,s3_report)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT DO NOTHING`, s.org, s.team, s.project, asset, id, s.account.actor, storedBody, proof, external, r.s3Objects != nil)
	if err != nil {
		return false, true, err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return false, true, err
	}
	if count == 0 {
		return false, true, tx.Commit()
	}
	if r.s3Objects != nil {
		if err := r.s3Objects.put(ctx, s.org, id, body); err != nil {
			return false, true, err
		}
	} else if external {
		existed, err := persist(filepath.Join(r.objects, s.org), id, body)
		if err != nil {
			return false, true, err
		}
		if existed {
			if _, err := r.readProjectObject(s.org, id); err != nil {
				return false, true, err
			}
		}
	}

	// Expand one bounded JSON batch so report and normalized findings commit atomically.
	raw, err := json.Marshal(items)
	if err != nil {
		return false, true, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO sentra_findings_v1
		SELECT $1,$2,$3,$4,$5,f.position,f.kind,f.rule,f.path,COALESCE(f.locator,''),f.severity,f.risk,COALESCE(f.waiver,'')
		FROM jsonb_to_recordset($6::jsonb) AS f(position int,kind text,rule text,path text,locator text,severity text,risk int,waiver text)`,
		s.org, s.team, s.project, asset, id, string(raw))
	if err != nil {
		return false, true, err
	}
	if _, err := tx.ExecContext(ctx, projectMetricInsert+`
		WHERE s.org=$1 AND s.team=$2 AND s.project=$3 AND s.asset=$4 AND s.id=$5`+projectMetricGroup,
		s.org, s.team, s.project, asset, id); err != nil {
		return false, true, err
	}

	return true, true, tx.Commit()
}

func (r repository) projectScans(w http.ResponseWriter, req *http.Request) {
	scope, ok := r.authorizeProject(w, req, readData|readProject)
	if !ok {
		return
	}
	asset, after := req.PathValue("asset"), req.URL.Query().Get("after")
	if !tenantID.MatchString(asset) || (after != "" && !reportID.MatchString(after)) {
		http.Error(w, "invalid asset or scan cursor", http.StatusBadRequest)
		return
	}
	rows, err := r.db.QueryContext(req.Context(), `SELECT id,actor,recorded_at FROM sentra_scans_v1
		WHERE org=$1 AND team=$2 AND project=$3 AND asset=$4 AND id COLLATE "C" > $5
		ORDER BY id COLLATE "C" LIMIT 101`, scope.org, scope.team, scope.project, asset, after)
	if err != nil {
		projectDatabaseError(w)
		return
	}
	defer rows.Close()
	items := []projectScan{}
	for rows.Next() {
		item := projectScan{Asset: asset}
		if rows.Scan(&item.ID, &item.Actor, &item.RecordedAt) != nil {
			projectDatabaseError(w)
			return
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		projectDatabaseError(w)
		return
	}
	next := ""
	if len(items) > 100 {
		items = items[:100]
		next = items[99].ID
	}
	sendJSON(w, map[string]any{"items": items, "next": next})
}

func (r repository) getProjectScan(proof bool) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		scope, ok := r.authorizeProject(w, req, readData|readProject)
		if !ok {
			return
		}
		asset, scanID := req.PathValue("asset"), req.PathValue("scan")
		if !tenantID.MatchString(asset) || !reportID.MatchString(scanID) {
			http.NotFound(w, req)
			return
		}
		var body []byte
		var external, remote bool
		err := r.db.QueryRowContext(req.Context(), `SELECT CASE WHEN $6 THEN proof ELSE report END, external_report, s3_report FROM sentra_scans_v1
			WHERE org=$1 AND team=$2 AND project=$3 AND asset=$4 AND id=$5`, scope.org, scope.team, scope.project, asset, scanID, proof).Scan(&body, &external, &remote)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && body == nil && (proof || !external)) {
			http.NotFound(w, req)
			return
		}
		if err != nil {
			projectDatabaseError(w)
			return
		}
		if external && !proof {
			if remote {
				if r.s3Objects == nil {
					projectDatabaseError(w)
					return
				}
				body, err = r.s3Objects.read(req.Context(), scope.org, scanID)
			} else {
				body, err = r.readProjectObject(scope.org, scanID)
			}
			if err != nil {
				projectDatabaseError(w)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Write(body)
	}
}

func (r repository) projectFindings(w http.ResponseWriter, req *http.Request) {
	scope, ok := r.authorizeProject(w, req, readData|readProject)
	if !ok {
		return
	}
	asset, scanID := req.PathValue("asset"), req.PathValue("scan")
	if !tenantID.MatchString(asset) || !reportID.MatchString(scanID) {
		http.NotFound(w, req)
		return
	}
	var cursor int
	if after := req.URL.Query().Get("after"); after != "" {
		value, err := strconv.Atoi(after)
		if err != nil || value < 0 || value > 50000 {
			http.Error(w, "invalid findings cursor", http.StatusBadRequest)
			return
		}
		cursor = value
	}
	kind := req.URL.Query().Get("kind")
	if kind != "" && !slices.Contains([]string{"secret", "vulnerability", "misconfiguration"}, kind) {
		http.Error(w, "invalid finding kind", http.StatusBadRequest)
		return
	}
	var exists bool
	err := r.db.QueryRowContext(req.Context(), `SELECT EXISTS (SELECT 1 FROM sentra_scans_v1
		WHERE org=$1 AND team=$2 AND project=$3 AND asset=$4 AND id=$5)`,
		scope.org, scope.team, scope.project, asset, scanID).Scan(&exists)
	if err != nil {
		projectDatabaseError(w)
		return
	}
	if !exists {
		http.NotFound(w, req)
		return
	}
	rows, err := r.db.QueryContext(req.Context(), `SELECT position,kind,rule,path,locator,severity,risk,waiver FROM sentra_findings_v1
		WHERE org=$1 AND team=$2 AND project=$3 AND asset=$4 AND scan=$5 AND position>$6 AND ($7='' OR kind=$7)
		ORDER BY position LIMIT 101`, scope.org, scope.team, scope.project, asset, scanID, cursor, kind)
	if err != nil {
		projectDatabaseError(w)
		return
	}
	defer rows.Close()
	items := []indexedFinding{}
	for rows.Next() {
		var item indexedFinding
		if rows.Scan(&item.Position, &item.Kind, &item.Rule, &item.Path, &item.Locator, &item.Severity, &item.Risk, &item.Waiver) != nil {
			projectDatabaseError(w)
			return
		}
		if item.Kind == "misconfiguration" {
			item.Control = scan.IaCControl(item.Rule)
			item.Benchmarks = scan.IaCBenchmarks(item.Rule)
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		projectDatabaseError(w)
		return
	}
	next := 0
	if len(items) > 100 {
		items = items[:100]
		next = items[99].Position
	}
	sendJSON(w, map[string]any{"items": items, "next": next})
}
