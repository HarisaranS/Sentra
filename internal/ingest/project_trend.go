package ingest

import (
	"context"
	"database/sql"
	"net/http"
	"strconv"
	"time"
)

type trendDay struct {
	Date     string `json:"date"`
	Scans    int64  `json:"scans"`
	Findings int64  `json:"findings"`
	Unwaived int64  `json:"unwaived"`
	PeakRisk *int   `json:"peak_risk"`
}

func (r repository) projectTrend(w http.ResponseWriter, req *http.Request) {
	scope, ok := r.authorizeProject(w, req, readData|readProject)
	if !ok {
		return
	}
	asset := req.PathValue("asset")
	if !tenantID.MatchString(asset) {
		http.NotFound(w, req)
		return
	}
	days := 30
	if value := req.URL.Query().Get("days"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 90 {
			http.Error(w, "days must be between 1 and 90", http.StatusBadRequest)
			return
		}
		days = parsed
	}
	var exists bool
	err := r.db.QueryRowContext(req.Context(), `SELECT EXISTS(SELECT 1 FROM sentra_assets_v1
		WHERE org=$1 AND team=$2 AND project=$3 AND id=$4)`, scope.org, scope.team, scope.project, asset).Scan(&exists)
	if err != nil {
		projectDatabaseError(w)
		return
	}
	if !exists {
		http.NotFound(w, req)
		return
	}
	since := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, 1-days)
	database, table := r.db, "sentra_scan_metrics_v1"
	if r.trendDB != nil {
		if err := r.syncTrend(req.Context(), scope, asset, since); err != nil {
			projectDatabaseError(w)
			return
		}
		database, table = r.trendDB, r.trendTable()
	}
	rows, err := database.QueryContext(req.Context(), `
		SELECT to_char(recorded_at AT TIME ZONE 'UTC','YYYY-MM-DD') AS day,
		    count(*), sum(findings), sum(unwaived), max(peak_risk)
		FROM `+table+`
		WHERE org=$1 AND team=$2 AND project=$3 AND asset=$4
		  AND recorded_at >= $5
		GROUP BY day ORDER BY day`, scope.org, scope.team, scope.project, asset, since)
	if err != nil {
		projectDatabaseError(w)
		return
	}
	defer rows.Close()
	items := []trendDay{}
	for rows.Next() {
		var day trendDay
		if err := rows.Scan(&day.Date, &day.Scans, &day.Findings, &day.Unwaived, &day.PeakRisk); err != nil {
			projectDatabaseError(w)
			return
		}
		items = append(items, day)
	}
	if rows.Err() != nil {
		projectDatabaseError(w)
		return
	}
	sendJSON(w, map[string]any{"items": items})
}

const projectMetricInsert = `INSERT INTO sentra_scan_metrics_v1
	SELECT s.org,s.team,s.project,s.asset,s.id,s.recorded_at,count(f.position),
		count(f.position) FILTER (WHERE f.waiver=''), max(f.risk) FILTER (WHERE f.waiver='')
	FROM sentra_scans_v1 s
	LEFT JOIN sentra_findings_v1 f ON (s.org,s.team,s.project,s.asset,s.id)=(f.org,f.team,f.project,f.asset,f.scan)`

const projectMetricGroup = ` GROUP BY s.org,s.team,s.project,s.asset,s.id,s.recorded_at`

// The project schema transaction already holds the schema initialization lock.
func initializeProjectMetrics(ctx context.Context, tx *sql.Tx) error {
	var initialized bool
	if err := tx.QueryRowContext(ctx, `SELECT to_regclass('sentra_scan_metrics_v1') IS NOT NULL`).Scan(&initialized); err != nil || initialized {
		return err
	}
	_, err := tx.ExecContext(ctx, `CREATE TABLE sentra_scan_metrics_v1 (
		org text NOT NULL, team text NOT NULL, project text NOT NULL, asset text NOT NULL,
		scan text NOT NULL, recorded_at timestamptz NOT NULL, findings bigint NOT NULL,
		unwaived bigint NOT NULL, peak_risk integer,
		PRIMARY KEY (org,team,project,asset,scan),
		FOREIGN KEY (org,team,project,asset,scan) REFERENCES sentra_scans_v1(org,team,project,asset,id)
	);
	CREATE INDEX sentra_scan_metrics_v1_range ON sentra_scan_metrics_v1(org,team,project,asset,recorded_at);
	`+projectMetricInsert+projectMetricGroup)
	return err
}
