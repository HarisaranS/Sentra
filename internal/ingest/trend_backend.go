package ingest

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/lib/pq"
)

func (r repository) trendTable() string {
	if r.trendTimescale {
		return "sentra_trend_hypertable_v1"
	}
	return "sentra_trend_samples_v1"
}

func openTrendBackend(ctx context.Context, filename string, timescale bool) (*sql.DB, error) {
	raw, err := readConfig(filename)
	if err != nil {
		return nil, err
	}
	database, err := sql.Open("postgres", strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, errors.New("invalid trend database configuration")
	}
	database.SetMaxOpenConns(8)
	database.SetMaxIdleConns(2)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := database.BeginTx(ctx, nil)
	if err == nil {
		defer tx.Rollback()
		_, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(246153931468324)`)
		if err == nil {
			err = initializeTrendSchema(ctx, tx, timescale)
		}
		if err == nil {
			err = tx.Commit()
		}
	}
	if err != nil {
		database.Close()
		if timescale {
			return nil, errors.New("could not initialize trend database with TimescaleDB 2.13 or newer")
		}
		return nil, errors.New("could not connect to or initialize trend database")
	}
	return database, nil
}

func initializeTrendSchema(ctx context.Context, tx *sql.Tx, timescale bool) error {
	table := (repository{trendTimescale: timescale}).trendTable()
	primaryKey := "org,team,project,asset,scan"
	if timescale {
		primaryKey = "org,team,project,asset,recorded_at,scan"
	}
	_, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS `+table+` (
		org text NOT NULL, team text NOT NULL, project text NOT NULL, asset text NOT NULL,
		scan text NOT NULL, recorded_at timestamptz NOT NULL, findings bigint NOT NULL,
		unwaived bigint NOT NULL, peak_risk integer,
		PRIMARY KEY(`+primaryKey+`));
		CREATE INDEX IF NOT EXISTS `+table+`_range ON `+table+`
		(org,team,project,asset,recorded_at)`)
	if err != nil || !timescale {
		return err
	}
	var schema string
	err = tx.QueryRowContext(ctx, `SELECT n.nspname FROM pg_catalog.pg_extension e
		JOIN pg_catalog.pg_namespace n ON n.oid=e.extnamespace WHERE e.extname='timescaledb'`).Scan(&schema)
	if err != nil {
		return err
	}
	qualified := pq.QuoteIdentifier(schema)
	_, err = tx.ExecContext(ctx, `SELECT `+qualified+`.create_hypertable(
		$1::regclass, `+qualified+`.by_range('recorded_at', INTERVAL '7 days'), if_not_exists => TRUE)`, table)
	return err
}

type trendSample struct {
	Scan       string    `json:"scan"`
	RecordedAt time.Time `json:"recorded_at"`
	Findings   int64     `json:"findings"`
	Unwaived   int64     `json:"unwaived"`
	PeakRisk   *int      `json:"peak_risk"`
}

// The primary database is the durable source. Requests replay committed samples
// idempotently, so a secondary outage does not interrupt scan ingestion.
func (r repository) syncTrend(ctx context.Context, scope projectScope, asset string, since time.Time) error {
	rows, err := r.db.QueryContext(ctx, `SELECT scan,recorded_at,findings,unwaived,peak_risk FROM sentra_scan_metrics_v1
		WHERE org=$1 AND team=$2 AND project=$3 AND asset=$4 AND recorded_at >= $5 ORDER BY scan`, scope.org, scope.team, scope.project, asset, since)
	if err != nil {
		return err
	}
	defer rows.Close()
	tx, err := r.trendDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	batch := make([]trendSample, 0, 256)
	for rows.Next() {
		var sample trendSample
		if err := rows.Scan(&sample.Scan, &sample.RecordedAt, &sample.Findings, &sample.Unwaived, &sample.PeakRisk); err != nil {
			return err
		}
		batch = append(batch, sample)
		if len(batch) == cap(batch) {
			if err := r.writeTrendSamples(ctx, tx, scope, asset, batch); err != nil {
				return err
			}
			batch = batch[:0]
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(batch) > 0 {
		if err := r.writeTrendSamples(ctx, tx, scope, asset, batch); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (r repository) writeTrendSamples(ctx context.Context, tx *sql.Tx, scope projectScope, asset string, batch []trendSample) error {
	raw, err := json.Marshal(batch)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO `+r.trendTable()+`
		(org,team,project,asset,scan,recorded_at,findings,unwaived,peak_risk)
		SELECT $1,$2,$3,$4,scan,recorded_at,findings,unwaived,peak_risk
		FROM jsonb_to_recordset($5::jsonb) AS sample
		(scan text,recorded_at timestamptz,findings bigint,unwaived bigint,peak_risk integer)
		ORDER BY scan ON CONFLICT DO NOTHING`, scope.org, scope.team, scope.project, asset, string(raw))
	return err
}
