package ingest

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "github.com/lib/pq"
)

type storedObject struct {
	name string
	time time.Time
}

func openDatabase(filename string) (*sql.DB, error) {
	raw, err := readConfig(filename)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("postgres", strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, errors.New("invalid PostgreSQL connection configuration")
	}
	db.SetMaxOpenConns(16)
	db.SetMaxIdleConns(4)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = initializeDatabase(ctx, db)
	if err != nil {
		db.Close()
		return nil, errors.New("could not connect to PostgreSQL or initialize Sentra storage")
	}
	return db, nil
}

func initializeDatabase(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Serialize schema initialization when several replicas start together.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(246153931468323)`); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS sentra_objects_v1 (
		namespace text NOT NULL,
		name text NOT NULL,
		body bytea NOT NULL,
		stored_at timestamptz NOT NULL DEFAULT clock_timestamp(),
		PRIMARY KEY (namespace,name)
	); CREATE INDEX IF NOT EXISTS sentra_objects_v1_page ON sentra_objects_v1
		(namespace, stored_at DESC, name COLLATE "C")`)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (r repository) store(directory, name string, body []byte) (bool, error) {
	if r.db == nil {
		return persist(directory, name, body)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result, err := r.db.ExecContext(ctx, `INSERT INTO sentra_objects_v1(namespace,name,body)
		VALUES ($1,$2,$3) ON CONFLICT (namespace,name) DO NOTHING`, directory, name, body)
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	return rows == 0, err
}

func (r repository) read(filename string) ([]byte, error) {
	if r.db == nil {
		return os.ReadFile(filename)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var body []byte
	err := r.db.QueryRowContext(ctx, `SELECT body FROM sentra_objects_v1 WHERE namespace=$1 AND name=$2`,
		filepath.Dir(filename), filepath.Base(filename)).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		err = os.ErrNotExist
	}
	return body, err
}

func (r repository) exists(filename string) error {
	if r.db == nil {
		_, err := os.Stat(filename)
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var found bool
	err := r.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM sentra_objects_v1 WHERE namespace=$1 AND name=$2)`,
		filepath.Dir(filename), filepath.Base(filename)).Scan(&found)
	if err == nil && !found {
		return os.ErrNotExist
	}
	return err
}

func (r repository) entries(directory string, visit func(storedObject) error) error {
	if r.db != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		rows, err := r.db.QueryContext(ctx, `SELECT name, stored_at FROM sentra_objects_v1 WHERE namespace=$1`, directory)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var entry storedObject
			if err := rows.Scan(&entry.name, &entry.time); err != nil {
				return err
			}
			if err := visit(entry); err != nil {
				return err
			}
		}
		return rows.Err()
	}
	directoryHandle, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer directoryHandle.Close()
	return visitFileEntries(directoryHandle, visit)
}

func visitFileEntries(directory *os.File, visit func(storedObject) error) error {
	for {
		batch, err := directory.ReadDir(256)
		for _, item := range batch {
			if !item.Type().IsRegular() {
				continue
			}
			info, infoErr := item.Info()
			if infoErr != nil {
				return infoErr
			}
			if err := visit(storedObject{name: item.Name(), time: info.ModTime()}); err != nil {
				return err
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (r repository) databasePage(directory, prefix string, limit int, cursor listRow, oldestFirst bool) ([]listRow, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var after any
	if cursor.ID != "" {
		after = cursor.StoredAt
	}
	operator, direction := "<", "DESC"
	if oldestFirst {
		operator, direction = ">", "ASC"
	}
	data, err := r.db.QueryContext(ctx, `SELECT name, stored_at FROM sentra_objects_v1
		WHERE namespace=$1 AND name COLLATE "C" ~ $2
		AND ($3::timestamptz IS NULL OR stored_at `+operator+` $3 OR (stored_at=$3 AND name COLLATE "C" > $4))
		ORDER BY stored_at `+direction+`, name COLLATE "C" LIMIT $5`,
		directory, "^"+prefix+"[a-f0-9]{64}$", after, prefix+cursor.ID, limit)
	if err != nil {
		return nil, err
	}
	defer data.Close()
	rows := make([]listRow, 0, limit)
	for data.Next() {
		var name string
		var item listRow
		if err := data.Scan(&name, &item.StoredAt); err != nil {
			return nil, err
		}
		item.ID = strings.TrimPrefix(name, prefix)
		item.StoredAt = item.StoredAt.UTC()
		rows = append(rows, item)
	}
	return rows, data.Err()
}

func (r repository) latestVersion(directory, prefix string, width int) (string, error) {
	if r.db != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var name string
		err := r.db.QueryRowContext(ctx, `SELECT name FROM sentra_objects_v1
			WHERE namespace = $1 AND name COLLATE "C" ~ $2
			ORDER BY name COLLATE "C" DESC LIMIT 1`,
			directory, "^"+prefix+"[0-9]{"+strconv.Itoa(width)+"}$").Scan(&name)
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		return name, err
	}
	var latest string
	err := r.entries(directory, func(entry storedObject) error {
		if tail, ok := strings.CutPrefix(entry.name, prefix); ok && len(tail) == width && entry.name > latest {
			if _, err := strconv.ParseUint(tail, 10, 64); err == nil {
				latest = entry.name
			}
		}
		return nil
	})
	return latest, err
}
