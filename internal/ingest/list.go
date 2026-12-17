package ingest

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

type AuditEvent struct {
	Actor      string    `json:"actor"`
	Action     string    `json:"action"`
	Object     string    `json:"object"`
	RecordedAt time.Time `json:"recorded_at"`
}

type listRow struct {
	ID       string        `json:"id"`
	StoredAt time.Time     `json:"stored_at"`
	Audit    *AuditEvent   `json:"audit,omitempty"`
	Waiver   *waiverRecord `json:"waiver,omitempty"`
	Host     string        `json:"host,omitempty"`
}

func (r repository) auditWrite(account tenant, action, id string) error {
	digest := sha256.Sum256([]byte(action + ":" + id))
	filename := fmt.Sprintf("audit-%x", digest)
	event := AuditEvent{Actor: account.actor, Action: action, Object: id, RecordedAt: time.Now().UTC()}
	data, err := json.Marshal(event)
	if err != nil {
		return err
	}
	_, err = r.store(filepath.Join(r.root, account.name), filename, data)
	return err
}

func (r repository) session(w http.ResponseWriter, req *http.Request) {
	account, ok := r.authorize(w, req, readData|readProject)
	if !ok {
		return
	}
	sendJSON(w, map[string]any{"tenant": account.name, "actor": account.actor, "organization": r.projects[account.name].Label != "", "project_only": account.scope&readData == 0, "audit": account.scope&readAudit != 0, "request_waiver": account.scope&requestWaiver != 0, "decide_waiver": account.scope&decideWaiver != 0, "manage_agents": account.scope&manageAgents != 0, "propose_policy": account.scope&proposePolicies != 0, "approve_policy": account.scope&approvePolicies != 0})
}

func (r repository) list(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		scope := readData
		if kind == "audit" || kind == "audit-replay" {
			scope = readAudit
		}
		account, ok := r.authorize(w, req, scope)
		if !ok {
			return
		}
		limit, cursor, err := listOptions(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		rows, next, err := r.listObjects(filepath.Join(r.root, account.name), kind, limit, cursor)
		if err != nil {
			http.Error(w, "could not list tenant data", http.StatusInternalServerError)
			return
		}
		sendJSON(w, map[string]any{"items": rows, "next": next})
	}
}

func listOptions(req *http.Request) (int, listRow, error) {
	limit := 20
	if value := req.URL.Query().Get("limit"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 100 {
			return 0, listRow{}, errors.New("limit must be between 1 and 100")
		}
		limit = parsed
	}
	after := req.URL.Query().Get("after")
	if after == "" {
		return limit, listRow{}, nil
	}
	stamp, id, ok := strings.Cut(after, ".")
	value, err := strconv.ParseInt(stamp, 10, 64)
	if !ok || err != nil || value <= 0 || !reportID.MatchString(id) {
		return 0, listRow{}, errors.New("invalid pagination cursor")
	}
	return limit, listRow{ID: id, StoredAt: time.Unix(0, value).UTC()}, nil
}

func (r repository) listObjects(directory, kind string, limit int, cursor listRow) ([]listRow, string, error) {
	prefix := ""
	switch kind {
	case "audit", "audit-replay":
		prefix = "audit-"
	case "runtime":
		prefix = "runtime-"
	case "waiver":
		prefix = "waiver-"
	}
	rows, err := r.orderedObjectPage(directory, prefix, limit+1, cursor, kind == "audit-replay")
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[limit-1]
		next = fmt.Sprintf("%d.%s", last.StoredAt.UnixNano(), last.ID)
	}
	if kind == "audit" || kind == "audit-replay" {
		for index := range rows {
			row := &rows[index]
			data, err := r.read(filepath.Join(directory, prefix+row.ID))
			if err != nil {
				return nil, "", err
			}
			row.Audit = new(AuditEvent)
			if json.Unmarshal(data, row.Audit) != nil {
				return nil, "", errors.New("invalid stored audit event")
			}
		}
	}
	if kind == "runtime" {
		for index := range rows {
			data, err := r.read(filepath.Join(directory, prefix+rows[index].ID))
			if err != nil {
				return nil, "", err
			}
			var summary struct {
				Host string `json:"host"`
			}
			err = json.Unmarshal(data, &summary)
			if err != nil {
				return nil, "", errors.New("invalid stored runtime capture")
			}
			rows[index].Host = summary.Host
		}
	}
	if kind == "waiver" {
		for index := range rows {
			record, err := r.readWaiverRecord(directory, rows[index].ID)
			if err != nil {
				return nil, "", err
			}
			rows[index].Waiver = &record
		}
	}
	return rows, next, nil
}

func (r repository) objectPage(directory, prefix string, limit int, cursor listRow) ([]listRow, error) {
	return r.orderedObjectPage(directory, prefix, limit, cursor, false)
}

func (r repository) orderedObjectPage(directory, prefix string, limit int, cursor listRow, oldestFirst bool) ([]listRow, error) {
	if r.db != nil {
		return r.databasePage(directory, prefix, limit, cursor, oldestFirst)
	}
	compare := compareRows
	if oldestFirst {
		compare = func(a, b listRow) int {
			if order := a.StoredAt.Compare(b.StoredAt); order != 0 {
				return order
			}
			return cmp.Compare(a.ID, b.ID)
		}
	}
	rows := make([]listRow, 0, limit)
	err := r.entries(directory, func(entry storedObject) error {
		id, ok := strings.CutPrefix(entry.name, prefix)
		if !ok || !reportID.MatchString(id) {
			return nil
		}
		row := listRow{ID: id, StoredAt: entry.time.UTC()}
		if cursor.ID != "" && compare(row, cursor) <= 0 {
			return nil
		}
		index, _ := slices.BinarySearchFunc(rows, row, compare)
		if index < limit {
			rows = slices.Insert(rows, index, row)
			if len(rows) > limit {
				rows = rows[:limit]
			}
		}
		return nil
	})
	return rows, err
}

func compareRows(a, b listRow) int {
	if order := b.StoredAt.Compare(a.StoredAt); order != 0 {
		return order
	}
	return cmp.Compare(a.ID, b.ID)
}

func sendJSON(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	json.NewEncoder(w).Encode(body)
}
