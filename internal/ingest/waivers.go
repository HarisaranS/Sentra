package ingest

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"sentra/internal/scan"
)

type waiverRequest struct {
	Target    scan.WaiverTarget `json:"target"`
	Reason    string            `json:"reason"`
	ExpiresAt time.Time         `json:"expires_at"`
}

type waiverDecision struct {
	Approved  *bool     `json:"approved"`
	Reason    string    `json:"reason"`
	Actor     string    `json:"actor"`
	DecidedAt time.Time `json:"decided_at"`
}

type waiverRecord struct {
	ID          string          `json:"id"`
	Request     waiverRequest   `json:"request"`
	RequestedBy string          `json:"requested_by"`
	RequestedAt time.Time       `json:"requested_at"`
	Decision    *waiverDecision `json:"decision,omitempty"`
}

func (r repository) requestWaiver(w http.ResponseWriter, req *http.Request) {
	account, ok := r.authorize(w, req, requestWaiver)
	if !ok {
		return
	}
	var request waiverRequest
	now := time.Now().UTC()
	if readSmallJSON(w, req, &request) != nil || !request.Target.Valid() ||
		strings.TrimSpace(request.Reason) == "" || len(request.Reason) > 1024 || !request.ExpiresAt.After(now) {
		http.Error(w, "expected an exact target, reason, and future expiry", http.StatusBadRequest)
		return
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		http.Error(w, "could not create waiver ID", http.StatusInternalServerError)
		return
	}
	record := waiverRecord{ID: hex.EncodeToString(random[:]), Request: request, RequestedBy: account.actor, RequestedAt: now}
	if err := r.storeWaiver(filepath.Join(r.root, account.name), "waiver-"+record.ID, record); err != nil {
		http.Error(w, "could not store waiver request", http.StatusInternalServerError)
		return
	}
	if err := r.auditWrite(account, "waiver-requested", record.ID); err != nil {
		http.Error(w, "could not audit waiver request", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Location", "/v1/waivers")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(record)
}

func (r repository) decideWaiver(w http.ResponseWriter, req *http.Request) {
	account, ok := r.authorize(w, req, decideWaiver)
	if !ok {
		return
	}
	id := req.PathValue("id")
	if !reportID.MatchString(id) {
		http.NotFound(w, req)
		return
	}
	directory := filepath.Join(r.root, account.name)
	record, err := r.readWaiverRecord(directory, id)
	if errors.Is(err, os.ErrNotExist) {
		http.NotFound(w, req)
		return
	}
	if err != nil {
		http.Error(w, "could not read waiver request", http.StatusInternalServerError)
		return
	}
	if record.RequestedBy == account.actor {
		http.Error(w, "waiver decisions require a different actor", http.StatusForbidden)
		return
	}
	var input struct {
		Approved *bool  `json:"approved"`
		Reason   string `json:"reason"`
	}
	if readSmallJSON(w, req, &input) != nil || input.Approved == nil ||
		strings.TrimSpace(input.Reason) == "" || len(input.Reason) > 1024 {
		http.Error(w, "expected an approval or rejection and a reason", http.StatusBadRequest)
		return
	}
	decision := waiverDecision{input.Approved, input.Reason, account.actor, time.Now().UTC()}
	if prior := record.Decision; prior != nil {
		if prior.Actor != account.actor || prior.Approved == nil || *prior.Approved != *decision.Approved || prior.Reason != decision.Reason {
			http.Error(w, "waiver already decided", http.StatusConflict)
			return
		}
		decision = *prior
	} else {
		if !record.Request.ExpiresAt.After(decision.DecidedAt) {
			http.Error(w, "waiver request expired", http.StatusConflict)
			return
		}
		if err := r.storeWaiver(directory, "waiver-decision-"+id, decision); err != nil {
			if errors.Is(err, os.ErrExist) {
				http.Error(w, "waiver already decided", http.StatusConflict)
			} else {
				http.Error(w, "could not record waiver decision", http.StatusInternalServerError)
			}
			return
		}
	}

	action := "waiver-rejected"
	if *input.Approved {
		action = "waiver-approved"
	}
	if err := r.auditWrite(account, action, id); err != nil {
		http.Error(w, "could not audit waiver decision", http.StatusInternalServerError)
		return
	}
	record.Decision = &decision
	sendJSON(w, record)
}

func (r repository) effectiveWaivers(w http.ResponseWriter, req *http.Request) {
	account, ok := r.authorize(w, req, readData)
	if !ok {
		return
	}
	chosen, err := r.activeWaivers(filepath.Join(r.root, account.name), time.Now())
	if err != nil {
		http.Error(w, "could not read waiver policy", http.StatusInternalServerError)
		return
	}
	policy := scan.WaiverPolicy{SchemaVersion: 1, Waivers: []scan.WaiverRule{}}
	for _, record := range chosen {
		policy.Waivers = append(policy.Waivers, scan.WaiverRule{
			Waiver: scan.Waiver{ID: record.ID, ApprovedBy: record.Decision.Actor, Reason: record.Decision.Reason, ExpiresAt: record.Request.ExpiresAt},
			Target: record.Request.Target,
		})
	}
	slices.SortFunc(policy.Waivers, func(a, b scan.WaiverRule) int { return strings.Compare(a.ID, b.ID) })
	data, err := json.Marshal(policy)
	if err != nil || len(data) > 1<<20 {
		http.Error(w, "effective waiver policy exceeds the CLI size limit", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(data)
}

// waiverReminders lists effective waivers up for re-review in the next seven days.
func (r repository) waiverReminders(w http.ResponseWriter, req *http.Request) {
	account, ok := r.authorize(w, req, readData)
	if !ok {
		return
	}
	now := time.Now().UTC()
	cutoff := now.Add(7 * 24 * time.Hour)
	chosen, err := r.activeWaivers(filepath.Join(r.root, account.name), now)
	if err != nil {
		http.Error(w, "could not read waiver reminders", http.StatusInternalServerError)
		return
	}
	type reminder struct {
		ID        string    `json:"id"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	due := []reminder{}
	for _, record := range chosen {
		if !record.Request.ExpiresAt.After(cutoff) {
			due = append(due, reminder{record.ID, record.Request.ExpiresAt})
		}
	}
	slices.SortFunc(due, func(a, b reminder) int {
		if order := a.ExpiresAt.Compare(b.ExpiresAt); order != 0 {
			return order
		}
		return strings.Compare(a.ID, b.ID)
	})
	sendJSON(w, struct {
		Reminders []reminder `json:"reminders"`
	}{due})
}

func (r repository) activeWaivers(directory string, now time.Time) (map[scan.WaiverTarget]waiverRecord, error) {
	var entries []string
	err := r.entries(directory, func(entry storedObject) error {
		if id, ok := strings.CutPrefix(entry.name, "waiver-"); ok && reportID.MatchString(id) {
			entries = append(entries, id)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	chosen := make(map[scan.WaiverTarget]waiverRecord)
	for _, id := range entries {
		record, err := r.readWaiverRecord(directory, id)
		if err != nil {
			return nil, err
		}
		if record.Decision == nil || record.Decision.Approved == nil || !*record.Decision.Approved ||
			!record.Request.ExpiresAt.After(now) {
			continue
		}
		approvalAudit := filepath.Join(directory, "audit-"+hex.EncodeToString(waiverApprovalAuditID(id)))
		if err := r.exists(approvalAudit); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		previous, found := chosen[record.Request.Target]
		if !found || record.Decision.DecidedAt.After(previous.Decision.DecidedAt) || (record.Decision.DecidedAt.Equal(previous.Decision.DecidedAt) && record.ID < previous.ID) {
			chosen[record.Request.Target] = record
		}
	}

	return chosen, nil
}

func waiverApprovalAuditID(id string) []byte {
	sum := sha256.Sum256([]byte("waiver-approved:" + id))
	return sum[:]
}

func readSmallJSON(w http.ResponseWriter, req *http.Request, out any) error {
	kind, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil || kind != "application/json" {
		return errors.New("expected application/json")
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, req.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("unexpected data after request object")
	}
	return nil
}

func (r repository) readWaiverRecord(directory, id string) (waiverRecord, error) {
	var record waiverRecord
	data, err := r.read(filepath.Join(directory, "waiver-"+id))
	if err != nil {
		return record, err
	}
	if json.Unmarshal(data, &record) != nil || record.ID != id {
		return record, errors.New("invalid stored waiver")
	}
	data, err = r.read(filepath.Join(directory, "waiver-decision-"+id))
	if errors.Is(err, os.ErrNotExist) {
		return record, nil
	}
	if err != nil {
		return record, err
	}
	if json.Unmarshal(data, &record.Decision) != nil || record.Decision == nil {
		return record, errors.New("invalid stored waiver decision")
	}
	return record, nil
}

func (r repository) storeWaiver(directory, filename string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	existed, err := r.store(directory, filename, raw)
	if existed {
		return os.ErrExist
	}
	return err
}
