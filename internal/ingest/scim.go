package ingest

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const scimUserSchema = "urn:ietf:params:scim:schemas:core:2.0:User"

type provisionedUser struct {
	Schemas    []string `json:"schemas"`
	ID         string   `json:"id"`
	ExternalID string   `json:"externalId"`
	UserName   string   `json:"userName"`
	Active     bool     `json:"active"`
	Meta       struct {
		ResourceType string `json:"resourceType"`
		Version      string `json:"version"`
	} `json:"meta"`
}

func scimID(subject string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(subject)))
}

func (r repository) scimUser(tenant, id string) (provisionedUser, error) {
	var user provisionedUser
	directory := filepath.Join(r.root, tenant)
	prefix := "scim-" + id + "-"
	latest, err := r.latestVersion(directory, prefix, 8)
	if err != nil {
		return user, err
	}
	if latest == "" {
		return user, os.ErrNotExist
	}
	raw, err := r.read(filepath.Join(directory, latest))
	if err != nil {
		return user, err
	}
	if json.Unmarshal(raw, &user) != nil || user.ID != id || user.ID != scimID(user.ExternalID) || user.Meta.Version != latest[len(prefix):] {
		return user, errors.New("invalid stored SCIM user")
	}
	return user, nil
}

func scimReply(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/scim+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if value != nil {
		json.NewEncoder(w).Encode(value)
	}
}

func scimError(w http.ResponseWriter, status int, detail string) {
	scimReply(w, status, map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:Error"},
		"status": strconv.Itoa(status), "detail": detail})
}

func readSCIM(w http.ResponseWriter, req *http.Request, value any) error {
	kind, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil || (kind != "application/scim+json" && kind != "application/json") {
		return errors.New("expected application/scim+json")
	}
	reader := json.NewDecoder(http.MaxBytesReader(w, req.Body, 32<<10))
	if reader.Decode(value) != nil || reader.Decode(new(any)) != io.EOF {
		return errors.New("invalid SCIM request")
	}
	return nil
}

func (r repository) scim(w http.ResponseWriter, req *http.Request) {
	account, ok := r.authorize(w, req, provisionUsers)
	if !ok {
		return
	}
	if r.sso == nil || r.sso.config.Tenant != account.name {
		scimError(w, http.StatusForbidden, "SCIM is unavailable for this tenant")
		return
	}
	id := req.PathValue("id")
	if id == "" && req.Method == http.MethodGet {
		r.scimList(w, req, account.name)
		return
	}
	var user provisionedUser
	var version int
	if req.Method != http.MethodPost {
		var err error
		if !reportID.MatchString(id) {
			scimError(w, http.StatusNotFound, "user not found")
			return
		}
		user, err = r.scimUser(account.name, id)
		if errors.Is(err, os.ErrNotExist) {
			scimError(w, http.StatusNotFound, "user not found")
			return
		}
		if err != nil {
			scimError(w, http.StatusInternalServerError, "could not read user")
			return
		}
		version, _ = strconv.Atoi(user.Meta.Version)
		if requirement := req.Header.Get("If-Match"); requirement != "" && requirement != "*" && requirement != `"`+user.Meta.Version+`"` {
			scimError(w, http.StatusPreconditionFailed, "user version changed")
			return
		}
	}
	status := http.StatusOK
	switch req.Method {
	case http.MethodGet:
		w.Header().Set("ETag", `"`+user.Meta.Version+`"`)
		scimReply(w, status, user)
		return
	case http.MethodPost, http.MethodPut:
		var input struct {
			ExternalID string `json:"externalId"`
			UserName   string `json:"userName"`
			Active     *bool  `json:"active"`
		}
		if readSCIM(w, req, &input) != nil || input.ExternalID == "" || len(input.ExternalID) > 255 ||
			strings.TrimSpace(input.UserName) == "" || len(input.UserName) > 255 ||
			(req.Method == http.MethodPut && input.ExternalID != user.ExternalID) {
			scimError(w, http.StatusBadRequest, "expected userName and immutable externalId matching the OIDC subject")
			return
		}
		if req.Method == http.MethodPost {
			id = scimID(input.ExternalID)
			status = http.StatusCreated
		}
		user.ID, user.ExternalID, user.UserName = id, input.ExternalID, input.UserName
		if input.Active != nil {
			user.Active = *input.Active
		} else if req.Method == http.MethodPost {
			user.Active = true
		}
	case http.MethodPatch:
		var input struct {
			Operations []struct {
				Op    string `json:"op"`
				Path  string `json:"path"`
				Value *bool  `json:"value"`
			} `json:"Operations"`
		}
		if readSCIM(w, req, &input) != nil || len(input.Operations) != 1 ||
			!strings.EqualFold(input.Operations[0].Op, "replace") || !strings.EqualFold(input.Operations[0].Path, "active") || input.Operations[0].Value == nil {
			scimError(w, http.StatusBadRequest, "supported patch operation is replace active")
			return
		}
		user.Active = *input.Operations[0].Value
	case http.MethodDelete:
		user.Active = false
		status = http.StatusNoContent
	}
	if version >= 99999999 {
		scimError(w, http.StatusConflict, "user version limit reached")
		return
	}
	user.Schemas = []string{scimUserSchema}
	user.Meta.ResourceType = "User"
	user.Meta.Version = fmt.Sprintf("%08d", version+1)
	body, _ := json.Marshal(user)
	exists, err := r.store(filepath.Join(r.root, account.name), "scim-"+id+"-"+user.Meta.Version, body)
	if err != nil {
		scimError(w, http.StatusInternalServerError, "could not save user")
		return
	}
	if exists {
		scimError(w, http.StatusConflict, "user version already exists")
		return
	}
	if r.auditWrite(account, "scim-user-updated", id+"/"+user.Meta.Version) != nil {
		scimError(w, http.StatusInternalServerError, "could not record user change")
		return
	}
	w.Header().Set("ETag", `"`+user.Meta.Version+`"`)
	if status == http.StatusNoContent {
		scimReply(w, status, nil)
		return
	}
	if status == http.StatusCreated {
		w.Header().Set("Location", "/scim/v2/Users/"+id)
	}
	scimReply(w, status, user)
}

func (r repository) scimList(w http.ResponseWriter, req *http.Request, tenant string) {
	query := req.URL.Query()
	var field, value string
	if filter := query.Get("filter"); filter != "" {
		var operand string
		var ok bool
		field, operand, ok = strings.Cut(filter, " eq ")
		if !ok || (field != "userName" && field != "externalId") || json.Unmarshal([]byte(operand), &value) != nil {
			scimError(w, http.StatusBadRequest, "supported filters are userName eq and externalId eq")
			return
		}
	}
	count, start := 100, 1
	if raw := query.Get("count"); raw != "" {
		count, _ = strconv.Atoi(raw)
	}
	if raw := query.Get("startIndex"); raw != "" {
		start, _ = strconv.Atoi(raw)
	}
	if count < 0 || count > 100 || start < 1 {
		scimError(w, http.StatusBadRequest, "invalid pagination")
		return
	}
	directory := filepath.Join(r.root, tenant)
	latest := make(map[string]string)
	err := r.entries(directory, func(entry storedObject) error {
		name := entry.name
		if len(name) == 78 && strings.HasPrefix(name, "scim-") && reportID.MatchString(name[5:69]) {
			id := name[5:69]
			if name > latest[id] {
				latest[id] = name
			}
		}
		return nil
	})
	if err != nil {
		scimError(w, http.StatusInternalServerError, "could not list users")
		return
	}
	ids := make([]string, 0, len(latest))
	for id := range latest {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	users := make([]provisionedUser, 0, count)
	total := 0
	for _, id := range ids {
		if field == "externalId" && id != scimID(value) {
			continue
		}
		raw, err := r.read(filepath.Join(directory, latest[id]))
		var user provisionedUser
		if err != nil || json.Unmarshal(raw, &user) != nil {
			scimError(w, http.StatusInternalServerError, "could not read user")
			return
		}
		if field == "userName" && user.UserName != value {
			continue
		}
		total++
		if total >= start && len(users) < count {
			users = append(users, user)
		}
	}
	scimReply(w, http.StatusOK, map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
		"totalResults": total, "startIndex": start, "itemsPerPage": len(users), "Resources": users})
}

func (r repository) scimProviderConfig(w http.ResponseWriter, req *http.Request) {
	account, ok := r.authorize(w, req, provisionUsers)
	if !ok {
		return
	}
	if r.sso == nil || account.name != r.sso.config.Tenant {
		scimError(w, http.StatusForbidden, "SCIM is unavailable for this tenant")
		return
	}
	scimReply(w, http.StatusOK, map[string]any{
		"schemas":        []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
		"patch":          map[string]bool{"supported": true},
		"bulk":           map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":         map[string]any{"supported": true, "maxResults": 100},
		"changePassword": map[string]bool{"supported": false},
		"sort":           map[string]bool{"supported": false},
		"etag":           map[string]bool{"supported": true},
		"authenticationSchemes": []map[string]any{{
			"type": "oauthbearertoken", "name": "Bearer token", "description": "Tenant provisioning token over mutual TLS", "primary": true,
		}},
	})
}
