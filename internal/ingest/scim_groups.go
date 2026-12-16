package ingest

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const scimGroupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group"

type groupMember struct {
	Value string `json:"value"`
	Ref   string `json:"$ref"`
	Type  string `json:"type"`
}
type scimGroup struct {
	Schemas     []string      `json:"schemas"`
	ID          string        `json:"id"`
	ExternalID  string        `json:"externalId,omitempty"`
	DisplayName string        `json:"displayName"`
	Members     []groupMember `json:"members"`
	Meta        struct {
		ResourceType string `json:"resourceType"`
		Version      string `json:"version"`
	} `json:"meta"`
}
type groupVersion struct {
	Group   scimGroup `json:"group"`
	Deleted bool      `json:"deleted,omitempty"`
}

func (r repository) groupVersions(tenant string) (map[string]string, error) {
	latest := make(map[string]string)
	err := r.entries(filepath.Join(r.root, tenant), func(entry storedObject) error {
		id, version, ok := strings.Cut(strings.TrimPrefix(entry.name, "group-"), "-")
		if ok && strings.HasPrefix(entry.name, "group-") && reportID.MatchString(id) && len(version) == 8 && entry.name > latest[id] {
			latest[id] = entry.name
		}
		return nil
	})
	return latest, err
}

func (r repository) readGroup(tenant, name string) (groupVersion, error) {
	var group groupVersion
	if name == "" {
		return group, os.ErrNotExist
	}
	body, err := r.read(filepath.Join(r.root, tenant, name))
	if err != nil {
		return group, err
	}
	if json.Unmarshal(body, &group) != nil || name != "group-"+group.Group.ID+"-"+group.Group.Meta.Version {
		return group, errors.New("invalid stored SCIM group")
	}
	return group, nil
}

func (r repository) groupMembers(tenant string, members []groupMember) ([]groupMember, error) {
	if len(members) > 256 {
		return nil, errors.New("a group can contain at most 256 users")
	}
	seen := make(map[string]bool)
	normalized := make([]groupMember, 0, len(members))
	for _, member := range members {
		if !reportID.MatchString(member.Value) || (member.Type != "" && !strings.EqualFold(member.Type, "User")) {
			return nil, errors.New("group members must be Sentra SCIM user IDs")
		}
		if seen[member.Value] {
			continue
		}
		if _, err := r.scimUser(tenant, member.Value); err != nil {
			return nil, errors.New("group member does not exist in this tenant")
		}
		seen[member.Value] = true
		normalized = append(normalized, groupMember{Value: member.Value, Ref: r.sso.config.Origin + "/scim/v2/Users/" + member.Value, Type: "User"})
	}
	sort.Slice(normalized, func(i, j int) bool { return normalized[i].Value < normalized[j].Value })
	return normalized, nil
}

func (r repository) scimGroups(w http.ResponseWriter, req *http.Request) {
	account, ok := r.authorize(w, req, provisionUsers)
	if !ok {
		return
	}
	if r.sso == nil || account.name != r.sso.config.Tenant {
		scimError(w, http.StatusForbidden, "SCIM is unavailable for this tenant")
		return
	}
	id := req.PathValue("id")
	latest, err := r.groupVersions(account.name)
	if err != nil {
		scimError(w, http.StatusInternalServerError, "could not read SCIM groups")
		return
	}
	if id == "" && req.Method == "GET" {
		r.listSCIMGroups(w, req, account.name, latest)
		return
	}
	var record groupVersion
	version := 0
	if req.Method != http.MethodPost {
		record, err = r.readGroup(account.name, latest[id])
		if errors.Is(err, os.ErrNotExist) || record.Deleted {
			scimError(w, http.StatusNotFound, "group not found")
			return
		}
		if err != nil {
			scimError(w, http.StatusInternalServerError, "could not read group")
			return
		}
		version, _ = strconv.Atoi(record.Group.Meta.Version)
		etag := `"` + record.Group.Meta.Version + `"`
		if match := req.Header.Get("If-Match"); match != "" && match != "*" && match != etag {
			scimError(w, http.StatusPreconditionFailed, "group version changed")
			return
		}
		if req.Method == http.MethodGet {
			w.Header().Set("ETag", etag)
			scimReply(w, http.StatusOK, record.Group)
			return
		}
	}
	status := http.StatusOK
	switch req.Method {
	case http.MethodPost, http.MethodPut:
		var input scimGroup
		if readSCIM(w, req, &input) != nil || strings.TrimSpace(input.DisplayName) == "" || len(input.DisplayName) > 255 || len(input.ExternalID) > 255 {
			scimError(w, http.StatusBadRequest, "expected a group displayName and optional externalId")
			return
		}
		if req.Method == http.MethodPost {
			groupKey := input.ExternalID
			if groupKey == "" {
				groupKey = strings.ToLower(strings.TrimSpace(input.DisplayName))
			}
			id = scimID("group:" + groupKey)
			// A previously deleted group can be provisioned again under the same identity.
			if existing, err := r.readGroup(account.name, latest[id]); err == nil {
				if !existing.Deleted {
					scimError(w, http.StatusConflict, "group already exists")
					return
				}
				version, _ = strconv.Atoi(existing.Group.Meta.Version)
			} else if !errors.Is(err, os.ErrNotExist) {
				scimError(w, http.StatusInternalServerError, "could not read group")
				return
			}
			status = http.StatusCreated
		}
		if req.Method == http.MethodPut {
			if input.ExternalID != "" && input.ExternalID != record.Group.ExternalID {
				scimError(w, http.StatusBadRequest, "externalId is immutable")
				return
			}
			input.ExternalID = record.Group.ExternalID
		}
		record.Group.DisplayName = strings.TrimSpace(input.DisplayName)
		record.Group.ExternalID, record.Group.Members = input.ExternalID, input.Members
	case http.MethodPatch:
		if err := applyGroupPatch(w, req, &record.Group); err != nil {
			scimError(w, http.StatusBadRequest, err.Error())
			return
		}
	case http.MethodDelete:
		record.Deleted = true
		record.Group.Members = nil
		status = http.StatusNoContent
	}
	if !record.Deleted {
		record.Group.Members, err = r.groupMembers(account.name, record.Group.Members)
		if err != nil {
			scimError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if version >= 99999999 {
		scimError(w, http.StatusConflict, "group version limit reached")
		return
	}
	record.Group.ID = id
	record.Group.Schemas = []string{scimGroupSchema}
	record.Group.Meta.ResourceType = "Group"
	record.Group.Meta.Version = fmt.Sprintf("%08d", version+1)
	body, _ := json.Marshal(record)
	exists, err := r.store(filepath.Join(r.root, account.name), "group-"+id+"-"+record.Group.Meta.Version, body)
	if err != nil {
		scimError(w, http.StatusInternalServerError, "could not store group")
		return
	}
	if exists {
		scimError(w, http.StatusConflict, "group version already exists")
		return
	}
	if r.auditWrite(account, "scim-group-updated", id+"/"+record.Group.Meta.Version) != nil {
		scimError(w, http.StatusInternalServerError, "could not audit group change")
		return
	}
	w.Header().Set("ETag", `"`+record.Group.Meta.Version+`"`)
	if status == http.StatusCreated {
		w.Header().Set("Location", "/scim/v2/Groups/"+id)
	}
	if status == http.StatusNoContent {
		scimReply(w, status, nil)
		return
	}
	scimReply(w, status, record.Group)
}

func applyGroupPatch(w http.ResponseWriter, req *http.Request, group *scimGroup) error {
	var patch struct {
		Operations []struct {
			Op    string          `json:"op"`
			Path  string          `json:"path"`
			Value json.RawMessage `json:"value"`
		} `json:"Operations"`
	}
	if readSCIM(w, req, &patch) != nil || len(patch.Operations) == 0 || len(patch.Operations) > 32 {
		return errors.New("invalid group patch")
	}
	for _, op := range patch.Operations {
		switch strings.ToLower(op.Op) {
		case "add", "replace":
			if op.Path == "" {
				var attrs struct {
					DisplayName *string        `json:"displayName"`
					Members     *[]groupMember `json:"members"`
				}
				if json.Unmarshal(op.Value, &attrs) != nil || (attrs.DisplayName == nil && attrs.Members == nil) {
					return errors.New("expected group attributes in the patch value")
				}
				if attrs.DisplayName != nil {
					name := strings.TrimSpace(*attrs.DisplayName)
					if name == "" || len(name) > 255 {
						return errors.New("invalid group displayName")
					}
					group.DisplayName = name
				}
				if attrs.Members != nil {
					if strings.EqualFold(op.Op, "replace") {
						group.Members = nil
					}
					group.Members = append(group.Members, (*attrs.Members)...)
				}
				continue
			}
			if strings.EqualFold(op.Op, "replace") && strings.EqualFold(op.Path, "displayName") {
				if json.Unmarshal(op.Value, &group.DisplayName) != nil || strings.TrimSpace(group.DisplayName) == "" || len(group.DisplayName) > 255 {
					return errors.New("invalid group displayName")
				}
				continue
			}
			var members []groupMember
			if !strings.EqualFold(op.Path, "members") || json.Unmarshal(op.Value, &members) != nil {
				return errors.New("expected a group members array")
			}
			if strings.EqualFold(op.Op, "replace") {
				group.Members = nil
			}
			group.Members = append(group.Members, members...)
		case "remove":
			if strings.EqualFold(op.Path, "members") {
				group.Members = nil
				continue
			}
			const prefix = "members[value eq "
			if len(op.Path) <= len(prefix) || !strings.EqualFold(op.Path[:len(prefix)], prefix) || !strings.HasSuffix(op.Path, "]") {
				return errors.New("expected members or a member value filter")
			}
			var id string
			if json.Unmarshal([]byte(op.Path[len(prefix):len(op.Path)-1]), &id) != nil || !reportID.MatchString(id) {
				return errors.New("invalid member value filter")
			}
			group.Members = slices.DeleteFunc(group.Members, func(member groupMember) bool { return member.Value == id })
		default:
			return errors.New("unsupported group patch operation")
		}
	}
	return nil
}

func (r repository) listSCIMGroups(w http.ResponseWriter, req *http.Request, tenant string, latest map[string]string) {
	query := req.URL.Query()
	var field, value string
	if filter := query.Get("filter"); filter != "" {
		lhs, rhs, ok := strings.Cut(filter, " eq ")
		if !ok || (!strings.EqualFold(lhs, "displayName") && !strings.EqualFold(lhs, "externalId")) || json.Unmarshal([]byte(rhs), &value) != nil {
			scimError(w, http.StatusBadRequest, "supported group filters are displayName eq and externalId eq")
			return
		}
		field = strings.ToLower(lhs)
	}
	count, start := 100, 1
	var err error
	if value := query.Get("count"); value != "" {
		count, err = strconv.Atoi(value)
	}
	if err != nil {
		scimError(w, http.StatusBadRequest, "invalid count")
		return
	}
	if value := query.Get("startIndex"); value != "" {
		start, err = strconv.Atoi(value)
	}
	if err != nil || count < 0 || count > 100 || start < 1 {
		scimError(w, http.StatusBadRequest, "invalid pagination")
		return
	}
	ids := make([]string, 0, len(latest))
	for id := range latest {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	rows := make([]scimGroup, 0, count)
	total := 0
	for _, id := range ids {
		record, err := r.readGroup(tenant, latest[id])
		if err != nil {
			scimError(w, http.StatusInternalServerError, "could not read group")
			return
		}
		group := record.Group
		if record.Deleted || (field == "displayname" && !strings.EqualFold(group.DisplayName, value)) || (field == "externalid" && group.ExternalID != value) {
			continue
		}
		total++
		if total >= start && len(rows) < count {
			rows = append(rows, group)
		}
	}
	scimReply(w, http.StatusOK, map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
		"totalResults": total, "startIndex": start, "itemsPerPage": len(rows), "Resources": rows})
}
