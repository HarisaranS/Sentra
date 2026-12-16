package ingest

import (
	"net/http"
	"strings"
)

type scimAttribute struct {
	Name          string          `json:"name"`
	Type          string          `json:"type"`
	Required      bool            `json:"required"`
	MultiValued   bool            `json:"multiValued"`
	Mutability    string          `json:"mutability"`
	SubAttributes []scimAttribute `json:"subAttributes,omitempty"`
}

func scimAttrs(name string) []scimAttribute {
	if name == "User" {
		return []scimAttribute{
			{Name: "userName", Type: "string", Required: true, Mutability: "readWrite"},
			{Name: "active", Type: "boolean", Mutability: "readWrite"},
		}
	}
	return []scimAttribute{
		{Name: "displayName", Type: "string", Required: true, Mutability: "readWrite"},
		{Name: "members", Type: "complex", MultiValued: true, Mutability: "readWrite", SubAttributes: []scimAttribute{
			{Name: "value", Type: "string", Required: true, Mutability: "immutable"},
			{Name: "$ref", Type: "reference", Mutability: "immutable"},
			{Name: "type", Type: "string", Mutability: "immutable"},
		}},
	}
}

func (r repository) scimDiscovery(w http.ResponseWriter, req *http.Request) {
	account, ok := r.authorize(w, req, provisionUsers)
	if !ok {
		return
	}
	if r.sso == nil || account.name != r.sso.config.Tenant {
		scimError(w, http.StatusForbidden, "SCIM is unavailable for this tenant")
		return
	}
	id := req.PathValue("id")
	isSchema := strings.HasPrefix(req.URL.Path, "/scim/v2/Schemas")
	items := make([]map[string]any, 0, 2)
	for _, item := range []struct{ name, schema string }{{"User", scimUserSchema}, {"Group", scimGroupSchema}} {
		value := map[string]any{"id": item.name, "name": item.name, "endpoint": "/" + item.name + "s", "schema": item.schema,
			"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"}}
		if isSchema {
			value = map[string]any{"id": item.schema, "name": item.name, "attributes": scimAttrs(item.name),
				"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Schema"}}
		}
		if id != "" {
			if value["id"] == id {
				scimReply(w, http.StatusOK, value)
				return
			}
			continue
		}
		items = append(items, value)
	}
	if id != "" {
		scimError(w, http.StatusNotFound, "resource type or schema not found")
		return
	}
	scimReply(w, http.StatusOK, map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
		"totalResults": len(items), "startIndex": 1, "itemsPerPage": len(items), "Resources": items})
}
