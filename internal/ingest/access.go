package ingest

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
)

type permission uint16

const (
	readData permission = 1 << iota
	writeReport
	writeRuntime
	readAudit
	requestWaiver
	decideWaiver
	manageAgents
	provisionUsers
	proposePolicies
	approvePolicies
	readProject
	writeProject
	manageProject
	adminPermissions = readData | writeReport | writeRuntime | readAudit | requestWaiver | decideWaiver | manageAgents | proposePolicies | approvePolicies | manageProject
)

type tenant struct {
	name     string
	actor    string
	token    [sha256.Size]byte
	scope    permission
	projects []string
}

var actorID = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

func parseTenants(raw []byte) ([]tenant, error) {
	var configuration map[string]json.RawMessage
	if json.Unmarshal(raw, &configuration) != nil || len(configuration) == 0 || len(configuration) > 1024 {
		return nil, errors.New("expected a JSON object of tenant credentials")
	}
	var tenants []tenant
	seen := make(map[[sha256.Size]byte]bool)
	add := func(name, actor, encoded string, scope permission, projects []string) error {
		decoded, err := hex.DecodeString(encoded)
		if !actorID.MatchString(actor) || err != nil || len(decoded) != sha256.Size || len(tenants) >= 4096 {
			return errors.New("invalid actor ID, token SHA-256, or credential count")
		}
		sum := [sha256.Size]byte(decoded)
		if seen[sum] {
			return errors.New("each credential must have a distinct token")
		}
		seen[sum] = true
		tenants = append(tenants, tenant{name: name, actor: actor, token: sum, scope: scope, projects: projects})
		return nil
	}
	for name, value := range configuration {
		if !tenantID.MatchString(name) {
			return nil, errors.New("invalid tenant ID")
		}
		var legacy string
		if json.Unmarshal(value, &legacy) == nil && legacy != "" {
			if err := add(name, "legacy-admin", legacy, adminPermissions, nil); err != nil {
				return nil, err
			}
			continue
		}
		var accounts map[string]struct {
			SHA256   string   `json:"sha256"`
			Role     string   `json:"role"`
			Projects []string `json:"projects"`
		}
		if json.Unmarshal(value, &accounts) != nil || len(accounts) == 0 {
			return nil, errors.New("expected a legacy token hash or a non-empty map of tenant accounts")
		}
		for actor, account := range accounts {
			scope := map[string]permission{
				"admin": adminPermissions, "viewer": readData, "analyst": readData | requestWaiver | proposePolicies, "scanner": writeReport, "agent": writeRuntime, "provisioner": provisionUsers, "project-viewer": readProject, "project-scanner": writeProject,
			}[account.Role]
			if scope == 0 {
				return nil, errors.New("unsupported tenant role")
			}
			isProjectRole := scope == readProject || scope == writeProject
			if isProjectRole != (len(account.Projects) > 0) || len(account.Projects) > 128 {
				return nil, errors.New("project roles require project grants")
			}
			for _, grant := range account.Projects {
				team, project, ok := strings.Cut(grant, "/")
				if !ok || !tenantID.MatchString(team) || (project != "*" && !tenantID.MatchString(project)) {
					return nil, errors.New("invalid team or project grant")
				}
			}
			if err := add(name, actor, account.SHA256, scope, account.Projects); err != nil {
				return nil, err
			}
		}
	}
	return tenants, nil
}

func (r repository) authorize(w http.ResponseWriter, req *http.Request, scope permission) (tenant, bool) {
	if req.TLS != nil && len(req.TLS.VerifiedChains) > 0 {
		value, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
		if ok && len(value) >= 32 && len(value) <= 256 {
			sum := sha256.Sum256([]byte(value))
			var match *tenant
			for index := range r.tenants {
				account := &r.tenants[index]
				if subtle.ConstantTimeCompare(sum[:], account.token[:]) == 1 {
					match = account
				}
			}
			if match != nil {
				if match.scope&scope == 0 {
					http.Error(w, "credentials do not grant this operation", http.StatusForbidden)
					return tenant{}, false
				}
				return *match, true
			}
		}
	}
	if account, valid := r.ssoAccount(req); valid {
		if account.scope&scope != 0 {
			return account, true
		}
		http.Error(w, "credentials do not grant this operation", http.StatusForbidden)
		return tenant{}, false
	}
	w.Header().Set("WWW-Authenticate", "Bearer")
	http.Error(w, "client certificate and valid bearer token required", http.StatusUnauthorized)
	return tenant{}, false
}
