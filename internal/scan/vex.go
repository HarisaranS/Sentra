package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode"

	"sentra/internal/evidence"
)

const (
	openVEXContext = "https://openvex.dev/ns/v0.2.0"
	maxVEXBytes    = 4 << 20
	maxVEXRecords  = 100_000
)

type VEXAssessment struct {
	Product       string    `json:"product,omitempty"`
	Document      string    `json:"document"`
	Author        string    `json:"author"`
	Timestamp     time.Time `json:"timestamp"`
	Status        string    `json:"status"`
	Justification string    `json:"justification,omitempty"`
	Impact        string    `json:"impact_statement,omitempty"`
	Action        string    `json:"action_statement,omitempty"`
}

func (v *VEXAssessment) Suppresses() bool {
	return v != nil && (v.Status == "not_affected" || v.Status == "fixed")
}

type vexProduct struct {
	ID          string `json:"@id"`
	Identifiers struct {
		PURL string `json:"purl"`
	} `json:"identifiers"`
	Hashes        map[string]string `json:"hashes"`
	Subcomponents []vexProduct      `json:"subcomponents"`
}

type vexKey struct {
	id  string
	pkg Package
}

// ApplyOpenVEX annotates existing advisory matches with an explicitly trusted
// local OpenVEX document. All statements are validated before modifying results.
func ApplyOpenVEX(result *Result, filename string) error {
	if result.Vulnerabilities == nil {
		return errors.New("OpenVEX requires advisory matching")
	}
	data, err := readLocal(filename, maxVEXBytes)
	if err != nil {
		return err
	}
	var document struct {
		Context    string    `json:"@context"`
		ID         string    `json:"@id"`
		Author     string    `json:"author"`
		Version    int       `json:"version"`
		Timestamp  time.Time `json:"timestamp"`
		Statements []struct {
			Vulnerability struct {
				Name    string   `json:"name"`
				Aliases []string `json:"aliases"`
			} `json:"vulnerability"`
			Products []vexProduct `json:"products"`
			VEXAssessment
		} `json:"statements"`
	}
	if evidence.ValidateUniqueJSON(data) != nil || json.Unmarshal(data, &document) != nil {
		return errors.New("invalid OpenVEX JSON")
	}
	id, err := url.Parse(document.ID)
	if document.Context != openVEXContext || err != nil || !id.IsAbs() ||
		strings.TrimSpace(document.Author) == "" || document.Version < 1 ||
		document.Timestamp.IsZero() || len(document.Statements) == 0 {
		return errors.New("expected an OpenVEX v0.2.0 document with an ID, author, version, timestamp, and statements")
	}
	matches := make(map[vexKey]*VEXAssessment)
	var records int
	for index, statement := range document.Statements {
		assessment := statement.VEXAssessment
		assessment.Document, assessment.Author = document.ID, document.Author
		if assessment.Timestamp.IsZero() {
			assessment.Timestamp = document.Timestamp
		}
		if err := assessment.validate(); err != nil {
			return fmt.Errorf("OpenVEX statement %d: %w", index+1, err)
		}
		ids := append([]string{statement.Vulnerability.Name}, statement.Vulnerability.Aliases...)
		for _, id := range ids {
			if id == "" || strings.ContainsFunc(id, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
				return fmt.Errorf("OpenVEX statement %d requires nonempty vulnerability identifiers without whitespace", index+1)
			}
		}
		if len(statement.Products) == 0 {
			return fmt.Errorf("OpenVEX statement %d requires at least one product", index+1)
		}
		for _, product := range statement.Products {
			productAssessment := assessment
			pkg, exact := product.packageIdentity()
			if err := chargeVEXRecords(&records, len(ids)); err != nil {
				return err
			}
			if len(product.Subcomponents) == 0 {
				if exact {
					if err := indexVEXAssessment(matches, ids, pkg, &productAssessment); err != nil {
						return err
					}
				}
				continue
			}
			if len(product.Subcomponents) > (maxVEXRecords-records)/len(ids) {
				return errors.New("OpenVEX exceeds the product and vulnerability association limit")
			}
			records += len(product.Subcomponents) * len(ids)
			if !exact {
				continue
			}
			imageParent := pkg.Ecosystem == "oci" && result.imageVEXRepository != "" &&
				pkg.Name == result.imageVEXRepository && pkg.Version == result.ImageManifest
			sbomParent := result.sbomVEX != nil && pkg == result.sbomVEX.parent
			if !imageParent && !sbomParent {
				continue
			}
			productAssessment.Product = product.packageURL()
			for _, child := range product.Subcomponents {
				component, ok := child.packageIdentity()
				if ok && component != pkg && len(child.Subcomponents) == 0 &&
					(imageParent || result.sbomVEX.dependencies[component]) {
					if err := indexVEXAssessment(matches, ids, component, &productAssessment); err != nil {
						return err
					}
				}
			}
		}
	}
	for i := range *result.Vulnerabilities {
		match := &(*result.Vulnerabilities)[i]
		pkg := match.Package
		pkg.Source, pkg.License = "", ""
		match.VEX = matches[vexKey{id: match.ID, pkg: pkg}]
	}
	return nil
}

func chargeVEXRecords(records *int, count int) error {
	if count > maxVEXRecords-*records {
		return errors.New("OpenVEX exceeds the product and vulnerability association limit")
	}
	*records += count
	return nil
}

func indexVEXAssessment(matches map[vexKey]*VEXAssessment, ids []string, pkg Package, assessment *VEXAssessment) error {
	for _, id := range ids {
		key := vexKey{id: id, pkg: pkg}
		if previous := matches[key]; previous != nil {
			if previous.Status != assessment.Status {
				return fmt.Errorf("conflicting OpenVEX statuses for %q on %q at %q", id, pkg.Name, pkg.Version)
			}
			scoped, previousScoped := assessment.Product != "", previous.Product != ""
			if scoped == previousScoped && !assessment.Timestamp.After(previous.Timestamp) || !scoped && previousScoped {
				continue
			}
		}
		matches[key] = assessment
	}
	return nil
}

func (v VEXAssessment) validate() error {
	switch v.Status {
	case "not_affected":
		switch v.Justification {
		case "component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
			"vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist":
		case "":
			if strings.TrimSpace(v.Impact) == "" {
				return errors.New("not_affected requires a justification or impact statement")
			}
		default:
			return errors.New("unknown not_affected justification")
		}
	case "affected":
		if strings.TrimSpace(v.Action) == "" {
			return errors.New("affected requires an action statement")
		}
	case "fixed", "under_investigation":
	default:
		return errors.New("unknown OpenVEX status")
	}
	return nil
}

func (p vexProduct) packageURL() string {
	purl := p.Identifiers.PURL
	if strings.HasPrefix(p.ID, "pkg:") {
		if purl != "" && purl != p.ID {
			return ""
		}
		return p.ID
	}
	return purl
}

func (p vexProduct) packageIdentity() (Package, bool) {
	if len(p.Hashes) != 0 {
		return Package{}, false
	}
	purl := p.packageURL()
	if purl == "" || strings.Contains(purl, "#") {
		return Package{}, false
	}
	coordinate, query, qualified := strings.Cut(purl, "?")
	kind, _, _ := strings.Cut(coordinate, "/")
	if qualified {
		values, err := url.ParseQuery(query)
		if err != nil || len(values) == 0 {
			return Package{}, false
		}
		for key, entries := range values {
			if len(entries) != 1 || entries[0] == "" {
				return Package{}, false
			}
			switch kind {
			case "pkg:rpm":
				if key != "arch" && key != "distro" && key != "epoch" {
					return Package{}, false
				}
			case "pkg:apk", "pkg:deb":
				if key != "arch" && key != "distro" {
					return Package{}, false
				}
			case "pkg:oci":
				if key != "repository_url" {
					return Package{}, false
				}
			default:
				return Package{}, false
			}
		}
	}
	if kind == "pkg:oci" {
		return exactOCIPackageURL(purl)
	}
	pkg, ok := packageURLIdentity(purl)
	switch kind {
	case "pkg:rpm", "pkg:apk", "pkg:deb":
		ok = ok && pkg.Architecture != "" && strings.Count(pkg.Ecosystem, ":") == 2
	}
	return pkg, ok
}
