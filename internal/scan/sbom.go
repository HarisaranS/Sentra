package scan

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"sentra/internal/evidence"
)

const maxSBOMBytes = 32 << 20

// RPMModuleSPDXReference carries the RPM modularity label in SPDX external references.
const RPMModuleSPDXReference = "LocationRef-sentra-rpm-module"

const rpmModuleProperty = "sentra:package:rpm_module"

// SBOM inventories versioned CycloneDX components or SPDX packages for advisory re-matching.
func SBOM(filename string) (Result, error) {
	raw, err := readLocal(filename, maxSBOMBytes)
	if err != nil {
		return Result{}, err
	}
	if codec := artifactCompression(raw); codec != "" {
		compressed, err := openArtifactCompression(bytes.NewReader(raw), codec)
		if err != nil {
			return Result{}, errors.New("invalid compressed SBOM")
		}
		defer compressed.Close()
		raw, err = io.ReadAll(io.LimitReader(compressed, maxSBOMBytes+1))
		if err != nil || len(raw) > maxSBOMBytes {
			return Result{}, errors.New("could not read compressed SBOM within decompression limit")
		}
	}
	body := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}))
	var components []bomComponent
	var scope *sbomVEXScope
	switch {
	case len(body) > 0 && body[0] == '{':
		components, scope, err = jsonSBOMComponents(body)
	case len(body) > 0 && body[0] == '<':
		components, scope, err = xmlSBOMComponents(body)
	default:
		components, scope, err = spdxTagComponents(body)
	}
	if err != nil {
		return Result{}, err
	}
	result := Result{SchemaVersion: 1, Packages: []Package{}, Findings: []Finding{}, sbomVEX: scope}
	seen := make(map[struct {
		packageVersion
		architecture, module string
	}]int)
	pending := components
	for len(pending) > 0 {
		current := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		pending = append(pending, current.Components...)
		pkg, ok := current.identity()
		if !ok {
			result.SkippedComponents++
			continue
		}
		key := struct {
			packageVersion
			architecture, module string
		}{packageVersion{pkg.Ecosystem, pkg.Name, pkg.Version}, pkg.Architecture, pkg.RPMModule}
		if index, exists := seen[key]; exists {
			if result.Packages[index].License == "" {
				result.Packages[index].License = pkg.License
			} else if pkg.License != "" && result.Packages[index].License != pkg.License {
				result.Packages[index].License = "NOASSERTION"
			}
			continue
		}
		seen[key] = len(result.Packages)
		pkg.Source = filepath.Base(filename)
		result.Packages = append(result.Packages, pkg)
	}
	for index := range result.Packages {
		if result.Packages[index].License == "NOASSERTION" {
			result.Packages[index].License = ""
		}
	}
	return result, nil
}

func jsonSBOMComponents(raw []byte) ([]bomComponent, *sbomVEXScope, error) {
	var document struct {
		Format     string         `json:"bomFormat"`
		Version    string         `json:"specVersion"`
		Components []bomComponent `json:"components"`
		Metadata   struct {
			Component bomComponent `json:"component"`
		} `json:"metadata"`
		Dependencies      []bomDependency    `json:"dependencies"`
		SPDXVersion       string             `json:"spdxVersion"`
		SPDXID            string             `json:"SPDXID"`
		DocumentDescribes []string           `json:"documentDescribes"`
		Relationships     []spdxRelationship `json:"relationships"`
		Packages          []struct {
			ID              string `json:"SPDXID"`
			LicenseDeclared string `json:"licenseDeclared"`
			Refs            []struct {
				Category string `json:"referenceCategory"`
				Type     string `json:"referenceType"`
				Locator  string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		return nil, nil, errors.New("invalid SBOM JSON")
	}
	switch {
	case document.Format == "CycloneDX" && document.SPDXVersion == "":
		switch document.Version {
		case "1.4", "1.5", "1.6", "1.7":
		default:
			return nil, nil, errors.New("unsupported CycloneDX specification version")
		}
		document.Components = append(document.Components, document.Metadata.Component.Components...)
		var scope *sbomVEXScope
		if document.Metadata.Component.Ref != "" && evidence.ValidateUniqueJSON(raw) == nil {
			scope = buildSBOMVEXScope(document.Metadata.Component, document.Components, document.Dependencies)
		}
		return document.Components, scope, nil
	case document.Format == "" && (document.SPDXVersion == "SPDX-2.2" || document.SPDXVersion == "SPDX-2.3"):
		document.Components = make([]bomComponent, 0, len(document.Packages))
		for _, pkg := range document.Packages {
			identity := spdxPackageIdentity{license: pkg.LicenseDeclared}
			for _, ref := range pkg.Refs {
				identity.addRef(ref.Category, ref.Type, ref.Locator)
			}
			component := identity.component()
			component.Ref = pkg.ID
			document.Components = append(document.Components, component)
		}
		var scope *sbomVEXScope
		if len(document.Relationships) > 0 && evidence.ValidateUniqueJSON(raw) == nil {
			scope = spdxVEXScope(document.SPDXID, document.DocumentDescribes, document.Components, document.Relationships)
		}
		return document.Components, scope, nil
	default:
		return nil, nil, errors.New("expected CycloneDX or SPDX 2.2/2.3 SBOM")
	}
}

type spdxPackageIdentity struct {
	ref        string
	purl       string
	license    string
	module     string
	pkg        Package
	conflicted bool
}

func (identity *spdxPackageIdentity) addRef(category, kind, locator string) {
	if identity.conflicted {
		return
	}
	if category == "OTHER" && kind == RPMModuleSPDXReference {
		if _, ok := rpmModuleStream(locator); !ok || (identity.module != "" && identity.module != locator) {
			identity.conflicted = true
			return
		}
		identity.module = locator
		return
	}
	if category != "PACKAGE-MANAGER" || kind != "purl" {
		return
	}
	candidate, ok := packageURLIdentity(locator)
	if !ok {
		return
	}
	if identity.purl != "" && identity.pkg != candidate {
		identity.conflicted = true
		return
	}
	identity.purl, identity.pkg = locator, candidate
}

func (identity spdxPackageIdentity) component() bomComponent {
	if identity.conflicted {
		return bomComponent{Ref: identity.ref}
	}
	component := bomComponent{Ref: identity.ref, PURL: identity.purl, declaredLicense: identity.license}
	if identity.module != "" && isRPMEcosystem(identity.pkg.Ecosystem) {
		component.Properties = []bomProperty{{Name: rpmModuleProperty, Value: identity.module}}
	}
	return component
}

func spdxTagComponents(raw []byte) ([]bomComponent, *sbomVEXScope, error) {
	var components []bomComponent
	var identity spdxPackageIdentity
	var relationships []spdxRelationship
	var documentID string
	var versionSeen, inPackage, inText, elementSeen bool
	scopeValid := true
	for line := range bytes.SplitSeq(raw, []byte{'\n'}) {
		line = bytes.TrimSpace(line)
		if inText {
			inText = !bytes.HasSuffix(line, []byte("</text>"))
			continue
		}
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		tag, value, ok := bytes.Cut(line, []byte{':'})
		if !ok {
			return nil, nil, errors.New("invalid SPDX tag-value line")
		}
		value = bytes.TrimSpace(value)
		if !versionSeen {
			if string(tag) != "SPDXVersion" || string(value) != "SPDX-2.2" && string(value) != "SPDX-2.3" {
				return nil, nil, errors.New("expected SPDX 2.2 or 2.3 tag-value document header")
			}
			versionSeen = true
			continue
		}
		if bytes.HasPrefix(value, []byte("<text>")) {
			inText = !bytes.HasSuffix(value, []byte("</text>"))
			continue
		}
		switch string(tag) {
		case "SPDXVersion":
			return nil, nil, errors.New("unexpected duplicate SPDX version")
		case "PackageName", "FileName", "SnippetSPDXID", "LicenseID":
			if inPackage {
				if len(components) >= maxResultRecords {
					return nil, nil, errors.New("SPDX tag-value exceeds the package record limit")
				}
				components = append(components, identity.component())
			}
			identity = spdxPackageIdentity{}
			inPackage = string(tag) == "PackageName"
			elementSeen = true
		case "SPDXID":
			if inPackage {
				scopeValid = scopeValid && identity.ref == ""
				identity.ref = string(value)
			} else if !elementSeen {
				scopeValid = scopeValid && documentID == ""
				documentID = string(value)
			}
		case "Relationship":
			if scopeValid {
				fields := bytes.Fields(value)
				if len(fields) != 3 || len(relationships) == maxResultRecords {
					scopeValid = false
				} else {
					relationships = append(relationships, spdxRelationship{
						From: string(fields[0]), Type: string(fields[1]), To: string(fields[2]),
					})
				}
			}
		case "PackageLicenseDeclared":
			if inPackage {
				identity.license = string(value)
			}
		case "ExternalRef":
			if inPackage {
				fields := bytes.Fields(value)
				if len(fields) == 3 {
					identity.addRef(string(fields[0]), string(fields[1]), string(fields[2]))
				}
			}
		}
	}
	if !versionSeen || inText {
		return nil, nil, errors.New("incomplete SPDX tag-value document")
	}
	if inPackage {
		if len(components) >= maxResultRecords {
			return nil, nil, errors.New("SPDX tag-value exceeds the package record limit")
		}
		components = append(components, identity.component())
	}
	var scope *sbomVEXScope
	if scopeValid && len(relationships) > 0 {
		scope = spdxVEXScope(documentID, nil, components, relationships)
	}
	return components, scope, nil
}

type bomComponent struct {
	Ref             string             `json:"bom-ref"`
	Name            string             `json:"name"`
	Group           string             `json:"group"`
	Version         string             `json:"version"`
	PURL            string             `json:"purl"`
	Components      []bomComponent     `json:"components"`
	Properties      []bomProperty      `json:"properties"`
	Licenses        []bomLicenseChoice `json:"licenses"`
	declaredLicense string
}

type bomLicenseChoice struct {
	Expression string `json:"expression" xml:"expression"`
	License    struct {
		ID   string `json:"id" xml:"id"`
		Name string `json:"name" xml:"name"`
	} `json:"license" xml:"license"`
}

func (component bomComponent) license() string {
	license := component.declaredLicense
	for _, choice := range component.Licenses {
		value := choice.Expression
		if value == "" {
			value = choice.License.ID
		}
		if value == "" {
			value = choice.License.Name
		}
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if license != "" && license != value {
			return ""
		}
		license = value
	}
	license = strings.TrimSpace(license)
	if license == "NOASSERTION" || license == "NONE" {
		return ""
	}
	return license
}

type bomProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func (component bomComponent) identity() (Package, bool) {
	pkg, ok := component.baseIdentity()
	if ok {
		pkg.License = component.license()
	}
	if !ok || !isRPMEcosystem(pkg.Ecosystem) {
		return pkg, ok
	}
	for _, property := range component.Properties {
		if property.Name != rpmModuleProperty {
			continue
		}
		if _, valid := rpmModuleStream(property.Value); !valid || (pkg.RPMModule != "" && pkg.RPMModule != property.Value) {
			return Package{}, false
		}
		pkg.RPMModule = property.Value
	}
	return pkg, true
}

func (component bomComponent) baseIdentity() (Package, bool) {
	for _, property := range component.Properties {
		if property.Name != "sentra:package:ecosystem" || property.Value == "" {
			continue
		}
		kind, _, _ := strings.Cut(property.Value, ":")
		if kind == "oci" || kind == "oci-release" || kind == "oci-tag" {
			pkg, ok := packageURLIdentity(component.PURL)
			return pkg, ok && pkg.Ecosystem == property.Value && pkg.Name == component.Name && pkg.Version == component.Version
		}
		if kind == "rpm" || kind == "apk" || kind == "deb" {
			if pkg, ok := packageURLIdentity(component.PURL); ok && pkg.Ecosystem == property.Value && pkg.Name == component.Name && pkg.Version == component.Version {
				return pkg, true
			}
		}
		name := component.Name
		if property.Value == "npm" && strings.HasPrefix(component.Group, "@") {
			name = component.Group + "/" + name
		}
		return Package{Ecosystem: property.Value, Name: name, Version: component.Version}, component.Name != "" && component.Version != ""
	}
	return packageURLIdentity(component.PURL)
}

func packageURLIdentity(value string) (Package, bool) {
	if strings.HasPrefix(value, "pkg:oci/") {
		if pkg, ok := exactOCIPackageURL(value); ok {
			return pkg, true
		}
		if pkg, ok := ociReleasePackageURL(value); ok {
			return pkg, true
		}
		return ociTagPackageURL(value)
	}
	purl, ok := strings.CutPrefix(value, "pkg:")
	if !ok {
		return Package{}, false
	}
	kind, purl, ok := strings.Cut(purl, "/")
	if !ok {
		return Package{}, false
	}
	var ecosystem string
	switch kind {
	case "npm", "pypi", "nuget", "composer", "cargo", "gem", "maven", "rpm", "pub", "apk", "deb":
		ecosystem = kind
	case "golang":
		ecosystem = "go"
	default:
		return Package{}, false
	}
	switch kind {
	case "composer":
		ecosystem = "packagist"
	case "cargo":
		ecosystem = "crates.io"
	case "gem":
		ecosystem = "rubygems"
	}
	purl, _, _ = strings.Cut(purl, "#")
	purl, qualifiers, _ := strings.Cut(purl, "?")
	split := strings.LastIndex(purl, "@")
	if split < 1 {
		return Package{}, false
	}
	name, nameErr := url.PathUnescape(purl[:split])
	version, versionErr := url.PathUnescape(purl[split+1:])
	if nameErr != nil || versionErr != nil || name == "" || version == "" {
		return Package{}, false
	}
	if ecosystem == "apk" || ecosystem == "deb" {
		vendor, packageName, namespaced := strings.Cut(strings.ToLower(name), "/")
		values, err := url.ParseQuery(qualifiers)
		if err != nil || !namespaced || !rpmReleaseIdentity.MatchString(vendor) || !validDebIdentifier(packageName) {
			return Package{}, false
		}
		release, versioned := strings.CutPrefix(values.Get("distro"), vendor+"-")
		if versioned && rpmReleaseIdentity.MatchString(release) {
			ecosystem += ":" + vendor + ":" + release
		}
		return Package{Ecosystem: ecosystem, Name: packageName, Version: version, Architecture: values.Get("arch")}, true
	}
	if ecosystem == "rpm" {
		vendor, packageName, ok := strings.Cut(name, "/")
		values, err := url.ParseQuery(qualifiers)
		if err != nil || !ok || !rpmReleaseIdentity.MatchString(vendor) || !rpmIdentity.MatchString(packageName) {
			return Package{}, false
		}
		release, versioned := strings.CutPrefix(values.Get("distro"), vendor+"-")
		if vendor == "redhat" || vendor == "rhel" {
			redHatRelease, rhelDistro := strings.CutPrefix(values.Get("distro"), "rhel-")
			if rhelDistro && sourceRHELRelease.MatchString(redHatRelease) {
				vendor, release, versioned = "rhel", redHatRelease, true
			}
		}
		if versioned && rpmReleaseIdentity.MatchString(release) {
			ecosystem += ":" + vendor + ":" + release
		}
		if epoch := values.Get("epoch"); epoch != "" {
			number, err := strconv.ParseUint(epoch, 10, 32)
			if err != nil {
				return Package{}, false
			}
			if number != 0 {
				version = strconv.FormatUint(number, 10) + ":" + version
			}
		}
		return Package{Ecosystem: ecosystem, Name: packageName, Version: version, Architecture: values.Get("arch")}, true
	}
	if ecosystem == "pub" && !pubName.MatchString(name) {
		return Package{}, false
	}
	if ecosystem == "pypi" {
		if !pythonName.MatchString(name) {
			return Package{}, false
		}
		name = normalizePythonName(name)
	}
	if ecosystem == "nuget" {
		normalized, ok := canonicalNuGet(version)
		if !ok || !nugetName.MatchString(name) {
			return Package{}, false
		}
		version, name = normalized, strings.ToLower(name)
	}
	if ecosystem == "maven" {
		group, artifact, ok := strings.Cut(name, "/")
		if !ok || !mavenCoordinate.MatchString(group) || !mavenCoordinate.MatchString(artifact) {
			return Package{}, false
		}
		name = group + ":" + artifact
	}
	if ecosystem == "go" {
		version = strings.TrimPrefix(version, "v")
	}
	return Package{Ecosystem: ecosystem, Name: name, Version: version}, true
}
