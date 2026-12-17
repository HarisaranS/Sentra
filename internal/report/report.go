// Package report renders local scan results.
package report

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"sentra/internal/scan"
)

func Supported(format string) bool {
	switch format {
	case "table", "json", "sarif", "cyclonedx", "spdx":
		return true
	default:
		return false
	}
}

func Write(w io.Writer, format string, result scan.Result) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	switch format {
	case "json":
		return encoder.Encode(result)
	case "spdx":
		return writeSPDX(encoder, result)
	case "cyclonedx":
		type component struct {
			PURL       string                         `json:"purl,omitempty"`
			Ref        string                         `json:"bom-ref"`
			Type       string                         `json:"type"`
			Group      string                         `json:"group,omitempty"`
			Name       string                         `json:"name"`
			Version    string                         `json:"version"`
			Licenses   []map[string]map[string]string `json:"licenses,omitempty"`
			Properties []map[string]string            `json:"properties"`
		}
		refs := make(map[string][]map[string]string)
		componentFor := func(node scan.SBOMNode) component {
			pkg := node.Package
			key := componentRef(pkg)
			refs[key] = append(refs[key], map[string]string{"ref": node.Ref})
			group, name := "", pkg.Name
			if strings.HasPrefix(name, "@") {
				if scope, unscoped, ok := strings.Cut(name, "/"); ok {
					group, name = scope, unscoped
				}
			}
			componentType := "library"
			if pkg.Ecosystem == "oci" || pkg.Ecosystem == "oci-release" || pkg.Ecosystem == "oci-tag" {
				componentType = "container"
			}
			item := component{
				Ref: node.Ref, PURL: node.PURL, Type: componentType, Group: group, Name: name, Version: pkg.Version,
				Properties: []map[string]string{{"name": "sentra:package:ecosystem", "value": pkg.Ecosystem}},
			}
			if pkg.RPMModule != "" {
				item.Properties = append(item.Properties, map[string]string{"name": "sentra:package:rpm_module", "value": pkg.RPMModule})
			}
			if pkg.License != "" {
				item.Licenses = []map[string]map[string]string{{"license": {"name": pkg.License}}}
			}
			return item
		}
		nodes := sbomNodes(result)
		components := make([]component, 0, len(nodes))
		for _, node := range nodes {
			components = append(components, componentFor(node))
		}
		document := map[string]any{
			"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": components,
		}
		if graph := result.SBOMGraph(); graph != nil {
			document["metadata"] = map[string]any{"component": componentFor(graph.Subject)}
			if len(graph.Dependencies) > 0 {
				document["dependencies"] = graph.Dependencies
			}
		}
		if result.Vulnerabilities != nil {
			vulnerabilities := []map[string]any{}
			seen := make(map[[2]string]bool)
			for _, match := range *result.Vulnerabilities {
				ref := componentRef(match.Package)
				affected := refs[ref]
				if len(affected) == 0 {
					continue
				}
				key := [2]string{match.ID, ref}
				if seen[key] {
					continue
				}
				seen[key] = true
				item := map[string]any{
					"id":      match.ID,
					"ratings": []map[string]string{{"severity": match.Severity}},
					"affects": affected,
				}
				if match.Fixed != "" {
					item["recommendation"] = "Fixed version: " + match.Fixed
				}
				if match.VEX != nil {
					states := map[string]string{"not_affected": "not_affected", "fixed": "resolved", "affected": "exploitable", "under_investigation": "in_triage"}
					item["analysis"] = map[string]string{"state": states[match.VEX.Status], "detail": vexLabel(match.VEX)}
				}
				vulnerabilities = append(vulnerabilities, item)
			}
			document["vulnerabilities"] = vulnerabilities
		}
		return encoder.Encode(document)
	case "sarif":
		results := []map[string]any{}
		for _, finding := range result.Findings {
			uri := (&url.URL{Path: "./" + finding.Path}).String()
			results = append(results, map[string]any{
				"ruleId":  finding.Rule,
				"level":   "warning",
				"message": map[string]string{"text": "Potential credential (" + finding.Rule + "). Review and rotate if confirmed."},
				"locations": []any{map[string]any{"physicalLocation": map[string]any{
					"artifactLocation": map[string]string{"uri": uri},
					"region":           map[string]int{"startLine": finding.Line},
				}}},
			})
		}
		for _, finding := range result.Misconfigurations {
			uri := (&url.URL{Path: "./" + finding.Path}).String()
			item := map[string]any{
				"ruleId": finding.Rule, "level": "warning",
				"message": map[string]string{"text": finding.Message + " " + configurationLocation(finding)},
				"locations": []any{map[string]any{"physicalLocation": map[string]any{
					"artifactLocation": map[string]string{"uri": uri},
				}}},
			}
			properties := make(map[string]any)
			if finding.Control != nil {
				properties["complianceControl"] = finding.Control
			}
			if len(finding.Benchmarks) > 0 {
				properties["complianceBenchmarks"] = finding.Benchmarks
			}
			if len(properties) > 0 {
				item["properties"] = properties
			}
			markSuppression(item, finding.Waiver)
			results = append(results, item)
		}
		if result.Vulnerabilities != nil {
			for _, match := range *result.Vulnerabilities {
				level := "warning"
				switch match.Severity {
				case "critical", "high":
					level = "error"
				case "low":
					level = "note"
				}
				uri := (&url.URL{Path: "./" + match.Package.Source}).String()
				item := map[string]any{
					"ruleId": match.ID, "level": level,
					"message": map[string]string{"text": fmt.Sprintf("%s %s is affected by %s", match.Package.Name, match.Package.Version, match.ID)},
					"locations": []any{map[string]any{"physicalLocation": map[string]any{
						"artifactLocation": map[string]string{"uri": uri},
					}}},
				}
				markSuppression(item, match.Waiver)
				if match.VEX != nil {
					detail := vexLabel(match.VEX)
					item["message"] = map[string]string{"text": fmt.Sprintf("%s %s matched %s. %s", match.Package.Name, match.Package.Version, match.ID, detail)}
					item["properties"] = map[string]any{"vex": match.VEX}
					if match.VEX.Suppresses() && match.Waiver == nil {
						item["suppressions"] = []map[string]string{{"kind": "external", "status": "accepted", "justification": detail}}
					}
				}
				results = append(results, item)
			}
		}
		return encoder.Encode(map[string]any{
			"version": "2.1.0",
			"runs": []any{map[string]any{
				"tool":    map[string]any{"driver": map[string]string{"name": "Sentra"}},
				"results": results,
			}},
		})
	case "table":
		if _, err := fmt.Fprintf(w, "Packages: %d  Potential secrets: %d  Misconfigurations: %d  Oversized files skipped: %d\n", len(result.Packages), len(result.Findings), len(result.Misconfigurations), result.SkippedLarge); err != nil {
			return err
		}
		if result.SkippedComponents > 0 {
			if _, err := fmt.Fprintf(w, "Unsupported or unversioned SBOM components skipped: %d\n", result.SkippedComponents); err != nil {
				return err
			}
		}
		for _, declaration := range result.Licenses {
			if _, err := fmt.Fprintf(w, "%q:%d\tSPDX %q\n", declaration.Path, declaration.Line, declaration.Expression); err != nil {
				return err
			}
		}
		for _, finding := range result.Findings {
			if _, err := fmt.Fprintf(w, "%q:%d\t%s\n", finding.Path, finding.Line, finding.Rule); err != nil {
				return err
			}
		}
		for _, notice := range result.OCIRepositoryNotices {
			repository := notice.Repository
			if notice.Architecture != "" {
				repository += " (" + notice.Architecture + ")"
			}
			if _, err := fmt.Fprintf(w, "OCI repository notice  %s  %s  %s  %s\n", notice.ID, repository, notice.ProductCPE, notice.Status); err != nil {
				return err
			}
		}

		for _, finding := range result.Misconfigurations {
			label := finding.Rule + waiverLabel(finding.Waiver)
			if finding.Control != nil {
				label += " (" + finding.Control.Framework + " " + finding.Control.Control + ")"
			}
			for _, benchmark := range finding.Benchmarks {
				label += " (" + benchmark.Framework + " " + benchmark.Control + ")"
			}
			if _, err := fmt.Fprintf(w, "%s\t%q %s\t%s\n", finding.Severity, finding.Path, configurationLocation(finding), label); err != nil {
				return err
			}
		}
		if result.Runtime != nil {
			if _, err := fmt.Fprintf(w, "Matching executable observed via %s at %s\n", result.Runtime.Mode, result.Runtime.ObservedAt.UTC().Format(time.RFC3339)); err != nil {
				return err
			}
		}
		if result.Vulnerabilities != nil {
			if _, err := fmt.Fprintf(w, "Vulnerabilities: %d\n", len(*result.Vulnerabilities)); err != nil {
				return err
			}
			for _, match := range *result.Vulnerabilities {
				if _, err := fmt.Fprintf(w, "%s\t%s\trisk %d (%s)\t%q %q\t%q%s\n", match.ID, match.Severity, match.Risk.Score, match.Risk.Tier, match.Package.Name, match.Package.Version, match.Package.Source, waiverLabel(match.Waiver)+reachabilityLabel(match.Reachability)+vexLabel(match.VEX)); err != nil {
					return err
				}
			}
		}
		return nil
	default:
		return fmt.Errorf("unknown report format %q", format)
	}
}

func componentRef(pkg scan.Package) string {
	identity := pkg.Ecosystem + "\x00" + pkg.Name + "\x00" + pkg.Version
	if pkg.Ecosystem == "oci-tag" || isRPM(pkg.Ecosystem) ||
		strings.HasPrefix(pkg.Ecosystem, "deb:") || strings.HasPrefix(pkg.Ecosystem, "apk:") {
		identity += "\x00" + pkg.Architecture
	}
	if isRPM(pkg.Ecosystem) && pkg.RPMModule != "" {
		identity += "\x00" + pkg.RPMModule
	}
	return fmt.Sprintf("sentra:%x", sha256.Sum256([]byte(identity)))
}

func isRPM(ecosystem string) bool {
	return ecosystem == "rpm" || strings.HasPrefix(ecosystem, "rpm:")
}

func packageURL(pkg scan.Package) string {
	if pkg.Ecosystem == "oci" || pkg.Ecosystem == "oci-release" || pkg.Ecosystem == "oci-tag" {
		return scan.OCIImagePackageURL(pkg)
	}
	if pkg.Name == "" || pkg.Version == "" {
		return ""
	}
	if strings.HasPrefix(pkg.Ecosystem, "apk:") || strings.HasPrefix(pkg.Ecosystem, "deb:") {
		identity := strings.Split(pkg.Ecosystem, ":")
		if len(identity) != 3 || strings.Contains(pkg.Name, "/") || identity[1] == "" || identity[2] == "" {
			return ""
		}
		qualifiers := url.Values{"distro": {identity[1] + "-" + identity[2]}}
		if pkg.Architecture != "" {
			qualifiers.Set("arch", pkg.Architecture)
		}
		return "pkg:" + identity[0] + "/" + url.PathEscape(identity[1]) + "/" + url.PathEscape(pkg.Name) + "@" + url.PathEscape(pkg.Version) + "?" + qualifiers.Encode()
	}
	if isRPM(pkg.Ecosystem) {
		identity := strings.Split(pkg.Ecosystem, ":")
		if len(identity) != 3 || strings.Contains(pkg.Name, "/") || identity[1] == "" || identity[2] == "" {
			return ""
		}
		version := pkg.Version
		qualifiers := url.Values{"distro": {identity[1] + "-" + identity[2]}}
		if epoch, release, ok := strings.Cut(version, ":"); ok {
			qualifiers.Set("epoch", epoch)
			version = release
		}
		if pkg.Architecture != "" {
			qualifiers.Set("arch", pkg.Architecture)
		}
		return "pkg:rpm/" + url.PathEscape(identity[1]) + "/" + url.PathEscape(pkg.Name) + "@" + url.PathEscape(version) + "?" + qualifiers.Encode()
	}
	name := strings.Split(pkg.Name, "/")
	kind, version := pkg.Ecosystem, pkg.Version
	switch kind {
	case "npm":
		if len(name) > 2 || (len(name) == 2 && !strings.HasPrefix(name[0], "@")) {
			return ""
		}
	case "pypi", "nuget", "rubygems", "crates.io", "pub":
		if len(name) != 1 {
			return ""
		}
	case "maven":
		group, artifact, ok := strings.Cut(pkg.Name, ":")
		if !ok || len(name) != 1 || strings.Contains(artifact, ":") {
			return ""
		}
		name = []string{group, artifact}
	case "packagist":
		if len(name) != 2 {
			return ""
		}
		kind = "composer"
	case "go":
		if len(name) == 1 {
			return ""
		}
		kind, version = "golang", "v"+strings.TrimPrefix(version, "v")
	default:
		return ""
	}
	if kind == "rubygems" {
		kind = "gem"
	}
	if kind == "crates.io" {
		kind = "cargo"
	}
	for i, part := range name {
		if part == "" || part == "." || part == ".." {
			return ""
		}
		name[i] = strings.ReplaceAll(url.QueryEscape(part), "+", "%20")
	}
	version = strings.ReplaceAll(url.QueryEscape(version), "+", "%20")
	return "pkg:" + kind + "/" + strings.Join(name, "/") + "@" + version
}

func configurationLocation(finding scan.Misconfiguration) string {
	if finding.Document > 0 {
		return fmt.Sprintf("document %d %s", finding.Document, finding.Pointer)
	}
	return finding.Pointer
}

func markSuppression(result map[string]any, waiver *scan.Waiver) {
	if waiver != nil {
		result["suppressions"] = []map[string]string{{
			"kind": "external", "status": "accepted", "justification": waiver.ID + ": " + waiver.Reason,
		}}
	}
}

func waiverLabel(waiver *scan.Waiver) string {
	if waiver == nil {
		return ""
	}
	return " (waived: " + waiver.ID + ")"
}

func vexLabel(assessment *scan.VEXAssessment) string {
	if assessment == nil {
		return ""
	}
	if assessment.Product != "" {
		return fmt.Sprintf(" (OpenVEX %s for %q from %q)", assessment.Status, assessment.Product, assessment.Document)
	}
	return fmt.Sprintf(" (OpenVEX %s from %q)", assessment.Status, assessment.Document)
}

func reachabilityLabel(reachability *scan.Reachability) string {
	if reachability == nil {
		return ""
	}
	symbol := reachability.Symbol
	if !strings.HasPrefix(symbol, reachability.Package+".") {
		symbol = reachability.Package + "." + symbol
	}
	return fmt.Sprintf(" (source trace reaches %q)", symbol)
}
