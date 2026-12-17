package report

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"sentra/internal/scan"
)

func writeSPDX(encoder *json.Encoder, result scan.Result) error {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	const documentID = "SPDXRef-DOCUMENT"
	packages := []map[string]any{}
	relationships := []map[string]string{}
	nodeID := func(ref string) string {
		return "SPDXRef-Package-" + strings.TrimPrefix(ref, "sentra:")
	}
	describe := func(id string) {
		relationships = append(relationships, map[string]string{
			"spdxElementId": documentID, "relationshipType": "DESCRIBES", "relatedSpdxElement": id,
		})
	}
	writeNode := func(node scan.SBOMNode) {
		pkg := node.Package
		id := nodeID(node.Ref)
		entry := map[string]any{
			"SPDXID": id, "name": pkg.Name, "versionInfo": pkg.Version,
			"downloadLocation": "NOASSERTION", "filesAnalyzed": false,
			"licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION",
			"copyrightText": "NOASSERTION",
		}
		entry["comment"] = "Package ecosystem: " + pkg.Ecosystem
		if pkg.License != "" {
			entry["licenseComments"] = "Unvalidated declared license metadata: " + pkg.License
		}
		if node.PURL != "" {
			refs := []map[string]string{{
				"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": node.PURL,
			}}
			if pkg.RPMModule != "" {
				refs = append(refs, map[string]string{
					"referenceCategory": "OTHER", "referenceType": scan.RPMModuleSPDXReference, "referenceLocator": pkg.RPMModule,
				})
			}
			entry["externalRefs"] = refs
		}
		packages = append(packages, entry)
	}
	graph := result.SBOMGraph()
	for _, node := range sbomNodes(result) {
		writeNode(node)
		if graph == nil {
			describe(nodeID(node.Ref))
		}
	}
	if graph != nil {
		writeNode(graph.Subject)
		describe(nodeID(graph.Subject.Ref))
		for _, dependency := range graph.Dependencies {
			for _, target := range dependency.DependsOn {
				relationships = append(relationships, map[string]string{
					"spdxElementId": nodeID(dependency.Ref), "relationshipType": "DEPENDS_ON", "relatedSpdxElement": nodeID(target),
				})
			}
		}
	}
	return encoder.Encode(map[string]any{
		"SPDXID": documentID, "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0",
		"name": "Sentra package inventory", "documentNamespace": fmt.Sprintf("https://sentra.invalid/spdx/%x", nonce),
		"creationInfo": map[string]any{
			"created": time.Now().UTC().Format(time.RFC3339), "creators": []string{"Tool: Sentra"},
		},
		"packages": packages, "relationships": relationships,
	})
}
