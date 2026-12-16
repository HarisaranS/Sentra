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
	seen := make(map[string]bool)
	packages := []map[string]any{}
	relationships := []map[string]string{}
	for _, pkg := range result.Packages {
		id := "SPDXRef-Package-" + strings.TrimPrefix(componentRef(pkg), "sentra:")
		if seen[id] {
			continue
		}
		seen[id] = true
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
		if purl := packageURL(pkg); purl != "" {
			entry["externalRefs"] = []map[string]string{{
				"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": purl,
			}}
		}
		packages = append(packages, entry)
		relationships = append(relationships, map[string]string{
			"spdxElementId": documentID, "relationshipType": "DESCRIBES", "relatedSpdxElement": id,
		})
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
