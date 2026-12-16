package scan

type csafBinaryFixKey struct {
	cve, productCPE, name, evr, module string
}

// Look up the original publisher product CPE before normalized release scopes
// merge channel identities. A bounded component chain also handles RPM modules.
func csafOriginalProductCPE(id string, products map[string]csafProduct, relationships map[string]csafRelationship) string {
	for depth := 0; depth < 8; depth++ {
		link, ok := relationships[id]
		if !ok || link.Category != "default_component_of" {
			return ""
		}
		if cpe := products[link.Parent].Helper.CPE; cpe != "" {
			return cpe
		}
		id = link.Parent
	}
	return ""
}

func (c *csafCoverage) recordBinaryFix(key csafBinaryFixKey, architecture string) {
	if c == nil || key.productCPE == "" || key.evr == "" {
		return
	}
	if architecture == "" {
		if c.unqualifiedFixes == nil {
			c.unqualifiedFixes = make(map[csafBinaryFixKey]int)
		}
		c.unqualifiedFixes[key]++
	} else if !isSourceRPMArch(architecture) {
		if c.binaryFixes == nil {
			c.binaryFixes = make(map[csafBinaryFixKey]struct{})
		}
		c.binaryFixes[key] = struct{}{}
	}
}

// A corroborated status is redundant with an existing vendor binary fix.
// It never generates an additional architecture or advisory row.
func (c *csafCoverage) corroborateBinaryFixes() int {
	count := 0
	for key, occurrences := range c.unqualifiedFixes {
		if _, ok := c.binaryFixes[key]; ok {
			count += occurrences
		}
	}
	c.unqualifiedFixes, c.binaryFixes = nil, nil
	if count != 0 {
		const reason = "fixed_without_binary_architecture"
		c.Skipped[reason] -= count
		c.SkippedByStatus["fixed"][reason] -= count
		c.RPMFixesCorroborated = count
	}
	return count
}
