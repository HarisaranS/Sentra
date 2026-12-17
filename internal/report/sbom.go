package report

import "sentra/internal/scan"

func sbomNodes(result scan.Result) []scan.SBOMNode {
	if graph := result.SBOMGraph(); graph != nil {
		return graph.Components
	}
	nodes := make([]scan.SBOMNode, 0, len(result.Packages))
	seen := make(map[string]bool, len(result.Packages))
	for _, pkg := range result.Packages {
		ref := componentRef(pkg)
		if seen[ref] {
			continue
		}
		seen[ref] = true
		nodes = append(nodes, scan.SBOMNode{Ref: ref, Package: pkg, PURL: packageURL(pkg)})
	}
	return nodes
}
