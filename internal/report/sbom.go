package report

import (
	"slices"

	"sentra/internal/scan"
)

func sbomNodes(result scan.Result) []scan.SBOMNode {
	if graph := result.SBOMGraph(); graph != nil {
		nodes := slices.Clone(graph.Components)
		for index, node := range nodes {
			if node.PURL == "" && node.Package.Ecosystem != "" {
				nodes[index].PURL = packageURL(node.Package)
			}
		}
		return nodes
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
