package scan

import (
	"slices"
	"strconv"
	"strings"
)

type bomDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

// SBOMGraph carries component occurrences and the relationships declared by the source SBOM.
type SBOMGraph struct {
	Subject      SBOMNode
	Components   []SBOMNode
	Dependencies []SBOMDependency
}

type SBOMNode struct {
	Ref     string
	Package Package
	PURL    string
}

type SBOMDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

func (result Result) SBOMGraph() *SBOMGraph {
	if result.sbomVEX == nil {
		return nil
	}
	return &result.sbomVEX.graph
}

type sbomVEXScope struct {
	graph        SBOMGraph
	parent       Package
	dependencies map[Package]bool
}

// buildSBOMVEXScope uses the declared BOM subject and its explicit dependency
// graph. Inventory identities alone cannot establish product membership.
func buildSBOMVEXScope(root bomComponent, inventory []bomComponent, dependencies []bomDependency) *sbomVEXScope {
	parent, ok := sbomVEXIdentity(root)
	rootPackage, identified := root.identity()
	rootPackage.License = ""
	if root.Ref == "" || len(dependencies) > maxResultRecords {
		return nil
	}
	if !ok || !identified || parent != rootPackage {
		parent = Package{}
	}
	graph := SBOMGraph{Subject: exportSBOMNode(root, "sentra-graph-0")}
	known := map[string]string{root.Ref: graph.Subject.Ref}
	// Keep separate occurrences even when the inventory later deduplicates
	// them into a single package finding.
	occurrences := make(map[Package][]string)
	pending := slices.Clone(inventory)
	for records := 0; len(pending) != 0; records++ {
		if records == maxResultRecords {
			return nil
		}
		node := pending[len(pending)-1]
		pending = append(pending[:len(pending)-1], node.Components...)
		exported := exportSBOMNode(node, "sentra-graph-"+strconv.Itoa(records+1))
		graph.Components = append(graph.Components, exported)
		if node.Ref != "" {
			if known[node.Ref] != "" {
				return nil
			}
			known[node.Ref] = exported.Ref
		}
		if pkg, ok := node.identity(); ok {
			pkg.License = ""
			// An occurrence with a subpath or other nonmatching qualifier
			// must not be suppressed via an equivalent flat inventory row.
			if exact, ok := sbomVEXIdentity(node); !ok || pkg != exact {
				node.Ref = ""
			}
			occurrences[pkg] = append(occurrences[pkg], node.Ref)
		}
	}
	edges := make(map[string][]string, len(dependencies))
	remaining := maxResultRecords
	for _, dependency := range dependencies {
		if dependency.Ref == "" || len(dependency.DependsOn) > remaining {
			return nil
		}
		if _, exists := edges[dependency.Ref]; exists {
			return nil
		}
		remaining -= len(dependency.DependsOn)
		edges[dependency.Ref] = dependency.DependsOn
		if ref := known[dependency.Ref]; ref != "" {
			edge := SBOMDependency{Ref: ref, DependsOn: []string{}}
			for _, child := range dependency.DependsOn {
				if target := known[child]; target != "" {
					edge.DependsOn = append(edge.DependsOn, target)
				}
			}
			slices.Sort(edge.DependsOn)
			edge.DependsOn = slices.Compact(edge.DependsOn)
			graph.Dependencies = append(graph.Dependencies, edge)
		}
	}
	visited := map[string]bool{root.Ref: true}
	queue := []string{root.Ref}
	for cursor := 0; cursor < len(queue); cursor++ {
		for _, child := range edges[queue[cursor]] {
			if known[child] != "" && !visited[child] {
				visited[child] = true
				queue = append(queue, child)
			}
		}
	}
	slices.SortFunc(graph.Dependencies, func(a, b SBOMDependency) int { return strings.Compare(a.Ref, b.Ref) })
	scope := &sbomVEXScope{parent: parent, dependencies: make(map[Package]bool), graph: graph}
	for pkg, refs := range occurrences {
		if pkg != parent && !slices.ContainsFunc(refs, func(ref string) bool { return !visited[ref] }) {
			scope.dependencies[pkg] = true
		}
	}
	return scope
}

func exportSBOMNode(component bomComponent, ref string) SBOMNode {
	pkg, ok := component.identity()
	purl := component.PURL
	if !ok {
		pkg = Package{Name: component.Name, Version: component.Version}
		// Keep unrecognized components as graph vertices. Avoid exporting
		// rejected package identifiers that another format could reinterpret.
		purl = ""
	}
	if pkg.Name == "" {
		pkg.Name = component.Ref
		if pkg.Name == "" {
			pkg.Name = ref
		}
	}
	return SBOMNode{Ref: ref, Package: pkg, PURL: purl}
}

func sbomVEXIdentity(component bomComponent) (Package, bool) {
	return (vexProduct{ID: component.PURL}).packageIdentity()
}

type spdxRelationship struct {
	From string `json:"spdxElementId"`
	Type string `json:"relationshipType"`
	To   string `json:"relatedSpdxElement"`
}

func spdxVEXScope(documentID string, described []string, components []bomComponent, relationships []spdxRelationship) *sbomVEXScope {
	if documentID != "SPDXRef-DOCUMENT" || len(relationships) > maxResultRecords {
		return nil
	}
	subjects := make(map[string]bool)
	for _, ref := range described {
		subjects[ref] = true
	}
	edges := make(map[string][]string)
	for _, relationship := range relationships {
		switch relationship.Type {
		case "DESCRIBES":
			if relationship.From == documentID {
				subjects[relationship.To] = true
			}
		case "DESCRIBED_BY":
			if relationship.To == documentID {
				subjects[relationship.From] = true
			}
		case "DEPENDS_ON":
			edges[relationship.From] = append(edges[relationship.From], relationship.To)
		case "DEPENDENCY_OF":
			edges[relationship.To] = append(edges[relationship.To], relationship.From)
		}
	}
	if len(subjects) != 1 {
		return nil
	}
	for i, candidate := range components {
		if candidate.Ref == documentID || candidate.Ref == "" || !subjects[candidate.Ref] {
			continue
		}
		children := append(slices.Clone(components[:i]), components[i+1:]...)
		dependencies := make([]bomDependency, 0, len(edges))
		for from, to := range edges {
			dependencies = append(dependencies, bomDependency{Ref: from, DependsOn: to})
		}
		return buildSBOMVEXScope(candidate, children, dependencies)
	}
	return nil
}
