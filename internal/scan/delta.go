package scan

import (
	"context"
	"slices"
)

type AdvisoryDelta struct {
	BeforeDigest      string                `json:"before_sha256"`
	AfterDigest       string                `json:"after_sha256"`
	BeforeUnsupported int                   `json:"before_unsupported_ranges"`
	AfterUnsupported  int                   `json:"after_unsupported_ranges"`
	SkippedComponents int                   `json:"skipped_components"`
	Added             []Vulnerability       `json:"added"`
	Removed           []Vulnerability       `json:"removed"`
	Changed           []AdvisoryMatchChange `json:"changed"`
}

type AdvisoryMatchChange struct {
	Before Vulnerability `json:"before"`
	After  Vulnerability `json:"after"`
}

// CompareSBOM evaluates the same package inventory against two advisory snapshots.
func CompareSBOM(ctx context.Context, filename string, previous, current AdvisoryOptions) (AdvisoryDelta, error) {
	result, err := SBOM(filename)
	if err != nil {
		return AdvisoryDelta{}, err
	}
	before, after := result, result
	if err := MatchAdvisoriesContext(ctx, &before, previous); err != nil {
		return AdvisoryDelta{}, err
	}
	if err := ctx.Err(); err != nil {
		return AdvisoryDelta{}, err
	}
	if err := MatchAdvisoriesContext(ctx, &after, current); err != nil {
		return AdvisoryDelta{}, err
	}
	delta := AdvisoryDelta{
		BeforeDigest: before.AdvisoryDigest, AfterDigest: after.AdvisoryDigest,
		BeforeUnsupported: before.UnsupportedAdvisoryRanges, AfterUnsupported: after.UnsupportedAdvisoryRanges,
		SkippedComponents: result.SkippedComponents, Added: []Vulnerability{},
		Removed: []Vulnerability{}, Changed: []AdvisoryMatchChange{},
	}
	type identity struct {
		id                   string
		pkg                  packageVersion
		architecture, module string
	}
	key := func(item Vulnerability) identity {
		return identity{item.ID, installedVersion(item.Package), item.Package.Architecture, item.Package.RPMModule}
	}
	old := make(map[identity]Vulnerability)
	for _, item := range *before.Vulnerabilities {
		old[key(item)] = item
	}
	newKeys := make(map[identity]bool)
	for _, item := range *after.Vulnerabilities {
		id := key(item)
		newKeys[id] = true
		last, exists := old[id]
		if !exists {
			delta.Added = append(delta.Added, item)
		} else if last.Severity != item.Severity || last.Fixed != item.Fixed || last.Risk.Score != item.Risk.Score ||
			last.Risk.Tier != item.Risk.Tier || !slices.Equal(last.Risk.Reasons, item.Risk.Reasons) {
			delta.Changed = append(delta.Changed, AdvisoryMatchChange{Before: last, After: item})
		}
	}
	for _, item := range *before.Vulnerabilities {
		if !newKeys[key(item)] {
			delta.Removed = append(delta.Removed, item)
		}
	}
	return delta, nil
}
