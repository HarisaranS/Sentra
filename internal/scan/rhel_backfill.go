package scan

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

func csafYearPrefix(family string, year int) string {
	if family == "advisories" {
		return "RHSA-" + strconv.Itoa(year) + ":"
	}
	return "CVE-" + strconv.Itoa(year) + "-"
}

// historicalCSAFCandidates uses the full active index so documents missing from
// the change index are eligible. Cached IDs make retries and restarts resumable.
func historicalCSAFCandidates(catalog csafCatalog, state csafHistory, incremental map[string]bool, year int) []csafChange {
	prefix := csafYearPrefix(catalog.family, year)
	var queue []csafChange
	for id, location := range catalog.active {
		if !strings.HasPrefix(id, prefix) {
			continue
		}
		_, cached := state.Documents[id]
		planned := incremental[id]
		if !cached && !planned {
			queue = append(queue, csafChange{id: id, path: location})
		}
	}
	changeTimes := make(map[string]time.Time, len(catalog.changes))
	for _, change := range catalog.changes {
		changeTimes[change.id] = change.updated
	}
	for i := range queue {
		updated := changeTimes[queue[i].id]
		if updated.IsZero() {
			// A later change notice supplies the actual publisher timestamp.
			updated = time.Unix(0, 0).UTC()
		}
		queue[i].updated = updated
	}
	slices.SortFunc(queue, func(a, b csafChange) int { return strings.Compare(a.id, b.id) })
	return queue
}
