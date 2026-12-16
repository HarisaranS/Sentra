package scan

import (
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
)

var redHatProductCPE = regexp.MustCompile(`^cpe:/[ao]:redhat:[a-zA-Z0-9_.~:-]{1,180}$`)

type OCIRepositoryNotice struct {
	ID           string `json:"id"`
	Repository   string `json:"repository"`
	ProductCPE   string `json:"product_cpe"`
	Status       string `json:"status"`
	Architecture string `json:"architecture,omitempty"`
}

type csafRepositoryKey struct {
	id, repository, cpe, architecture string
}

type csafRepositoryStatuses uint8

const (
	repositoryAffected csafRepositoryStatuses = 1 << iota
	repositoryUnaffected
)

func (c *csafCoverage) addOCIRepository(purl, id, cpe, status string) bool {
	if c == nil || !redHatProductCPE.MatchString(cpe) || (status != "affected" && status != "unaffected") {
		return false
	}
	raw, ok := strings.CutPrefix(purl, "pkg:oci/")
	name, query, qualified := strings.Cut(raw, "?")
	if !ok || !qualified || len(raw) > 2048 || strings.ContainsAny(raw, "@#") {
		return false
	}
	fields, err := url.ParseQuery(query)
	if err != nil || len(fields["repository_url"]) != 1 || len(fields["arch"]) > 1 || len(fields) != 1+len(fields["arch"]) {
		return false
	}
	repo, arch := fields.Get("repository_url"), fields.Get("arch")
	if !validOCIImageRepository(repo) || path.Base(repo) != name ||
		(!strings.HasPrefix(repo, "registry.redhat.io/") && !strings.HasPrefix(repo, "registry.access.redhat.com/")) ||
		(len(fields["arch"]) == 1 && !ociPublisherArchitecture.MatchString(arch)) {
		return false
	}
	if c.repositories == nil {
		c.repositories = make(map[csafRepositoryKey]csafRepositoryStatuses)
	}
	key := csafRepositoryKey{id, repo, cpe, arch}
	if status == "affected" {
		c.repositories[key] |= repositoryAffected
	} else {
		c.repositories[key] |= repositoryUnaffected
	}
	c.OCIRepositoryStatuses++
	return true
}

func (c *csafCoverage) repositoryAdvisories() []advisory {
	var items []advisory
	for key, statuses := range c.repositories {
		status := "known_affected"
		switch statuses {
		case repositoryUnaffected:
			status = "known_not_affected"
		case repositoryAffected | repositoryUnaffected:
			status = "conflicting"
		}
		items = append(items, advisory{ID: key.id, Ecosystem: "oci-repository", Package: key.repository,
			OCIRepositoryCPE: key.cpe, OCIRepositoryStatus: status, OCIRepositoryArchitecture: key.architecture})
	}
	c.repositories = nil
	slices.SortFunc(items, func(a, b advisory) int {
		if n := strings.Compare(a.ID, b.ID); n != 0 {
			return n
		}
		if n := strings.Compare(a.Package, b.Package); n != 0 {
			return n
		}
		if n := strings.Compare(a.OCIRepositoryCPE, b.OCIRepositoryCPE); n != 0 {
			return n
		}
		return strings.Compare(a.OCIRepositoryArchitecture, b.OCIRepositoryArchitecture)
	})
	c.OCIRepositoryNotices = len(items)
	return items
}
