package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
)

const maxCSAFDiscover = 64

var csafDirectoryYear = regexp.MustCompile(`^[0-9]{4}$`)
var otherRedHatErratum = regexp.MustCompile(`^RH(?:BA|EA)-[0-9]{4}:[0-9]{1,8}$`)

type csafChange struct {
	id, path string
	updated  time.Time
}

type csafCatalog struct {
	family  string
	active  map[string]string
	changes []csafChange
}

func discoverRHELCSAF(ctx context.Context, client *http.Client, limit int) ([]csafChange, string, error) {
	if limit < 1 || limit > maxCSAFDiscover {
		return nil, "", fmt.Errorf("Red Hat discovery limit must be between 1 and %d per index", maxCSAFDiscover)
	}
	catalogs, digest, err := readCSAFCatalogs(ctx, client, limit)
	if err != nil {
		return nil, "", err
	}
	var selected []csafChange
	for _, catalog := range catalogs {
		selected = append(selected, catalog.changes...)
	}
	return selected, digest, nil
}

func readCSAFCatalogs(ctx context.Context, client *http.Client, limit int) ([]csafCatalog, string, error) {
	digest := sha256.New()
	var catalogs []csafCatalog
	for _, family := range []string{"advisories", "vex-feed"} {
		changes, err := vendorDownload(ctx, client, redHatCSAFBase+family+"/changes.csv", 16<<20)
		if err != nil {
			return nil, "", fmt.Errorf("fetch Red Hat %s change index: %w", family, err)
		}
		index, err := vendorDownload(ctx, client, redHatCSAFBase+family+"/index.txt", 8<<20)
		if err != nil {
			return nil, "", fmt.Errorf("fetch Red Hat %s active index: %w", family, err)
		}
		activePaths, err := parseCSAFActiveIndex(index, family)
		if err != nil {
			return nil, "", fmt.Errorf("parse Red Hat %s active index: %w", family, err)
		}
		documents, err := parseCSAFChanges(changes, activePaths, family, limit)
		if err != nil {
			return nil, "", fmt.Errorf("parse Red Hat %s change index: %w", family, err)
		}
		active := make(map[string]string, len(activePaths))
		for name := range activePaths {
			id, _ := csafIndexIdentity(name, family)
			if prior, exists := active[id]; exists && prior != family+"/"+name {
				return nil, "", fmt.Errorf("duplicate active Red Hat path for %s", id)
			}
			active[id] = family + "/" + name
		}
		fmt.Fprintf(digest, "%s\x00%x\x00%x\n", family, sha256.Sum256(changes), sha256.Sum256(index))
		catalogs = append(catalogs, csafCatalog{family: family, active: active, changes: documents})
	}
	return catalogs, hex.EncodeToString(digest.Sum(nil)), nil
}

func csafIndexIdentity(name, family string) (string, error) {
	if !csafDirectoryYear.MatchString(path.Dir(name)) || path.Clean(name) != name || strings.ContainsAny(name, "\\\x00") || path.Ext(name) != ".json" {
		return "", errors.New("invalid document path in Red Hat CSAF index")
	}
	id := strings.ToUpper(strings.TrimSuffix(path.Base(name), ".json"))
	switch family {
	case "advisories":
		id = strings.ReplaceAll(id, "_", ":")
		if otherRedHatErratum.MatchString(id) {
			return "", nil
		}
		if !redHatErratum.MatchString(id) {
			return "", errors.New("invalid RHSA identity in Red Hat CSAF index")
		}
		// Red Hat may publish an erratum under a directory for a different year
		// from the ID. Preserve the validated path given by the active index.
	case "vex-feed":
		if !csafCVE.MatchString(id) || path.Dir(name) != id[4:8] {
			return "", errors.New("invalid CVE identity in Red Hat VEX index")
		}
	default:
		return "", errors.New("unexpected Red Hat CSAF index")
	}
	return id, nil
}

func parseCSAFActiveIndex(raw []byte, family string) (map[string]bool, error) {
	active := make(map[string]bool)
	for line := range strings.SplitSeq(string(raw), "\n") {
		name := strings.TrimSpace(line)
		if name == "" {
			continue
		}
		id, err := csafIndexIdentity(name, family)
		if err != nil {
			return nil, err
		}
		if id == "" {
			continue
		}
		if len(active) >= maxFeedEntries {
			return nil, errors.New("too many active Red Hat CSAF documents")
		}
		active[name] = true
	}
	if len(active) == 0 {
		return nil, errors.New("Red Hat active index has no usable documents")
	}
	return active, nil
}

func parseCSAFChanges(raw []byte, active map[string]bool, family string, limit int) ([]csafChange, error) {
	reader := csv.NewReader(bytes.NewReader(raw))
	reader.FieldsPerRecord = 2
	changes := make(map[string]csafChange)
	for {
		row, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(changes) >= maxFeedEntries {
			return nil, errors.New("too many Red Hat CSAF change index records")
		}
		name, updated := row[0], row[1]
		when, err := time.Parse(time.RFC3339Nano, updated)
		if err != nil {
			return nil, errors.New("invalid timestamp in Red Hat CSAF change index")
		}
		id, err := csafIndexIdentity(name, family)
		if err != nil {
			return nil, err
		}
		if id == "" || !active[name] {
			continue
		}
		old := changes[id]
		if when.After(old.updated) || (when.Equal(old.updated) && name < old.path) {
			changes[id] = csafChange{id: id, path: family + "/" + name, updated: when}
		}
	}
	if len(changes) == 0 {
		return nil, errors.New("Red Hat CSAF indexes have no active changed documents")
	}
	sorted := make([]csafChange, 0, len(changes))
	for _, change := range changes {
		sorted = append(sorted, change)
	}
	slices.SortFunc(sorted, func(a, b csafChange) int {
		if order := b.updated.Compare(a.updated); order != 0 {
			return order
		}
		return strings.Compare(a.id, b.id)
	})
	return sorted[:min(len(sorted), limit)], nil
}
