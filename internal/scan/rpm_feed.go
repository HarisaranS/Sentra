package scan

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"
)

const maxUpdateXML = 128 << 20

var rpmRepodata = regexp.MustCompile(`^repodata/[a-f0-9]{64}-updateinfo\.xml\.(?:gz|zst)$`)

type rpmVendorFeed struct{ ecosystem, base string }

func parseVendorFeed(name string) (rpmVendorFeed, bool) {
	parts := strings.Split(name, ":")
	if len(parts) != 2 {
		return rpmVendorFeed{}, false
	}
	if parts[0] == "fedora" {
		release, err := strconv.Atoi(parts[1])
		if err != nil || release < 39 || release > 99 || strconv.Itoa(release) != parts[1] {
			return rpmVendorFeed{}, false
		}
		return rpmVendorFeed{"rpm:" + name, "https://dl.fedoraproject.org/pub/fedora/linux/updates/" + parts[1] + "/Everything/x86_64/"}, true
	}
	if parts[1] != "8" && parts[1] != "9" && parts[1] != "10" {
		return rpmVendorFeed{}, false
	}
	switch parts[0] {
	case "almalinux":
		return rpmVendorFeed{"rpm:" + name, "https://repo.almalinux.org/almalinux/" + parts[1] + "/"}, true
	case "rhel":
		return rpmVendorFeed{ecosystem: "rpm:" + name}, true
	case "rocky":
		return rpmVendorFeed{"rpm:" + name, "https://dl.rockylinux.org/pub/rocky/" + parts[1] + "/"}, true
	}
	return rpmVendorFeed{}, false
}

type vendorHTTPStatus int

func (status vendorHTTPStatus) Error() string {
	return fmt.Sprintf("HTTP %d", int(status))
}

func vendorDownload(ctx context.Context, client *http.Client, address string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, vendorHTTPStatus(res.StatusCode)
	}
	if res.ContentLength > limit {
		return nil, errors.New("RPM feed exceeds the download limit")
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, errors.New("RPM feed exceeds the download limit")
	}
	return raw, nil
}

func fetchVendorRPM(ctx context.Context, client *http.Client, feed rpmVendorFeed) ([]advisory, []feedSource, error) {
	var items []advisory
	var sources []feedSource
	repositories := []string{"BaseOS", "AppStream"}
	if strings.HasPrefix(feed.ecosystem, "rpm:fedora:") {
		repositories = []string{"updates"}
	}
	for _, repository := range repositories {
		base := feed.base
		if repository != "updates" {
			base += repository + "/x86_64/os/"
		}
		entries, source, err := fetchRPMRepository(ctx, client, base, feed.ecosystem, repository)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", repository, err)
		}
		items = append(items, entries...)
		sources = append(sources, source)
	}

	// The same erratum can be present in both repositories. Keep the lowest
	// unambiguous fixed EVR for each architecture of a package in that erratum.
	type key struct{ id, name, arch, module string }
	byPackage := make(map[key]advisory)
	for _, item := range items {
		k := key{item.ID, item.Package, item.RPMArchitecture, item.RPMModule}
		current, found := byPackage[k]
		if !found {
			byPackage[k] = item
			continue
		}
		previous, _ := parseRPMEVR(current.RPMRanges[0].Fixed)
		next, _ := parseRPMEVR(item.RPMRanges[0].Fixed)
		if next.compare(previous) < 0 {
			byPackage[k] = item
		}
	}
	items = items[:0]
	for _, item := range byPackage {
		items = append(items, item)
	}
	slices.SortFunc(items, func(a, b advisory) int {
		if cmp := strings.Compare(a.ID, b.ID); cmp != 0 {
			return cmp
		}
		if cmp := strings.Compare(a.Package, b.Package); cmp != 0 {
			return cmp
		}
		if cmp := strings.Compare(a.RPMArchitecture, b.RPMArchitecture); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.RPMModule, b.RPMModule)
	})
	return items, sources, nil
}

func vendorRPMMajor(ecosystem string) string {
	scope, ok := strings.CutPrefix(ecosystem, "rpm:")
	if !ok {
		return ""
	}
	distro, version, ok := strings.Cut(scope, ":")
	if !ok || !rpmReleaseIdentity.MatchString(version) {
		return ""
	}
	major, _, _ := strings.Cut(version, ".")
	name := distro + ":" + major
	if _, ok := parseVendorFeed(name); !ok && name != "rhel:7" && name != "rhel:6" {
		return ""
	}
	return "rpm:" + name
}

func fetchRPMRepository(ctx context.Context, client *http.Client, base, ecosystem, repository string) ([]advisory, feedSource, error) {
	raw, err := vendorDownload(ctx, client, base+"repodata/repomd.xml", 1<<20)
	if err != nil {
		return nil, feedSource{}, err
	}
	var index struct {
		XMLName xml.Name `xml:"repomd"`
		Data    []struct {
			Kind     string `xml:"type,attr"`
			Location struct {
				Href string `xml:"href,attr"`
			} `xml:"location"`
			Checksum struct {
				Type   string `xml:"type,attr"`
				Digest string `xml:",chardata"`
			} `xml:"checksum"`
			Size int64 `xml:"size"`
		} `xml:"data"`
	}
	if err = xml.Unmarshal(raw, &index); err != nil {
		return nil, feedSource{}, err
	}
	var location, digest string
	var size int64
	for _, item := range index.Data {
		if item.Kind != "updateinfo" {
			continue
		}
		if location != "" || item.Checksum.Type != "sha256" || !rpmRepodata.MatchString(item.Location.Href) ||
			len(item.Checksum.Digest) != 64 || !strings.HasPrefix(item.Location.Href, "repodata/"+item.Checksum.Digest+"-") ||
			item.Size <= 0 || item.Size > maxFeedBytes {
			return nil, feedSource{}, errors.New("invalid updateinfo entry in repository index")
		}
		location, digest, size = item.Location.Href, item.Checksum.Digest, item.Size
	}
	if location == "" {
		return nil, feedSource{}, errors.New("repository index is missing updateinfo")
	}
	raw, err = vendorDownload(ctx, client, base+location, size)
	if err != nil {
		return nil, feedSource{}, err
	}
	actual := sha256.Sum256(raw)
	if int64(len(raw)) != size || hex.EncodeToString(actual[:]) != digest {
		return nil, feedSource{}, errors.New("updateinfo does not match repository checksum and size")
	}
	var decoded io.Reader
	if strings.HasSuffix(location, ".zst") {
		reader, err := zstd.NewReader(bytes.NewReader(raw), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(maxUpdateXML))
		if err != nil {
			return nil, feedSource{}, err
		}
		defer reader.Close()
		decoded = reader
	} else {
		reader, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, feedSource{}, err
		}
		defer reader.Close()
		decoded = reader
	}

	limit := &io.LimitedReader{R: contextReader{ctx, decoded}, N: maxUpdateXML + 1}
	items, skipped, err := parseRPMUpdateInfo(limit, ecosystem)
	if err != nil {
		return nil, feedSource{}, err
	}
	if limit.N == 0 {
		return nil, feedSource{}, errors.New("expanded updateinfo exceeds the size limit")
	}
	if len(items) == 0 {
		return nil, feedSource{}, errors.New("no usable security packages in updateinfo")
	}
	return items, feedSource{Ecosystem: ecosystem + "/" + repository + "/x86_64", SHA256: digest, UnsupportedRanges: skipped}, nil
}

func parseRPMUpdateInfo(input io.Reader, ecosystem string) ([]advisory, int, error) {
	decoder := xml.NewDecoder(input)
	var result []advisory
	var skipped int
	var root, closed bool
	var count int
	for {
		token, err := decoder.Token()
		if err == io.EOF && closed {
			return result, skipped, nil
		}
		if err != nil {
			return nil, 0, err
		}
		if end, ok := token.(xml.EndElement); ok {
			if !root || closed || end.Name.Local != "updates" {
				return nil, 0, errors.New("invalid updateinfo document ending")
			}
			closed = true
		}
		if data, ok := token.(xml.CharData); ok && strings.TrimSpace(string(data)) != "" {
			return nil, 0, errors.New("unexpected text in updateinfo document")
		}
		start, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		if !root {
			if start.Name.Local != "updates" {
				return nil, 0, errors.New("expected updateinfo updates document")
			}
			root = true
			continue
		}
		count++
		if closed || count > maxFeedEntries || start.Name.Local != "update" {
			return nil, 0, errors.New("invalid or oversized updateinfo document")
		}
		var update struct {
			Kind        string `xml:"type,attr"`
			ID          string `xml:"id"`
			Severity    string `xml:"severity"`
			Collections []struct {
				Module *struct {
					Name    string `xml:"name,attr"`
					Stream  string `xml:"stream,attr"`
					Context string `xml:"context,attr"`
					Arch    string `xml:"arch,attr"`
				} `xml:"module"`
				Packages []struct {
					Name    string `xml:"name,attr"`
					Arch    string `xml:"arch,attr"`
					Epoch   string `xml:"epoch,attr"`
					Version string `xml:"version,attr"`
					Release string `xml:"release,attr"`
				} `xml:"package"`
			} `xml:"pkglist>collection"`
		}
		if err = decoder.DecodeElement(&update, &start); err != nil {
			return nil, 0, err
		}
		if update.Kind != "security" {
			continue
		}
		if !advisoryID.MatchString(update.ID) {
			return nil, 0, errors.New("invalid vendor advisory ID")
		}
		severity := strings.ToLower(strings.TrimSpace(update.Severity))
		switch severity {
		case "important":
			severity = "high"
		case "moderate":
			severity = "medium"
		case "critical", "high", "medium", "low":
		default:
			severity = "unknown"
		}
		for _, collection := range update.Collections {
			var module string
			if m := collection.Module; m != nil {
				module = m.Name + ":" + m.Stream + ":" + m.Context
				if !validRPMModuleStream(module) || m.Arch != "x86_64" {
					skipped += len(collection.Packages)
					continue
				}
			}
			for _, pkg := range collection.Packages {
				if (module == "" && strings.Contains(pkg.Release, ".module")) ||
					(pkg.Arch != "x86_64" && pkg.Arch != "i686" && pkg.Arch != "noarch") {
					skipped++
					continue
				}
				fixed := pkg.Version + "-" + pkg.Release
				if pkg.Epoch != "" && pkg.Epoch != "0" {
					fixed = pkg.Epoch + ":" + fixed
				}
				if _, ok := parseRPMEVR(fixed); !ok || !rpmIdentity.MatchString(pkg.Name) {
					return nil, 0, fmt.Errorf("invalid package in vendor advisory %q", update.ID)
				}
				if len(result) >= maxFeedEntries {
					return nil, 0, errors.New("too many normalized RPM advisories")
				}
				result = append(result, advisory{ID: update.ID, Ecosystem: ecosystem, Package: pkg.Name, Severity: severity,
					RPMRanges: []advisoryRange{{Introduced: "0", Fixed: fixed}}, RPMArchitecture: pkg.Arch, RPMModule: module, VendorRPM: true})
			}
		}
	}
}
