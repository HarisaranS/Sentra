package scan

import (
	"context"
	"encoding/xml"
	"errors"
	"path"
	"strings"
)

func scanNuGetArchive(ctx context.Context, filename string) (Result, error) {
	var manifest nugetManifest
	result, err := scanArchive(ctx, filename, manifest.observe)
	if err != nil {
		return Result{}, err
	}
	if err := manifest.appendTo(&result, ""); err != nil {
		return Result{}, err
	}
	return result, nil
}

type nugetManifest struct {
	count int
	pkg   Package
}

func (n *nugetManifest) observe(name string, data []byte) {
	if path.Base(name) != name || !strings.EqualFold(path.Ext(name), ".nuspec") {
		return
	}
	n.count++
	var doc struct {
		XMLName  xml.Name `xml:"package"`
		Metadata struct {
			ID      string `xml:"id"`
			Version string `xml:"version"`
			License struct {
				Type       string `xml:"type,attr"`
				Expression string `xml:",chardata"`
			} `xml:"license"`
		} `xml:"metadata"`
	}
	if decodeNuGetXML(data, &doc) != nil {
		return
	}
	id := strings.TrimSpace(doc.Metadata.ID)
	version, valid := canonicalNuGet(strings.TrimSpace(doc.Metadata.Version))
	if !valid || !nugetName.MatchString(id) || !strings.EqualFold(strings.TrimSuffix(name, path.Ext(name)), id) {
		return
	}
	n.pkg = Package{Ecosystem: "nuget", Name: strings.ToLower(id), Version: version, Source: name}
	if doc.Metadata.License.Type == "expression" {
		n.pkg.License = strings.TrimSpace(doc.Metadata.License.Expression)
	}
}

func (n *nugetManifest) appendTo(result *Result, prefix string) error {
	if n.count != 1 || n.pkg.Name == "" {
		return errors.New("expected one valid root NuGet package manifest")
	}
	if recordCount(*result) >= maxResultRecords {
		return errors.New("NuGet inventory exceeds the scan record limit")
	}
	pkg := n.pkg
	pkg.Source = prefix + pkg.Source
	result.Packages = append(result.Packages, pkg)
	return nil
}
