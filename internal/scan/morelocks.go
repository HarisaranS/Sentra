package scan

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

var nugetName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,99}$`)
var nugetVersion = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){0,3}(?:-[a-zA-Z0-9.-]+)?(?:\+[a-zA-Z0-9.-]+)?$`)
var gemPlatform = regexp.MustCompile(`^(?:x86_64|x86|x64|x86_64h|aarch64|arm64|arm|universal|java)(?:[-_][a-z0-9_.-]+)?$`)
var gemSpec = regexp.MustCompile(`^    ([a-zA-Z0-9][a-zA-Z0-9_.-]*) \(([0-9][a-zA-Z0-9_.-]*)\)$`)

func canonicalNuGet(version string) (string, bool) {
	if !nugetVersion.MatchString(version) {
		return "", false
	}
	version, _, _ = strings.Cut(version, "+")
	core, suffix, hasSuffix := strings.Cut(version, "-")
	fields := strings.Split(core, ".")
	for index, value := range fields {
		number, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return "", false
		}
		fields[index] = strconv.FormatUint(number, 10)
	}
	for len(fields) < 3 {
		fields = append(fields, "0")
	}
	if len(fields) == 4 && fields[3] == "0" {
		fields = fields[:3]
	}
	core = strings.Join(fields, ".")
	if hasSuffix {
		core += "-" + strings.ToLower(suffix)
	}
	return core, true
}

func nugetPackages(filename string, data []byte) ([]Package, error) {
	var lock struct {
		Version      int `json:"version"`
		Dependencies map[string]map[string]struct {
			Type     string `json:"type"`
			Resolved string `json:"resolved"`
		} `json:"dependencies"`
	}
	if json.Unmarshal(data, &lock) != nil || lock.Version < 1 || lock.Version > 3 || lock.Dependencies == nil {
		return nil, errors.New("invalid or unsupported NuGet lockfile")
	}
	var packages []Package
	for _, target := range lock.Dependencies {
		for name, item := range target {
			if strings.EqualFold(item.Type, "project") {
				continue
			}
			version, ok := canonicalNuGet(item.Resolved)
			if !ok || !nugetName.MatchString(name) {
				return nil, errors.New("invalid NuGet package identity")
			}
			packages = append(packages, Package{Ecosystem: "nuget", Name: strings.ToLower(name), Version: version, Source: filename})
		}
	}
	return packages, nil
}

var nugetXMLEncoding = regexp.MustCompile(`(?:^|[[:space:]])encoding[[:space:]]*=[[:space:]]*['"]([A-Za-z0-9._-]+)['"]`)

// NuGet's legacy XML can be UTF-8 or UTF-16. Decode UTF-16 before the
// standard XML parser reads its declaration, and reject invalid code units.
func nugetConfigXML(data []byte) ([]byte, string, error) {
	var order binary.ByteOrder
	var encoding string
	if len(data) >= 2 {
		switch {
		case bytes.HasPrefix(data, []byte{0xff, 0xfe}):
			order, encoding, data = binary.LittleEndian, "utf-16le", data[2:]
		case bytes.HasPrefix(data, []byte{0xfe, 0xff}):
			order, encoding, data = binary.BigEndian, "utf-16be", data[2:]
		case data[0] == '<' && data[1] == 0:
			order, encoding = binary.LittleEndian, "utf-16le"
		case data[0] == 0 && data[1] == '<':
			order, encoding = binary.BigEndian, "utf-16be"
		}
	}
	if order == nil {
		return data, "utf-8", nil
	}
	if len(data)%2 != 0 {
		return nil, "", errors.New("truncated UTF-16 NuGet packages.config")
	}
	decoded := make([]byte, 0, len(data)/2)
	for offset := 0; offset < len(data); offset += 2 {
		value := rune(order.Uint16(data[offset:]))
		if utf16.IsSurrogate(value) {
			if offset+4 > len(data) {
				return nil, "", errors.New("invalid UTF-16 NuGet packages.config")
			}
			value = utf16.DecodeRune(value, rune(order.Uint16(data[offset+2:])))
			if value == utf8.RuneError {
				return nil, "", errors.New("invalid UTF-16 NuGet packages.config")
			}
			offset += 2
		}
		decoded = utf8.AppendRune(decoded, value)
	}
	return decoded, encoding, nil
}

func nugetConfigPackages(filename string, data []byte) ([]Package, error) {
	var config struct {
		XMLName xml.Name `xml:"packages"`
		Items   []struct {
			ID      string `xml:"id,attr"`
			Version string `xml:"version,attr"`
		} `xml:"package"`
	}
	raw, encoding, err := nugetConfigXML(data)
	if err != nil {
		return nil, err
	}
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	decoder.CharsetReader = func(declared string, input io.Reader) (io.Reader, error) {
		if encoding != "utf-8" && (strings.EqualFold(declared, "utf-16") || strings.EqualFold(declared, encoding)) {
			return input, nil
		}
		return nil, errors.New("unexpected NuGet packages.config encoding")
	}
	for {
		token, err := decoder.Token()
		if err != nil {
			return nil, errors.New("invalid NuGet packages.config")
		}
		if root, ok := token.(xml.StartElement); ok {
			if decoder.DecodeElement(&config, &root) != nil {
				return nil, errors.New("invalid NuGet packages.config")
			}
			break
		}
		switch value := token.(type) {
		case xml.Comment:
			continue
		case xml.ProcInst:
			if value.Target == "xml" && encoding != "utf-8" {
				declared := nugetXMLEncoding.FindSubmatch(value.Inst)
				if len(declared) == 2 && !strings.EqualFold(string(declared[1]), "utf-16") &&
					!strings.EqualFold(string(declared[1]), encoding) {
					return nil, errors.New("unexpected NuGet packages.config encoding")
				}
			}
			continue
		case xml.CharData:
			if len(bytes.TrimSpace(bytes.TrimPrefix(value, []byte{0xef, 0xbb, 0xbf}))) == 0 {
				continue
			}
		}
		return nil, errors.New("invalid leading content in NuGet packages.config")
	}
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errors.New("invalid trailing content in NuGet packages.config")
		}
		switch value := token.(type) {
		case xml.Comment:
			continue
		case xml.CharData:
			if len(bytes.TrimSpace(value)) == 0 {
				continue
			}
		case xml.ProcInst:
			if !strings.EqualFold(value.Target, "xml") {
				continue
			}
		}
		return nil, errors.New("invalid trailing content in NuGet packages.config")
	}
	if len(config.Items) > maxResultRecords {
		return nil, errors.New("NuGet packages.config exceeds the scan record limit")
	}
	packages := make([]Package, 0, len(config.Items))
	for _, item := range config.Items {
		pkg, err := nugetPackageCoordinate(filename, item.ID+"/"+item.Version)
		if err != nil {
			return nil, err
		}
		packages = append(packages, pkg)
	}
	return packages, nil
}

// NuGet restore writes a flat library table covering all restored targets.
func nugetAssetsPackages(filename string, data []byte) ([]Package, error) {
	var assets struct {
		Version   int
		Libraries map[string]struct{ Type string }
		Logs      []struct{ Level string }
	}
	if json.Unmarshal(data, &assets) != nil || assets.Version != 3 || assets.Libraries == nil {
		return nil, errors.New("invalid or unsupported NuGet restore assets file")
	}
	for _, diagnostic := range assets.Logs {
		if strings.EqualFold(diagnostic.Level, "error") {
			return nil, errors.New("NuGet restore assets contain restore errors")
		}
	}
	var packages []Package
	seen := make(map[Package]bool)
	for coordinate, library := range assets.Libraries {
		if library.Type != "package" {
			continue
		}
		pkg, err := nugetPackageCoordinate(filename, coordinate)
		if err != nil {
			return nil, err
		}
		if !seen[pkg] {
			if len(packages) >= maxResultRecords {
				return nil, errors.New("NuGet restore inventory exceeds the scan record limit")
			}
			seen[pkg] = true
			packages = append(packages, pkg)
		}
	}
	sortPackages(packages)
	return packages, nil
}

func nugetPackageCoordinate(filename, coordinate string) (Package, error) {
	name, rawVersion, ok := strings.Cut(coordinate, "/")
	version, valid := canonicalNuGet(rawVersion)
	if !ok || !valid || !nugetName.MatchString(name) {
		return Package{}, errors.New("invalid NuGet package coordinate")
	}
	return Package{Ecosystem: "nuget", Name: strings.ToLower(name), Version: version, Source: filename}, nil
}

func dotnetRuntimePackages(filename string, data []byte) ([]Package, error) {
	var manifest struct {
		RuntimeTarget struct{ Name string }
		Targets       map[string]map[string]json.RawMessage
		Libraries     map[string]struct{ Type string }
	}
	if json.Unmarshal(data, &manifest) != nil || manifest.Libraries == nil || manifest.RuntimeTarget.Name == "" {
		return nil, errors.New("invalid .NET runtime dependency manifest")
	}
	target, exists := manifest.Targets[manifest.RuntimeTarget.Name]
	if !exists {
		return nil, errors.New("missing selected .NET runtime dependency target")
	}
	var packages []Package
	for coordinate := range target {
		if manifest.Libraries[coordinate].Type != "package" {
			continue
		}
		pkg, err := nugetPackageCoordinate(filename, coordinate)
		if err != nil {
			return nil, err
		}
		if len(packages) >= maxResultRecords {
			return nil, errors.New(".NET runtime inventory exceeds the scan record limit")
		}
		packages = append(packages, pkg)
	}
	slices.SortFunc(packages, func(a, b Package) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return strings.Compare(a.Version, b.Version)
	})
	return packages, nil
}

func gemPackages(filename string, data []byte) ([]Package, error) {
	inGem, inSpecs, public, hasRemote := false, false, false, false
	var packages []Package
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		switch {
		case line == "":
		case line[0] != ' ':
			inGem, inSpecs, public, hasRemote = line == "GEM", false, true, false
		case inGem && strings.HasPrefix(line, "  remote: "):
			if !inSpecs {
				hasRemote = true
				public = public && strings.TrimSuffix(strings.TrimPrefix(line, "  remote: "), "/") == "https://rubygems.org"
			}
		case inGem && line == "  specs:":
			inSpecs = true
		case inGem && inSpecs && public && hasRemote:
			if match := gemSpec.FindStringSubmatch(line); len(match) != 0 {
				version := match[2]
				if core, suffix, ok := strings.Cut(version, "-"); ok && gemPlatform.MatchString(suffix) {
					version = core
				}
				packages = append(packages, Package{Ecosystem: "rubygems", Name: match[1], Version: version, Source: filename})
			}
		}
	}
	return packages, nil
}
