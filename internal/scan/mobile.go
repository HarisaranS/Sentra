package scan

import (
	"context"
	"encoding/xml"
	"errors"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

var androidIdentifier = regexp.MustCompile(`^[A-Za-z0-9_.]{1,255}$`)

type MobileArtifact struct {
	ManifestDecoded bool     `json:"manifest_decoded"`
	Format          string   `json:"format"`
	Manifest        string   `json:"manifest"`
	PackageID       string   `json:"package_id,omitempty"`
	Permissions     []string `json:"permissions,omitempty"`
}

// Mobile scans APK, Android App Bundle, and IPA layouts with the ZIP analyzers.
func Mobile(ctx context.Context, filename, aapt string) (Result, error) {
	format := strings.ToLower(strings.TrimPrefix(path.Ext(filename), "."))
	if format != "apk" && format != "aab" && format != "ipa" {
		return Result{}, errors.New("expected an APK, AAB, or IPA archive")
	}
	if aapt != "" && (format != "apk" || !filepath.IsAbs(aapt)) {
		return Result{}, errors.New("aapt2 requires an APK and an absolute executable path")
	}
	var manifests []MobileArtifact
	result, err := scanArchive(ctx, filename, func(name string, data []byte) {
		parts := strings.Split(name, "/")
		switch format {
		case "apk", "aab":
			want := "AndroidManifest.xml"
			if format == "aab" {
				want = "base/manifest/AndroidManifest.xml"
			}
			if name == want {
				info := MobileArtifact{Format: format, Manifest: name}
				readAndroidXML(&info, data)
				if format == "aab" && !info.ManifestDecoded {
					readAABManifest(&info, data)
				}
				manifests = append(manifests, info)
			}
		case "ipa":
			if len(parts) == 3 && parts[0] == "Payload" && strings.HasSuffix(parts[1], ".app") && parts[2] == "Info.plist" {
				info := MobileArtifact{Format: format, Manifest: name}
				readIPAInfo(&info, data)
				manifests = append(manifests, info)
			}
		}
	})
	if err != nil {
		return Result{}, err
	}
	if len(manifests) == 0 {
		return Result{}, errors.New("mobile archive is missing its expected manifest")
	}
	sort.Slice(manifests, func(i, j int) bool { return manifests[i].Manifest < manifests[j].Manifest })
	if aapt != "" {
		if err := readAPKManifest(ctx, aapt, filename, &manifests[0]); err != nil {
			return Result{}, err
		}
	}
	result.Mobile = manifests
	return result, nil
}

func readAndroidXML(info *MobileArtifact, data []byte) {
	var manifest struct {
		XMLName     xml.Name `xml:"manifest"`
		Package     string   `xml:"package,attr"`
		Permissions []struct {
			Name string `xml:"http://schemas.android.com/apk/res/android name,attr"`
		} `xml:"uses-permission"`
	}
	if xml.Unmarshal(data, &manifest) != nil {
		return
	}
	info.ManifestDecoded = true
	info.PackageID = manifest.Package
	for _, item := range manifest.Permissions {
		if item.Name != "" {
			info.Permissions = append(info.Permissions, item.Name)
		}
	}
	sort.Strings(info.Permissions)
}

func readAPKManifest(ctx context.Context, aapt, filename string, info *MobileArtifact) error {
	// An absolute input path cannot be interpreted as an AAPT option.
	filename, err := filepath.Abs(filename)
	if err != nil {
		return err
	}
	data, _, err := boundedArtifactCommand(ctx, aapt, nil, 4096, "dump", "packagename", filename)
	identifier := strings.TrimSpace(string(data))
	if err != nil || !androidIdentifier.MatchString(identifier) {
		return errors.New("aapt2 could not decode the APK package name")
	}
	data, _, err = boundedArtifactCommand(ctx, aapt, nil, 1<<20, "dump", "permissions", filename)
	if err != nil {
		return errors.New("aapt2 could not decode the APK permissions")
	}
	info.PackageID, info.ManifestDecoded, info.Permissions = identifier, true, nil
	for line := range strings.SplitSeq(string(data), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "uses-permission") {
			continue
		}
		_, value, found := strings.Cut(line, "name='")
		name, _, closed := strings.Cut(value, "'")
		if found && closed && androidIdentifier.MatchString(name) {
			info.Permissions = append(info.Permissions, name)
		}
	}
	sort.Strings(info.Permissions)
	info.Permissions = slices.Compact(info.Permissions)
	return nil
}
