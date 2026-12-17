package scan

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"github.com/klauspost/compress/zstd"
)

func TestTarArchiveFormatsAndNestedJAR(t *testing.T) {
	var jar bytes.Buffer
	zipWriter := zip.NewWriter(&jar)
	member, err := zipWriter.Create("META-INF/maven/example/demo/pom.properties")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(member, "groupId=example\nartifactId=demo\nversion=1.2.3\n"); err != nil {
		t.Fatal(err)
	}
	if err = zipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	var raw bytes.Buffer
	writer := tar.NewWriter(&raw)
	for _, entry := range []struct {
		name string
		data []byte
	}{
		{"./app/demo.jar", jar.Bytes()},
		{"./sample_project-1.0.0/PKG-INFO", []byte("Name: sample-project\nVersion: 1.0.0\n\n")},
		{"./etc/os-release", []byte("ID=debian\nVERSION_ID=12\n")},
		{"./var/lib/dpkg/status", []byte("Package: fixture\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.0-1\n\n")},
	} {
		if err = writer.WriteHeader(&tar.Header{Name: entry.name, Mode: 0644, Size: int64(len(entry.data))}); err != nil {
			t.Fatal(err)
		}
		if _, err = writer.Write(entry.data); err != nil {
			t.Fatal(err)
		}
	}
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	gzw := gzip.NewWriter(&gz)
	if _, err = gzw.Write(raw.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err = gzw.Close(); err != nil {
		t.Fatal(err)
	}
	zsw, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer zsw.Close()
	for name, data := range map[string][]byte{"root.tar": raw.Bytes(), "root.tgz": gz.Bytes(), "root.tar.zst": zsw.EncodeAll(raw.Bytes(), nil)} {
		t.Run(name, func(t *testing.T) {
			filename := filepath.Join(t.TempDir(), name)
			if err := os.WriteFile(filename, data, 0600); err != nil {
				t.Fatal(err)
			}
			result, err := Archive(context.Background(), filename)
			if err != nil || len(result.Packages) != 3 || result.Packages[0].Source != "app/demo.jar!/META-INF/maven/example/demo/pom.properties" || result.Packages[1].Name != "sample-project" || result.Packages[2].Ecosystem != "deb:debian:12" {
				t.Fatalf("unexpected tar scan: %+v, %v", result.Packages, err)
			}
		})
	}
}

func TestNuGetPackageArchive(t *testing.T) {
	const document = `<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata><id>Demo.Library</id><version>1.2.3.0</version><license type="expression">MIT</license></metadata></package>`
	for _, fixture := range []struct {
		name  string
		order binary.AppendByteOrder
		bom   []byte
	}{
		{"utf-8", nil, nil},
		{"utf-16le", binary.LittleEndian, []byte{0xff, 0xfe}},
		{"utf-16be", binary.BigEndian, []byte{0xfe, 0xff}},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			manifest := []byte(document)
			if fixture.order != nil {
				manifest = append([]byte(nil), fixture.bom...)
				for _, code := range utf16.Encode([]rune(`<?xml version="1.0" encoding="utf-16"?>` + document)) {
					manifest = fixture.order.AppendUint16(manifest, code)
				}
			}
			var archive bytes.Buffer
			writer := zip.NewWriter(&archive)
			entry, err := writer.Create("Demo.Library.nuspec")
			if err != nil {
				t.Fatal(err)
			}
			if _, err = entry.Write(manifest); err != nil {
				t.Fatal(err)
			}
			if err = writer.Close(); err != nil {
				t.Fatal(err)
			}
			name := filepath.Join(t.TempDir(), "demo.nupkg")
			if err = os.WriteFile(name, archive.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
			result, err := Archive(context.Background(), name)
			if err != nil || len(result.Packages) != 1 || result.Packages[0].Name != "demo.library" || result.Packages[0].Version != "1.2.3" || result.Packages[0].License != "MIT" {
				t.Fatalf("unexpected NuGet archive inventory: %+v, %v", result.Packages, err)
			}
			var bundle bytes.Buffer
			outer := zip.NewWriter(&bundle)
			member, err := outer.Create("packages/demo.nupkg")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := member.Write(archive.Bytes()); err != nil {
				t.Fatal(err)
			}
			if err := outer.Close(); err != nil {
				t.Fatal(err)
			}
			name = filepath.Join(t.TempDir(), "bundle.zip")
			if err := os.WriteFile(name, bundle.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
			result, err = Archive(context.Background(), name)
			if err != nil || len(result.Packages) != 1 || result.Packages[0].Source != "packages/demo.nupkg!/Demo.Library.nuspec" {
				t.Fatalf("unexpected nested NuGet inventory: %+v, %v", result.Packages, err)
			}
		})
	}
}

func TestTarArchiveRejectsUnsafePathsAndBadGzipTrailer(t *testing.T) {
	makeTar := func(names ...string) []byte {
		t.Helper()
		var raw bytes.Buffer
		writer := tar.NewWriter(&raw)
		for _, name := range names {
			if err := writer.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: 1}); err != nil {
				t.Fatal(err)
			}
			if _, err := writer.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return raw.Bytes()
	}
	var gzipData bytes.Buffer
	encoder := gzip.NewWriter(&gzipData)
	if _, err := encoder.Write(makeTar("valid")); err != nil {
		t.Fatal(err)
	}
	if err := encoder.Close(); err != nil {
		t.Fatal(err)
	}
	corrupt := gzipData.Bytes()
	corrupt[len(corrupt)-8] ^= 1
	for filename, data := range map[string][]byte{
		"unsafe.tar":      makeTar("../outside"),
		"duplicate.tar":   makeTar("same", "./same"),
		"bad-trailer.tgz": corrupt,
	} {
		t.Run(filename, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), filename)
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Archive(context.Background(), path); err == nil {
				t.Fatal("accepted malformed archive")
			}
		})
	}
}

func TestDistrolessRootFSAndArchives(t *testing.T) {
	ctx := context.Background()
	files := map[string]string{
		"etc/os-release":                                                          "ID=debian\nVERSION_ID=13\n",
		"var/lib/dpkg/status.d/libtest:amd64":                                     "Package: libtest\nVersion: 1.2-3\nArchitecture: amd64\n",
		"var/lib/dpkg/status.d/libtest:amd64.md5sums":                             "fixture checksum data\n",
		"node_modules/@fixture/pkg/package.json":                                  `{"name":"@fixture/pkg","version":"2.0.1","license":"MIT"}`,
		"node_modules/unmatched/package.json":                                     `{"name":"other","version":"1.0.0"}`,
		"node_modules/@fixture/pkg/data.txt":                                      "-----BEGIN PRIVATE KEY-----",
		"opt/custom/pnpm-workspace.yaml":                                          "packages: ['@(packages|services)/!(excluded|legacy)']\n",
		"opt/custom/packages/member/package.json":                                 `{"name":"member"}`,
		"opt/custom/packages/member/.npmrc":                                       "virtual-store-dir=deps\n",
		"opt/custom/packages/member/deps/dep@1.2.3/node_modules/dep/package.json": `{"name":"dep","version":"1.2.3"}`,
		"opt/custom/packages/excluded/package.json":                               `{"name":"excluded"}`,
		"opt/custom/packages/excluded/node_modules/decoy/package.json":            `{"name":"decoy","version":"1.0.0"}`,
	}
	root := t.TempDir()
	var tarBytes, zipBytes bytes.Buffer
	tarWriter, zipWriter := tar.NewWriter(&tarBytes), zip.NewWriter(&zipBytes)
	for name, content := range files {
		filename := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filename, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if err := tarWriter.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(content))}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tarWriter, content); err != nil {
			t.Fatal(err)
		}
		member, err := zipWriter.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(member, content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T, result Result, err error) {
		t.Helper()
		if err != nil || len(result.Packages) != 3 || len(result.Findings) != 0 {
			t.Fatalf("unexpected inventory: %+v, %v", result.Packages, err)
		}
		var p Package
		for _, pkg := range result.Packages {
			switch pkg.Ecosystem {
			case "npm":
				switch pkg.Name {
				case "@fixture/pkg":
					if pkg.Version != "2.0.1" || pkg.License != "MIT" || pkg.Source != "node_modules/@fixture/pkg/package.json" {
						t.Fatalf("unexpected npm inventory: %+v", pkg)
					}
				case "dep":
					if pkg.Version != "1.2.3" || pkg.Source != "opt/custom/packages/member/deps/dep@1.2.3/node_modules/dep/package.json" {
						t.Fatalf("unexpected workspace member inventory: %+v", pkg)
					}
				default:
					t.Fatalf("unexpected npm package: %+v", pkg)
				}
			case "deb:debian:13":
				p = pkg
			}
		}
		if p.Name != "libtest" || p.Version != "1.2-3" || p.Architecture != "amd64" ||
			p.Ecosystem != "deb:debian:13" || p.Source != "var/lib/dpkg/status.d/libtest:amd64" {
			t.Fatalf("unexpected inventory: %+v", p)
		}
	}
	rootResult, err := RootFS(ctx, root)
	check(t, rootResult, err)
	decoyDir := filepath.Join(root, "opt/custom/uninstalled")
	if err := os.MkdirAll(decoyDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(decoyDir, "package.json"), []byte(`{"name":"sideload","version":"1.0.0"}`), 0600); err != nil {
		t.Fatal(err)
	}
	memberModules := filepath.Join(root, "opt/custom/packages/member/node_modules")
	if err := os.MkdirAll(memberModules, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(decoyDir, filepath.Join(memberModules, "sideload")); err != nil {
		t.Fatal(err)
	}
	source, err := Directory(ctx, root)
	if err != nil || len(source.Packages) != 1 || source.Packages[0].Name != "dep" {
		t.Fatalf("unexpected source workspace inventory: %+v, %v", source.Packages, err)
	}
	for name, data := range map[string][]byte{"root.tar": tarBytes.Bytes(), "root.zip": zipBytes.Bytes()} {
		t.Run(name, func(t *testing.T) {
			filename := filepath.Join(t.TempDir(), name)
			if err := os.WriteFile(filename, data, 0600); err != nil {
				t.Fatal(err)
			}
			result, err := Archive(ctx, filename)
			check(t, result, err)
		})
	}
}
