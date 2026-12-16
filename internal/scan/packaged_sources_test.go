package scan

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPackagedLanguageSources(t *testing.T) {
	const metadata = "--- !ruby/object:Gem::Specification\nname: example\nversion: !ruby/object:Gem::Version\n  version: 2.4.1.pre\nlicenses:\n- MIT\n"
	makeArchive := func(entries ...[2]string) []byte {
		t.Helper()
		var buffer bytes.Buffer
		writer := tar.NewWriter(&buffer)
		for _, entry := range entries {
			if err := writer.WriteHeader(&tar.Header{Name: entry[0], Size: int64(len(entry[1])), Mode: 0600}); err != nil {
				t.Fatal(err)
			}
			if _, err := writer.Write([]byte(entry[1])); err != nil {
				t.Fatal(err)
			}
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return buffer.Bytes()
	}
	compress := func(raw []byte) []byte {
		t.Helper()
		var buffer bytes.Buffer
		writer := gzip.NewWriter(&buffer)
		if _, err := writer.Write(raw); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return buffer.Bytes()
	}
	payload := [2]string{"data.tar.gz", "payload"}
	const manifest = "[package]\nname = \"example\"\nversion = \"1.2.3\"\nlicense = \"MIT OR Apache-2.0\"\n"
	fixtures := []struct {
		name string
		data []byte
		want *Package
	}{
		{"valid.gem", makeArchive([2]string{"metadata.gz", string(compress([]byte(metadata)))}, payload), &Package{Ecosystem: "rubygems", Name: "example", Version: "2.4.1.pre", License: "MIT", Source: "metadata"}},
		{"duplicate.gem", makeArchive([2]string{"metadata", metadata}, [2]string{"metadata.gz", string(compress([]byte(metadata)))}, payload), nil},
		{"alias.gem", makeArchive([2]string{"metadata", strings.Replace(metadata, "name: example", "name: *missing", 1)}, payload), nil},
		{"valid.crate", compress(makeArchive([2]string{"example-1.2.3/Cargo.toml", manifest})), &Package{Ecosystem: "crates.io", Name: "example", Version: "1.2.3", License: "MIT OR Apache-2.0", Source: "example-1.2.3/Cargo.toml"}},
		{"valid.tgz", compress(makeArchive([2]string{"package/package.json", `{"name":"@example/demo","version":"1.2.3","license":"MIT"}`})), &Package{Ecosystem: "npm", Name: "@example/demo", Version: "1.2.3", License: "MIT", Source: "package/package.json"}},
		{"wrong-directory.crate", compress(makeArchive([2]string{"other-1.2.3/Cargo.toml", manifest})), nil},
	}
	for _, fixture := range fixtures {
		t.Run(fixture.name, func(t *testing.T) {
			filename := filepath.Join(t.TempDir(), fixture.name)
			if err := os.WriteFile(filename, fixture.data, 0600); err != nil {
				t.Fatal(err)
			}
			result, err := Archive(context.Background(), filename)
			if fixture.want == nil {
				if err == nil {
					t.Fatal("accepted invalid package metadata")
				}
				return
			}
			if err != nil || len(result.Packages) != 1 || result.Packages[0] != *fixture.want {
				t.Fatalf("unexpected result: %+v, %v", result.Packages, err)
			}
		})
	}
}
