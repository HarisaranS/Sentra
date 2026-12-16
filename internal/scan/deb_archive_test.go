package scan

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestDebArchiveReadsControlOnly(t *testing.T) {
	const control = "Package: example\nVersion: 2:1.0-3\nArchitecture: arm64\nDescription: example\n Package: ignored\n"
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	writer := tar.NewWriter(gz)
	for _, name := range []string{"./control", "./postinst"} {
		if err := writer.WriteHeader(&tar.Header{Name: name, Size: int64(len(control)), Mode: 0600}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(control)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	var binary bytes.Buffer
	binary.WriteString("!<arch>\n")
	writeMember := func(name string, data []byte) {
		fmt.Fprintf(&binary, "%-16s%-12d%-6d%-6d%-8d%-10d`\n", name, 0, 0, 0, 0, len(data))
		binary.Write(data)
		if len(data)%2 != 0 {
			binary.WriteByte('\n')
		}
	}
	writeMember("debian-binary", []byte("2.0\n"))
	writeMember("control.tar.gz/", archive.Bytes())
	writeMember("data.tar.gz/", []byte("payload is skipped"))
	filename := filepath.Join(t.TempDir(), "example.deb")
	if err := os.WriteFile(filename, binary.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := Archive(context.Background(), filename)
	want := Package{Name: "example", Version: "2:1.0-3", Architecture: "arm64", Ecosystem: "deb", Source: "control"}
	if err != nil || len(result.Packages) != 1 || result.Packages[0] != want {
		t.Fatalf("unexpected scan: %+v, %v", result.Packages, err)
	}
	if err := os.Truncate(filename, int64(binary.Len()-2)); err != nil {
		t.Fatal(err)
	}
	if _, err := Archive(context.Background(), filename); err == nil {
		t.Fatal("accepted a truncated Debian package")
	}
}
