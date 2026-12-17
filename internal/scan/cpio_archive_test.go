package scan

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestCPIOInventoryAndIntegrity(t *testing.T) {
	const metadata = "Name: bundled\nVersion: 3.2.1\n\n"
	makeArchive := func(name, content string, valid bool) []byte {
		t.Helper()
		var output bytes.Buffer
		write := func(name, data string, mode int) {
			var checksum cpioChecksum
			_, _ = checksum.Write([]byte(data))
			if !valid && len(data) != 0 {
				checksum++
			}
			fmt.Fprintf(&output, "070702%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
				1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name)+1, uint32(checksum))
			output.WriteString(name)
			output.WriteByte(0)
			output.Write(make([]byte, (4-output.Len()%4)%4))
			output.WriteString(data)
			output.Write(make([]byte, (4-output.Len()%4)%4))
		}
		write(name, content, 0100644)
		write("TRAILER!!!", "", 0)
		return output.Bytes()
	}
	for _, fixture := range []struct {
		name, path, content string
		valid, ok           bool
	}{
		{"ok", "bundled.egg-info/PKG-INFO", metadata, true, true},
		{"corrupt", "bundled.egg-info/PKG-INFO", metadata, false, false},
		{"traversal", "../bundled.egg-info/PKG-INFO", metadata, true, false},
		{"npm", "node_modules/bundled/package.json", `{"name":"bundled","version":"3.2.1"}`, true, true},
		{"distroless", "var/lib/dpkg/status.d/bundled", "Package: bundled\nVersion: 3.2.1\nArchitecture: amd64\n", true, true},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "test.cpio")
			if err := os.WriteFile(file, makeArchive(fixture.path, fixture.content, fixture.valid), 0600); err != nil {
				t.Fatal(err)
			}
			result, err := Archive(context.Background(), file)
			if fixture.ok {
				if err != nil || len(result.Packages) != 1 || result.Packages[0].Name != "bundled" {
					t.Fatalf("unexpected CPIO inventory: %+v, %v", result.Packages, err)
				}
			} else if err == nil {
				t.Fatal("accepted invalid CPIO member")
			}
		})
	}
}
