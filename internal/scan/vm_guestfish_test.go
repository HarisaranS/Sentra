package scan

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGuestfishInventoryUsesBoundedDownloads(t *testing.T) {
	directory := t.TempDir()
	const metadata = "ID=rocky\nVERSION_ID=9.7\n"
	if err := os.WriteFile(filepath.Join(directory, "metadata"), []byte(metadata), 0600); err != nil {
		t.Fatal(err)
	}
	var response strings.Builder
	for _, name := range inventoryPaths() {
		if name == rpmLocations[0]+"/rpmdb.sqlite" {
			fmt.Fprintf(&response, "true\n%d\nsentra-download-complete\n", len(metadata))
		} else {
			response.WriteString("false\n")
		}
	}
	response.WriteString(strings.Repeat("false\n", 7+2*len(vmNPMRoots)))
	var commands bytes.Buffer
	result, err := guestfishInventory(context.Background(), &commands, bufio.NewScanner(strings.NewReader(response.String())), "xfs", directory, VMCachePaths{})
	if err != nil || len(result) != 1 || string(result[rpmLocations[0]+"/rpmdb.sqlite"]) != metadata ||
		!strings.Contains(commands.String(), fmt.Sprintf("download-offset /%s/rpmdb.sqlite %s 0 %d", rpmLocations[0], filepath.Join(directory, "metadata"), len(metadata))) {
		t.Fatalf("unexpected guestfish inventory: %v, %v", result, err)
	}
	commands.Reset()
	_, err = guestfishInventory(context.Background(), &commands, bufio.NewScanner(strings.NewReader(fmt.Sprintf("true\n%d\n", maxSourceBytes+1))), "xfs", directory, VMCachePaths{})
	if err == nil || strings.Contains(commands.String(), "download-offset") {
		t.Fatalf("requested an oversized file: %q, %v", commands.String(), err)
	}
}

func TestGuestfishDiscoversDistrolessMetadata(t *testing.T) {
	for _, fixture := range []struct{ kind, root string }{{"xfs", ""}, {"btrfs", "/root"}} {
		t.Run(fixture.kind, func(t *testing.T) {
			dir := t.TempDir()
			const name = dpkgStatusDirectory + "/fixture"
			const control = "Package: fixture\nArchitecture: amd64\nVersion: 2.1-1\n"
			for file, content := range map[string]string{
				"metadata":        control,
				"inventory-names": "fixture.md5sums\x00fixture\x00bad\nname\x00",
			} {
				if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			absent := strings.Repeat("false\n", len(inventoryPaths()))
			response := absent
			if fixture.root != "" {
				response += strings.Repeat("false\n", 7+2*len(vmNPMRoots)) + absent
			}
			response += fmt.Sprintf("true\nsentra-inventory-list-complete\ntrue\n%d\nsentra-download-complete\n", len(control)) + strings.Repeat("false\n", 6+2*len(vmNPMRoots))
			var commands bytes.Buffer
			data, err := guestfishInventory(context.Background(), &commands, bufio.NewScanner(strings.NewReader(response)), fixture.kind, dir, VMCachePaths{})
			if err != nil || len(data) != 1 || string(data[name]) != control {
				t.Fatalf("unexpected status fragments: %+v, %v", data, err)
			}
			if !strings.Contains(commands.String(), "is-file "+fixture.root+"/"+name+" followsymlinks:false") ||
				strings.Contains(commands.String(), "fixture.md5sums") || strings.Contains(commands.String(), "bad\nname") {
				t.Fatalf("unexpected guestfish commands: %s", &commands)
			}
			inventory, err := vmInventory(context.Background(), data)
			packages := inventory.Packages
			if err != nil || len(packages) != 1 || packages[0].Source != name {
				t.Fatalf("unexpected distroless inventory: %+v, %v", packages, err)
			}
		})
	}
}

func TestVMApplicationInventoryPythonLockDiscovery(t *testing.T) {
	ctx := context.Background()
	const name = "opt/service/pylock.ci.toml"
	const lock = "lock-version = \"1.0\"\n[[packages]]\nname = \"Demo_Package\"\nversion = \"1.2.3\"\n"
	directories := map[string][]string{
		".":           {"opt"},
		"opt":         {"service"},
		"opt/service": {"pylock.ci.toml", "pylock.ci.backup.toml", "pylock.bad name.toml"},
	}
	data := make(map[string][]byte)
	err := readVMApplicationInventory(ctx, data, func(dir string) ([]string, error) {
		return directories[dir], nil
	}, func(file string) ([]byte, error) {
		switch file {
		case name:
			return []byte(lock), nil
		case "opt/service/pylock.ci.backup.toml", "opt/service/pylock.bad name.toml":
			t.Errorf("requested unsupported VM lockfile path %q", file)
		}
		return nil, nil
	}, VMCachePaths{})
	if err != nil {
		t.Fatal(err)
	}
	result, err := vmInventory(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Packages) != 1 || result.Packages[0].Name != "demo-package" || result.Packages[0].Source != name {
		t.Fatalf("unexpected VM inventory: %+v", result.Packages)
	}
}
