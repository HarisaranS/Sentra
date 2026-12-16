package scan

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestVMDistrolessInventory(t *testing.T) {
	root := t.TempDir()
	const source = dpkgStatusDirectory + "/fixture"
	filename := filepath.Join(root, source)
	if err := os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, []byte("Package: fixture\nArchitecture: amd64\nVersion: 2.1-1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, fixture := range []struct {
		name, builder, reader string
		args                  func(string) []string
	}{
		{"ext4", "/usr/sbin/mke2fs", "/usr/sbin/debugfs", func(image string) []string {
			return []string{"-q", "-t", "ext4", "-d", root, image, "16M"}
		}},
		{"squashfs", "/usr/bin/mksquashfs", "/usr/bin/unsquashfs", func(image string) []string {
			return []string{root, image, "-processors", "1", "-no-progress"}
		}},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			for _, tool := range []string{fixture.builder, fixture.reader} {
				if _, err := exec.LookPath(tool); err != nil {
					t.Skipf("requires %s", tool)
				}
			}
			image := filepath.Join(t.TempDir(), "root.img")
			if output, err := exec.Command(fixture.builder, fixture.args(image)...).CombinedOutput(); err != nil {
				t.Fatalf("build image: %v: %s", err, output)
			}
			result, err := VMDisk(context.Background(), image, "/usr/sbin/debugfs")
			if err != nil || len(result.Packages) != 1 {
				t.Fatalf("unexpected inventory: %+v, %v", result.Packages, err)
			}
			pkg := result.Packages[0]
			if pkg.Name != "fixture" || pkg.Version != "2.1-1" || pkg.Architecture != "amd64" || pkg.Source != source {
				t.Fatalf("unexpected package: %+v", pkg)
			}
		})
	}
}
