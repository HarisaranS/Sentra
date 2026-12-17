package report

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"sentra/internal/scan"
)

func TestNativePackageArchitecturesSurviveSBOMExport(t *testing.T) {
	result := scan.Result{}
	for _, ecosystem := range []string{"deb:debian:12", "apk:alpine:3.20"} {
		for _, arch := range []string{"x86_64", "aarch64"} {
			result.Packages = append(result.Packages, scan.Package{
				Ecosystem: ecosystem, Name: "fixture", Version: "1.0-r1", Architecture: arch,
			})
		}
	}
	for _, format := range []string{"cyclonedx", "spdx"} {
		t.Run(format, func(t *testing.T) {
			var output bytes.Buffer
			if err := Write(&output, format, result); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(t.TempDir(), "bom.json")
			if err := os.WriteFile(file, output.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
			reimport, err := scan.SBOM(file)
			if err != nil {
				t.Fatal(err)
			}
			architectures := map[[2]string]bool{}
			for _, pkg := range reimport.Packages {
				architectures[[2]string{pkg.Ecosystem, pkg.Architecture}] = true
			}
			for _, pkg := range result.Packages {
				if !architectures[[2]string{pkg.Ecosystem, pkg.Architecture}] {
					t.Fatalf("missing %s architecture %s after round trip", pkg.Ecosystem, pkg.Architecture)
				}
			}
		})
	}
}
