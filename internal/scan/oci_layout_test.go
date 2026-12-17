package scan

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func TestOCIImageDirectoryWithZstandardLayer(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "blobs", "sha256"), 0700); err != nil {
		t.Fatal(err)
	}
	put := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	blob := func(mediaType string, data []byte) descriptor {
		t.Helper()
		digest := fmt.Sprintf("%x", sha256.Sum256(data))
		put(filepath.Join("blobs", "sha256", digest), data)
		return descriptor{MediaType: mediaType, Digest: "sha256:" + digest, Size: int64(len(data))}
	}
	encode := func(value any) []byte {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for name, contents := range map[string]string{
		"etc/os-release":                        "ID=debian\nVERSION_ID=12\n",
		"var/lib/dpkg/status.d/example":         "Package: example\nArchitecture: amd64\nVersion: 1.2-3\n",
		"var/lib/dpkg/status.d/example.md5sums": "fixture-only checksum metadata\n",
	} {
		if err := writer.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(contents))}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(contents)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	compressor, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer compressor.Close()
	compressed := compressor.EncodeAll(buffer.Bytes(), nil)
	layer := blob("application/vnd.oci.image.layer.nondistributable.v1.tar+zstd", compressed)
	config := blob(ociConfig, []byte(`{"architecture":"amd64","os":"linux","config":{"Env":["FIXTURE=-----BEGIN PRIVATE KEY-----"]}}`))
	manifest := blob(ociManifest, encode(map[string]any{"schemaVersion": 2, "config": config, "layers": []descriptor{layer}}))
	manifest.Annotations = map[string]string{"org.opencontainers.image.ref.name": "example"}
	put("oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`))
	put("index.json", encode(map[string]any{"schemaVersion": 2, "manifests": []descriptor{manifest}}))
	result, err := Image(ctx, dir, "example")
	if err != nil || result.ImageManifest != manifest.Digest || len(result.Packages) != 1 || result.Packages[0].Ecosystem != "deb:debian:12" ||
		result.Packages[0].Source != "var/lib/dpkg/status.d/example" {
		t.Fatalf("unexpected OCI scan: %+v, %v", result, err)
	}
	if len(result.Findings) != 1 || result.Findings[0].Path != "image-config.json#/config/Env/0" {
		t.Fatalf("missing OCI config finding: %+v", result.Findings)
	}
	for _, platform := range []string{"linux/arm64", "linux/amd64/v3"} {
		if _, err := ImagePlatform(ctx, dir, "example", platform); err == nil || !strings.Contains(err.Error(), "no OCI image manifest matches") {
			t.Fatalf("expected config platform mismatch for %s, got %v", platform, err)
		}
	}
	if result, err := ImagePlatform(ctx, dir, "example", "linux/amd64"); err != nil || result.ImageManifest != manifest.Digest {
		t.Fatalf("expected the config to identify an unqualified image, got %q, %v", result.ImageManifest, err)
	}
	configPath := filepath.Join("blobs", "sha256", strings.TrimPrefix(config.Digest, "sha256:"))
	data, err := os.ReadFile(filepath.Join(dir, configPath))
	if err != nil {
		t.Fatal(err)
	}
	data[0] ^= 1
	put(configPath, data)
	if _, err := Image(ctx, dir, "example"); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("expected a digest failure for corrupted OCI config: %v", err)
	}
	data[0] ^= 1
	put(configPath, data)
	manifest.Platform = &ociPlatform{OS: "linux", Architecture: "amd64"}
	otherConfig := blob(ociConfig, []byte(`{"architecture":"arm64","os":"linux","variant":"v8"}`))
	other := blob(ociManifest, encode(map[string]any{"schemaVersion": 2, "config": otherConfig, "layers": []descriptor{layer}}))
	other.Platform = &ociPlatform{OS: "linux", Architecture: "arm64", Variant: "v8"}
	unqualifiedAMD, unqualifiedARM := manifest, other
	unqualifiedAMD.Platform, unqualifiedARM.Platform = nil, nil
	put("index.json", encode(ociImageIndex{SchemaVersion: 2, Manifests: []descriptor{unqualifiedAMD, unqualifiedARM}}))
	for platform, expected := range map[string]string{"linux/amd64": manifest.Digest, "linux/arm64/v8": other.Digest} {
		result, err := ImagePlatform(ctx, dir, "", platform)
		if err != nil || result.ImageManifest != expected {
			t.Fatalf("expected config-based selection for %s, got %q, %v", platform, result.ImageManifest, err)
		}
	}
	duplicatePlatform := blob(ociManifest, encode(map[string]any{
		"schemaVersion": 2, "mediaType": ociManifest, "config": config, "layers": []descriptor{layer},
	}))
	put("index.json", encode(ociImageIndex{SchemaVersion: 2, Manifests: []descriptor{unqualifiedAMD, duplicatePlatform}}))
	if _, err := ImagePlatform(ctx, dir, "", "linux/amd64"); err == nil || !strings.Contains(err.Error(), "multiple OCI images match") {
		t.Fatalf("expected rejection of ambiguous unqualified images, got %v", err)
	}
	indexData := encode(ociImageIndex{SchemaVersion: 2, Manifests: []descriptor{manifest, other}})
	nested := blob(ociIndex, indexData)
	nested.Annotations = manifest.Annotations
	put("index.json", encode(ociImageIndex{SchemaVersion: 2, Manifests: []descriptor{nested}}))
	if _, err := Image(ctx, dir, "example"); err == nil || !strings.Contains(err.Error(), "multiple OCI images") {
		t.Fatalf("expected an ambiguous nested index, got %v", err)
	}
	result, err = ImagePlatform(ctx, dir, "example", "linux/arm64/v8")
	if err != nil || result.ImageManifest != other.Digest {
		t.Fatalf("expected the arm64 image, got %q, %v", result.ImageManifest, err)
	}
	if _, err := ImagePlatform(ctx, dir, "example", "linux/riscv64"); err == nil {
		t.Fatal("expected rejection of an unavailable platform")
	}
	indexPath := filepath.Join("blobs", "sha256", strings.TrimPrefix(nested.Digest, "sha256:"))
	indexData[0] ^= 1
	put(indexPath, indexData)
	if _, err := ImagePlatform(ctx, dir, "example", "linux/arm64/v8"); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("expected rejection of tampered index, got %v", err)
	}
	indexData[0] ^= 1
	put(indexPath, indexData)
	compressed[len(compressed)-1] ^= 1
	put(filepath.Join("blobs", "sha256", strings.TrimPrefix(layer.Digest, "sha256:")), compressed)
	if _, err := ImagePlatform(ctx, dir, "example", "linux/amd64"); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("expected a digest failure for corrupted OCI data: %v", err)
	}
	t.Run("Docker schema 2 manifest list", func(t *testing.T) {
		var compressed bytes.Buffer
		gzipWriter := gzip.NewWriter(&compressed)
		if _, err := gzipWriter.Write(buffer.Bytes()); err != nil {
			t.Fatal(err)
		}
		if err := gzipWriter.Close(); err != nil {
			t.Fatal(err)
		}
		for _, layerType := range []string{dockerLayer, dockerForeignLayer} {
			layer := blob(layerType, compressed.Bytes())
			config := blob(dockerConfig, []byte(`{"architecture":"amd64","os":"linux"}`))
			manifest := blob(dockerManifest, encode(map[string]any{
				"schemaVersion": 2, "mediaType": dockerManifest, "config": config, "layers": []descriptor{layer},
			}))
			manifest.Platform = &ociPlatform{OS: "linux", Architecture: "amd64"}
			list := blob(dockerManifestList, encode(map[string]any{
				"schemaVersion": 2, "mediaType": dockerManifestList, "manifests": []descriptor{manifest},
			}))
			list.Annotations = map[string]string{"org.opencontainers.image.ref.name": "docker"}
			put("index.json", encode(ociImageIndex{SchemaVersion: 2, Manifests: []descriptor{list}}))
			result, err := ImagePlatform(ctx, dir, "docker", "linux/amd64")
			if err != nil || result.ImageManifest != manifest.Digest || len(result.Packages) != 1 || result.Packages[0].Name != "example" {
				t.Fatalf("unexpected Docker schema 2 scan for %s: %+v, %v", layerType, result, err)
			}
			mislabeled := list
			mislabeled.MediaType = ociIndex
			put("index.json", encode(ociImageIndex{SchemaVersion: 2, Manifests: []descriptor{mislabeled}}))
			if _, err := ImagePlatform(ctx, dir, "docker", "linux/amd64"); err == nil || !strings.Contains(err.Error(), "invalid nested OCI image index") {
				t.Fatalf("expected rejection of mismatched list media types, got %v", err)
			}
		}
	})
}

func TestImagePackagesAndLicensesFollowWhiteouts(t *testing.T) {
	layer := func(files map[string][]byte) *bytes.Reader {
		t.Helper()
		var raw bytes.Buffer
		archive := tar.NewWriter(&raw)
		for name, data := range files {
			if err := archive.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(data))}); err != nil {
				t.Fatal(err)
			}
			if _, err := archive.Write(data); err != nil {
				t.Fatal(err)
			}
		}
		if err := archive.Close(); err != nil {
			t.Fatal(err)
		}
		return bytes.NewReader(raw.Bytes())
	}
	var jar bytes.Buffer
	archive := zip.NewWriter(&jar)
	props, err := archive.Create("META-INF/maven/example/demo/pom.properties")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := props.Write([]byte("groupId=example\nartifactId=demo\nversion=1.2.3\n")); err != nil {
		t.Fatal(err)
	}
	source, err := archive.Create("source.java")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.Write([]byte("// SPDX-License-Identifier: MIT\n")); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "demo.jar"), jar.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := RootFS(context.Background(), dir)
	if err != nil || len(root.Packages) != 1 || len(root.Licenses) != 1 {
		t.Fatalf("unexpected root filesystem archive inventory: %+v, %v", root, err)
	}
	ctx := context.Background()
	files := make(map[string]imageFile)
	budget := nestedArchiveBudget{maxZIPScanEntries, maxZIPExpandedBytes}
	const workspace = "workspace/pnpm-workspace.yaml"
	const installed = "workspace/packages/core/store/dep@3.4.5/node_modules/dep/package.json"

	if err := applyLayer(ctx, layer(map[string][]byte{
		"app/demo.jar": jar.Bytes(),
		"app/node_modules/@scope/demo/package.json":                   []byte(`{"name":"@scope/demo","version":"2.0.1","license":"MIT"}`),
		"app/node_modules/alias/package.json":                         []byte(`{"name":"other","version":"1.0.0"}`),
		"var/lib/dpkg/status.d/example":                               []byte("Package: example\nArchitecture: amd64\nVersion: 1.2-3\n"),
		workspace:                                                     []byte("packages: ['@(packages|services)/!(excluded|legacy)']\n"),
		"workspace/packages/core/package.json":                        []byte(`{"name":"core"}`),
		"workspace/packages/core/.npmrc":                              []byte("virtual-store-dir=store\n"),
		installed:                                                     []byte(`{"name":"dep","version":"3.4.5"}`),
		"workspace/packages/excluded/package.json":                    []byte(`{"name":"excluded"}`),
		"workspace/packages/excluded/node_modules/decoy/package.json": []byte(`{"name":"decoy","version":"1.0.0"}`),
	}), files, &budget); err != nil {
		t.Fatal(err)
	}
	result, err := imageResult(ctx, files)
	if err != nil || len(result.Packages) != 4 || result.Packages[3].Source != installed || result.Packages[2].Name != "@scope/demo" || result.Packages[2].Version != "2.0.1" || result.Packages[0].Source != "app/demo.jar!/META-INF/maven/example/demo/pom.properties" ||
		len(result.Licenses) != 1 || result.Licenses[0].Expression != "MIT" {
		t.Fatalf("unexpected image inventory: %+v, %v", result, err)
	}
	if err := applyLayer(ctx, layer(map[string][]byte{"app/.wh.demo.jar": nil, "var/lib/dpkg/status.d/.wh.example": nil, "app/.wh.node_modules": nil, "workspace/packages/core/.wh.store": nil}), files, &budget); err != nil {
		t.Fatal(err)
	}
	result, err = imageResult(ctx, files)
	if err != nil || len(result.Packages)+len(result.Licenses) != 0 {
		t.Fatalf("whiteout did not remove inventory: %+v, %v", result, err)
	}
	const cached = "cache/demo/1.2.3/demo.nuspec"
	if err := applyLayer(ctx, layer(map[string][]byte{
		cached:                             []byte(`<package><metadata><id>Demo</id><version>1.2.3</version></metadata></package>`),
		"cache/demo/1.2.3/.nupkg.metadata": []byte(`{"version":2}`),
		"etc/environment":                  []byte("CACHE_ROOT=/cache\n"),
		"opt/app/NuGet.Config":             []byte(`<configuration><config><add key="globalPackagesFolder" value="%CACHE_ROOT%"/></config></configuration>`),
	}), files, &budget); err != nil {
		t.Fatal(err)
	}
	result, err = imageResult(ctx, files)
	if err != nil || len(result.Packages) != 1 || result.Packages[0].Source != cached || !slices.Equal(result.NuGetCacheRoots, []string{"cache"}) {
		t.Fatalf("unexpected NuGet cache inventory: %+v, %v", result.Packages, err)
	}
	if err := applyLayer(ctx, layer(map[string][]byte{"etc/.wh.environment": nil}), files, &budget); err != nil {
		t.Fatal(err)
	}
	result, err = imageResult(ctx, files)
	if err != nil || len(result.Packages) != 1 || len(result.NuGetCacheRoots) != 0 {
		t.Fatalf("environment whiteout did not clear cache discovery: %+v, %v", result, err)
	}
	if err := applyLayer(ctx, layer(map[string][]byte{"cache/demo/1.2.3/.wh..nupkg.metadata": nil}), files, &budget); err != nil {
		t.Fatal(err)
	}
	result, err = imageResult(ctx, files)
	if err != nil || len(result.Packages) != 0 {
		t.Fatalf("NuGet package remained after marker whiteout: %+v, %v", result.Packages, err)
	}
}
