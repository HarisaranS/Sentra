package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"

	"sentra/internal/scan"
)

type tarMember struct {
	name string
	data []byte
}

func testTar(t *testing.T, members ...tarMember) []byte {
	t.Helper()
	var buffer bytes.Buffer
	w := tar.NewWriter(&buffer)
	for _, item := range members {
		if err := w.WriteHeader(&tar.Header{Name: item.name, Mode: 0600, Size: int64(len(item.data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(item.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func testFile(t *testing.T, root, name string, data []byte) string {
	t.Helper()
	filename := filepath.Join(root, name)
	if err := os.WriteFile(filename, data, 0600); err != nil {
		t.Fatal(err)
	}
	return filename
}

func TestDockerArchiveWithSignedOfflineAdvisories(t *testing.T) {
	root := t.TempDir()
	lock := []byte(`{"lockfileVersion":3,"packages":{"node_modules/example":{"version":"1.2.3"}}}`)
	lower := testTar(t,
		tarMember{"app/old/npm-shrinkwrap.json", []byte("{")},
		tarMember{"app/config.env", []byte("-----BEGIN PRIVATE KEY-----\n")},
		tarMember{"app/package-lock.json", []byte("{")},
	)
	upper := testTar(t,
		tarMember{"app/old/.wh..wh..opq", nil},
		tarMember{"app/.wh.config.env", nil},
		tarMember{"app/package-lock.json", lock},
		tarMember{"var/lib/dpkg/status", []byte("Package: openssl\nStatus: install ok installed\nVersion: 3.0.0-1\n")},
		tarMember{"usr/lib/os-release", []byte("ID=debian\nVERSION_ID=\"12\"\n")},
	)
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := gz.Write(upper); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	image := testFile(t, root, "image.tar", testTar(t,
		tarMember{"lower.tar", lower},
		tarMember{"manifest.json", []byte(`[{"RepoTags":["example:test"],"Layers":["lower.tar","upper.tar"]}]`)},
		tarMember{"upper.tar", compressed.Bytes()},
	))
	database := []byte(`{"schema_version":1,"advisories":[
	  {"id":"TEST-1","ecosystem":"npm","package":"example","affected_versions":["1.2.3"],"severity":"high","fixed_version":"1.2.4"},
	  {"id":"TEST-2","ecosystem":"deb:debian:12","package":"openssl","affected_versions":["3.0.0-1"],"severity":"medium"},
	  {"id":"TEST-3","ecosystem":"deb:debian:11","package":"openssl","affected_versions":["3.0.0-1"],"severity":"low"}
	]}`)
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	db := testFile(t, root, "db.json", database)
	key := testFile(t, root, "key", []byte(hex.EncodeToString(pub)))
	signature := testFile(t, root, "sig", []byte(hex.EncodeToString(ed25519.Sign(private, database))))
	args := []string{"image", "--ref", "example:test", "--format", "json", "--db", db, "--db-key", key, "--db-signature", signature, "--fail-on-vulnerability", image}

	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), args, &stdout, &stderr); code != 1 {
		t.Fatalf("exit status %d, stderr %s", code, &stderr)
	}
	var result scan.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Packages) != 2 || len(result.Findings) != 0 || result.Vulnerabilities == nil || len(*result.Vulnerabilities) != 2 {
		t.Fatalf("unexpected scan result: %s", &stdout)
	}
	if (*result.Vulnerabilities)[0].Fixed != "1.2.4" || (*result.Vulnerabilities)[1].ID != "TEST-2" {
		t.Fatalf("unexpected matches: %+v", *result.Vulnerabilities)
	}
	if result.AdvisoryDigest != fmt.Sprintf("%x", sha256.Sum256(database)) {
		t.Fatal("wrong database digest")
	}

	testFile(t, root, "db.json", append(database, '\n'))
	stdout.Reset()
	if code := run(context.Background(), args, &stdout, &stderr); code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "signature verification failed") {
		t.Fatalf("tampered database accepted: %d, %s", code, &stderr)
	}
}

func TestOCIArchiveRejectsTamperedBlob(t *testing.T) {
	root := t.TempDir()
	const media = "application/vnd.oci.image."
	var members []tarMember
	descriptor := func(kind string, content []byte) string {
		digest := fmt.Sprintf("%x", sha256.Sum256(content))
		members = append(members, tarMember{"blobs/sha256/" + digest, content})
		return fmt.Sprintf(`{"mediaType":%q,"digest":"sha256:%s","size":%d}`, media+kind, digest, len(content))
	}
	layer := descriptor("layer.v1.tar", testTar(t, tarMember{"app.env", []byte("-----BEGIN PRIVATE KEY-----\n")}))
	config := descriptor("config.v1+json", []byte("{}"))
	manifest := descriptor("manifest.v1+json", []byte(fmt.Sprintf(`{"schemaVersion":2,"config":%s,"layers":[%s]}`, config, layer)))
	members = append(members,
		tarMember{"oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`)},
		tarMember{"index.json", []byte(fmt.Sprintf(`{"schemaVersion":2,"manifests":[%s]}`, manifest))},
	)
	image := testFile(t, root, "oci.tar", testTar(t, members...))
	result, err := scan.Image(context.Background(), image, "")
	if err != nil || len(result.Findings) != 1 {
		t.Fatalf("OCI scan failed: %+v, %v", result, err)
	}
	members[0].data[0] ^= 1
	testFile(t, root, "oci.tar", testTar(t, members...))
	if _, err := scan.Image(context.Background(), image, ""); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("expected digest verification error, got %v", err)
	}
}

func TestImageRejectsTraversal(t *testing.T) {
	layer := testTar(t, tarMember{"../outside", []byte("bad")})
	image := testFile(t, t.TempDir(), "image.tar", testTar(t,
		tarMember{"layer.tar", layer},
		tarMember{"manifest.json", []byte(`[{"Layers":["layer.tar"]}]`)},
	))
	if _, err := scan.Image(context.Background(), image, ""); err == nil || !strings.Contains(err.Error(), "unsafe archive path") {
		t.Fatalf("expected unsafe path error, got %v", err)
	}
}

func TestDockerConfigSecretScanning(t *testing.T) {
	root := t.TempDir()
	image := testFile(t, root, "metadata.tar", testTar(t,
		tarMember{"manifest.json", []byte(`[{"RepoTags":["fixture:current"],"Config":"active.json","Layers":[]},{"RepoTags":["fixture:other"],"Config":"other.json","Layers":[]}]`)},
		tarMember{"active.json", []byte(`{"Config":{"Env":["TOKEN=CI_BLOCK_DEMO","PATH=/bin"],"Entrypoint":["entry","CI_BLOCK_ENTRY"],"Cmd":["CI_BLOCK_COMMAND"],"Healthcheck":{"Test":["CMD-SHELL","CI_BLOCK_PROBE"]},"User":"0:1000"},"history":[{"created_by":"RUN printf CI_BLOCK_BUILD"}]}`)},
		tarMember{"other.json", []byte(`{"Config":{"Env":["TOKEN=CI_BLOCK_OTHER"]}}`)},
	))
	rules := testFile(t, root, "secret-rules.json", []byte(`{"rules":[{"id":"ci-fixture","pattern":"CI_BLOCK_[A-Z]+","path_pattern":"^image-config[.]json#"}]}`))
	var stdout, stderr bytes.Buffer
	args := []string{"image", "--ref", "fixture:current", "--format", "json", "--secret-rules", rules, "--fail-on-secret", image}
	if code := run(context.Background(), args, &stdout, &stderr); code != 1 {
		t.Fatalf("exit status %d, stderr %s", code, &stderr)
	}
	var result scan.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stdout.String(), "CI_BLOCK_") || len(result.Findings) != 5 ||
		result.Findings[0].Path != "image-config.json#/config/Env/0" ||
		result.Findings[1].Path != "image-config.json#/config/Entrypoint/1" ||
		result.Findings[2].Path != "image-config.json#/config/Cmd/0" ||
		result.Findings[3].Path != "image-config.json#/config/Healthcheck/Test/1" ||
		result.Findings[4].Path != "image-config.json#/history/0/created_by" {
		t.Fatalf("unexpected image metadata report: %+v", result.Findings)
	}
	stdout.Reset()
	stderr.Reset()
	args = []string{"image", "--ref", "fixture:current", "--format", "json", "--fail-on-misconfig", image}
	if code := run(context.Background(), args, &stdout, &stderr); code != 1 {
		t.Fatalf("root-user gate returned %d, stderr %s", code, &stderr)
	}
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Misconfigurations) != 1 || result.Misconfigurations[0].Rule != "image-config-root-user" ||
		result.Misconfigurations[0].Pointer != "/config/User" {
		t.Fatalf("unexpected root-user finding: %+v", result.Misconfigurations)
	}
}

func TestCompressedDockerImageArchive(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TMPDIR", root)
	raw := testTar(t,
		tarMember{"manifest.json", []byte(`[{"RepoTags":["fixture:current"],"Layers":["layer.tar"]}]`)},
		tarMember{"layer.tar", testTar(t, tarMember{"app/package-lock.json", []byte(`{"lockfileVersion":3,"packages":{"node_modules/fixture":{"version":"2.0.0"}}}`)})},
	)
	var gzipBytes bytes.Buffer
	gz := gzip.NewWriter(&gzipBytes)
	if _, err := gz.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	zstdWriter, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer zstdWriter.Close()
	for _, fixture := range []tarMember{
		{"fixture.tar.gz", gzipBytes.Bytes()},
		{"fixture.tar.zst", zstdWriter.EncodeAll(raw, nil)},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			file := testFile(t, root, fixture.name, fixture.data)
			report, err := scan.Image(context.Background(), file, "fixture:current")
			if err != nil || len(report.Packages) != 1 || report.Packages[0].Name != "fixture" {
				t.Fatalf("unexpected compressed image scan: %+v, %v", report, err)
			}
		})
	}
	corrupt := bytes.Clone(gzipBytes.Bytes())
	corrupt[len(corrupt)-5] ^= 0x80
	if _, err := scan.Image(context.Background(), testFile(t, root, "corrupt.tar.gz", corrupt), ""); err == nil {
		t.Fatal("accepted a compressed image archive with an invalid gzip checksum")
	}
	if files, err := filepath.Glob(filepath.Join(root, "sentra-image-*.tar")); err != nil || len(files) != 0 {
		t.Fatalf("image scan left staged archives: %v, %v", files, err)
	}
}
