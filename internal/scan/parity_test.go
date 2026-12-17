package scan

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestTreeScansUseSelectedSnapshots(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("requires Git")
	}
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		command := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, output)
		}
	}
	git("init", "-q")
	git("-c", "user.email=test@example.test", "-c", "user.name=Test", "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm", "base")
	file := filepath.Join(dir, "Gemfile.lock")
	old := []byte("GEM\n  remote: https://rubygems.org/\n  specs:\n    example (1.2.3)\n")
	if err := os.WriteFile(file, old, 0600); err != nil {
		t.Fatal(err)
	}
	var jar bytes.Buffer
	writer := zip.NewWriter(&jar)
	entry, err := writer.Create("META-INF/maven/example/library/pom.properties")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(entry, "groupId=example\nartifactId=library\nversion=3.2.1\n"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	artifact := filepath.Join(dir, "library.jar")
	if err := os.WriteFile(artifact, jar.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	git("add", "Gemfile.lock", "library.jar")
	if err := os.WriteFile(file, []byte(strings.Replace(string(old), "1.2.3", "2.0.0", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	assertInventory := func(result Result, err error, gemVersion string) {
		t.Helper()
		if err != nil || len(result.Packages) != 2 ||
			!slices.ContainsFunc(result.Packages, func(p Package) bool {
				return p.Ecosystem == "rubygems" && p.Name == "example" && p.Version == gemVersion
			}) || !slices.ContainsFunc(result.Packages, func(p Package) bool {
			return p.Ecosystem == "maven" && p.Name == "example:library" && p.Version == "3.2.1" &&
				p.Source == "library.jar!/META-INF/maven/example/library/pom.properties"
		}) {
			t.Fatalf("unexpected inventory: %+v, %v", result.Packages, err)
		}
	}
	worktree, err := Directory(context.Background(), dir)
	assertInventory(worktree, err, "2.0.0")
	if err := os.Remove(artifact); err != nil {
		t.Fatal(err)
	}
	staged, err := Staged(context.Background(), dir)
	assertInventory(staged, err, "1.2.3")
	git("-c", "user.email=test@example.test", "-c", "user.name=Test", "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
	committed, err := Repository(context.Background(), dir, "HEAD")
	assertInventory(committed, err, "1.2.3")
	changes, err := Changes(context.Background(), dir, "HEAD^", "HEAD")
	assertInventory(changes, err, "1.2.3")
}

func TestNewLockfilesAndInfrastructureOnly(t *testing.T) {
	dir := t.TempDir()
	for name, data := range map[string]string{
		"packages.lock.json": `{"version":1,"dependencies":{"net8.0":{"Example.Pkg":{"type":"Direct","resolved":"1.02.3.0+build"},"Local":{"type":"Project"}}}}`,
		"Gemfile.lock":       "GIT\n  remote: https://private.example/\n  specs:\n    example (4.0.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    example (1.2.3-x86_64-linux)\n",
		"pod.yaml":           "apiVersion: v1\nkind: Pod\nmetadata:\n  name: test\nspec:\n  hostPID: true\n  containers:\n    - name: app\n      image: example:1\n",
		"license.go":         "// SPDX-License-Identifier: (MIT OR Apache-2.0)\npackage test\n",
		"key.txt":            "-----BEGIN PRIVATE KEY-----\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	report, err := Directory(context.Background(), dir)
	if err != nil || len(report.Packages) != 2 || len(report.Licenses) != 1 || report.Licenses[0].Expression != "(MIT OR Apache-2.0)" || !slices.ContainsFunc(report.Packages, func(p Package) bool {
		return p.Ecosystem == "nuget" && p.Name == "example.pkg" && p.Version == "1.2.3"
	}) || !slices.ContainsFunc(report.Packages, func(p Package) bool {
		return p.Ecosystem == "rubygems" && p.Name == "example" && p.Version == "1.2.3"
	}) {
		t.Fatalf("package inventory: %+v, %v", report.Packages, err)
	}
	iac, err := Infrastructure(context.Background(), dir)
	if err != nil || len(iac.Packages) != 0 || len(iac.Findings) != 0 || len(iac.Licenses) != 0 || len(iac.Misconfigurations) == 0 {
		t.Fatalf("IaC-only result: %+v, %v", iac, err)
	}
}

func TestGradleLockedCoordinates(t *testing.T) {
	data := []byte("# generated\norg.example:widget:1.2.3=compileClasspath,runtimeClasspath\nempty=annotationProcessor\n")
	packages, err := additionalPackages("subproject/gradle.lockfile", data)
	if err != nil || len(packages) != 1 || packages[0].Ecosystem != "maven" || packages[0].Name != "org.example:widget" || packages[0].Version != "1.2.3" {
		t.Fatalf("unexpected Gradle inventory: %+v, %v", packages, err)
	}
	roundtrip, ok := packageURLIdentity("pkg:maven/org.example/widget@1.2.3")
	if !ok || roundtrip.Name != packages[0].Name || roundtrip.Ecosystem != packages[0].Ecosystem {
		t.Fatalf("unexpected Maven PURL: %+v", roundtrip)
	}
}

func TestLegacyGradleLockfileThroughFilesystemScan(t *testing.T) {
	dir := t.TempDir()
	filename := "subproject/gradle/dependency-locks/runtimeClasspath.lockfile"
	for _, name := range []string{filename, "subproject/other/dependency-locks/runtimeClasspath.lockfile"} {
		fullPath := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(fullPath), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fullPath, []byte("# Gradle locked dependencies\r\norg.example:widget:1.2.3\r\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := Directory(context.Background(), dir)
	if err != nil || len(result.Packages) != 1 {
		t.Fatalf("unexpected inventory: %+v, %v", result.Packages, err)
	}
	pkg := result.Packages[0]
	if pkg.Ecosystem != "maven" || pkg.Name != "org.example:widget" || pkg.Version != "1.2.3" || pkg.Source != filename {
		t.Fatalf("unexpected Gradle package: %+v", pkg)
	}
	if _, err := gradlePackages(filename, []byte("org.example:widget:1.2.3=runtimeClasspath")); err == nil {
		t.Fatal("accepted a unified lock entry in a legacy configuration lockfile")
	}
}

func TestGitPNPMWorkspaceSnapshots(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("requires Git")
	}
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.email=test@example.test", "-c", "user.name=Test", "-c", "commit.gpgsign=false"}, args...)...)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, output)
		}
	}
	write := func(name, content string) {
		t.Helper()
		filename := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filename, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const manifest = "app/packages/core/store/dep@1.2.3/node_modules/dep/package.json"
	const memberConfig = "app/packages/core/.npmrc"
	git("init", "-q")
	write("app/pnpm-workspace.yaml", "packages: ['@(packages|services)/!(skip|legacy)']\n")
	write("app/packages/core/package.json", `{"name":"core"}`)
	write(memberConfig, "virtual-store-dir=unselected\n")
	write(manifest, `{"name":"dep","version":"1.2.3"}`)
	write("app/packages/skip/package.json", `{"name":"skip"}`)
	write("app/packages/skip/node_modules/decoy/package.json", `{"name":"decoy","version":"9.9.9"}`)
	git("add", "-f", ".")
	git("commit", "-qm", "base")

	write(memberConfig, "virtual-store-dir=store\n")
	git("add", memberConfig)
	write(memberConfig, "virtual-store-dir=unselected\n")
	write(manifest, `{"name":"dep","version":"9.9.9"}`)
	check := func(result Result, err error) {
		t.Helper()
		if err != nil || len(result.Packages) != 1 || result.Packages[0].Source != manifest ||
			result.Packages[0].Name != "dep" || result.Packages[0].Version != "1.2.3" {
			t.Fatalf("unexpected snapshot packages: %+v, %v", result.Packages, err)
		}
	}
	ctx := context.Background()
	check(Staged(ctx, dir))
	git("commit", "-qm", "select member store")
	check(Repository(ctx, dir, "HEAD"))
	check(Changes(ctx, dir, "HEAD^", "HEAD"))

	git("rm", "-f", "--cached", manifest)
	result, err := Staged(ctx, dir)
	if err != nil || len(result.Packages) != 0 {
		t.Fatalf("staged deletion retained package: %+v, %v", result.Packages, err)
	}
}

func TestNuGetRestoreAssetsInventory(t *testing.T) {
	const name = "obj/project.assets.json"
	const assets = `{"version":3,"logs":[{"level":"Warning","code":"NU1901"}],"targets":{"net8.0":{},"net9.0":{}},"libraries":{
		"Fixture.Package/1.02.3.0":{"type":"package"},
		"fixture.package/1.2.3":{"type":"package"},
		"Other.Dependency/2.0.0-beta.2":{"type":"package"},
		"Local.csproj/1.0.0":{"type":"project"}
	}}`
	root := t.TempDir()
	filename := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, []byte(assets), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := Directory(context.Background(), root)
	if err != nil || len(result.Packages) != 2 {
		t.Fatalf("unexpected NuGet inventory: %+v, %v", result.Packages, err)
	}
	for index, identity := range []struct{ name, version string }{{"fixture.package", "1.2.3"}, {"other.dependency", "2.0.0-beta.2"}} {
		pkg := result.Packages[index]
		if pkg.Ecosystem != "nuget" || pkg.Source != name || pkg.Name != identity.name || pkg.Version != identity.version {
			t.Fatalf("unexpected NuGet package: %+v", pkg)
		}
	}
	if _, err := additionalPackages(name, []byte(`{"version":3,"libraries":{"bad/1.0.0/extra":{"type":"package"}}}`)); err == nil {
		t.Fatal("accepted a malformed package coordinate")
	}
	if _, err := additionalPackages(name, []byte(`{"version":3,"libraries":{},"logs":[{"code":"NU1101","level":"Error","message":"private feed URL"}]}`)); err == nil ||
		!strings.Contains(err.Error(), "restore errors") || strings.Contains(err.Error(), "private feed URL") {
		t.Fatalf("unexpected failed-restore result: %v", err)
	}
}

func TestNuGetLegacyPackagesConfigInventory(t *testing.T) {
	input := []byte(`<?xml version="1.0" encoding="utf-8"?>
<packages>
  <package id="Example.Dependency" version="1.02.3.0" targetFramework="net48" />
  <package id="example.dependency" version="1.2.3" targetFramework="net472" />
</packages>`)
	name := "legacy/packages.config"
	packages, err := additionalPackages(name, input)
	if err != nil || len(packages) != 1 || packages[0] != (Package{
		Ecosystem: "nuget", Name: "example.dependency", Version: "1.2.3", Source: name,
	}) {
		t.Fatalf("unexpected legacy inventory: %+v, %v", packages, err)
	}
	if _, err := additionalPackages(name, append(input, []byte("\n<!-- trailing comment -->\n")...)); err != nil {
		t.Fatalf("rejected valid trailing XML comment: %v", err)
	}
	if _, err := additionalPackages(name, append(input, []byte("<packages/>")...)); err == nil {
		t.Fatal("accepted a second packages.config document root")
	}
	if _, err := additionalPackages(name, append([]byte("garbage"), input...)); err == nil {
		t.Fatal("accepted non-XML leading content in packages.config")
	}
	if _, err := additionalPackages(name, append([]byte{0xef, 0xbb, 0xbf}, input...)); err != nil {
		t.Fatalf("rejected UTF-8 byte order mark: %v", err)
	}
}

func TestNuGetLegacyUTF16(t *testing.T) {
	for _, fixture := range []struct {
		name  string
		order binary.AppendByteOrder
		bom   []byte
	}{
		{"utf-16le", binary.LittleEndian, []byte{0xff, 0xfe}},
		{"utf-16be", binary.BigEndian, []byte{0xfe, 0xff}},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			encode := func(declaration string) []byte {
				document := `<?xml version="1.0" encoding="` + declaration + `"?>` +
					`<!-- Unicode 𐐀 --><packages><package id="Fixture.Legacy" version="1.2.3"/></packages>`
				data := append([]byte(nil), fixture.bom...)
				for _, code := range utf16.Encode([]rune(document)) {
					data = fixture.order.AppendUint16(data, code)
				}
				return data
			}
			for _, declaration := range []string{"utf-16", fixture.name} {
				data := encode(declaration)
				packages, err := additionalPackages("packages.config", data)
				if err != nil || len(packages) != 1 || packages[0].Name != "fixture.legacy" {
					t.Fatalf("unexpected inventory for %s: %+v, %v", declaration, packages, err)
				}
			}
			for _, data := range [][]byte{
				encode("utf-8"),
				append(encode("utf-16"), 0),
				fixture.order.AppendUint16(append([]byte(nil), fixture.bom...), 0xd800),
			} {
				if _, err := additionalPackages("packages.config", data); err == nil {
					t.Fatal("accepted mismatched or malformed UTF-16")
				}
			}
		})
	}
}

func TestNuGetExtractedCacheInventory(t *testing.T) {
	root := t.TempDir()
	const id = "fixture.cache"
	const relative = "cache/" + id + "/1.2.3/" + id + ".nuspec"
	const manifest = `<package><metadata><id>Fixture.Cache</id><version>1.2.3</version><license type="expression">MIT</license></metadata></package>`
	filename := filepath.Join(root, relative)
	if err := os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	result, err := Directory(ctx, root)
	if err != nil || len(result.Packages) != 0 {
		t.Fatalf("unmarked manifest was inventoried: %+v, %v", result.Packages, err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(filename), ".nupkg.metadata"), []byte(`{"version":2}`), 0600); err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	writer := zip.NewWriter(&archive)
	entry, err := writer.Create(id + ".nuspec")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(entry, manifest); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(filepath.Dir(filename), id+".1.2.3.nupkg")
	if err := os.WriteFile(bundle, archive.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	expected := Package{Ecosystem: "nuget", Name: id, Version: "1.2.3", Source: relative, License: "MIT"}
	result, err = Directory(ctx, root)
	if err != nil || len(result.Packages) != 1 || result.Packages[0] != expected {
		t.Fatalf("unexpected installed inventory: %+v, %v", result.Packages, err)
	}
	if err := os.Remove(bundle); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "etc"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/environment"), []byte("CACHE_ROOT=/cache\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "NuGet.Config"), []byte(`<configuration><config><add key="globalPackagesFolder" value="%CACHE_ROOT%"/></config></configuration>`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CACHE_ROOT", "/host-only")
	result, err = Directory(ctx, root)
	if err != nil || len(result.Packages) != 1 || result.Packages[0] != expected ||
		!slices.Equal(result.NuGetCacheRoots, []string{"cache"}) {
		t.Fatalf("unexpected local cache discovery: %+v, %v", result, err)
	}

	result, err = RootFS(ctx, root)
	if err != nil || len(result.Packages) != 1 || result.Packages[0] != expected || !slices.Equal(result.NuGetCacheRoots, []string{"cache"}) {
		t.Fatalf("unexpected extracted inventory: %+v, %v", result.Packages, err)
	}
	if err := os.WriteFile(filename, []byte(strings.Replace(manifest, "1.2.3", "1.2.4", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Directory(ctx, root); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("expected version/path conflict: %v", err)
	}
}

func TestVMNuGetConfigCacheRoot(t *testing.T) {
	for xml, expected := range map[string]string{
		`<configuration><config><add key="globalPackagesFolder" value="../../ci/packages" /></config></configuration>`:                                   "opt/ci/packages",
		`<configuration><config><add key="globalPackagesFolder" value="/cache/packages" /></config></configuration>`:                                     "cache/packages",
		`<configuration><config><add key="globalPackagesFolder" value="/cache/packages" /><remove key="globalPackagesFolder"/></config></configuration>`: "",
		`<configuration><config><add key="globalPackagesFolder" value="/cache/packages" /><clear/></config></configuration>`:                             "",
		`<configuration><config><clear/><add key="globalPackagesFolder" value="/cache/packages"/></config></configuration>`:                              "cache/packages",
		`<configuration><config><add key="globalPackagesFolder" value="%NUGET_PACKAGES%"/></config></configuration>`:                                     "",
		`<configuration><config><add key="globalPackagesFolder" value="../../../../outside"/></config></configuration>`:                                  "",
	} {
		if actual := nugetConfigCacheRoot("opt/build/app/NuGet.Config", []byte(xml), nil); actual != expected {
			t.Errorf("cache for %s: got %q, want %q", xml, actual, expected)
		}
	}
}

func TestVMNuGetGuestEnvironment(t *testing.T) {
	const config = `<configuration><config><add key="globalPackagesFolder" value="%FIXTURE_CACHE%/packages" /></config></configuration>`
	t.Setenv("FIXTURE_CACHE", "/host-cache")
	for _, fixture := range []struct {
		values   map[string]string
		expected string
	}{
		{nil, ""},
		{map[string]string{"FIXTURE_CACHE": "/opt/ci"}, "opt/ci/packages"},
		{map[string]string{"FIXTURE_CACHE": "../../ci"}, "opt/ci/packages"},
		{map[string]string{"FIXTURE_CACHE": "/../../outside"}, ""},
		{map[string]string{"FIXTURE_CACHE": "%OTHER%", "OTHER": "/opt/ci"}, ""},
	} {
		if got := nugetConfigCacheRoot("opt/build/app/NuGet.Config", []byte(config), fixture.values); got != fixture.expected {
			t.Errorf("guest cache path = %q, want %q", got, fixture.expected)
		}
	}
}

func TestParseVMNuGetGuestEnvironment(t *testing.T) {
	raw := []byte(`
# Guest settings
A=/opt/cache
B="/var/cache" # comment
C='relative/cache'
D=$HOME/packages
E=/valid
E="$(ignored)"
F=/safe/path ; invalid
G=/one
G=/two
`)
	values := parseNuGetGuestEnvironment(raw)
	if len(values) != 4 || values["A"] != "/opt/cache" || values["B"] != "/var/cache" ||
		values["C"] != "relative/cache" || values["G"] != "/two" {
		t.Fatalf("unexpected literal guest assignments: %+v", values)
	}
}

func TestGitNuGetCacheUsesSelectedEnvironment(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("requires Git")
	}
	root := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", root, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
			"-c", "commit.gpgsign=false"}, args...)...)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, output)
		}
	}
	write := func(name, content string) {
		t.Helper()
		filename := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filename, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const manifest = "cache/fixture/1.2.3/fixture.nuspec"
	git("init", "-q")
	write("NuGet.Config", `<configuration><config><add key="globalPackagesFolder" value="%CACHE_ROOT%"/></config></configuration>`)
	write("etc/environment", "CACHE_ROOT=/old\n")
	write("cache/fixture/1.2.3/.nupkg.metadata", `{"version":2}`)
	write(manifest, `<package><metadata><id>Fixture</id><version>1.2.3</version></metadata></package>`)
	git("add", "-f", ".")
	git("commit", "-qm", "base")

	write("etc/environment", "CACHE_ROOT=/cache\n")
	git("add", "etc/environment")
	write("etc/environment", "CACHE_ROOT=/unstaged\n")
	write(manifest, `<package><metadata><id>Fixture</id><version>9.9.9</version></metadata></package>`)
	t.Setenv("CACHE_ROOT", "/host")

	check := func(result Result, err error) {
		t.Helper()
		if err != nil || !slices.Equal(result.NuGetCacheRoots, []string{"cache"}) ||
			len(result.Packages) != 1 || result.Packages[0].Source != manifest || result.Packages[0].Version != "1.2.3" {
			t.Fatalf("unexpected snapshot inventory: %+v, %v", result, err)
		}
	}
	ctx := context.Background()
	check(Staged(ctx, root))
	git("commit", "-qm", "select cache")
	check(Repository(ctx, root, "HEAD"))
	check(Changes(ctx, root, "HEAD^", "HEAD"))

	git("rm", "-f", "--cached", "etc/environment")
	result, err := Staged(ctx, root)
	if err != nil || len(result.NuGetCacheRoots) != 0 || len(result.Packages) != 1 {
		t.Fatalf("staged deletion should clear the configured root only: %+v, %v", result, err)
	}
}
