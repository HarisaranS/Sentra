package scan

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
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
	write("app/pnpm-workspace.yaml", "packages: ['@(packages|services)/*', '!packages/@(skip|legacy)']\n")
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
