package scan

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
	const npmSource = "app/node_modules/@scope/demo/package.json"
	manifest := filepath.Join(root, npmSource)
	if err := os.MkdirAll(filepath.Dir(manifest), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifest, []byte(`{"name":"@scope/demo","version":"1.2.3","license":"MIT"}`), 0600); err != nil {
		t.Fatal(err)
	}
	const pnpmSource = "app/node_modules/.pnpm/@scope+stored@3.4.5_peer@1.0.0/node_modules/@scope/stored/package.json"
	virtualManifest := filepath.Join(root, pnpmSource)
	if err := os.MkdirAll(filepath.Dir(virtualManifest), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(virtualManifest, []byte(`{"name":"@scope/stored","version":"3.4.5","license":"ISC"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../.pnpm/@scope+stored@3.4.5_peer@1.0.0/node_modules/@scope/stored", filepath.Join(root, "app/node_modules/@scope/stored")); err != nil {
		t.Fatal(err)
	}
	const customSource = "vendor/pnpm-store/custom@7.8.9/node_modules/custom/package.json"
	customManifest := filepath.Join(root, customSource)
	if err := os.MkdirAll(filepath.Dir(customManifest), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(customManifest, []byte(`{"name":"custom","version":"7.8.9"}`), 0600); err != nil {
		t.Fatal(err)
	}
	workspace := filepath.Join(root, "opt/team/releases/app")
	if err := os.MkdirAll(workspace, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, pnpmWorkspaceMarker), []byte("packages: ['@(packages|services)/!(excluded|legacy)/**']\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "opt/team/releases/app/.npmrc"), []byte("virtual-store-dir=../../../../vendor/pnpm-store\n"), 0600); err != nil {
		t.Fatal(err)
	}
	const memberSource = "opt/team/releases/app/packages/group/member/node_modules/member-dep/package.json"
	for name, body := range map[string]string{
		"packages/group/member/package.json":                         `{"name":"member"}`,
		"packages/group/member/node_modules/member-dep/package.json": `{"name":"member-dep","version":"1.0.0"}`,
		"packages/excluded/package.json":                             `{"name":"excluded"}`,
		"packages/excluded/node_modules/decoy/package.json":          `{"name":"decoy","version":"1.0.0"}`,
	} {
		filename := filepath.Join(workspace, name)
		if err := os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filename, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const cacheDir = "home/fixture/.nuget/packages/demo.cache/1.2.3"
	const cacheManifest = cacheDir + "/demo.cache.nuspec"
	const customCache = "opt/fixture/cache"
	const customCacheManifest = customCache + "/demo.custom/4.5.6/demo.custom.nuspec"
	for name, body := range map[string]string{
		"etc/environment":             "SENTRA_CACHE=\"cache\" # fixture guest setting\n",
		cacheManifest:                 `<package><metadata><id>Demo.Cache</id><version>1.2.3</version></metadata></package>`,
		cacheDir + "/.nupkg.metadata": `{"version":2}`,
		"opt/fixture/NuGet.Config":    `<configuration><config><add key="globalPackagesFolder" value="%SENTRA_CACHE%"/></config></configuration>`,
		customCacheManifest:           `<package><metadata><id>Demo.Custom</id><version>4.5.6</version></metadata></package>`,
		customCache + "/demo.custom/4.5.6/.nupkg.metadata": `{"version":2}`,
	} {
		filename := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filename, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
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
			if err != nil || len(result.Packages) != 7 || result.Packages[5].Source != memberSource || result.Packages[6].Source != customSource {
				t.Fatalf("unexpected inventory: %+v, %v", result.Packages, err)
			}
			pkg := result.Packages[0]
			if pkg.Name != "fixture" || pkg.Version != "2.1-1" || pkg.Architecture != "amd64" || pkg.Source != source {
				t.Fatalf("unexpected package: %+v", pkg)
			}
			cache := result.Packages[1]
			if cache.Ecosystem != "nuget" || cache.Name != "demo.cache" || cache.Version != "1.2.3" || cache.Source != cacheManifest {
				t.Fatalf("unexpected NuGet cache package: %+v", cache)
			}
			if custom := result.Packages[2]; custom.Source != customCacheManifest || custom.Version != "4.5.6" {
				t.Fatalf("unexpected NuGet config cache package: %+v", custom)
			}
			stored := result.Packages[3]
			if stored.Name != "@scope/stored" || stored.Version != "3.4.5" || stored.License != "ISC" || stored.Source != pnpmSource {
				t.Fatalf("unexpected pnpm virtual-store package: %+v", stored)
			}
			npm := result.Packages[4]
			if npm.Ecosystem != "npm" || npm.Name != "@scope/demo" || npm.Version != "1.2.3" ||
				npm.License != "MIT" || npm.Source != npmSource {
				t.Fatalf("unexpected installed npm package: %+v", npm)
			}
			result, err = VMDiskWithTools(context.Background(), image, "/usr/sbin/debugfs", "/usr/bin/dump.erofs",
				"/usr/bin/guestfish", "/vendor/pnpm-store", "vendor/pnpm-store")
			if err != nil || len(result.Packages) != 7 || result.Packages[5].Source != memberSource || result.Packages[6].Source != customSource ||
				result.Packages[6].Version != "7.8.9" {
				t.Fatalf("unexpected custom pnpm store inventory: %+v, %v", result.Packages, err)
			}
			result, err = VMDiskWithCachePaths(context.Background(), image, "/usr/sbin/debugfs", "/usr/bin/dump.erofs",
				"/usr/bin/guestfish", VMCachePaths{NuGet: []string{"/" + customCache, customCache}, NuGetEnv: map[string]string{"SENTRA_CACHE": "/opt/fixture/cache"}})
			if err != nil || len(result.Packages) != 7 || result.Packages[1].Source != cacheManifest ||
				result.Packages[2].Source != customCacheManifest || result.Packages[2].Version != "4.5.6" {
				t.Fatalf("unexpected custom NuGet cache inventory: %+v, %v", result.Packages, err)
			}
		})
	}
}

func TestVMRejectsUnsafePNPMStorePaths(t *testing.T) {
	for _, name := range []string{"../store", "/vendor/../store", "vendor/st ore", "vendor/\nstore", "//store"} {
		if _, err := normalizeVMStorePaths([]string{name}); err == nil {
			t.Errorf("accepted invalid virtual store path %q", name)
		}
	}
}

func TestVMProjectStore(t *testing.T) {
	for config, expected := range map[string]string{
		"virtual-store-dir = ../vendor/pnpm-store":   "vendor/pnpm-store",
		"virtual-store-dir = \"/vendor/pnpm-store\"": "vendor/pnpm-store",
		"virtual-store-dir = ../../outside":          "",
		"virtual-store-dir = /../../outside":         "",
		"virtual-store-dir = ${TOKEN}/../store":      "",
		"//registry.example/:_authToken=secret":      "",
	} {
		if got := vmProjectStore("app", []byte(config)); got != expected {
			t.Errorf("vmProjectStore(%q) = %q, want %q", config, got, expected)
		}
	}
}

func TestVMApplicationLockfiles(t *testing.T) {
	root := t.TempDir()
	const project = "opt/service"
	if err := os.MkdirAll(filepath.Join(root, project, "vendor"), 0700); err != nil {
		t.Fatal(err)
	}
	fixtures := map[string]struct{ body, name, version, ecosystem string }{
		"pylock.ci.toml": {`lock-version = "1.0"
[[packages]]
name = "Demo_Package"
version = "1.2.3"
`, "demo-package", "1.2.3", "pypi"},
		"uv.lock": {`version = 1
[[package]]
name = "uv-example"
version = "2.0.0"
source = { registry = "https://pypi.org/simple" }
`, "uv-example", "2.0.0", "pypi"},
		"poetry.lock": {`[[package]]
name = "Poetry_Example"
version = "3.0.0"
[metadata]
lock-version = "2.1"
`, "poetry-example", "3.0.0", "pypi"},
		"Pipfile.lock": {`{"_meta":{"pipfile-spec":6,"sources":[{"name":"pypi","url":"https://pypi.org/simple"}]},
"default":{"Pipenv_Example":{"version":"==4.0.0"}}}`, "pipenv-example", "4.0.0", "pypi"},
		"requirements.txt": {"Requirements_Example==5.0.0\nignored>=1.0\n", "requirements-example", "5.0.0", "pypi"},
		"Cargo.lock": {`version = 4
[[package]]
name = "cargo-example"
version = "6.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
`, "cargo-example", "6.0.0", "crates.io"},
		"composer.lock":               {`{"packages":[{"name":"example/package","version":"v7.0.0"}],"packages-dev":[]}`, "example/package", "7.0.0", "packagist"},
		"Gemfile.lock":                {"GEM\n  remote: https://rubygems.org/\n  specs:\n    ruby-example (8.0.0)\n", "ruby-example", "8.0.0", "rubygems"},
		"gradle.lockfile":             {"org.example:gradle-example:9.0.0=runtimeClasspath\n", "org.example:gradle-example", "9.0.0", "maven"},
		"buildscript-gradle.lockfile": {"org.example:build-example:10.0.0=classpath\n", "org.example:build-example", "10.0.0", "maven"},
		"vendor/modules.txt":          {"# example.org/go-module v1.2.3\n## explicit; go 1.24\nexample.org/go-module\n", "example.org/go-module", "1.2.3", "go"},
		"pubspec.lock": {`packages:
  retry:
    source: hosted
    description: {name: retry, url: "https://pub.dev"}
    version: "3.1.2+1"
`, "retry", "3.1.2+1", "pub"},
		"packages.config":         {`<packages><package id="Example.Dependency" version="1.2.3" /></packages>`, "example.dependency", "1.2.3", "nuget"},
		"packages.lock.json":      {`{"version":1,"dependencies":{"net8.0":{"Example.Modern":{"type":"Direct","resolved":"2.0.0"},"Local":{"type":"Project"}}}}`, "example.modern", "2.0.0", "nuget"},
		"obj/project.assets.json": {`{"version":3,"libraries":{"Example.Restored/3.0.0":{"type":"package"},"Local/1.0.0":{"type":"project"}}}`, "example.restored", "3.0.0", "nuget"},
		"publish/app.deps.json":   {`{"runtimeTarget":{"name":"net9/linux-x64"},"targets":{"net9/linux-x64":{"Example.Runtime/4.0.0":{}},"net9/win-x64":{"Other/1.0.0":{}}},"libraries":{"Example.Runtime/4.0.0":{"type":"package"},"Other/1.0.0":{"type":"package"}}}`, "example.runtime", "4.0.0", "nuget"},
		"deno.lock":               {`{"version":"2","npm":{"packages":{"nanoid@3.3.4":{"integrity":"sha512-abc"}}}}`, "nanoid", "3.3.4", "npm"},
		"bun.lock":                {`{"lockfileVersion":1,"packages":{"example":["example@1.2.3","https://registry.npmjs.org/example/-/example-1.2.3.tgz",{},"sha512-test"]}}`, "example", "1.2.3", "npm"},
		"Package.resolved":        {`{"version":3,"pins":[{"kind":"remoteSourceControl","location":"https://github.com/Example/Library.git","state":{"version":"1.2.3"}}]}`, "https://github.com/example/library", "1.2.3", "swifturl"},
		"yarn.lock": {`# yarn lockfile v1

yarn-example@^1.0.0:
  version "1.2.3"
  resolved "https://registry.yarnpkg.com/yarn-example/-/yarn-example-1.2.3.tgz"
`, "yarn-example", "1.2.3", "npm"},
		"pnpm-lock.yaml": {`lockfileVersion: '9.0'
packages:
  pnpm-example@1.2.3:
    resolution: {integrity: sha512-test}
`, "pnpm-example", "1.2.3", "npm"},
		"gradle/dependency-locks/runtime.lockfile": {"org.example:legacy:1.2.3\n", "org.example:legacy", "1.2.3", "maven"},
		"vendor/composer/installed.json":           {`{"packages":[{"name":"example/installed","version":"v1.4.0"}]}`, "example/installed", "1.4.0", "packagist"},
		"conda-meta/tzdata-2026e-h5d301ff_0.json":  {`{"name":"tzdata","version":"2026e","build":"h5d301ff_0","subdir":"noarch"}`, "tzdata", "2026e", "conda"},
	}
	for filename, fixture := range fixtures {
		filename := filepath.Join(root, project, filename)
		if err := os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filename, []byte(fixture.body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, project, "modules.txt"), []byte("# example.org/unrelated v9.0.0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	erofsBuilder, erofsReader := "/usr/bin/mkfs.erofs", "/usr/bin/dump.erofs"
	if configured := os.Getenv("SENTRA_TEST_MKFS_EROFS"); configured != "" {
		erofsBuilder = configured
	}
	if configured := os.Getenv("SENTRA_TEST_DUMP_EROFS"); configured != "" {
		erofsReader = configured
	}
	guestfish := "/usr/bin/guestfish"
	if configured := os.Getenv("SENTRA_TEST_GUESTFISH"); configured != "" {
		guestfish = configured
	}
	for _, fixture := range []struct {
		kind, builder, reader string
		args                  func(string) []string
	}{
		{"ext4", "/usr/sbin/mke2fs", "/usr/sbin/debugfs", func(image string) []string {
			return []string{"-q", "-t", "ext4", "-d", root, image, "16M"}
		}},
		{"squashfs", "/usr/bin/mksquashfs", "/usr/bin/unsquashfs", func(image string) []string {
			return []string{root, image, "-processors", "1", "-no-progress"}
		}},
		{"erofs", erofsBuilder, erofsReader, func(image string) []string {
			return []string{image, root}
		}},
		{"xfs", guestfish, guestfish, nil},
		{"btrfs", guestfish, guestfish, nil},
	} {
		t.Run(fixture.kind, func(t *testing.T) {
			for _, tool := range []string{fixture.builder, fixture.reader} {
				if _, err := exec.LookPath(tool); err != nil {
					t.Skipf("requires %s", tool)
				}
			}
			image := filepath.Join(t.TempDir(), "root.img")
			var args []string
			if fixture.args != nil {
				args = fixture.args(image)
			} else {
				args = []string{"-N", image + "=disk:512M", "mkfs", fixture.kind, "/dev/sda",
					":", "mount", "/dev/sda", "/", ":", "copy-in", filepath.Join(root, "opt"), "/"}
			}
			if output, err := exec.Command(fixture.builder, args...).CombinedOutput(); err != nil {
				t.Fatalf("build image: %v: %s", err, output)
			}
			result, err := VMDiskWithTools(context.Background(), image, "/usr/sbin/debugfs", erofsReader, guestfish)
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Packages) != len(fixtures) {
				t.Fatalf("unexpected VM inventory: %+v", result.Packages)
			}
			seen := make(map[string]bool)
			for _, pkg := range result.Packages {
				filename := strings.TrimPrefix(pkg.Source, project+"/")
				want, ok := fixtures[filename]
				if !ok || seen[filename] || pkg.Ecosystem != want.ecosystem || pkg.Name != want.name ||
					pkg.Version != want.version || pkg.Source != project+"/"+filename {
					t.Fatalf("unexpected VM package: %+v", pkg)
				}
				seen[filename] = true
			}
		})
	}
}
