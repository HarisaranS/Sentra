package scan

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestArchiveInventory(t *testing.T) {
	write := func(name string, entries map[string]string) string {
		t.Helper()
		filename := filepath.Join(t.TempDir(), name)
		file, err := os.Create(filename)
		if err != nil {
			t.Fatal(err)
		}
		writer := zip.NewWriter(file)
		for entry, content := range entries {
			dest, err := writer.Create(entry)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = dest.Write([]byte(content)); err != nil {
				t.Fatal(err)
			}
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		return filename
	}
	report, err := Archive(context.Background(), write("workload.jar", map[string]string{
		"META-INF/maven/org.example/widget/pom.properties": "groupId=org.example\nartifactId=widget\nversion=1.2.3\n",
		"requirements.txt": "Example_Wheel==2.1 # exact pin\nconditional==3.0; sys_platform == 'win32'\nother>=1.0\n",
	}))
	if err != nil || len(report.Packages) != 2 || !slices.ContainsFunc(report.Packages, func(pkg Package) bool {
		return pkg.Ecosystem == "maven" && pkg.Name == "org.example:widget" && pkg.Version == "1.2.3"
	}) || !slices.ContainsFunc(report.Packages, func(pkg Package) bool {
		return pkg.Ecosystem == "pypi" && pkg.Name == "example-wheel" && pkg.Version == "2.1"
	}) {
		t.Fatalf("unexpected inventory: %+v, %v", report.Packages, err)
	}
	_, err = Archive(context.Background(), write("invalid.zip", map[string]string{"../requirements.txt": "bad==1"}))
	if err == nil {
		t.Fatal("ZIP entry outside archive root was accepted")
	}
}

func TestEnterpriseJavaArchiveInventory(t *testing.T) {
	pack := func(name, contents string) []byte {
		t.Helper()
		var buffer bytes.Buffer
		writer := zip.NewWriter(&buffer)
		entry, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = entry.Write([]byte(contents)); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return buffer.Bytes()
	}
	const metadata = "groupId=demo\nartifactId=web\nversion=1.2.3\n"
	war := pack("WEB-INF/classes/META-INF/maven/demo/web/pom.properties", metadata)
	jar := pack("META-INF/maven/demo/web/pom.properties", metadata)
	aar := pack("classes.jar", string(jar))
	for _, fixture := range []struct {
		name, source string
		data         []byte
	}{
		{"app.ear", "app/site.war!/WEB-INF/classes/META-INF/maven/demo/web/pom.properties", pack("app/site.war", string(war))},
		{"boot.jar", "BOOT-INF/classes/META-INF/maven/demo/web/pom.properties", pack("BOOT-INF/classes/META-INF/maven/demo/web/pom.properties", metadata)},
		{"bundle.zip", "lib/example.aar!/classes.jar!/META-INF/maven/demo/web/pom.properties", pack("lib/example.aar", string(aar))},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			filename := filepath.Join(t.TempDir(), fixture.name)
			if err := os.WriteFile(filename, fixture.data, 0600); err != nil {
				t.Fatal(err)
			}
			result, err := Archive(context.Background(), filename)
			if err != nil || len(result.Packages) != 1 || result.Packages[0].Name != "demo:web" || result.Packages[0].Source != fixture.source {
				t.Fatalf("unexpected archive scan: %+v, %v", result.Packages, err)
			}
		})
	}
}

func TestNestedWheelInventory(t *testing.T) {
	var wheel bytes.Buffer
	inner := zip.NewWriter(&wheel)
	entry, err := inner.Create("example-1.2.3.dist-info/METADATA")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write([]byte("Name: example\nVersion: 1.2.3\n\n")); err != nil {
		t.Fatal(err)
	}
	if err := inner.Close(); err != nil {
		t.Fatal(err)
	}

	var bundle bytes.Buffer
	outer := zip.NewWriter(&bundle)
	entry, err = outer.Create("vendor/example-1.2.3-py3-none-any.whl")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write(wheel.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := outer.Close(); err != nil {
		t.Fatal(err)
	}

	filename := filepath.Join(t.TempDir(), "function.zip")
	if err := os.WriteFile(filename, bundle.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := Archive(context.Background(), filename)
	const source = "vendor/example-1.2.3-py3-none-any.whl!/example-1.2.3.dist-info/METADATA"
	if err != nil || len(result.Packages) != 1 || result.Packages[0].Name != "example" || result.Packages[0].Source != source {
		t.Fatalf("unexpected nested wheel inventory: %+v, %v", result.Packages, err)
	}
}

func TestTreeArchiveBudgetIncludesOuterArchives(t *testing.T) {
	var data bytes.Buffer
	if err := zip.NewWriter(&data).Close(); err != nil {
		t.Fatal(err)
	}
	var result Result
	budget := nestedArchiveBudget{entries: 10, expanded: uint64(data.Len())}
	if err := budget.scanFile(context.Background(), "first.jar", data.Bytes(), false, &result); err != nil {
		t.Fatal(err)
	}
	if err := budget.scanFile(context.Background(), "second.jar", data.Bytes(), false, &result); err == nil {
		t.Fatal("accepted a second archive after the shared byte budget was exhausted")
	}
}

func TestLegacyPythonZIPSourceDistribution(t *testing.T) {
	for _, fixture := range []struct {
		name, entry, version string
		want                 bool
	}{
		{"demo_pkg-1.2.3.zip", "demo_pkg-1.2.3/PKG-INFO", "1.2.3", true},
		{"arbitrary.zip", "demo_pkg-1.2.3/PKG-INFO", "1.2.3", false},
		{"demo_pkg-1.2.3.zip", "demo_pkg-1.2.3/PKG-INFO", "2.0.0", false},
		{"demo_pkg-1.2.3.zip", "nested/demo_pkg-1.2.3/PKG-INFO", "1.2.3", false},
	} {
		var data bytes.Buffer
		writer := zip.NewWriter(&data)
		entry, err := writer.Create(fixture.entry)
		if err != nil {
			t.Fatal(err)
		}
		metadata := []byte("Metadata-Version: 2.4\nName: Demo-Pkg\nVersion: " + fixture.version + "\nLicense-Expression: MIT\n")
		if _, err := entry.Write(metadata); err != nil {
			t.Fatal(err)
		}
		if fixture.want {
			egg, err := writer.Create("demo_pkg-1.2.3/demo_pkg.egg-info/PKG-INFO")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := egg.Write(metadata); err != nil {
				t.Fatal(err)
			}
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		filename := filepath.Join(t.TempDir(), fixture.name)
		if err := os.WriteFile(filename, data.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
		result, err := Archive(context.Background(), filename)
		if err != nil {
			t.Fatal(err)
		}
		if fixture.want {
			want := Package{Ecosystem: "pypi", Name: "demo-pkg", Version: "1.2.3", License: "MIT", Source: fixture.entry}
			if !slices.Equal(result.Packages, []Package{want}) {
				t.Errorf("want %+v, got %+v", want, result.Packages)
			}
		} else if len(result.Packages) > 0 {
			t.Errorf("unexpected packages in %s:%s: %+v", fixture.name, fixture.entry, result.Packages)
		}
	}
}

func TestEmbeddedPythonEgg(t *testing.T) {
	makeZip := func(name string, data []byte) []byte {
		t.Helper()
		var buf bytes.Buffer
		writer := zip.NewWriter(&buf)
		member, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := member.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	const eggPath = "vendor/demo-1.2.3-py3.12.egg"
	metadata := []byte("Metadata-Version: 2.4\nName: demo\nVersion: 1.2.3\nLicense-Expression: MIT\n")
	bundle := filepath.Join(t.TempDir(), "bundle.zip")
	for _, tc := range []struct {
		name, metadataPath string
		wantErr            bool
	}{
		{"nested", "EGG-INFO/PKG-INFO", false},
		{"missing manifest", "elsewhere/PKG-INFO", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			egg := makeZip(tc.metadataPath, metadata)
			if err := os.WriteFile(bundle, makeZip(eggPath, egg), 0600); err != nil {
				t.Fatal(err)
			}
			result, err := Archive(context.Background(), bundle)
			if tc.wantErr {
				if err == nil {
					t.Fatal("missing egg manifest accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := Package{Ecosystem: "pypi", Name: "demo", Version: "1.2.3", License: "MIT", Source: eggPath + "!/EGG-INFO/PKG-INFO"}
			if !slices.Equal(result.Packages, []Package{want}) {
				t.Fatalf("want %+v, got %+v", want, result.Packages)
			}
		})
	}
}
