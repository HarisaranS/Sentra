package scan

import "testing"

func TestComposerInstalledMetadata(t *testing.T) {
	const packages = `[{"name":"vendor/component","version":"v1.2.3","license":["MIT"]}]`
	for _, input := range []string{packages, `{"packages":` + packages + `,"dev":false}`} {
		result, err := additionalPackages("app/vendor/composer/installed.json", []byte(input))
		if err != nil || len(result) != 1 || result[0].Name != "vendor/component" || result[0].Version != "1.2.3" || result[0].License != "MIT" {
			t.Fatalf("unexpected installed inventory: %+v, %v", result, err)
		}
	}
	if additionalLockfile("app/installed.json") {
		t.Fatal("unrelated installed.json treated as Composer metadata")
	}
}
