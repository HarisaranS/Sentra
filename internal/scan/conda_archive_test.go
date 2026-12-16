package scan

import "testing"

func TestInstalledCondaInventory(t *testing.T) {
	const name = "miniconda/envs/demo/conda-meta/tzdata-2026e-h5d301ff_0.json"
	const record = `{"name":"tzdata","version":"2026e","build":"h5d301ff_0","subdir":"noarch","license":"LicenseRef-Public-Domain"}`
	if !additionalLockfile(name) || additionalLockfile("other/tzdata-2026e-h5d301ff_0.json") {
		t.Fatal("incorrect Conda metadata path selection")
	}
	packages, err := additionalPackages(name, []byte(record))
	if err != nil || len(packages) != 1 || packages[0].Ecosystem != "conda" || packages[0].Name != "tzdata" || packages[0].Source != name {
		t.Fatalf("incorrect installed Conda inventory: %+v, %v", packages, err)
	}
	if _, err := additionalPackages("conda-meta/tzdata-2026d-h5d301ff_0.json", []byte(record)); err == nil {
		t.Fatal("accepted Conda metadata with a mismatched package version")
	}
}
