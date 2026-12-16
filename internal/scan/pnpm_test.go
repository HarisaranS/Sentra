package scan

import "testing"

func TestPNPMInventoryAcrossDocuments(t *testing.T) {
	const lock = `lockfileVersion: '9.0'
packages:
  pnpm@12.3.4:
    resolution: {integrity: sha512-test}
---
lockfileVersion: '9.0'
packages:
  '@example/widget@1.2.3':
    resolution: {integrity: sha512-test}
  widget@https://example.test/widget.tgz:
    resolution: {tarball: https://example.test/widget.tgz}
  widget@2.0.0:
    resolution: {integrity: sha512-test, tarball: https://example.test/widget.tgz}
`
	packages, err := additionalPackages("pnpm-lock.yaml", []byte(lock))
	if err != nil || len(packages) != 2 || packages[0].Name != "@example/widget" || packages[1].Name != "pnpm" {
		t.Fatalf("unexpected pnpm inventory: %+v, %v", packages, err)
	}
}

func TestPNPMLegacyPeerVariants(t *testing.T) {
	source := `lockfileVersion: '6.0'
packages:
  /@scope/demo@1.2.3(peer@4.0.0):
    resolution: {integrity: digest}
  /@scope/demo@1.2.3(other@3.0.0):
    resolution: {integrity: digest}
  /untrusted@1.0.0:
    resolution: {integrity: digest, tarball: 'https://example.invalid/untrusted.tgz'}
  /plain@2.1.0:
    resolution: {integrity: digest}
`
	packages, err := pnpmPackages("pnpm-lock.yaml", []byte(source))
	if err != nil || len(packages) != 2 || packages[0].Name != "@scope/demo" || packages[0].Version != "1.2.3" || packages[1].Name != "plain" {
		t.Fatalf("unexpected pnpm 6 inventory: %+v, %v", packages, err)
	}
}

func TestPNPM54RegistryPaths(t *testing.T) {
	source := `lockfileVersion: 5.4
packages:
  /@scope/demo/1.2.3_peer@4.0.0:
    resolution: {integrity: digest}
  /plain_name/2.1.0_@scoped/peer@1.0.0:
    resolution: {integrity: digest}
  /untrusted/1.0.0:
    resolution: {integrity: digest, tarball: 'https://example.invalid/untrusted.tgz'}
`
	packages, err := pnpmPackages("pnpm-lock.yaml", []byte(source))
	if err != nil || len(packages) != 2 || packages[0].Name != "@scope/demo" || packages[0].Version != "1.2.3" || packages[1].Name != "plain_name" {
		t.Fatalf("unexpected pnpm 5.4 inventory: %+v, %v", packages, err)
	}
}
