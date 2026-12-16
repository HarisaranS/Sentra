package evidence

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKeyedCosignAndSLSAPolicy(t *testing.T) {
	root := t.TempDir()
	write := func(name string, raw []byte) string {
		t.Helper()
		filename := filepath.Join(root, name)
		if err := os.WriteFile(filename, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return filename
	}
	marshal := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	key := func(name string) (*ecdsa.PrivateKey, string) {
		t.Helper()
		private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		return private, write(name, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	}
	sign := func(private *ecdsa.PrivateKey, digest [sha256.Size]byte) []byte {
		t.Helper()
		signature, err := ecdsa.SignASN1(rand.Reader, private, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return signature
	}
	private, pub := key("release.pub")
	builderKey, builderPub := key("builder.pub")
	data := []byte("Sentra release fixture")
	artifact := write("sentra", data)
	digest := sha256.Sum256(data)
	hexDigest := fmt.Sprintf("%x", digest)
	const media = "application/vnd.dev.sigstore.bundle.v0.3+json"
	material := map[string]any{"publicKey": map[string]string{"hint": "untrusted-key-selection-hint"}}
	signatureBundle := write("signature.sigstore.json", marshal(map[string]any{
		"mediaType": media, "verificationMaterial": material,
		"messageSignature": map[string]any{
			"messageDigest": map[string]any{"algorithm": "SHA2_256", "digest": digest[:]},
			"signature":     sign(private, digest),
		},
	}))
	commit := strings.Repeat("a", 40)
	document := slsaStatement{
		Type: statementType, PredicateType: slsaV1,
		Subject: []subject{{Name: "sentra", Digest: map[string]string{"sha256": hexDigest}}},
	}
	document.Predicate.RunDetails.Builder.ID = "https://build.example.test/sentra"
	document.Predicate.BuildDefinition.BuildType = "https://build.example.test/types/go"
	document.Predicate.BuildDefinition.Dependencies = append(document.Predicate.BuildDefinition.Dependencies, struct {
		URI    string            `json:"uri"`
		Digest map[string]string `json:"digest"`
	}{"git+https://git.example.test/sentra", map[string]string{"gitCommit": commit}})
	writeProvenance := func(payload []byte) string {
		t.Helper()
		return write("provenance.sigstore.json", marshal(map[string]any{
			"mediaType": media, "verificationMaterial": material,
			"dsseEnvelope": envelope{PayloadType: payloadType, Payload: payload,
				Signatures: []signature{{Value: sign(builderKey, sha256.Sum256(pae(payload)))}}},
		}))
	}
	provenanceBundle := writeProvenance(marshal(document))
	policy := ReleasePolicy{
		Key: pub, ProvenanceKey: builderPub, SignatureBundle: signatureBundle, ProvenanceBundle: provenanceBundle,
		Builder: document.Predicate.RunDetails.Builder.ID, BuildType: document.Predicate.BuildDefinition.BuildType,
		SourceURI: document.Predicate.BuildDefinition.Dependencies[0].URI, SourceDigest: "gitCommit:" + commit,
	}
	result, err := VerifyRelease(context.Background(), artifact, policy)
	if err != nil || result.SHA256 != hexDigest {
		t.Fatalf("signed release rejected: %+v %v", result, err)
	}

	destination := write("installed", []byte("previous verified release"))
	if _, err := InstallRelease(context.Background(), artifact, destination, policy, true); err != nil {
		t.Fatal(err)
	}
	installed, err := os.ReadFile(destination)
	if err != nil || string(installed) != string(data) {
		t.Fatalf("wrong installed artifact: %q %v", installed, err)
	}

	wrong := policy
	wrong.Builder = "https://some-other.example.test/"
	if _, err := VerifyRelease(context.Background(), artifact, wrong); err == nil {
		t.Fatal("wrong builder accepted")
	}
	wrong = policy
	wrong.SourceDigest = "gitCommit:" + strings.Repeat("b", 40)
	if _, err := VerifyRelease(context.Background(), artifact, wrong); err == nil {
		t.Fatal("wrong source revision accepted")
	}
	wrong = policy
	wrong.ProvenanceKey = ""
	if _, err := VerifyRelease(context.Background(), artifact, wrong); err == nil {
		t.Fatal("wrong provenance key accepted")
	}

	document.Subject[0].Digest["sha256"] = strings.Repeat("1", 64)
	writeProvenance(marshal(document))
	if _, err := VerifyRelease(context.Background(), artifact, policy); err == nil {
		t.Fatal("provenance for a different artifact accepted")
	}
	write("sentra", append(data, '!'))
	if _, err := VerifyRelease(context.Background(), artifact, policy); err == nil {
		t.Fatal("tampered release accepted")
	}
	if _, err := InstallRelease(context.Background(), artifact, destination, policy, true); err == nil {
		t.Fatal("tampered release was installed")
	}
	installed, err = os.ReadFile(destination)
	if err != nil || string(installed) != string(data) {
		t.Fatalf("failed update changed the installed artifact: %q %v", installed, err)
	}
}
