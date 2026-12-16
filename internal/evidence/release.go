package evidence

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
)

const slsaV1 = "https://slsa.dev/provenance/v1"

type ReleasePolicy struct {
	Keyless            *KeylessPolicy  `json:"keyless,omitempty"`
	Key                string          `json:"key"`
	ProvenanceKey      string          `json:"provenance_key,omitempty"`
	SignatureBundle    string          `json:"signature_bundle"`
	ProvenanceBundle   string          `json:"provenance_bundle"`
	Builder            string          `json:"builder"`
	BuildType          string          `json:"build_type"`
	SourceURI          string          `json:"source_uri"`
	SourceDigest       string          `json:"source_digest"`
	ExternalParameters json.RawMessage `json:"external_parameters,omitempty"`
}

type VerifiedRelease struct {
	SHA256       string `json:"sha256"`
	Builder      string `json:"builder"`
	BuildType    string `json:"build_type"`
	SourceURI    string `json:"source_uri"`
	SourceDigest string `json:"source_digest"`
}

type sigstoreBundle struct {
	MediaType    string `json:"mediaType"`
	Verification struct {
		PublicKey   *struct{}       `json:"publicKey"`
		Certificate json.RawMessage `json:"certificate"`
		Chain       json.RawMessage `json:"x509CertificateChain"`
	} `json:"verificationMaterial"`
	MessageSignature *struct {
		Digest struct {
			Algorithm string `json:"algorithm"`
			Bytes     []byte `json:"digest"`
		} `json:"messageDigest"`
		Signature []byte `json:"signature"`
	} `json:"messageSignature"`
	Envelope *envelope `json:"dsseEnvelope"`
}

type slsaStatement struct {
	Type          string    `json:"_type"`
	PredicateType string    `json:"predicateType"`
	Subject       []subject `json:"subject"`
	Predicate     struct {
		BuildDefinition struct {
			BuildType          string          `json:"buildType"`
			ExternalParameters json.RawMessage `json:"externalParameters"`
			Dependencies       []struct {
				URI    string            `json:"uri"`
				Digest map[string]string `json:"digest"`
			} `json:"resolvedDependencies"`
		} `json:"buildDefinition"`
		RunDetails struct {
			Builder struct {
				ID string `json:"id"`
			} `json:"builder"`
		} `json:"runDetails"`
	} `json:"predicate"`
}

func VerifyRelease(ctx context.Context, filename string, policy ReleasePolicy) (VerifiedRelease, error) {
	if policy.Keyless != nil {
		input, err := openInput(filename)
		if err != nil {
			return VerifiedRelease{}, err
		}
		defer input.Close()
		directory, err := os.MkdirTemp("", "sentra-release-verify-*")
		if err != nil {
			return VerifiedRelease{}, err
		}
		defer os.RemoveAll(directory)
		file, err := os.Create(filepath.Join(directory, "artifact"))
		if err != nil {
			return VerifiedRelease{}, err
		}
		hash := sha256.New()
		_, copyErr := io.Copy(io.MultiWriter(file, hash), cancelReader{ctx, input})
		if err := errors.Join(copyErr, file.Close()); err != nil {
			return VerifiedRelease{}, err
		}
		return verifyKeylessBlob(ctx, file.Name(), fmt.Sprintf("%x", hash.Sum(nil)), policy)
	}
	file, err := openInput(filename)
	if err != nil {
		return VerifiedRelease{}, err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, cancelReader{ctx, file}); err != nil {
		return VerifiedRelease{}, err
	}
	return VerifyReleaseDigest([sha256.Size]byte(hash.Sum(nil)), policy)
}

func VerifyReleaseDigest(digest [sha256.Size]byte, policy ReleasePolicy) (VerifiedRelease, error) {
	if policy.Keyless != nil {
		return VerifiedRelease{}, errors.New("keyless verification requires the artifact bytes")
	}
	key, err := readCosignKey(policy.Key)
	if err != nil {
		return VerifiedRelease{}, fmt.Errorf("release signing key: %w", err)
	}
	proof, err := readBundle(policy.SignatureBundle)
	if err != nil {
		return VerifiedRelease{}, fmt.Errorf("release signature: %w", err)
	}
	signature := proof.MessageSignature
	if proof.Envelope != nil || signature == nil || signature.Digest.Algorithm != "SHA2_256" ||
		len(signature.Digest.Bytes) != sha256.Size || [sha256.Size]byte(signature.Digest.Bytes) != digest ||
		!ecdsa.VerifyASN1(key, digest[:], signature.Signature) {
		return VerifiedRelease{}, errors.New("Cosign artifact signature or digest verification failed")
	}

	if policy.ProvenanceKey != "" {
		key, err = readCosignKey(policy.ProvenanceKey)
		if err != nil {
			return VerifiedRelease{}, fmt.Errorf("provenance signing key: %w", err)
		}
	}
	proof, err = readBundle(policy.ProvenanceBundle)
	if err != nil {
		return VerifiedRelease{}, fmt.Errorf("release provenance: %w", err)
	}
	dsse := proof.Envelope
	if proof.MessageSignature != nil || dsse == nil || dsse.PayloadType != payloadType || len(dsse.Signatures) != 1 {
		return VerifiedRelease{}, errors.New("expected one in-toto DSSE signature in the provenance bundle")
	}
	digestPAE := sha256.Sum256(pae(dsse.Payload))
	if !ecdsa.VerifyASN1(key, digestPAE[:], dsse.Signatures[0].Value) {
		return VerifiedRelease{}, errors.New("SLSA provenance signature verification failed")
	}
	return checkSLSA(dsse.Payload, hex.EncodeToString(digest[:]), policy)
}

func checkSLSA(payload []byte, hexDigest string, policy ReleasePolicy) (VerifiedRelease, error) {
	sourceAlgorithm, sourceDigest, ok := strings.Cut(policy.SourceDigest, ":")
	if !ok || !validSourceDigest(sourceAlgorithm, sourceDigest) ||
		policy.Builder == "" || policy.BuildType == "" || policy.SourceURI == "" {
		return VerifiedRelease{}, errors.New("release policy requires a builder, build type, source URI and exact source digest")
	}
	var provenance slsaStatement
	if validateUniqueJSON(payload) != nil || json.Unmarshal(payload, &provenance) != nil ||
		(provenance.Type != statementType && provenance.Type != "https://in-toto.io/Statement/v0.1") ||
		provenance.PredicateType != slsaV1 {
		return VerifiedRelease{}, errors.New("expected an in-toto statement with SLSA build provenance v1")
	}
	matchedSubject := false
	for _, candidate := range provenance.Subject {
		if candidate.Digest["sha256"] == hexDigest {
			matchedSubject = true
			break
		}
	}
	if !matchedSubject {
		return VerifiedRelease{}, errors.New("SLSA provenance does not identify the verified artifact")
	}
	if provenance.Predicate.RunDetails.Builder.ID != policy.Builder ||
		provenance.Predicate.BuildDefinition.BuildType != policy.BuildType {
		return VerifiedRelease{}, errors.New("SLSA builder or build type does not match the release policy")
	}
	expected := policy.ExternalParameters
	if policy.Keyless != nil && len(expected) == 0 {
		expected = json.RawMessage("{}")
	}
	if len(expected) != 0 && !sameParameters(expected, provenance.Predicate.BuildDefinition.ExternalParameters) {
		return VerifiedRelease{}, errors.New("SLSA external parameters do not match the release policy")
	}
	for _, dependency := range provenance.Predicate.BuildDefinition.Dependencies {
		if dependency.URI == policy.SourceURI && dependency.Digest[sourceAlgorithm] == sourceDigest {
			return VerifiedRelease{hexDigest, policy.Builder, policy.BuildType, policy.SourceURI, policy.SourceDigest}, nil
		}
	}
	return VerifiedRelease{}, errors.New("SLSA provenance does not identify the pinned source revision")
}

func readCosignKey(filename string) (*ecdsa.PublicKey, error) {
	der, err := readPEM(filename, "PUBLIC KEY")
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, errors.New("invalid Cosign public key")
	}
	public, ok := key.(*ecdsa.PublicKey)
	if !ok || public.Curve != elliptic.P256() {
		return nil, errors.New("expected a pinned ECDSA P-256 Cosign public key")
	}
	return public, nil
}

func readBundle(filename string) (sigstoreBundle, error) {
	data, err := readBounded(filename, 8<<20)
	if err != nil {
		return sigstoreBundle{}, err
	}
	var bundle sigstoreBundle
	if validateUniqueJSON(data) != nil || json.Unmarshal(data, &bundle) != nil || bundle.Verification.PublicKey == nil ||
		len(bundle.Verification.Certificate) != 0 || len(bundle.Verification.Chain) != 0 {
		return sigstoreBundle{}, errors.New("expected a public-key Sigstore bundle")
	}
	switch bundle.MediaType {
	case "application/vnd.dev.sigstore.bundle.v0.3+json",
		"application/vnd.dev.sigstore.bundle+json;version=0.3",
		"application/vnd.dev.sigstore.bundle+json;version=0.2",
		"application/vnd.dev.sigstore.bundle+json;version=0.1":
		return bundle, nil
	default:
		return sigstoreBundle{}, errors.New("unsupported Sigstore bundle media type")
	}
}

func validSourceDigest(algorithm, value string) bool {
	if algorithm != "gitCommit" && algorithm != "sha1" && algorithm != "sha256" {
		return false
	}
	raw, err := hex.DecodeString(value)
	if err != nil || value != strings.ToLower(value) {
		return false
	}
	switch algorithm {
	case "sha1":
		return len(raw) == 20
	case "sha256":
		return len(raw) == 32
	default:
		return len(raw) == 20 || len(raw) == 32
	}
}

type cancelReader struct {
	context.Context
	io.Reader
}

func (r cancelReader) Read(p []byte) (int, error) {
	if err := r.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}

func ReadReleasePolicy(filename string) (ReleasePolicy, error) {
	data, err := readBounded(filename, 64<<10)
	if err != nil {
		return ReleasePolicy{}, err
	}
	var policy ReleasePolicy
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if validateUniqueJSON(data) != nil || decoder.Decode(&policy) != nil || decoder.Decode(new(any)) != io.EOF || (policy.Key == "") == (policy.Keyless == nil) {
		return ReleasePolicy{}, errors.New("invalid release policy")
	}
	directory := filepath.Dir(filename)
	for _, value := range []*string{&policy.Key, &policy.ProvenanceKey, &policy.SignatureBundle, &policy.ProvenanceBundle} {
		if *value != "" && !filepath.IsAbs(*value) {
			*value = filepath.Join(directory, *value)
		}
	}
	if policy.Keyless != nil {
		for _, value := range []*string{&policy.Keyless.Cosign, &policy.Keyless.TrustedRoot} {
			if *value != "" && !filepath.IsAbs(*value) {
				*value = filepath.Join(directory, *value)
			}
		}
	}
	return policy, nil
}

// InstallRelease verifies a private copy and atomically publishes those exact bytes.
func InstallRelease(ctx context.Context, filename, destination string, policy ReleasePolicy, executable bool) (VerifiedRelease, error) {
	if filename == "" || destination == "" {
		return VerifiedRelease{}, errors.New("an input and destination are required")
	}
	if info, err := os.Lstat(destination); err == nil && !info.Mode().IsRegular() {
		return VerifiedRelease{}, errors.New("release destination must be absent or a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return VerifiedRelease{}, err
	}
	source, err := openInput(filename)
	if err != nil {
		return VerifiedRelease{}, err
	}
	defer source.Close()
	temporary, err := os.CreateTemp(filepath.Dir(destination), ".sentra-release-*")
	if err != nil {
		return VerifiedRelease{}, err
	}
	defer os.Remove(temporary.Name())
	defer temporary.Close()
	hash := sha256.New()
	if _, err := io.Copy(io.MultiWriter(temporary, hash), cancelReader{ctx, source}); err != nil {
		return VerifiedRelease{}, err
	}
	var release VerifiedRelease
	if policy.Keyless != nil {
		release, err = verifyKeylessBlob(ctx, temporary.Name(), fmt.Sprintf("%x", hash.Sum(nil)), policy)
	} else {
		release, err = VerifyReleaseDigest([sha256.Size]byte(hash.Sum(nil)), policy)
	}
	if err != nil {
		return VerifiedRelease{}, err
	}
	if executable {
		if err := temporary.Chmod(0700); err != nil {
			return VerifiedRelease{}, err
		}
	}
	if err := errors.Join(temporary.Sync(), temporary.Close()); err != nil {
		return VerifiedRelease{}, err
	}
	if err := ctx.Err(); err != nil {
		return VerifiedRelease{}, err
	}
	if err := os.Rename(temporary.Name(), destination); err != nil {
		return VerifiedRelease{}, err
	}
	return release, nil
}

func sameParameters(expected, actual json.RawMessage) bool {
	decode := func(raw json.RawMessage) (map[string]any, error) {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		var value map[string]any
		err := decoder.Decode(&value)
		return value, err
	}
	if len(actual) == 0 || bytes.Equal(bytes.TrimSpace(actual), []byte("null")) {
		actual = json.RawMessage("{}")
	}
	left, leftErr := decode(expected)
	right, rightErr := decode(actual)
	return leftErr == nil && rightErr == nil && left != nil && reflect.DeepEqual(left, right)
}

func VerifyReleaseBytes(ctx context.Context, data []byte, policy ReleasePolicy) (VerifiedRelease, error) {
	digest := sha256.Sum256(data)
	if policy.Keyless == nil {
		return VerifyReleaseDigest(digest, policy)
	}
	directory, err := os.MkdirTemp("", "sentra-verify-data-*")
	if err != nil {
		return VerifiedRelease{}, err
	}
	defer os.RemoveAll(directory)
	path := filepath.Join(directory, "artifact")
	if err := os.WriteFile(path, data, 0600); err != nil {
		return VerifiedRelease{}, err
	}
	return verifyKeylessBlob(ctx, path, hex.EncodeToString(digest[:]), policy)
}
