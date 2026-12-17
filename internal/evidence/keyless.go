package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type KeylessPolicy struct {
	Cosign             string `json:"cosign"`
	TrustedRoot        string `json:"trusted_root"`
	Identity           string `json:"identity"`
	Issuer             string `json:"issuer"`
	ProvenanceIdentity string `json:"provenance_identity,omitempty"`
	ProvenanceIssuer   string `json:"provenance_issuer,omitempty"`
}

var imageReference = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*(?::[0-9]+)?/(?:[a-z0-9]+(?:[._-]+[a-z0-9]+)*/)*[a-z0-9]+(?:[._-]+[a-z0-9]+)*@sha256:[0-9a-f]{64}$`)

type VerifiedImage struct {
	Reference string          `json:"reference"`
	Release   VerifiedRelease `json:"release"`
}

func (policy *KeylessPolicy) arguments(provenance bool) ([]string, error) {
	if policy == nil || policy.Cosign == "" || policy.TrustedRoot == "" || policy.Identity == "" ||
		(policy.ProvenanceIdentity == "") != (policy.ProvenanceIssuer == "") {
		return nil, errors.New("expected trusted Cosign executable, trusted root, and exact OIDC identities and issuers")
	}
	identity, issuer := policy.Identity, policy.Issuer
	if provenance && policy.ProvenanceIdentity != "" {
		identity, issuer = policy.ProvenanceIdentity, policy.ProvenanceIssuer
	}
	parsed, err := url.Parse(issuer)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return nil, errors.New("expected an HTTPS OIDC issuer URL")
	}
	for _, name := range []string{policy.Cosign, policy.TrustedRoot} {
		info, err := os.Stat(name)
		if !filepath.IsAbs(name) || err != nil || !info.Mode().IsRegular() {
			return nil, errors.New("Cosign and trusted root must be local regular files")
		}
	}
	return []string{"--trusted-root", policy.TrustedRoot, "--certificate-identity", identity, "--certificate-oidc-issuer", issuer}, nil
}

func verifyKeylessBlob(ctx context.Context, artifactPath, digest string, policy ReleasePolicy) (VerifiedRelease, error) {
	if policy.Key != "" || policy.ProvenanceKey != "" {
		return VerifiedRelease{}, errors.New("keyless policies cannot specify public signing keys")
	}
	directory, err := os.MkdirTemp("", "sentra-cosign-*")
	if err != nil {
		return VerifiedRelease{}, err
	}
	defer os.RemoveAll(directory)
	var payload []byte
	for _, proof := range []struct {
		file, command string
		provenance    bool
	}{
		{policy.SignatureBundle, "verify-blob", false}, {policy.ProvenanceBundle, "verify-blob-attestation", true},
	} {
		options, err := policy.Keyless.arguments(proof.provenance)
		if err != nil {
			return VerifiedRelease{}, err
		}
		raw, err := readBounded(proof.file, 8<<20)
		if err != nil || ValidateUniqueJSON(raw) != nil {
			return VerifiedRelease{}, errors.New("invalid local Sigstore bundle")
		}
		var bundle sigstoreBundle
		if json.Unmarshal(raw, &bundle) != nil || bundle.Verification.PublicKey != nil ||
			(len(bundle.Verification.Certificate) == 0 && len(bundle.Verification.Chain) == 0) {
			return VerifiedRelease{}, errors.New("expected certificate-based Sigstore bundle")
		}
		if proof.provenance {
			if bundle.Envelope == nil || bundle.Envelope.PayloadType != payloadType || bundle.MessageSignature != nil {
				return VerifiedRelease{}, errors.New("expected an in-toto provenance bundle")
			}
			payload = bundle.Envelope.Payload
			options = append(options, "--type", slsaV1, "--check-claims=true")
		} else if bundle.MessageSignature == nil || bundle.Envelope != nil {
			return VerifiedRelease{}, errors.New("expected a Sigstore blob signature bundle")
		}
		name := filepath.Join(directory, proof.command+".json")
		if err := os.WriteFile(name, raw, 0600); err != nil {
			return VerifiedRelease{}, err
		}
		options = append(options, "--bundle", name, "--", artifactPath)
		if _, err := runCosign(ctx, policy.Keyless.Cosign, proof.command, options); err != nil {
			return VerifiedRelease{}, err
		}
	}
	return checkSLSA(payload, digest, policy)
}

func VerifyRegistryImage(ctx context.Context, reference string, policy ReleasePolicy) (VerifiedImage, error) {
	host, _, _ := strings.Cut(reference, "/")
	if !imageReference.MatchString(reference) || !strings.ContainsAny(host, ".:") {
		return VerifiedImage{}, errors.New("expected an explicit registry, repository, and immutable @sha256 digest")
	}
	if policy.Key != "" || policy.ProvenanceKey != "" {
		return VerifiedImage{}, errors.New("registry verification requires a keyless policy")
	}
	options, err := policy.Keyless.arguments(false)
	if err != nil {
		return VerifiedImage{}, err
	}
	options = append(options, "--check-claims=true", "--", reference)
	if _, err := runCosign(ctx, policy.Keyless.Cosign, "verify", options); err != nil {
		return VerifiedImage{}, err
	}
	options, err = policy.Keyless.arguments(true)
	if err != nil {
		return VerifiedImage{}, err
	}
	options = append(options, "--type", slsaV1, "--check-claims=true", "--", reference)
	output, err := runCosign(ctx, policy.Keyless.Cosign, "verify-attestation", options)
	if err != nil {
		return VerifiedImage{}, err
	}
	_, digest, _ := strings.Cut(reference, "@sha256:")
	decoder := json.NewDecoder(bytes.NewReader(output))
	var lastErr error
	for {
		var proof json.RawMessage
		if err := decoder.Decode(&proof); err != nil {
			if err != io.EOF {
				return VerifiedImage{}, errors.New("invalid verified Cosign attestation output")
			}
			break
		}
		var dsse envelope
		if ValidateUniqueJSON(proof) != nil || json.Unmarshal(proof, &dsse) != nil || dsse.PayloadType != payloadType {
			return VerifiedImage{}, errors.New("expected verified in-toto DSSE envelopes from Cosign")
		}
		release, err := checkSLSA(dsse.Payload, digest, policy)
		if err == nil {
			return VerifiedImage{Reference: reference, Release: release}, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("Cosign returned no verified provenance")
	}
	return VerifiedImage{}, lastErr
}

func runCosign(ctx context.Context, tool, operation string, arguments []string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, tool, append([]string{operation}, arguments...)...)
	// Keep registry credential discovery, but reject environment overrides of trust and verification.
	command.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin"}
	for _, variable := range []string{"HOME", "USERPROFILE", "DOCKER_CONFIG", "XDG_CONFIG_HOME", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if value, ok := os.LookupEnv(variable); ok {
			command.Env = append(command.Env, variable+"="+value)
		}
	}
	command.WaitDelay = time.Second
	output, diagnostic := boundedCosignOutput{limit: 16 << 20}, boundedCosignOutput{limit: 8 << 10}
	command.Stdout, command.Stderr = &output, &diagnostic
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("cosign %s failed: %w: %s", operation, err, strings.TrimSpace(diagnostic.String()))
	}
	if output.overflow {
		return nil, errors.New("Cosign output exceeds the verification size limit")
	}
	return output.Bytes(), nil
}

type boundedCosignOutput struct {
	bytes.Buffer
	limit    int
	overflow bool
}

func (output *boundedCosignOutput) Write(data []byte) (int, error) {
	size := min(len(data), output.limit-output.Len())
	_, _ = output.Buffer.Write(data[:size])
	output.overflow = output.overflow || size < len(data)
	return len(data), nil
}
