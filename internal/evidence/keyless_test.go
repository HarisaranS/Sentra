package evidence

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestKeylessPolicyRequiresPinnedParameters(t *testing.T) {
	commit := strings.Repeat("a", 40)
	digest := strings.Repeat("b", 64)
	policy := ReleasePolicy{
		Keyless: &KeylessPolicy{}, Builder: "https://build.example.test/sentra", BuildType: "https://build.example.test/go",
		SourceURI: "git+https://source.example.test/sentra", SourceDigest: "gitCommit:" + commit,
	}
	payload := map[string]any{
		"_type": statementType, "predicateType": slsaV1,
		"subject": []subject{{Name: "demo", Digest: map[string]string{"sha256": digest}}},
		"predicate": map[string]any{
			"buildDefinition": map[string]any{
				"buildType": policy.BuildType,
				"resolvedDependencies": []map[string]any{{
					"uri": policy.SourceURI, "digest": map[string]string{"gitCommit": commit},
				}},
				"externalParameters": map[string]any{"workflow": "release"},
			},
			"runDetails": map[string]any{"builder": map[string]any{"id": policy.Builder}},
		},
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checkSLSA(encoded, digest, policy); err == nil {
		t.Fatal("unrecognized external parameters satisfied policy")
	}
	policy.ExternalParameters = json.RawMessage(`{"workflow":"release"}`)
	if _, err := checkSLSA(encoded, digest, policy); err != nil {
		t.Fatal(err)
	}
	if _, err := checkSLSA(encoded, strings.Repeat("0", 64), policy); err == nil {
		t.Fatal("an attestation for a different OCI digest satisfied policy")
	}
}
