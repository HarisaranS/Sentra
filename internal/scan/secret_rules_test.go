package scan

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestCustomSecretRules(t *testing.T) {
	root := t.TempDir()
	config := filepath.Join(t.TempDir(), "rules.json")
	fixtures := map[string]string{
		config:                             `{"rules":[{"id":"example-token","pattern":"DEMO_[A-Z]{4}","path_pattern":"[.]env$"}]}`,
		filepath.Join(root, "service.env"): "# config\nDEMO_ABCD\nDEMO_EFGH\n",
		filepath.Join(root, "ignored.txt"): "DEMO_ABCD\n",
	}
	for file, contents := range fixtures {
		if err := os.WriteFile(file, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, err := WithSecretRules(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	result, err := Directory(ctx, root)
	if err != nil || len(result.Findings) != 2 || result.Findings[0] != (Finding{Rule: "example-token", Path: "service.env", Line: 2}) {
		t.Fatalf("unexpected findings: %+v, %v", result.Findings, err)
	}
	if err := os.WriteFile(config, []byte(`{"rules":[{"id":"github-token","pattern":"DEMO"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := WithSecretRules(ctx, config); err == nil {
		t.Fatal("accepted duplicate built-in rule")
	}
}
