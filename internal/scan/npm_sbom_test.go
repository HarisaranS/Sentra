package scan

import (
	"strings"
	"testing"
)

func TestArtifactNPMLockSelection(t *testing.T) {
	const fixture = `{"lockfileVersion":3,"packages":{"":{"name":"fixture","version":"1.0.0"}}}`
	for _, test := range []struct {
		name  string
		paths []string
		want  string
	}{
		{"one nested", []string{"app/package-lock.json"}, "app/package-lock.json"},
		{"nested shrinkwrap", []string{"app/npm-shrinkwrap.json", "app/package-lock.json"}, "app/npm-shrinkwrap.json"},
		{"ambiguous", []string{"app/package-lock.json", "other/package-lock.json"}, ""},
		{"root resets ambiguity", []string{"app/package-lock.json", "other/package-lock.json", "package-lock.json"}, "package-lock.json"},
		{"root wins in reverse order", []string{"npm-shrinkwrap.json", "app/package-lock.json", "package-lock.json"}, "npm-shrinkwrap.json"},
		{"nested archive syntax", []string{"bundle.jar!/app/package-lock.json"}, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			var input npmSBOMInput
			for _, path := range test.paths {
				input.observeArtifact(path, []byte(fixture), false)
			}
			var result Result
			input.apply(&result, true)
			if input.source != test.want || (result.SBOMGraph() != nil) != (test.want != "") {
				t.Fatalf("selected %q, want %q, observed %s", input.source, test.want, strings.Join(test.paths, ", "))
			}
		})
	}
}
