package scan

import (
	"slices"
	"strings"
	"testing"
)

func TestPNPMWorkspaceGlobAlternatives(t *testing.T) {
	patterns, err := readVMWorkspacePatterns([]byte(`
packages:
  - '{apps,packages/{runtime,tools}}/**/lib[!0-2]'
  - '!packages/{runtime,tools}/legacy/**'
`))
	if err != nil || len(patterns) != 5 {
		t.Fatalf("unexpected patterns: %+v, %v", patterns, err)
	}
	for _, fixture := range []struct {
		name     string
		expected bool
	}{
		{"apps/lib3", true},
		{"packages/runtime/lib9", true},
		{"packages/tools/nested/libz", true},
		{"packages/runtime/legacy/lib9", false},
		{"packages/runtime/lib1", false},
		{"packages/tools/.hidden/lib9", false},
		{"unrelated/libz", false},
	} {
		included, excluded := false, false
		for _, pattern := range patterns {
			if vmWorkspaceMatches(pattern, strings.Split(fixture.name, "/"), false) {
				included = included || !pattern.exclude
				excluded = excluded || pattern.exclude
			}
		}
		if (included && !excluded) != fixture.expected {
			t.Errorf("unexpected membership for %q", fixture.name)
		}
	}
}

func TestPNPMWorkspaceBraceExpansionIsBounded(t *testing.T) {
	_, err := readVMWorkspacePatterns([]byte("packages: ['" + strings.Repeat("{a,b}", 9) + "']"))
	if err == nil {
		t.Fatal("accepted a workspace pattern with too many brace expansions")
	}
}

func TestPNPMWorkspaceBraceRanges(t *testing.T) {
	got, err := expandWorkspaceBraces("packages/{03..01..2}/{a..b}", 16)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	want := []string{"packages/01/a", "packages/01/b", "packages/03/a", "packages/03/b"}
	if !slices.Equal(got, want) {
		t.Fatalf("expanded range: got %v, want %v", got, want)
	}
}

func TestPNPMWorkspaceExtglobOperators(t *testing.T) {
	for _, fixture := range []struct {
		pattern string
		yes, no string
	}{
		{"packages/@(web|api)", "packages/web", "packages/worker"},
		{"packages/web?(-legacy)", "packages/web-legacy", "packages/web-next"},
		{"packages/+(ab|cd)", "packages/abcdab", "packages/abx"},
		{"packages/web*(-v1|-v2)", "packages/web-v1-v2", "packages/web-v3"},
		{"packages/!(legacy|test)", "packages/web", "packages/legacy"},
		{"packages/@(web|+(ab|cd))", "packages/cdab", "packages/worker"},
		{"!(legacy|test)", "web", "legacy"},
		{"packages/!(*-test).js", "packages/web.js", "packages/web-test.js"},
		{"packages/!(foo).js", "packages/bar.js", "packages/foobar.js"},
		{"packages/@(.hidden|hidden)", "packages/.hidden", "packages/.other"},
		{"packages/!(foo)*", "packages/.hidden", "packages/fooz"},
		{"packages/[.a]*", "packages/.hidden", "packages/b"},
		{"packages/[[:alpha:]][[:digit:]]", "packages/z2", "packages/zz"},
		{"packages/!(legacy|test)", "packages/.hidden", "packages/legacy-next"},
	} {
		patterns, err := readVMWorkspacePatterns([]byte("packages: ['" + fixture.pattern + "']"))
		if err != nil || len(patterns) != 1 || patterns[0].exclude {
			t.Fatalf("%q: unexpected compiled patterns: %+v, %v", fixture.pattern, patterns, err)
		}
		if !vmWorkspaceMatches(patterns[0], strings.Split(fixture.yes, "/"), false) ||
			vmWorkspaceMatches(patterns[0], strings.Split(fixture.no, "/"), false) {
			t.Errorf("%q: unexpected match for %q or %q", fixture.pattern, fixture.yes, fixture.no)
		}
	}
}
