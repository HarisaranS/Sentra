package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGoTraceMatchesExactVersionAndSourceMode(t *testing.T) {
	data := `{"config":{"protocol_version":"v1.0.0","scanner_name":"govulncheck","scan_mode":"source","scan_level":"symbol"}}
{"finding":{"osv":"GO-2026-1","trace":[{"module":"example.com/lib","version":"v1.2.3","package":"example.com/lib","function":"Transform"},{"module":"example.com/app","package":"example.com/app","function":"main"}]}}
{"finding":{"osv":"GO-2026-2","trace":[{"module":"example.com/lib","version":"v1.2.3","package":"example.com/lib"}]}}`
	filename := filepath.Join(t.TempDir(), "calls.json")
	if err := os.WriteFile(filename, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	matches := []Vulnerability{
		{ID: "GO-2026-1", Package: Package{Ecosystem: "go", Name: "example.com/lib", Version: "1.2.3"}, Risk: Risk{Score: 55}},
		{ID: "GO-2026-1", Package: Package{Ecosystem: "go", Name: "example.com/lib", Version: "1.2.4"}, Risk: Risk{Score: 55}},
		{ID: "GO-2026-2", Package: Package{Ecosystem: "go", Name: "example.com/lib", Version: "1.2.3"}, Risk: Risk{Score: 55}},
	}
	result := Result{Vulnerabilities: &matches}
	if err := ApplyGovulncheck(&result, CorrelationSource{Path: filename}); err != nil {
		t.Fatal(err)
	}
	if matches[0].Risk.Score != 70 || matches[0].Reachability == nil || matches[0].Reachability.Symbol != "Transform" ||
		matches[1].Reachability != nil || matches[2].Reachability != nil {
		t.Fatalf("incorrect reachability correlation: %+v", matches)
	}
	if _, err := readGoCalls([]byte(strings.Replace(data, `"source"`, `"binary"`, 1))); err == nil {
		t.Fatal("binary symbol evidence accepted as a source call trace")
	}
}
