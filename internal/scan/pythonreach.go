package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

var pythonSymbol = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$`)

type pythonCall struct {
	Symbol string `json:"symbol"`
	Path   string `json:"path"`
	Line   int    `json:"line"`
}

// ApplyPythonReachability checks a deliberately narrow class of source-level calls.
func ApplyPythonReachability(ctx context.Context, root, tool string, result *Result) error {
	if result.Vulnerabilities == nil {
		return nil
	}
	versions := make(map[string]string)
	ambiguous := make(map[string]bool)
	for _, pkg := range result.Packages {
		if pkg.Ecosystem != "pypi" {
			continue
		}
		name := normalizePythonName(pkg.Name)
		if versions[name] != "" && versions[name] != pkg.Version {
			ambiguous[name] = true
		}
		versions[name] = pkg.Version
	}
	targets := make(map[string][]int)
	for index, finding := range *result.Vulnerabilities {
		if finding.Package.Ecosystem == "pypi" && !ambiguous[normalizePythonName(finding.Package.Name)] {
			for _, symbol := range finding.PythonSymbols {
				targets[symbol] = append(targets[symbol], index)
			}
		}
	}
	if len(targets) == 0 {
		return nil
	}
	sources := make(map[string]string)
	var size int64
	err := filepath.WalkDir(root, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.IsDir() && name != root {
			switch entry.Name() {
			case "node_modules", "vendor", ".venv", "venv", "site-packages", "__pycache__":
				return filepath.SkipDir
			}
			if strings.HasPrefix(entry.Name(), ".") {
				return filepath.SkipDir
			}
		}
		if !entry.Type().IsRegular() || filepath.Ext(name) != ".py" {
			return nil
		}
		raw, err := readLocal(name, maxSourceBytes)
		if err != nil {
			return fmt.Errorf("read Python source: %w", err)
		}
		size += int64(len(raw))
		if size > 16<<20 || len(sources) >= 10_000 {
			return errors.New("Python reachability input exceeds the analysis size limit")
		}
		relative, err := filepath.Rel(root, name)
		if err != nil {
			return err
		}
		sources[filepath.ToSlash(relative)] = string(raw)
		return nil
	})
	if err != nil || len(sources) == 0 {
		return err
	}
	symbols := make([]string, 0, len(targets))
	for symbol := range targets {
		symbols = append(symbols, symbol)
	}
	data, err := json.Marshal(map[string]any{"symbols": symbols, "sources": sources})
	if err != nil {
		return err
	}
	command := exec.CommandContext(ctx, tool, "-I", "-S", "-c", pythonAST)
	command.Stdin = bytes.NewReader(data)
	command.Dir = os.TempDir()
	var output bytes.Buffer
	command.Stdout = &boundedOutput{buffer: &output, limit: 4 << 20}
	if err := command.Run(); err != nil {
		return fmt.Errorf("isolated Python AST analysis failed: %w", err)
	}
	var evidence struct {
		Calls   []pythonCall `json:"calls"`
		Skipped int          `json:"skipped"`
	}
	if json.Unmarshal(output.Bytes(), &evidence) != nil || evidence.Skipped < 0 || evidence.Skipped > len(sources) {
		return errors.New("invalid Python AST evidence")
	}
	result.SkippedPythonSources = evidence.Skipped
	for _, call := range evidence.Calls {
		_, knownPath := sources[call.Path]
		if !knownPath || call.Line < 1 {
			return errors.New("invalid Python AST call location")
		}
		for _, index := range targets[call.Symbol] {
			item := &(*result.Vulnerabilities)[index]
			if item.Reachability != nil {
				continue
			}
			module, _, _ := strings.Cut(call.Symbol, ".")
			item.Reachability = &Reachability{
				Source: "python-ast", Package: module, Symbol: call.Symbol, Path: call.Path, Line: call.Line,
			}
			item.Risk.addEvidence(10, "Direct top-level Python call to an affected symbol")
		}
	}
	sortByRisk(*result.Vulnerabilities)
	return nil
}

const pythonAST = `
import ast
import json
import sys

request = json.load(sys.stdin)
wanted = set(request["symbols"])
calls = []
skipped = 0

def qualified(node, aliases):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name) and node.id in aliases:
        return ".".join([aliases[node.id], *reversed(parts)])
    return None

for path, source in sorted(request["sources"].items()):
    try:
        module = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        skipped += 1
        continue
    aliases = {}
    for stmt in module.body:
        if isinstance(stmt, ast.Import):
            for name in stmt.names:
                bind = name.asname or name.name.split(".")[0]
                aliases[bind] = name.name if name.asname else bind
        elif isinstance(stmt, ast.ImportFrom) and stmt.level == 0 and stmt.module:
            if any(name.name == "*" for name in stmt.names):
                aliases.clear()
            else:
                for name in stmt.names:
                    aliases[name.asname or name.name] = stmt.module + "." + name.name
        else:
            value = stmt.value if isinstance(stmt, (ast.Expr, ast.Assign, ast.AnnAssign)) else None
            if isinstance(value, ast.Call):
                qualified_name = qualified(value.func, aliases)
                if qualified_name in wanted:
                    calls.append({"symbol": qualified_name, "path": path, "line": value.lineno})
            # Any other statement can introduce bindings or execute unknown code.
            aliases.clear()
json.dump({"calls": calls, "skipped": skipped}, sys.stdout)
`
