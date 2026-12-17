package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

type limitedOutput struct{ buffer bytes.Buffer }

func (out *limitedOutput) Write(data []byte) (int, error) {
	if len(data) > (1<<20)-out.buffer.Len() {
		return 0, errors.New("OPA output exceeds 1 MiB")
	}
	return out.buffer.Write(data)
}

func evaluateRego(ctx context.Context, executable, module string, report any) (bool, error) {
	if !filepath.IsAbs(executable) || filepath.Ext(module) != ".rego" {
		return false, errors.New("Rego requires an absolute path to trusted OPA and a .rego policy file")
	}
	policy, err := readPublisherFile(module, 1<<20, false)
	if err != nil {
		return false, errors.New("Rego policy must be a regular file at most 1 MiB")
	}
	input, err := json.Marshal(report)
	if err != nil {
		return false, err
	}
	if len(input) > 16<<20 {
		return false, errors.New("Rego input exceeds 16 MiB")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	run := func(stdin []byte, arguments ...string) ([]byte, error) {
		command := exec.CommandContext(ctx, executable, arguments...)
		command.Env = []string{"LANG=C", "OPA_TELEMETRY=false"}
		command.Stdin = bytes.NewReader(stdin)
		var output limitedOutput
		command.Stdout = &output
		if err := command.Run(); err != nil {
			return nil, fmt.Errorf("OPA %s failed: %w", arguments[0], err)
		}
		return output.buffer.Bytes(), nil
	}
	raw, err := run(nil, "capabilities", "--current")
	if err != nil {
		return false, err
	}
	var capabilities map[string]json.RawMessage
	var builtins []json.RawMessage
	if json.Unmarshal(raw, &capabilities) != nil || json.Unmarshal(capabilities["builtins"], &builtins) != nil || len(builtins) == 0 {
		return false, errors.New("OPA did not return valid evaluator capabilities")
	}
	safe := make([]json.RawMessage, 0, len(builtins))
	for _, builtin := range builtins {
		var decl struct{ Name string }
		if json.Unmarshal(builtin, &decl) != nil || decl.Name == "" {
			return false, errors.New("OPA returned an invalid built-in declaration")
		}
		switch decl.Name {
		case "http.send", "net.lookup_ip_addr", "print", "trace", "opa.runtime":
		default:
			safe = append(safe, builtin)
		}
	}
	capabilities["allow_net"] = json.RawMessage("[]")
	capabilities["builtins"], _ = json.Marshal(safe)
	raw, _ = json.Marshal(capabilities)
	dir, err := os.MkdirTemp("", "sentra-rego-")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "capabilities.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		return false, err
	}
	policyPath := filepath.Join(dir, "policy.rego")
	if err := os.WriteFile(policyPath, policy, 0600); err != nil {
		return false, err
	}
	raw, err = run(input, "eval", "--format=raw", "--stdin-input", "--strict-builtin-errors",
		"--capabilities", path, "--data", policyPath, "data.sentra.allow")
	if err != nil {
		return false, err
	}
	switch string(bytes.TrimSpace(raw)) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, errors.New("Rego must define a boolean data.sentra.allow decision")
	}
}
