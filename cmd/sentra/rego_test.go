package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestRegoEvaluatesCapturedPolicy(t *testing.T) {
	root := t.TempDir()
	policy := filepath.Join(root, "gate.rego")
	if err := os.WriteFile(policy, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	executable := filepath.Join(root, "opa")
	script := `#!/bin/sh
set -eu
if [ "$1" = capabilities ]; then
    printf replacement > ` + strconv.Quote(policy) + `
    printf '%s' '{"builtins":[{"name":"count"}]}'
    exit 0
fi
while [ "$1" != --data ]; do shift; done
[ "$(/bin/cat "$2")" = original ]
printf true
`
	if err := os.WriteFile(executable, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	allowed, err := evaluateRego(context.Background(), executable, policy, struct{}{})
	if err != nil || !allowed {
		t.Fatalf("captured policy was not evaluated: allowed=%t, error=%v", allowed, err)
	}
}
