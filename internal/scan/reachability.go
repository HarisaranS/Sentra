package scan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type GoReachabilityOptions struct {
	Tool       string
	Database   string
	SourceRoot string
}

func RunGoReachability(ctx context.Context, options GoReachabilityOptions) ([]byte, error) {
	database, err := filepath.Abs(options.Database)
	if err != nil || options.Database == "" {
		return nil, errors.New("a local Go vulnerability database directory is required")
	}
	if info, err := os.Stat(filepath.Join(database, "index", "db.json")); err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("expected index/db.json in the local Go vulnerability database")
	}
	root, err := filepath.Abs(options.SourceRoot)
	if err != nil {
		return nil, err
	}
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		return nil, errors.New("Go source root must be a directory")
	}
	tool, err := exec.LookPath(options.Tool)
	if err != nil {
		return nil, err
	}
	tool, err = filepath.Abs(tool)
	if err != nil {
		return nil, err
	}
	databaseURL := (&url.URL{Scheme: "file", Path: filepath.ToSlash(database)}).String()
	command := exec.CommandContext(ctx, tool, "-mode", "source", "-scan", "symbol", "-json", "-db", databaseURL, "./...")
	command.Dir = root
	command.WaitDelay = time.Second
	// Explicit overrides prevent toolchain, module and checksum lookups.
	overrides := map[string]string{
		"CGO_ENABLED": "0", "GOENV": "off", "GOFLAGS": "", "GOPROXY": "off",
		"GOSUMDB": "off", "GOTELEMETRY": "off", "GOTOOLCHAIN": "local", "GOVCS": "*:off",
	}
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if _, fixed := overrides[name]; !fixed {
			command.Env = append(command.Env, entry)
		}
	}
	for key, value := range overrides {
		command.Env = append(command.Env, key+"="+value)
	}
	var evidence, diagnostic bytes.Buffer
	command.Stdout = &boundedOutput{buffer: &evidence, limit: 32 << 20}
	command.Stderr = &boundedOutput{buffer: &diagnostic, limit: 16 << 10}
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("govulncheck failed: %w: %s", err, strings.TrimSpace(diagnostic.String()))
	}
	output := evidence.Bytes()
	if _, err := readGoCalls(output); err != nil {
		return nil, err
	}
	return output, nil
}

type boundedOutput struct {
	buffer *bytes.Buffer
	limit  int
}

func (output *boundedOutput) Write(data []byte) (int, error) {
	if len(data) > output.limit-output.buffer.Len() {
		return 0, errors.New("govulncheck output exceeds the size limit")
	}
	return output.buffer.Write(data)
}
