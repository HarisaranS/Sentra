package web

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var (
	// Docker performs the final reference validation. This allowlist excludes
	// URLs, whitespace, paths outside the reference grammar, and option tokens.
	dockerReference = regexp.MustCompile(`^([a-z0-9][a-z0-9.-]*(:[0-9]+)?/)?[a-z0-9]+([._-]+[a-z0-9]+)*(/[a-z0-9]+([._-]+[a-z0-9]+)*)*(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(@sha256:[a-f0-9]{64})?$`)
	dockerImageID   = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

func isDockerScan(kind string) bool {
	return kind == "docker-local" || kind == "docker-pull"
}

func exportDockerImage(ctx context.Context, reference string, pull bool) (string, func(), error) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		return "", nil, errors.New("Docker CLI is required on the machine running Sentra.")
	}
	command := func(args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, docker, args...)
		cmd.WaitDelay = 2 * time.Second
		return cmd
	}
	if pull {
		if err := command("image", "pull", "--", reference).Run(); err != nil {
			return "", nil, fmt.Errorf("Docker could not pull %s. Check your registry credentials, network access, and Docker connection.", reference)
		}
	}
	// Save the immutable image ID so a concurrent retag cannot change the
	// archive between inspection and export.
	rawID, err := command("image", "inspect", "--format", "{{.Id}}", "--", reference).Output()
	id := strings.TrimSpace(string(rawID))
	if err != nil || !dockerImageID.MatchString(id) {
		return "", nil, fmt.Errorf("Docker could not inspect %s. Check that the image is local and Sentra can access Docker.", reference)
	}

	dir, err := os.MkdirTemp("", "sentra-docker-")
	if err != nil {
		return "", nil, errors.New("Could not create temporary image storage.")
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	archive := filepath.Join(dir, "image.tar")
	if err := command("image", "save", "--output", archive, "--", id).Run(); err != nil {
		cleanup()
		return "", nil, errors.New("Docker could not export the image. Check Docker access and available temporary disk space.")
	}
	return archive, cleanup, nil
}
