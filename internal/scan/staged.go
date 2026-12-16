package scan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

var objectID = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

// Staged analyzes the immutable blob IDs captured by one staged diff.
func Staged(ctx context.Context, root string) (Result, error) {
	return scanGitDiff(ctx, root, "--cached")
}

// Changes analyzes regular files changed between two immutable commits.
func Changes(ctx context.Context, root, from, to string) (Result, error) {
	left, err := resolveCommit(ctx, root, from)
	if err != nil {
		return Result{}, fmt.Errorf("resolve base commit: %w", err)
	}
	right, err := resolveCommit(ctx, root, to)
	if err != nil {
		return Result{}, fmt.Errorf("resolve target commit: %w", err)
	}
	return scanGitDiff(ctx, root, left, right)
}

func scanGitDiff(ctx context.Context, root string, revisions ...string) (Result, error) {
	result := Result{SchemaVersion: 1, Packages: []Package{}, Findings: []Finding{}}
	args := []string{"diff", "--raw", "-z", "--no-relative", "--no-abbrev",
		"--no-ext-diff", "--no-textconv", "--no-renames", "--diff-filter=ACMT"}
	args = append(args, revisions...)
	diff, oversized, err := gitOutput(ctx, root, 32<<20, append(args, "--")...)
	if err != nil {
		return Result{}, err
	}
	if oversized {
		return Result{}, errors.New("Git diff exceeds the size limit")
	}
	budget := nestedArchiveBudget{maxZIPScanEntries, maxZIPExpandedBytes}
	for len(diff) > 0 {
		header, remainder, ok := bytes.Cut(diff, []byte{0})
		nameBytes, remainder, complete := bytes.Cut(remainder, []byte{0})
		diff = remainder
		fields := strings.Fields(string(header))
		if !ok || !complete || len(fields) != 5 || len(nameBytes) == 0 || !objectID.MatchString(fields[3]) {
			return Result{}, errors.New("invalid Git diff metadata")
		}
		name := string(nameBytes)
		if fields[1] != "100644" && fields[1] != "100755" || excludedPath(name) {
			continue
		}
		data, oversized, err := gitOutput(ctx, root, treeFileLimit(name), "cat-file", "blob", fields[3])
		if err != nil {
			return Result{}, fmt.Errorf("changed file %q: %w", name, err)
		}
		if err := budget.scanFile(ctx, name, data, oversized, &result); err != nil {
			return Result{}, err
		}
	}
	return result, nil
}

func gitOutput(ctx context.Context, root string, limit int64, args ...string) ([]byte, bool, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	command := exec.CommandContext(ctx, "git", append([]string{"--no-pager", "--no-replace-objects", "-c", "core.fsmonitor=false", "-C", root}, args...)...)
	for _, item := range os.Environ() {
		name, _, _ := strings.Cut(item, "=")
		if !strings.HasPrefix(name, "GIT_") {
			command.Env = append(command.Env, item)
		}
	}
	command.Env = append(command.Env, "GIT_ALLOW_PROTOCOL=", "GIT_NO_LAZY_FETCH=1", "GIT_OPTIONAL_LOCKS=0")
	stdout, err := command.StdoutPipe()
	if err != nil {
		return nil, false, err
	}
	if err := command.Start(); err != nil {
		return nil, false, err
	}
	result, readErr := io.ReadAll(io.LimitReader(stdout, limit+1))
	oversized := int64(len(result)) > limit
	if oversized || readErr != nil {
		cancel()
	}
	waitErr := command.Wait()
	if readErr != nil {
		return nil, false, readErr
	}
	if err := ctx.Err(); err != nil && !oversized {
		return nil, false, err
	}
	if oversized {
		return nil, true, nil
	}
	if waitErr != nil {
		return nil, false, fmt.Errorf("git %s failed: %w", args[0], waitErr)
	}
	return result, false, nil
}

// Repository inventories Git blobs at a commit, independent of the worktree.
func Repository(ctx context.Context, root, ref string) (Result, error) {
	commit, err := resolveCommit(ctx, root, ref)
	if err != nil {
		return Result{}, err
	}
	tree, oversized, err := gitOutput(ctx, root, 32<<20, "ls-tree", "-r", "-z", commit)
	if err != nil {
		return Result{}, err
	}
	if oversized {
		return Result{}, errors.New("Git tree exceeds the size limit")
	}
	result := Result{SchemaVersion: 1, Packages: []Package{}, Findings: []Finding{}}
	budget := nestedArchiveBudget{maxZIPScanEntries, maxZIPExpandedBytes}
	for len(tree) > 0 {
		entry, remainder, complete := bytes.Cut(tree, []byte{0})
		tree = remainder
		header, filename, found := bytes.Cut(entry, []byte{'\t'})
		fields := strings.Fields(string(header))
		if !complete || !found || len(fields) != 3 || !objectID.MatchString(fields[2]) {
			return Result{}, errors.New("invalid Git tree entry")
		}
		name := string(filename)
		if fields[1] != "blob" || (fields[0] != "100644" && fields[0] != "100755") || excludedPath(name) {
			continue
		}
		data, oversized, err := gitOutput(ctx, root, treeFileLimit(name), "cat-file", "blob", fields[2])
		if err != nil {
			return Result{}, fmt.Errorf("committed file %q: %w", name, err)
		}
		if err := budget.scanFile(ctx, name, data, oversized, &result); err != nil {
			return Result{}, err
		}
	}
	return result, nil
}

func resolveCommit(ctx context.Context, root, ref string) (string, error) {
	value, oversized, err := gitOutput(ctx, root, 128, "rev-parse", "--verify", "--end-of-options", ref+"^{commit}")
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(value))
	if oversized || !objectID.MatchString(id) {
		return "", errors.New("unexpected Git commit identifier")
	}
	return id, nil
}
