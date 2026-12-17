package scan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
)

var objectID = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

// Staged analyzes the immutable blob IDs captured by one staged diff.
func Staged(ctx context.Context, root string) (Result, error) {
	return scanGitDiff(ctx, root, false, "--cached")
}

// StagedWithSBOM adds dependency context from the captured staging index.
func StagedWithSBOM(ctx context.Context, root string) (Result, error) {
	return scanGitDiff(ctx, root, true, "--cached")
}

// Changes analyzes regular files changed between two immutable commits.
func Changes(ctx context.Context, root, from, to string) (Result, error) {
	return scanGitChanges(ctx, root, from, to, false)
}

// ChangesWithSBOM adds dependency context from the selected target commit.
func ChangesWithSBOM(ctx context.Context, root, from, to string) (Result, error) {
	return scanGitChanges(ctx, root, from, to, true)
}

func scanGitChanges(ctx context.Context, root, from, to string, includeSBOM bool) (Result, error) {
	left, err := resolveCommit(ctx, root, from)
	if err != nil {
		return Result{}, fmt.Errorf("resolve base commit: %w", err)
	}
	right, err := resolveCommit(ctx, root, to)
	if err != nil {
		return Result{}, fmt.Errorf("resolve target commit: %w", err)
	}
	return scanGitDiff(ctx, root, includeSBOM, left, right)
}

func scanGitDiff(ctx context.Context, root string, includeSBOM bool, revisions ...string) (Result, error) {
	result := Result{SchemaVersion: 1, Packages: []Package{}, Findings: []Finding{}}
	args := []string{"diff", "--raw", "-z", "--no-relative", "--no-abbrev",
		"--no-ext-diff", "--no-textconv", "--no-renames", "--diff-filter=ACDMT"}
	args = append(args, revisions...)
	args = append(args, "--")
	diff, oversized, err := gitOutput(ctx, root, 32<<20, args...)
	originalDiff := diff
	if err != nil {
		return Result{}, err
	}
	if oversized {
		return Result{}, errors.New("Git diff exceeds the size limit")
	}
	budget := nestedArchiveBudget{maxZIPScanEntries, maxZIPExpandedBytes}
	var npmChanged, nugetChanged bool
	for len(diff) > 0 {
		header, remainder, ok := bytes.Cut(diff, []byte{0})
		nameBytes, remainder, complete := bytes.Cut(remainder, []byte{0})
		diff = remainder
		fields := strings.Fields(string(header))
		if !ok || !complete || len(fields) != 5 || len(nameBytes) == 0 || !objectID.MatchString(fields[3]) {
			return Result{}, errors.New("invalid Git diff metadata")
		}
		name := string(nameBytes)
		npmChanged = npmChanged || isNPMTreeMetadata(name)
		nugetChanged = nugetChanged || isGitNuGetMetadata(name)
		if !regularGitMode(fields[1]) || excludedPath(name) {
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
	if npmChanged || nugetChanged || includeSBOM && len(originalDiff) > 0 {
		staged := len(revisions) == 1 && revisions[0] == "--cached"
		listArgs := []string{"ls-files", "--full-name", "--stage", "-z", "--", ":/"}
		if !staged {
			listArgs = []string{"ls-tree", "--full-tree", "-r", "-z", revisions[1]}
		}
		tree, oversized, err := gitOutput(ctx, root, 32<<20, listArgs...)
		if err != nil {
			return Result{}, err
		}
		if oversized {
			return Result{}, errors.New("Git snapshot exceeds the size limit")
		}
		if staged {
			currentDiff, oversized, err := gitOutput(ctx, root, 32<<20, args...)
			if err != nil {
				return Result{}, err
			}
			if oversized || !bytes.Equal(currentDiff, originalDiff) {
				return Result{}, errors.New("Git index changed during the scan")
			}
		}
		if npmChanged || nugetChanged {
			var metadata osInventoryMetadata
			err = visitGitSnapshot(tree, staged, func(name, id string) error {
				npm := npmChanged && isNPMTreeMetadata(name)
				nuget := nugetChanged && isGitNuGetMetadata(name)
				if !npm && !nuget {
					return nil
				}
				data, oversized, err := gitOutput(ctx, root, fileLimit(name), "cat-file", "blob", id)
				if err != nil {
					return fmt.Errorf("read Git package metadata %q: %w", name, err)
				}
				if oversized {
					result.SkippedLarge++
					return nil
				}
				return storeGitPackageMetadata(&metadata, name, data, npm, nuget)
			})
			if err != nil {
				return Result{}, err
			}
			if err := addGitPackageMetadata(ctx, &result, &metadata); err != nil {
				return Result{}, err
			}
		}
		if includeSBOM {
			graph, err := gitSnapshotSBOM(ctx, root, tree, staged)
			if err != nil {
				return Result{}, err
			}
			result.sbomVEX = graph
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
	return scanGitSnapshot(ctx, root, tree, false, false)
}

func gitSnapshotSBOM(ctx context.Context, root string, tree []byte, staged bool) (*sbomVEXScope, error) {
	var hasRootLock bool
	if err := visitGitSnapshot(tree, staged, func(name, _ string) error {
		hasRootLock = hasRootLock || name == "package-lock.json" || name == "npm-shrinkwrap.json"
		return nil
	}); err != nil || !hasRootLock {
		return nil, err
	}
	snapshot, err := scanGitSnapshot(ctx, root, tree, staged, true)
	if err != nil {
		return nil, fmt.Errorf("build Git snapshot SBOM: %w", err)
	}
	return snapshot.sbomVEX, nil
}

func scanGitSnapshot(ctx context.Context, root string, tree []byte, staged, packagesOnly bool) (Result, error) {
	result := Result{SchemaVersion: 1, Packages: []Package{}, Findings: []Finding{}}
	budget := nestedArchiveBudget{maxZIPScanEntries, maxZIPExpandedBytes}
	var metadata osInventoryMetadata
	var npmGraph npmSBOMInput
	err := visitGitSnapshot(tree, staged, func(name, id string) error {
		npmMetadata := isNPMTreeMetadata(name)
		nugetMetadata := isGitNuGetMetadata(name)
		if !npmMetadata && excludedPath(name) {
			return nil
		}
		if packagesOnly && !npmMetadata && !nugetMetadata && !isNPMLock(name) && !additionalLockfile(name) &&
			!isGoVendor(name) && !isPythonMetadata(name) && !isNestedPackageArchive(name) {
			return nil
		}
		data, oversized, err := gitOutput(ctx, root, treeFileLimit(name), "cat-file", "blob", id)
		if err != nil {
			return fmt.Errorf("committed file %q: %w", name, err)
		}
		npmGraph.observe(name, data, oversized)
		if !oversized && (npmMetadata || nugetMetadata) {
			if err := storeGitPackageMetadata(&metadata, name, data, npmMetadata, nugetMetadata); err != nil {
				return err
			}
			if installedNPMName(name) != "" {
				return nil
			}
		}
		return budget.scanFile(ctx, name, data, oversized, &result)
	})
	if err != nil {
		return Result{}, err
	}
	if err := addGitPackageMetadata(ctx, &result, &metadata); err != nil {
		return Result{}, err
	}
	npmGraph.apply(&result, false)
	return result, nil
}

func isGitNuGetMetadata(name string) bool {
	return !excludedPath(name) && (isNuGetCacheMetadata(name) || isNuGetCacheDiscoveryMetadata(name))
}

func storeGitPackageMetadata(metadata *osInventoryMetadata, name string, data []byte, npm, nuget bool) error {
	if npm {
		if err := metadata.npm.store(name, data); err != nil {
			return err
		}
	}
	if nuget {
		return metadata.store(name, data)
	}
	return nil
}

func addGitPackageMetadata(ctx context.Context, result *Result, metadata *osInventoryMetadata) error {
	if err := metadata.npm.addTo(ctx, result); err != nil {
		return err
	}
	return addNuGetCacheInventory(ctx, result, func(name string) []byte { return metadata.files[name] },
		slices.Sorted(maps.Keys(metadata.files)))
}

func regularGitMode(mode string) bool {
	return mode == "100644" || mode == "100755"
}

func visitGitSnapshot(tree []byte, index bool, visit func(name, id string) error) error {
	for len(tree) > 0 {
		entry, remainder, complete := bytes.Cut(tree, []byte{0})
		tree = remainder
		header, filename, found := bytes.Cut(entry, []byte{'\t'})
		fields := strings.Fields(string(header))
		if !complete || !found || len(filename) == 0 || len(fields) != 3 {
			return errors.New("invalid Git snapshot entry")
		}
		kind, id := fields[1], fields[2]
		if index {
			if fields[2] != "0" {
				continue
			}
			kind, id = "blob", fields[1]
		}
		if !objectID.MatchString(id) {
			return errors.New("invalid Git snapshot object ID")
		}
		if kind == "blob" && regularGitMode(fields[0]) {
			if err := visit(string(filename), id); err != nil {
				return err
			}
		}
	}
	return nil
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
