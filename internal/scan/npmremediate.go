package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"
)

type NPMProposalOptions struct {
	Project  string
	Package  string
	NPM      string
	Cache    string
	Output   string
	Advisory AdvisoryOptions
}

var npmPackageName = regexp.MustCompile(`^(?:@[a-z0-9._-]+/)?[a-z0-9][a-z0-9._-]*$`)
var registrySelector = regexp.MustCompile(`^[v0-9*xX~^<>=. |+\-][0-9A-Za-z*xX~^<>=. |+\-]*$`)

func GenerateNPMProposal(ctx context.Context, options NPMProposalOptions) (DependencyUpgrade, error) {
	if options.Project == "" || options.Output == "" || options.Cache == "" ||
		options.Advisory.Path == "" || !npmPackageName.MatchString(options.Package) {
		return DependencyUpgrade{}, errors.New("expected a project, registry package, advisory database, local cache, and output directory")
	}
	if _, err := os.Lstat(options.Output); !errors.Is(err, os.ErrNotExist) {
		return DependencyUpgrade{}, errors.New("proposal output must be absent")
	}
	cache, err := filepath.Abs(options.Cache)
	if err != nil {
		return DependencyUpgrade{}, err
	}
	if info, err := os.Stat(cache); err != nil || !info.IsDir() {
		return DependencyUpgrade{}, errors.New("npm cache must be an existing directory")
	}
	manifest, _, _, err := readRemediationTarget(options.Project, "package.json")
	if err != nil {
		return DependencyUpgrade{}, err
	}
	lock, _, _, err := readRemediationTarget(options.Project, "package-lock.json")
	if err != nil {
		return DependencyUpgrade{}, err
	}
	project, group, err := readNPMManifest(manifest, options.Package)
	if err != nil {
		return DependencyUpgrade{}, err
	}
	metadata, err := readRegistryLock(lock)
	if err != nil {
		return DependencyUpgrade{}, err
	}
	dependency, found := metadata.Packages["node_modules/"+options.Package]
	if !found {
		return DependencyUpgrade{}, errors.New("direct package is missing from the lockfile")
	}
	baseline, err := npmPackages(lock, "package-lock.json")
	if err != nil {
		return DependencyUpgrade{}, err
	}
	before := Result{Packages: baseline}
	if err := MatchAdvisoriesContext(ctx, &before, options.Advisory); err != nil {
		return DependencyUpgrade{}, err
	}
	candidates, err := planDependencyUpgrades(ctx, before, options.Advisory)
	if err != nil {
		return DependencyUpgrade{}, err
	}
	var selected DependencyUpgrade
	for _, candidate := range candidates {
		if candidate.Package.Name == options.Package && candidate.Package.Version == dependency.Version {
			selected = candidate
			break
		}
	}
	if selected.Version == "" {
		return DependencyUpgrade{}, errors.New("no higher direct dependency candidate cleared the current advisory snapshot")
	}
	project[group].(map[string]any)[options.Package] = selected.Version
	updatedManifest, err := json.MarshalIndent(project, "", "  ")
	if err != nil {
		return DependencyUpgrade{}, err
	}
	updatedManifest = append(updatedManifest, '\n')
	work, err := os.MkdirTemp("", "sentra-npm-resolve-*")
	if err != nil {
		return DependencyUpgrade{}, err
	}
	defer os.RemoveAll(work)
	if err := os.WriteFile(filepath.Join(work, "package.json"), updatedManifest, 0600); err != nil {
		return DependencyUpgrade{}, err
	}
	if err := os.WriteFile(filepath.Join(work, "package-lock.json"), lock, 0600); err != nil {
		return DependencyUpgrade{}, err
	}
	if err := resolveCachedNPM(ctx, options.NPM, work, cache); err != nil {
		return DependencyUpgrade{}, err
	}
	resolvedManifest, err := readLocal(filepath.Join(work, "package.json"), maxSourceBytes)
	if err != nil {
		return DependencyUpgrade{}, err
	}
	var actual map[string]any
	decoder := json.NewDecoder(bytes.NewReader(resolvedManifest))
	decoder.UseNumber()
	if decoder.Decode(&actual) != nil || !reflect.DeepEqual(project, actual) {
		return DependencyUpgrade{}, errors.New("npm unexpectedly changed manifest metadata")
	}
	newLock, err := readLocal(filepath.Join(work, "package-lock.json"), maxLockBytes)
	if err != nil {
		return DependencyUpgrade{}, err
	}
	resolved, err := readRegistryLock(newLock)
	if err != nil {
		return DependencyUpgrade{}, err
	}
	if resolved.Packages["node_modules/"+options.Package].Version != selected.Version {
		return DependencyUpgrade{}, errors.New("npm did not resolve the selected package version")
	}
	packages, err := npmPackages(newLock, "package-lock.json")
	if err != nil {
		return DependencyUpgrade{}, err
	}
	after := Result{Packages: packages}
	if err := MatchAdvisoriesContext(ctx, &after, options.Advisory); err != nil {
		return DependencyUpgrade{}, err
	}
	if after.AdvisoryDigest != before.AdvisoryDigest {
		return DependencyUpgrade{}, errors.New("advisory snapshot changed during the proposal")
	}
	if err := noIntroducedNPMAffected(options.Package, dependency.Version, *before.Vulnerabilities, *after.Vulnerabilities); err != nil {
		return DependencyUpgrade{}, err
	}
	if err := publishNPMProposal(ctx, options.Output, updatedManifest, newLock); err != nil {
		return DependencyUpgrade{}, err
	}
	return selected, nil
}

func readNPMManifest(raw []byte, target string) (map[string]any, string, error) {
	var doc map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&doc) != nil || doc == nil {
		return nil, "", errors.New("invalid npm project manifest")
	}
	for _, key := range []string{"workspaces", "overrides", "bundledDependencies", "bundleDependencies", "resolutions", "config"} {
		if _, present := doc[key]; present {
			return nil, "", fmt.Errorf("npm proposals do not support manifest field %q", key)
		}
	}
	var group string
	for _, field := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
		value, found := doc[field]
		if !found {
			continue
		}
		dependencies, ok := value.(map[string]any)
		if !ok {
			return nil, "", errors.New("invalid npm dependency map")
		}
		for name, value := range dependencies {
			selector, ok := value.(string)
			if !npmPackageName.MatchString(name) || !ok || !registrySelector.MatchString(selector) {
				return nil, "", errors.New("npm proposals require registry semver dependency selectors")
			}
			if name == target {
				if group != "" || field == "peerDependencies" {
					return nil, "", errors.New("package belongs to multiple scopes or is a peer dependency")
				}
				group = field
			}
		}
	}
	if group == "" {
		return nil, "", errors.New("npm proposals require a direct dependency")
	}
	return doc, group, nil
}

type registryLock struct {
	Version  int `json:"lockfileVersion"`
	Packages map[string]struct {
		Version string `json:"version"`
		Origin  string `json:"resolved"`
		Link    bool   `json:"link"`
	} `json:"packages"`
}

func readRegistryLock(raw []byte) (registryLock, error) {
	var lock registryLock
	if json.Unmarshal(raw, &lock) != nil || (lock.Version != 2 && lock.Version != 3) || lock.Packages == nil {
		return lock, errors.New("npm proposals require a version 2 or 3 lockfile")
	}
	for location, pkg := range lock.Packages {
		if location == "" {
			continue
		}
		uri, err := url.Parse(pkg.Origin)
		_, versionOK := parseSemver(pkg.Version)
		if !strings.HasPrefix(location, "node_modules/") || pkg.Link || !versionOK ||
			err != nil || uri.Scheme != "https" || uri.Host != "registry.npmjs.org" ||
			uri.User != nil || uri.RawQuery != "" || uri.Fragment != "" || !strings.HasSuffix(uri.Path, ".tgz") {
			return lock, errors.New("lockfile contains a package from outside the supported public npm registry")
		}
	}
	return lock, nil
}

func resolveCachedNPM(ctx context.Context, npm, work, cache string) error {
	tool, err := exec.LookPath(npm)
	if err != nil {
		return err
	}
	tool, err = filepath.Abs(tool)
	if err != nil {
		return err
	}
	userConfig := filepath.Join(work, ".sentra-user.npmrc")
	globalConfig := filepath.Join(work, ".sentra-global.npmrc")
	for _, filename := range []string{userConfig, globalConfig} {
		if err := os.WriteFile(filename, nil, 0600); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, tool, "install", "--offline", "--ignore-scripts", "--no-audit", "--no-fund",
		"--package-lock-only", "--workspaces=false", "--registry=https://registry.npmjs.org/", "--cache="+cache,
		"--userconfig="+userConfig, "--globalconfig="+globalConfig, "--git="+filepath.Join(work, "git-disabled"))
	command.Dir = work
	command.Env = []string{"PATH=" + filepath.Dir(tool) + string(os.PathListSeparator) + "/usr/bin:/bin", "HOME=" + work, "CI=true", "LC_ALL=C"}
	command.WaitDelay = time.Second
	var stdout, stderr bytes.Buffer
	command.Stdout = &boundedOutput{buffer: &stdout, limit: 32 << 10}
	command.Stderr = &boundedOutput{buffer: &stderr, limit: 32 << 10}
	if err := command.Run(); err != nil {
		return fmt.Errorf("isolated offline npm resolution failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func noIntroducedNPMAffected(name, oldVersion string, before, after []Vulnerability) error {
	type match struct{ ID, Name, Version string }
	existing := make(map[match]bool)
	for _, item := range before {
		existing[match{item.ID, item.Package.Name, item.Package.Version}] = true
	}
	for _, item := range after {
		if (item.Package.Name == name && item.Package.Version == oldVersion) ||
			!existing[match{item.ID, item.Package.Name, item.Package.Version}] {
			return errors.New("proposed lockfile retains the vulnerable target or introduces a known advisory match")
		}
	}
	return nil
}

func publishNPMProposal(ctx context.Context, output string, manifest, lock []byte) error {
	directory, err := os.MkdirTemp(filepath.Dir(output), ".sentra-npm-proposal-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(directory)
	for name, data := range map[string][]byte{"package.json": manifest, "package-lock.json": lock} {
		if err := os.WriteFile(filepath.Join(directory, name), data, 0600); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := os.Lstat(output); !errors.Is(err, os.ErrNotExist) {
		return errors.New("proposal destination already exists")
	}
	return os.Rename(directory, output)
}
