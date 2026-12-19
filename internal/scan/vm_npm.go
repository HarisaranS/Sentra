package scan

import (
	"context"
	"errors"
	"path"
	"regexp"
	"slices"
	"strings"
)

var vmNPMRoots = []string{
	"node_modules", "app/node_modules", "opt/app/node_modules", "srv/app/node_modules",
	"workspace/node_modules", "home/node/app/node_modules", "usr/local/lib/node_modules", "usr/lib/node_modules",
}

// Virtual store keys can encode scoped names, peers, and a hashed suffix.
var vmStoreComponent = regexp.MustCompile(`^[A-Za-z0-9._@+-]{1,255}$`)

var pnpmVirtualStoreKey = regexp.MustCompile(`^@?[a-z0-9][A-Za-z0-9+._@-]*@[A-Za-z0-9+._@-]+$`)

func normalizeVMStorePaths(stores []string) ([]string, error) {
	return normalizeVMInventoryPaths(stores, "pnpm store")
}

func normalizeVMInventoryPaths(stores []string, label string) ([]string, error) {
	if len(stores) > 32 {
		return nil, errors.New("VM scanning accepts at most 32 custom paths per cache type")
	}
	paths := make([]string, 0, len(stores))
	for _, store := range stores {
		name := strings.TrimPrefix(store, "/")
		if name == "" || len(name) > 4096 || path.Clean(name) != name {
			return nil, errors.New(label + " must be a canonical path inside the VM filesystem")
		}
		for _, component := range strings.Split(name, "/") {
			if !vmStoreComponent.MatchString(component) || component == "." || component == ".." {
				return nil, errors.New(label + " contains an unsupported path component")
			}
		}
		paths = append(paths, name)
	}
	return paths, nil
}

// vmProjectStore reads a literal pnpm setting without interpreting npmrc credentials,
// substitutions, or other directives.
func vmProjectStore(project string, config []byte) string {
	var configured string
	for line := range strings.SplitSeq(string(config), "\n") {
		key, value, found := strings.Cut(line, "=")
		if found && strings.TrimSpace(key) == "virtual-store-dir" {
			configured = strings.TrimSpace(value)
		}
	}
	if len(configured) >= 2 &&
		((configured[0] == '"' && configured[len(configured)-1] == '"') ||
			(configured[0] == '\'' && configured[len(configured)-1] == '\'')) {
		configured = configured[1 : len(configured)-1]
	}
	return resolveVMConfigPath(project, configured)
}

func resolveVMConfigPath(project, configured string) string {
	if configured == "" {
		return ""
	}
	// Validate components before cleaning so substitution and shell syntax
	// cannot disappear when a later ".." removes a component.
	for _, component := range strings.Split(strings.TrimPrefix(configured, "/"), "/") {
		if !vmStoreComponent.MatchString(component) {
			return ""
		}
	}
	if !strings.HasPrefix(configured, "/") {
		configured = path.Join(project, configured)
	} else {
		configured = path.Clean(strings.TrimPrefix(configured, "/"))
	}
	paths, err := normalizeVMInventoryPaths([]string{configured}, "cache path")
	if err != nil {
		return ""
	}
	return paths[0]
}

const pnpmWorkspaceMarker = "pnpm-workspace.yaml"

func isVMNPMLockMarker(name string) bool {
	return name == path.Base(name) && isNPMLock(name)
}

func isVMAdditionalLockfile(name string) bool {
	switch name {
	case "bun.lock", "deno.lock", "Package.resolved", "yarn.lock", "pnpm-lock.yaml", "pubspec.lock", "packages.config", "packages.lock.json", "project.assets.json", "Cargo.lock", "composer.lock", "Gemfile.lock", "gradle.lockfile", "buildscript-gradle.lockfile", "uv.lock", "poetry.lock", "Pipfile.lock", "requirements.txt":
		return true
	default:
		return vmStoreComponent.MatchString(name) && (isPylockName(name) || strings.HasSuffix(name, ".deps.json"))
	}
}

func isVMInventoryMarker(name string) bool {
	return name == pnpmWorkspaceMarker || name == "package.json" ||
		isVMNPMLockMarker(name) || isVMAdditionalLockfile(name) || strings.EqualFold(name, nugetConfigName)
}

func isVMApplicationFile(dir, name string) bool {
	if !vmStoreComponent.MatchString(name) || name == "." || name == ".." {
		return false
	}
	filename := path.Join(dir, name)
	return isVMInventoryMarker(name) || isGoVendor(filename) || isLegacyGradleLockfile(filename) ||
		isComposerInventory(filename) || isCondaInventory(filename)
}

type vmApplicationFiles struct {
	workspaces, configs, lockfiles, npmProjects []string
}

// Discovery visits a bounded set of directories for package-manager metadata.
func discoverVMApplicationFiles(ctx context.Context, list func(string) ([]string, error)) (vmApplicationFiles, error) {
	var discovered vmApplicationFiles
	const maxDirectories, maxDepth = 128, 5
	type entry struct {
		name  string
		depth int
	}
	queue := []entry{{".", 0}}
	for index := 0; index < len(queue); index++ {
		if err := ctx.Err(); err != nil {
			return vmApplicationFiles{}, err
		}
		dir := queue[index]
		names, err := list(dir.name)
		if err != nil {
			return vmApplicationFiles{}, err
		}
		slices.Sort(names)
		for _, name := range names {
			if !vmStoreComponent.MatchString(name) || name == "." || name == ".." {
				continue
			}
			filename := path.Join(dir.name, name)
			if isVMNPMLockMarker(name) || isVMAdditionalLockfile(name) || isGoVendor(filename) || isLegacyGradleLockfile(filename) || isComposerInventory(filename) || isCondaInventory(filename) {
				discovered.lockfiles = append(discovered.lockfiles, filename)
			}
			if name == "package.json" {
				discovered.npmProjects = append(discovered.npmProjects, dir.name)
			}
			if name == pnpmWorkspaceMarker {
				discovered.workspaces = append(discovered.workspaces, dir.name)
			}
			if strings.EqualFold(name, nugetConfigName) {
				discovered.configs = append(discovered.configs, path.Join(dir.name, name))
			}
		}
		if dir.depth >= maxDepth {
			continue
		}
		for _, base := range names {
			if len(queue) == maxDirectories {
				break
			}
			if !vmStoreComponent.MatchString(base) || strings.HasPrefix(base, ".") ||
				base == "node_modules" || isVMApplicationFile(dir.name, base) {
				continue
			}
			name := path.Join(dir.name, base)
			switch name {
			case "boot", "dev", "etc", "proc", "run", "sys", "usr/bin", "usr/include", "usr/lib", "usr/share",
				"var/cache", "var/log":
				continue
			}
			queue = append(queue, entry{name, dir.depth + 1})
		}
	}
	return discovered, nil
}

func readVMApplicationInventory(ctx context.Context, data map[string][]byte, list func(string) ([]string, error),
	read func(string) ([]byte, error), paths VMCachePaths) error {
	discovered, err := discoverVMApplicationFiles(ctx, list)
	if err != nil {
		return err
	}
	projects := discovered.npmProjects
	remaining := 2 * maxLockBytes
	for _, name := range discovered.lockfiles {
		raw, err := read(name)
		if err != nil {
			return err
		}
		if len(raw) > remaining {
			return errors.New("VM application lockfiles exceed the cumulative size limit")
		}
		if raw != nil {
			remaining -= len(raw)
			data[name] = raw
			if isNPMLock(name) {
				projects = append(projects, path.Dir(name))
			}
		}
	}
	for _, name := range vmNPMRoots {
		projects = append(projects, path.Dir(name))
	}
	if err := readNPMProjects(ctx, data, list, read, discovered.workspaces, projects, paths.PNPM); err != nil {
		return err
	}
	return readVMNuGetCache(ctx, data, list, read, discovered.configs, paths.NuGet, paths.NuGetEnv)
}

func readNPMProjects(ctx context.Context, data map[string][]byte, list func(string) ([]string, error),
	read func(string) ([]byte, error), workspaces, projects, pnpmStores []string) error {
	const maxDirectories = 2048
	type directory struct {
		name string
		kind string
	}
	var queue []directory
	seen := make(map[directory]bool)
	enqueue := func(name, kind string) {
		entry := directory{name, kind}
		if !seen[entry] {
			seen[entry] = true
			queue = append(queue, entry)
		}
	}
	remainingWorkspaceDirectories := 256
	for _, workspace := range workspaces {
		raw, err := read(path.Join(workspace, pnpmWorkspaceMarker))
		if err != nil {
			return err
		}
		patterns, err := readVMWorkspacePatterns(raw)
		if err != nil {
			return err
		}
		members, err := vmWorkspaceMembers(ctx, workspace, patterns, &remainingWorkspaceDirectories, list, read)
		if err != nil {
			return err
		}
		projects = append(projects, members...)
	}
	projects = append(projects, workspaces...)
	visitedProjects := make(map[string]bool)
	for _, project := range projects {
		if visitedProjects[project] {
			continue
		}
		visitedProjects[project] = true
		enqueue(path.Join(project, "node_modules"), "modules")
		config, err := read(path.Join(project, ".npmrc"))
		if err != nil {
			return err
		}
		if store := vmProjectStore(project, config); store != "" {
			enqueue(store, "store")
		}
	}
	for _, name := range pnpmStores {
		enqueue(name, "store")
	}
	var bytesRead int
	for index := 0; index < len(queue); index++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		dir := queue[index]
		names, err := list(dir.name)
		if err != nil {
			return err
		}
		for _, base := range names {
			name := dir.name + "/" + base
			switch {
			case dir.kind == "store":
				if pnpmVirtualStoreKey.MatchString(base) {
					enqueue(name, "bucket")
				}
			case dir.kind == "bucket":
				if base == "node_modules" {
					enqueue(name, "modules")
				}
			case dir.kind == "modules" && base == ".pnpm":
				enqueue(name, "store")
			case isVMInventoryMarker(base) || strings.Contains(base, "/") || !npmTarName.MatchString(strings.TrimPrefix(base, "@")):
				continue
			case dir.kind == "modules" && strings.HasPrefix(base, "@"):
				enqueue(name, "scope")
			default:
				manifest := name + "/package.json"
				if installedNPMName(manifest) == "" {
					continue
				}
				raw, err := read(manifest)
				if err != nil {
					return err
				}
				if raw == nil {
					continue
				}
				bytesRead += len(raw)
				if bytesRead > maxLockBytes {
					return errors.New("VM npm manifests exceed the scan byte limit")
				}
				data[manifest] = raw
				enqueue(name+"/node_modules", "modules")
			}
			if len(queue) > maxDirectories {
				return errors.New("VM npm inventory exceeds the directory limit")
			}
		}
	}
	return nil
}
