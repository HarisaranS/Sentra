package scan

import (
	"context"
	"errors"
	"path"
	"regexp"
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
	if len(stores) > 32 {
		return nil, errors.New("VM scanning accepts at most 32 custom pnpm stores")
	}
	paths := make([]string, 0, len(stores))
	for _, store := range stores {
		name := strings.TrimPrefix(store, "/")
		if name == "" || len(name) > 4096 || path.Clean(name) != name {
			return nil, errors.New("pnpm store must be a canonical path inside the VM filesystem")
		}
		for _, component := range strings.Split(name, "/") {
			if !vmStoreComponent.MatchString(component) || component == "." || component == ".." {
				return nil, errors.New("pnpm store contains an unsupported path component")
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
	paths, err := normalizeVMStorePaths([]string{configured})
	if err != nil {
		return ""
	}
	return paths[0]
}

func readVMNPMInventory(ctx context.Context, data map[string][]byte, list func(string) ([]string, error), read func(string) ([]byte, error), pnpmStores ...string) error {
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
	for _, name := range vmNPMRoots {
		enqueue(name, "modules")
		project := path.Dir(name)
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
			case strings.Contains(base, "/") || !npmTarName.MatchString(strings.TrimPrefix(base, "@")):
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
