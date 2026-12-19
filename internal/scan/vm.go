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
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

// VMDisk inventories packages without booting or mounting the disk.
func VMDisk(ctx context.Context, filename, debugfs string) (Result, error) {
	return VMDiskWithTools(ctx, filename, debugfs, "/usr/bin/dump.erofs", "/usr/bin/guestfish")
}

// VMDiskWithEROFS allows a trusted alternate EROFS tool.
func VMDiskWithEROFS(ctx context.Context, filename, debugfs, erofs string) (Result, error) {
	return VMDiskWithTools(ctx, filename, debugfs, erofs, "/usr/bin/guestfish")
}

// VMDiskWithTools scans with explicitly configured trusted local tools.
func VMDiskWithTools(ctx context.Context, filename, debugfs, erofs, guestfish string, pnpmStores ...string) (Result, error) {
	return VMDiskWithCachePaths(ctx, filename, debugfs, erofs, guestfish, VMCachePaths{PNPM: pnpmStores})
}

// VMCachePaths lists additional cache locations inside the VM filesystem.
type VMCachePaths struct {
	PNPM     []string
	NuGet    []string
	NuGetEnv map[string]string
}

// VMDiskWithCachePaths scans the standard and additional cache locations.
func VMDiskWithCachePaths(ctx context.Context, filename, debugfs, erofs, guestfish string, paths VMCachePaths) (Result, error) {
	if runtime.GOOS != "linux" || !filepath.IsAbs(debugfs) || !filepath.IsAbs(erofs) || !filepath.IsAbs(guestfish) {
		return Result{}, errors.New("VM disk scanning requires Linux and absolute filesystem tool paths")
	}
	pnpmStores, err := normalizeVMStorePaths(paths.PNPM)
	if err != nil {
		return Result{}, err
	}
	nugetCaches, err := normalizeVMInventoryPaths(paths.NuGet, "NuGet cache")
	if err != nil {
		return Result{}, err
	}
	if err := validateNuGetGuestEnv(paths.NuGetEnv); err != nil {
		return Result{}, err
	}
	paths.PNPM, paths.NuGet = pnpmStores, nugetCaches
	file, err := openRegular(filename)
	if err != nil {
		return Result{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return Result{}, err
	}
	if !info.Mode().IsRegular() {
		return Result{}, errors.New("VM disk input must be a regular file")
	}
	format, name, err := vmImageFormat(file, info.Size())
	if err != nil {
		return Result{}, err
	}
	disk := file
	size := info.Size()
	var dir string
	if format != "" {
		if size > maxVMDiskBytes {
			return Result{}, errors.New("wrapped VM disk exceeds the input size limit")
		}
		dir, err = os.MkdirTemp("", "sentra-vm-")
		if err != nil {
			return Result{}, err
		}
		defer os.RemoveAll(dir)
		disk, err = convertVMImage(ctx, file, format, name, dir)
		if err != nil {
			return Result{}, err
		}
		defer disk.Close()
		info, err = disk.Stat()
		if err != nil {
			return Result{}, err
		}
		size = info.Size()
		if size > maxVMDiskBytes {
			return Result{}, errors.New("converted VM disk exceeds the size limit")
		}
	}
	partitions, err := vmPartitions(ctx, disk, size)
	if err != nil {
		return Result{}, err
	}
	result := Result{SchemaVersion: 1, Packages: []Package{}, Findings: []Finding{}}
	var copied int64
	var graphCount, graphStart, graphEnd int
	for _, partition := range partitions {
		source := disk
		if partition.offset != 0 {
			if partition.size > maxVMDiskBytes-copied {
				return Result{}, errors.New("VM partitions exceed the cumulative copy limit")
			}
			copied += partition.size
			source, err = os.CreateTemp(dir, "sentra-partition-")
			if err != nil {
				return Result{}, err
			}
			var size int64
			size, err = io.Copy(source, vmContextReader{ctx, io.NewSectionReader(disk, partition.offset, partition.size)})
			if err == nil && size != partition.size {
				err = io.ErrUnexpectedEOF
			}
			if err != nil {
				source.Close()
				os.Remove(source.Name())
				return Result{}, err
			}
		}
		inventory, err := scanVMFilesystem(ctx, partition.filesystem, debugfs, erofs, guestfish, source, paths)
		if source != disk {
			err = errors.Join(err, source.Close(), os.Remove(source.Name()))
		}
		if err != nil {
			return Result{}, err
		}

		if recordCount(result)+len(inventory.Packages) > maxResultRecords {
			return Result{}, errors.New("VM inventory exceeds the scan record limit")
		}
		addedAt := len(result.Packages)
		for _, pkg := range inventory.Packages {
			if partition.label != "" {
				pkg.Source = partition.label + "/" + pkg.Source
			}
			result.Packages = append(result.Packages, pkg)
		}
		if inventory.sbomVEX != nil {
			graphCount++
			if graphCount == 1 {
				result.sbomVEX = inventory.sbomVEX
				graphStart, graphEnd = addedAt, len(result.Packages)
			} else {
				// Multiple subjects cannot share the disk's OpenVEX scope.
				result.sbomVEX = nil
			}
		}
	}
	if result.sbomVEX != nil && !result.sbomVEX.addOutsideVMInventory(result.Packages[:graphStart], result.Packages[graphEnd:]) {
		result.sbomVEX = nil
	}
	return result, nil
}

func (scope *sbomVEXScope) addOutsideVMInventory(before, after []Package) bool {
	if len(before)+len(after) > maxResultRecords-len(scope.graph.Components) {
		return false
	}
	for i, pkg := range slices.Concat(before, after) {
		identity := pkg
		identity.Source, identity.License = "", ""
		delete(scope.dependencies, identity)
		scope.graph.Components = append(scope.graph.Components, SBOMNode{
			Ref: "sentra-vm-outside-" + strconv.Itoa(i), Package: pkg,
		})
	}
	return true
}

func scanVMFilesystem(ctx context.Context, kind, executable, erofs, guestfish string, file *os.File, paths VMCachePaths) (Result, error) {
	if kind == "xfs" || kind == "btrfs" {
		data, err := readVMGuestFilesystem(ctx, guestfish, kind, file, paths)
		if err != nil {
			return Result{}, err
		}
		return vmInventory(ctx, data)
	}
	data := make(map[string][]byte)
	for _, name := range inventoryPaths() {
		if kind != "ext" {
			raw, err := readVMFilesystemFile(ctx, kind, erofs, file, name)
			if err != nil {
				return Result{}, err
			}
			data[name] = raw
			continue
		}
		raw, err := readVMExtInventoryFile(ctx, executable, file, name)
		if err != nil {
			return Result{}, err
		}
		data[name] = raw
	}
	if data[dpkgStatus] == nil {
		if err := readVMDebStatusFragments(ctx, kind, executable, erofs, file, data); err != nil {
			return Result{}, err
		}
	}
	list := func(name string) ([]string, error) {
		if kind == "ext" {
			return listVMExtNPMDirectory(ctx, executable, file, name)
		}
		entries, err := listVMReadOnlyDirectory(ctx, kind, erofs, file, name)
		if err != nil {
			return nil, err
		}
		var names []string
		for _, entry := range entries {
			if entry.directory || isVMApplicationFile(name, entry.name) {
				names = append(names, entry.name)
			}
		}
		return names, nil
	}
	read := func(name string) ([]byte, error) {
		if kind == "ext" {
			return readVMExtInventoryFile(ctx, executable, file, name)
		}
		entries, err := listVMReadOnlyDirectory(ctx, kind, erofs, file, path.Dir(name))
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if !entry.directory && entry.name == path.Base(name) {
				return readVMFilesystemFile(ctx, kind, erofs, file, name)
			}
		}
		return nil, nil
	}
	if err := readVMApplicationInventory(ctx, data, list, read, paths); err != nil {
		return Result{}, err
	}
	return vmInventory(ctx, data)
}

func readVMExtInventoryFile(ctx context.Context, executable string, file *os.File, name string) ([]byte, error) {
	output, diagnostic, err := debugfsRead(ctx, executable, file, "stat /"+name, 8192)
	if err != nil {
		return nil, fmt.Errorf("inspect VM file %q: %w", name, err)
	}
	if strings.TrimSpace(diagnostic) == "/"+name+": File not found by ext2_lookup" {
		return nil, nil
	}
	if strings.TrimSpace(diagnostic) != "" {
		return nil, fmt.Errorf("could not inspect VM file %q", name)
	}
	header, _, _ := strings.Cut(string(output), "\n")
	fields := strings.Fields(header)
	if len(fields) < 4 || fields[0] != "Inode:" || fields[2] != "Type:" {
		return nil, fmt.Errorf("unexpected VM file metadata for %q", name)
	}
	if fields[3] != "regular" {
		return nil, nil
	}
	inode, err := strconv.ParseUint(fields[1], 10, 32)
	if err != nil || inode == 0 {
		return nil, fmt.Errorf("invalid VM inode for %q", name)
	}
	raw, diagnostic, err := debugfsRead(ctx, executable, file, fmt.Sprintf("cat <%d>", inode), osInventoryLimit(name))
	if err != nil || strings.TrimSpace(diagnostic) != "" {
		return nil, fmt.Errorf("could not read bounded VM metadata %q", name)
	}
	return raw, nil
}

func vmInventory(ctx context.Context, data map[string][]byte) (Result, error) {
	result := Result{SchemaVersion: 1, Packages: []Package{}, Findings: []Finding{}}
	names := slices.Sorted(maps.Keys(data))
	if err := addOSInventory(ctx, &result, func(name string) []byte { return data[name] }, names...); err != nil {
		return Result{}, err
	}
	var npmGraph npmSBOMInput
	for _, name := range names {
		if isNPMLock(name) {
			packages, err := npmPackages(data[name], name)
			if err != nil {
				return Result{}, fmt.Errorf("VM npm lockfile %q: %w", name, err)
			}
			if recordCount(result)+len(packages) > maxResultRecords {
				return Result{}, errors.New("VM npm inventory exceeds the scan record limit")
			}
			result.Packages = append(result.Packages, packages...)
			npmGraph.observeArtifact(name, data[name], false)
		}
		if isGoVendor(name) || isVMAdditionalLockfile(path.Base(name)) || isLegacyGradleLockfile(name) || isComposerInventory(name) || isCondaInventory(name) {
			parse := additionalPackages
			if isGoVendor(name) {
				parse = func(source string, raw []byte) ([]Package, error) { return goVendor(raw, source) }
			}
			packages, err := parse(name, data[name])
			if err != nil {
				return Result{}, fmt.Errorf("VM application lockfile %q: %w", name, err)
			}
			if recordCount(result)+len(packages) > maxResultRecords {
				return Result{}, errors.New("VM application inventory exceeds the scan record limit")
			}
			result.Packages = append(result.Packages, packages...)
		}
		if npmName := installedNPMName(name); npmName != "" {
			if err := appendInstalledNPM(&result, npmName, name, data[name]); err != nil {
				return Result{}, err
			}
		}
	}
	npmGraph.apply(&result, true)
	return result, nil
}

func debugfsRead(ctx context.Context, executable string, file *os.File, operation string, limit int64) ([]byte, string, error) {
	data, message, err := boundedArtifactCommand(ctx, executable, []*os.File{file}, limit, "-R", operation, "/proc/self/fd/3")
	if strings.HasPrefix(message, "debugfs ") {
		_, message, _ = strings.Cut(message, "\n")
	}
	return data, message, err
}

func boundedArtifactCommand(ctx context.Context, executable string, files []*os.File, limit int64, args ...string) ([]byte, string, error) {
	return boundedToolCommand(ctx, executable, files, []string{"LC_ALL=C"}, limit, 5*time.Second, args...)
}

func boundedToolCommand(ctx context.Context, executable string, files []*os.File, environment []string, limit int64, timeout time.Duration, args ...string) ([]byte, string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	command := exec.CommandContext(ctx, executable, args...)
	command.ExtraFiles = files
	command.Env = environment
	var diagnostic bytes.Buffer
	command.Stderr = &boundedDiagnostic{out: &diagnostic}
	stdout, err := command.StdoutPipe()
	if err != nil {
		return nil, "", err
	}
	if err := command.Start(); err != nil {
		return nil, "", err
	}
	stop := context.AfterFunc(ctx, func() { _ = stdout.Close() })
	defer stop()
	data, err := io.ReadAll(io.LimitReader(stdout, limit+1))
	contextErr := ctx.Err()
	if err != nil || int64(len(data)) > limit {
		cancel()
	}
	waitErr := command.Wait()
	if err != nil || int64(len(data)) > limit {
		if contextErr != nil && int64(len(data)) <= limit {
			return nil, "", contextErr
		}
		return nil, "", errors.New("tool output exceeds the read limit or could not be read")
	}
	return data, diagnostic.String(), waitErr
}

type boundedDiagnostic struct{ out *bytes.Buffer }

func (w *boundedDiagnostic) Write(data []byte) (int, error) {
	if len(data) > 8192-w.out.Len() {
		return 0, errors.New("artifact tool diagnostics exceed the size limit")
	}
	return w.out.Write(data)
}
