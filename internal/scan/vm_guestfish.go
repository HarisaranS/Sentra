package scan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func readVMGuestFilesystem(ctx context.Context, executable, kind string, image *os.File, paths VMCachePaths) (map[string][]byte, error) {
	if info, err := os.Stat(executable); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return nil, fmt.Errorf("a trusted executable guestfish is required at %s", executable)
	}
	if kind == "btrfs" {
		var devices [8]byte
		if _, err := image.ReadAt(devices[:], 65536+136); err != nil {
			return nil, fmt.Errorf("read Btrfs device count: %w", err)
		}
		if binary.LittleEndian.Uint64(devices[:]) != 1 {
			return nil, errors.New("Btrfs VM scanning requires a single-device filesystem")
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	directory, err := os.MkdirTemp("/tmp", "sentra-guestfs-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(directory)
	staged, err := os.OpenFile(filepath.Join(directory, "disk.raw"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	size, copyErr := io.Copy(staged, vmContextReader{ctx, io.NewSectionReader(image, 0, maxVMDiskBytes+1)})
	if err := errors.Join(copyErr, staged.Close()); err != nil {
		return nil, err
	}
	if size > maxVMDiskBytes {
		return nil, errors.New("guestfish filesystem exceeds the 2 GiB input limit")
	}

	options := "ro,norecovery"
	if kind == "btrfs" {
		options = "ro,rescue=nologreplay"
	}
	command := exec.CommandContext(ctx, "/usr/bin/stdbuf", "-oL", executable, "--ro", "--format=raw", "-a", staged.Name(), "-m", "/dev/sda:/:"+options+":"+kind)
	command.WaitDelay = 3 * time.Second
	command.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "LIBGUESTFS_BACKEND=direct"}
	if appliance := os.Getenv("LIBGUESTFS_PATH"); appliance != "" {
		command.Env = append(command.Env, "LIBGUESTFS_PATH="+appliance)
	}
	var diagnostic bytes.Buffer
	command.Stderr = &boundedDiagnostic{out: &diagnostic}
	input, err := command.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err = command.Start(); err != nil {
		return nil, err
	}
	lines := bufio.NewScanner(stdout)
	lines.Buffer(make([]byte, 1024), 8192)
	data, readErr := guestfishInventory(ctx, input, lines, kind, directory, paths)
	input.Close()
	if readErr != nil {
		cancel()
	} else {
		for lines.Scan() {
		}
	}
	waitErr := command.Wait()
	if err = errors.Join(readErr, lines.Err(), waitErr); err != nil {
		return nil, fmt.Errorf("read %s with guestfish: %w (%s)", kind, err, strings.TrimSpace(diagnostic.String()))
	}
	return data, nil
}

func guestfishInventory(ctx context.Context, input io.Writer, lines *bufio.Scanner, kind, directory string, paths VMCachePaths) (map[string][]byte, error) {
	query := func(request string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if _, err := fmt.Fprintln(input, request); err != nil {
			return "", err
		}
		if !lines.Scan() {
			return "", io.ErrUnexpectedEOF
		}
		return lines.Text(), nil
	}
	read := func(root, name, options string) ([]byte, error) {
		remote := root + "/" + name
		exists, err := query("is-file " + remote + options)
		if err != nil {
			return nil, err
		}
		if exists == "false" {
			return nil, nil
		}
		if exists != "true" {
			return nil, errors.New("unexpected guestfish file status")
		}
		rawSize, err := query("filesize " + remote)
		if err != nil {
			return nil, err
		}
		size, err := strconv.ParseInt(rawSize, 10, 64)
		if err != nil || size < 0 || size > osInventoryLimit(name) {
			return nil, fmt.Errorf("invalid or oversized VM metadata %q", name)
		}
		if size == 0 {
			return []byte{}, nil
		}
		local := filepath.Join(directory, "metadata")
		completion, err := query(fmt.Sprintf("download-offset %s %s 0 %d\necho sentra-download-complete", remote, local, size))
		if err != nil {
			return nil, err
		}
		if completion != "sentra-download-complete" {
			return nil, errors.New("unexpected guestfish download response")
		}
		data, err := readLocal(local, size)
		if err != nil {
			return nil, err
		}
		if err = os.Remove(local); err != nil {
			return nil, err
		}
		if int64(len(data)) != size {
			return nil, fmt.Errorf("incomplete VM metadata %q", name)
		}

		return data, nil
	}
	list := func(remote string) ([]string, error) {
		exists, err := query("is-dir " + remote + " followsymlinks:false")
		if err != nil || exists == "false" {
			return nil, err
		}
		if exists != "true" {
			return nil, errors.New("unexpected guestfish directory status")
		}
		local := filepath.Join(directory, "inventory-names")
		const done = "sentra-inventory-list-complete"
		confirmation, err := query("ls0 " + remote + " " + local + "\necho " + done)
		if err != nil {
			return nil, err
		}
		if confirmation != done {
			return nil, errors.New("unexpected guestfish directory response")
		}
		raw, err := readLocal(local, maxSourceBytes)
		if err != nil {
			return nil, err
		}
		if err := os.Remove(local); err != nil {
			return nil, err
		}
		if len(raw) == 0 {
			return nil, nil
		}
		if raw[len(raw)-1] != 0 {
			return nil, errors.New("incomplete guestfish directory response")
		}
		return strings.Split(string(raw[:len(raw)-1]), "\x00"), nil
	}
	roots := []string{""}
	if kind == "btrfs" {
		roots = append(roots, "/root", "/@")
	}
	for _, root := range roots {
		result := make(map[string][]byte)
		for _, name := range inventoryPaths() {
			data, err := read(root, name, "")
			if err != nil {
				return nil, err
			}
			if data != nil {
				result[name] = data
			}
		}
		if result[dpkgStatus] == nil {
			names, err := list(root + "/" + dpkgStatusDirectory)
			if err != nil {
				return nil, err
			}
			var metadata osInventoryMetadata
			count := 0
			for _, base := range names {
				name := dpkgStatusDirectory + "/" + base
				if !isDebStatusFragment(name) {
					continue
				}
				count++
				if count > maxVMStatusFragments {
					return nil, errors.New("VM Debian status directory exceeds the file count limit")
				}
				data, err := read(root, name, " followsymlinks:false")
				if err != nil {
					return nil, err
				}
				if data == nil {
					continue
				}
				if err := metadata.store(name, data); err != nil {
					return nil, err
				}
				result[name] = data
			}
		}
		listNPM := func(name string) ([]string, error) {
			remote := root + "/" + name
			names, err := list(remote)
			if err != nil {
				return nil, err
			}
			for index, base := range names {
				if base != pnpmWorkspaceMarker {
					continue
				}
				state, err := query("is-file " + remote + "/" + base + " followsymlinks:false")
				if err != nil {
					return nil, err
				}
				switch state {
				case "false":
					names[index] = ""
				case "true":
				default:
					return nil, errors.New("unexpected guestfish workspace marker status")
				}
			}
			return names, nil
		}
		readNPM := func(name string) ([]byte, error) {
			if path.Base(name) == ".npmrc" {
				return read(root, name, " followsymlinks:false")
			}
			exists, err := query("is-dir " + root + "/" + path.Dir(name) + " followsymlinks:false")
			if err != nil || exists == "false" {
				return nil, err
			}
			if exists != "true" {
				return nil, errors.New("unexpected guestfish npm package directory status")
			}
			return read(root, name, " followsymlinks:false")
		}
		if err := readVMNPMInventory(ctx, result, listNPM, readNPM, paths.PNPM...); err != nil {
			return nil, err
		}
		listCache := func(name string) ([]string, error) { return list(root + "/" + name) }
		if err := readVMNuGetCache(ctx, result, listCache, readNPM, paths.NuGet...); err != nil {
			return nil, err
		}
		for name := range result {
			if name != etcRelease && name != osRelease {
				return result, nil
			}
		}
	}
	return nil, nil
}
