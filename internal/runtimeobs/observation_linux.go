package runtimeobs

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"sentra/internal/elfid"
)

func observe(ctx context.Context, options Options) (Observation, error) {
	if options.PID <= 0 || options.Duration < time.Second || options.Duration > 5*time.Minute ||
		options.Duration%time.Second != 0 || (options.Mode != "ebpf" && options.Mode != "proc") {
		return Observation{}, errors.New("expected a positive PID, mode ebpf or proc, and a duration of 1 to 300 whole seconds")
	}
	process := filepath.Join("/proc", strconv.Itoa(options.PID))
	start, err := processStart(process)
	if err != nil {
		return Observation{}, err
	}
	exe, err := os.Open(filepath.Join(process, "exe"))
	if err != nil {
		return Observation{}, err
	}
	defer exe.Close()
	info, err := exe.Stat()
	if err != nil {
		return Observation{}, err
	}
	const executableLimit = 512 << 20
	if !info.Mode().IsRegular() || info.Size() > executableLimit {
		return Observation{}, errors.New("process executable must be a regular file no larger than 512 MiB")
	}
	sum := sha256.New()
	if size, err := io.Copy(sum, &io.LimitedReader{R: contextInput{ctx, exe}, N: executableLimit + 1}); err != nil || size != info.Size() {
		return Observation{}, errors.New("could not hash a stable process executable")
	}
	result := Observation{SchemaVersion: 1, Mode: options.Mode, StartedAt: time.Now().UTC(), ExecutableSHA256: fmt.Sprintf("%x", sum.Sum(nil))}
	if expected := options.ExecutablePins[options.PID]; expected != "" && expected != result.ExecutableSHA256 {
		return Observation{}, errors.New("observed executable does not match its configured SHA-256")
	}
	fingerprints := make(map[string]bool)
	libraries := make(map[string]bool)
	libraryAttempts := make(map[mappedLibrary]bool)
	libraryBudget := int64(256 << 20)
	var processRoot *os.File
	if options.HashLibraries {
		processRoot, err = elfid.OpenRoot(filepath.Join(process, "root"))
		if err != nil {
			return Observation{}, fmt.Errorf("open process filesystem root: %w", err)
		}
		defer processRoot.Close()
	}
	sample := func() error {
		current, err := processStart(process)
		if err != nil || current != start {
			return errors.New("observed process exited or its PID was reused")
		}
		currentExe, err := os.Stat(filepath.Join(process, "exe"))
		if err != nil || !os.SameFile(info, currentExe) {
			return errors.New("observed process changed executable")
		}
		maps, err := os.Open(filepath.Join(process, "maps"))
		if err != nil {
			return err
		}
		defer maps.Close()
		if err := readMaps(maps, fingerprints, func(library mappedLibrary) {
			if processRoot == nil || libraryAttempts[library] {
				return
			}
			if len(libraryAttempts) >= 512 {
				result.LibraryCollectionLimited = true
				return
			}
			libraryAttempts[library] = true
			digest, err := libraryDigest(ctx, processRoot, library, &libraryBudget)
			if err != nil {
				if errors.Is(err, errObservationBudget) {
					result.LibraryCollectionLimited = true
				} else {
					result.UnreadableLibraries++
				}
				return
			}
			libraries[digest] = true
		}); err != nil {
			return err
		}
		finalStart, err := processStart(process)
		if err != nil || finalStart != start {
			return errors.New("observed process exited or its PID was reused while sampling")
		}
		finalExe, err := os.Stat(filepath.Join(process, "exe"))
		if err != nil || !os.SameFile(info, finalExe) {
			return errors.New("observed process changed executable while sampling")
		}
		return nil
	}
	if err := sample(); err != nil {
		return Observation{}, err
	}
	if options.Mode == "ebpf" {
		count, err := captureMmaps(ctx, options.PID, options.Duration)
		if err != nil {
			return Observation{}, err
		}
		result.MmapEvents = &count
	} else {
		deadline := time.NewTimer(options.Duration)
		defer deadline.Stop()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
	poll:
		for {
			select {
			case <-ctx.Done():
				return Observation{}, ctx.Err()
			case <-deadline.C:
				break poll
			case <-ticker.C:
				if err := sample(); err != nil {
					return Observation{}, err
				}
			}
		}
	}
	if err := sample(); err != nil {
		return Observation{}, err
	}
	result.FinishedAt = time.Now().UTC()
	result.MappingFingerprints = make([]string, 0, len(fingerprints))
	for value := range fingerprints {
		result.MappingFingerprints = append(result.MappingFingerprints, value)
	}
	slices.Sort(result.MappingFingerprints)
	for digest := range libraries {
		result.LibrarySHA256 = append(result.LibrarySHA256, digest)
	}
	slices.Sort(result.LibrarySHA256)
	return result, nil
}

func processStart(folder string) (string, error) {
	data, err := os.ReadFile(filepath.Join(folder, "stat"))
	if err != nil {
		return "", err
	}
	end := bytes.LastIndexByte(data, ')')
	if end < 0 {
		return "", errors.New("invalid process stat")
	}
	fields := bytes.Fields(data[end+1:])
	if len(fields) <= 19 {
		return "", errors.New("missing process start time")
	}
	return string(fields[19]), nil
}

type mappedLibrary struct {
	path, device, inode string
}

func readMaps(input io.Reader, destination map[string]bool, collect func(mappedLibrary)) error {
	limited := &io.LimitedReader{R: input, N: (8 << 20) + 1}
	scanner := bufio.NewScanner(limited)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		var fields [5]string
		for index := range fields {
			fields[index], line, _ = strings.Cut(line, " ")
			line = strings.TrimLeft(line, " ")
		}
		if len(fields[1]) != 4 || fields[1][2] != 'x' || fields[4] == "0" ||
			!strings.HasPrefix(line, "/") {
			continue
		}
		if elfid.SharedObjectName(line) && !strings.Contains(line, `\012`) {
			collect(mappedLibrary{line, fields[3], fields[4]})
		}
		identity := fields[3] + ":" + fields[4] + ":" + line
		hash := sha256.Sum256([]byte(identity))
		destination[fmt.Sprintf("%x", hash)] = true
		if len(destination) > 25_000 {
			return errors.New("runtime mapping observation exceeds the record limit")
		}
	}
	if limited.N == 0 {
		return errors.New("process maps exceed the size limit")
	}
	return scanner.Err()
}

var errObservationBudget = errors.New("observation library hashing budget exceeded")

func libraryDigest(ctx context.Context, root *os.File, mapping mappedLibrary, budget *int64) (string, error) {
	file, err := elfid.OpenBeneath(root, mapping.path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return "", err
	}
	parts := strings.Split(mapping.device, ":")
	if len(parts) != 2 {
		return "", errors.New("invalid mapped device")
	}
	major, majorErr := strconv.ParseUint(parts[0], 16, 32)
	minor, minorErr := strconv.ParseUint(parts[1], 16, 32)
	inode, inodeErr := strconv.ParseUint(mapping.inode, 10, 64)
	if majorErr != nil || minorErr != nil || inodeErr != nil ||
		uint32(major) != unix.Major(uint64(stat.Dev)) || uint32(minor) != unix.Minor(uint64(stat.Dev)) || inode != uint64(stat.Ino) {
		return "", errors.New("the library path no longer identifies the mapped inode")
	}
	if stat.Size > elfid.MaxLibraryBytes {
		return "", errors.New("mapped library exceeds the file size limit")
	}
	if stat.Size > *budget {
		return "", errObservationBudget
	}
	*budget -= stat.Size
	return elfid.Digest(ctx, file)
}

func captureMmaps(ctx context.Context, pid int, duration time.Duration) (uint64, error) {
	var executable string
	for _, candidate := range []string{"/usr/bin/bpftrace", "/usr/local/bin/bpftrace", "/usr/sbin/bpftrace"} {
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() && info.Mode()&0111 != 0 {
			executable = candidate
			break
		}
	}
	if executable == "" {
		return 0, errors.New("bpftrace was not found in the system executable paths")
	}
	ctx, cancel := context.WithTimeout(ctx, duration+20*time.Second)
	defer cancel()
	program := fmt.Sprintf(`
tracepoint:syscalls:sys_enter_mmap
/pid == %d && (args->prot & %d) != 0 && (args->flags & %d) == 0 && (int64)args->fd >= 0/
{ @pending[tid] = 1; }
tracepoint:syscalls:sys_exit_mmap /pid == %d && @pending[tid]/
{
  if (args->ret >= 0) { @mapped = count(); }
  delete(@pending[tid]);
}
interval:s:%d { exit(); }
END { printf("sentra mmap count begin\n"); print(@mapped); printf("sentra mmap count end\n"); clear(@mapped); clear(@pending); }
`, pid, syscall.PROT_EXEC, syscall.MAP_ANON, pid, int(duration/time.Second))
	command := exec.CommandContext(ctx, executable, "-q", "-e", program)
	command.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	command.WaitDelay = time.Second
	output := &cappedOutput{limit: 16 << 10}
	diagnostic := &cappedOutput{limit: 8 << 10}
	command.Stdout, command.Stderr = output, diagnostic
	if err := command.Run(); err != nil {
		return 0, fmt.Errorf("bpftrace capture failed: %w: %s", err, strings.TrimSpace(diagnostic.buffer.String()))
	}
	if output.overflow {
		return 0, errors.New("invalid bpftrace capture output")
	}
	return parseCapture(output.buffer.String())
}

func parseCapture(output string) (uint64, error) {
	_, captured, started := strings.Cut(output, "sentra mmap count begin\n")
	captured, _, ended := strings.Cut(captured, "sentra mmap count end\n")
	if !started || !ended {
		return 0, errors.New("bpftrace capture did not complete")
	}
	var count uint64
	var seen bool
	for line := range strings.SplitSeq(captured, "\n") {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), "@mapped: "); ok {
			var err error
			count, err = strconv.ParseUint(value, 10, 64)
			if err != nil || seen {
				return 0, fmt.Errorf("invalid mmap count line in bpftrace output: %q", line)
			}
			seen = true
		}
	}

	return count, nil
}

type cappedOutput struct {
	buffer   bytes.Buffer
	limit    int
	overflow bool
}

func (out *cappedOutput) Write(p []byte) (int, error) {
	n := min(out.limit-out.buffer.Len(), len(p))
	out.buffer.Write(p[:n])
	out.overflow = out.overflow || n < len(p)
	return len(p), nil
}

type contextInput struct {
	context.Context
	io.Reader
}

func (r contextInput) Read(p []byte) (int, error) {
	if err := r.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}
