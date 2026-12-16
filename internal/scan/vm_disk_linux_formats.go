package scan

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const maxVMDiskBytes = 2 << 30

type vmPartition struct {
	offset, size      int64
	label, filesystem string
}

func vmFilesystem(file *os.File, offset, size int64) string {
	var magic [4]byte
	if size >= 512 {
		if _, err := file.ReadAt(magic[:], offset); err == nil && string(magic[:]) == "XFSB" {
			return "xfs"
		}
	}
	if size >= 65536+144 {
		var btrfs [8]byte
		if _, err := file.ReadAt(btrfs[:], offset+65536+64); err == nil && string(btrfs[:]) == "_BHRfS_M" {
			return "btrfs"
		}
	}
	if size >= 1082 {
		if _, err := file.ReadAt(magic[:2], offset+1080); err == nil && magic[0] == 0x53 && magic[1] == 0xef {
			return "ext"
		}
	}
	if size >= 1028 {
		if _, err := file.ReadAt(magic[:], offset+1024); err == nil && magic == [4]byte{0xe2, 0xe1, 0xf5, 0xe0} {
			return "erofs"
		}
	}
	if size >= 96 {
		if _, err := file.ReadAt(magic[:], offset); err == nil && string(magic[:]) == "hsqs" {
			return "squashfs"
		}
	}
	return ""
}

func vmPartitions(ctx context.Context, file *os.File, size int64) ([]vmPartition, error) {
	if kind := vmFilesystem(file, 0, size); kind == "xfs" || kind == "btrfs" || kind == "squashfs" || kind == "erofs" {
		return []vmPartition{{size: size, filesystem: kind}}, nil
	}
	var sector [512]byte
	_, headerErr := file.ReadAt(sector[:], 0)
	if headerErr != nil || sector[510] != 0x55 || sector[511] != 0xaa {
		if kind := vmFilesystem(file, 0, size); kind != "" {
			return []vmPartition{{size: size, filesystem: kind}}, nil
		}
		return nil, errors.New("expected a supported filesystem or an MBR or GPT disk")
	}
	data, _, err := boundedArtifactCommand(ctx, "/usr/sbin/sfdisk", []*os.File{file}, 256<<10, "--json", "/proc/self/fd/3")
	if err != nil {
		return nil, fmt.Errorf("read VM partition table with sfdisk: %w", err)
	}
	var table struct {
		Table struct {
			Label      string                        `json:"label"`
			SectorSize int64                         `json:"sectorsize"`
			Partitions []struct{ Start, Size int64 } `json:"partitions"`
		} `json:"partitiontable"`
	}
	if json.Unmarshal(data, &table) != nil || (table.Table.Label != "dos" && table.Table.Label != "gpt") || table.Table.SectorSize != 512 || len(table.Table.Partitions) > 128 {
		return nil, errors.New("invalid or unsupported VM partition table")
	}
	var partitions []vmPartition
	sectors := size / 512
	for index, part := range table.Table.Partitions {
		if part.Start <= 0 || part.Start >= sectors || part.Size <= 0 || part.Size > sectors-part.Start {
			return nil, errors.New("VM partition exceeds disk bounds")
		}
		offset, length := part.Start*512, part.Size*512
		if kind := vmFilesystem(file, offset, length); kind != "" {
			partitions = append(partitions, vmPartition{offset, length, fmt.Sprintf("partition-%d", index+1), kind})
		}
	}
	if len(partitions) == 0 {
		return nil, errors.New("VM disk has no supported filesystem partitions")
	}
	return partitions, nil
}

type vmContextReader struct {
	ctx context.Context
	io.Reader
}

func (r vmContextReader) Read(data []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(data)
}

var sparseExtent = regexp.MustCompile(`^RW[ \t]+([0-9]+)[ \t]+SPARSE[ \t]+"([A-Za-z0-9_.-]+)"[ \t]*$`)
var descriptorKey = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_.]*)[ \t]*=[ \t]*(.*)$`)

func vmImageFormat(file *os.File, size int64) (string, string, error) {
	var h [104]byte
	n, _ := file.ReadAt(h[:], 0)
	if n < 4 {
		return "", "", errors.New("VM disk header is truncated")
	}
	switch string(h[:4]) {
	case "QFI\xfb":
		version := binary.BigEndian.Uint32(h[4:])
		virtualSize := binary.BigEndian.Uint64(h[24:])
		if n < 72 || (version != 2 && version != 3) || virtualSize == 0 || virtualSize > maxVMDiskBytes ||
			binary.BigEndian.Uint64(h[8:]) != 0 || binary.BigEndian.Uint32(h[16:]) != 0 || binary.BigEndian.Uint32(h[32:]) != 0 ||
			(version == 3 && (n < len(h) || binary.BigEndian.Uint64(h[72:])&4 != 0)) {
			return "", "", errors.New("unsupported QCOW2 size, header, encryption, backing file, or external data")
		}
		return "qcow2", "", nil
	case "KDMV":
		capacity := binary.LittleEndian.Uint64(h[12:])
		offset, length := binary.LittleEndian.Uint64(h[28:]), binary.LittleEndian.Uint64(h[36:])
		sectors := uint64(size / 512)
		if n < 73 || capacity == 0 || capacity > maxVMDiskBytes/512 || binary.LittleEndian.Uint64(h[56:]) == ^uint64(0) || offset == 0 || offset >= sectors || length == 0 || length > 128 || length > sectors-offset {
			return "", "", errors.New("invalid or unsupported sparse VMDK header")
		}
		descriptor := make([]byte, length*512)
		if _, err := file.ReadAt(descriptor, int64(offset*512)); err != nil {
			return "", "", err
		}
		descriptor, _, _ = bytes.Cut(descriptor, []byte{0})
		var parent, kind, name string
		keys := make(map[string]bool)
		for line := range strings.SplitSeq(string(descriptor), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if fields := sparseExtent.FindStringSubmatch(line); fields != nil {
				count, err := strconv.ParseUint(fields[1], 10, 64)
				if err != nil || count != capacity || name != "" || fields[2] == "." || fields[2] == ".." {
					return "", "", errors.New("unsupported VMDK extent")
				}
				name = fields[2]
				continue
			}
			fields := descriptorKey.FindStringSubmatch(line)
			if fields == nil || keys[fields[1]] {
				return "", "", errors.New("invalid VMDK descriptor")
			}
			keys[fields[1]] = true
			switch fields[1] {
			case "parentCID":
				parent = fields[2]
			case "createType":
				kind = fields[2]
			case "version", "encoding", "CID":
			default:
				if !strings.HasPrefix(fields[1], "ddb.") {
					return "", "", errors.New("unsupported VMDK descriptor property")
				}
			}
		}
		if parent != "ffffffff" || (kind != `"monolithicSparse"` && kind != `"streamOptimized"`) || name == "" {
			return "", "", errors.New("expected a standalone sparse VMDK")
		}
		return "vmdk", name, nil
	default:
		return "", "", nil
	}
}

func convertVMImage(ctx context.Context, file *os.File, format, name, dir string) (*os.File, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	// Validate the same private snapshot that QEMU will open.
	stageDir := filepath.Join(dir, "input")
	if err := os.Mkdir(stageDir, 0700); err != nil {
		return nil, err
	}
	if name == "" {
		name = "image.qcow2"
	}
	inputPath := filepath.Join(stageDir, name)
	staged, err := os.OpenFile(inputPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	size, copyErr := io.Copy(staged, vmContextReader{ctx, io.NewSectionReader(file, 0, maxVMDiskBytes+1)})
	if copyErr != nil || size > maxVMDiskBytes {
		staged.Close()
		return nil, errors.New("could not snapshot wrapped VM disk within the input limit")
	}
	stagedFormat, extent, validateErr := vmImageFormat(staged, size)
	if err := errors.Join(validateErr, staged.Close()); err != nil {
		return nil, err
	}
	if stagedFormat != format || (format == "vmdk" && extent != name) {
		return nil, errors.New("wrapped VM disk changed during snapshot")
	}
	outputPath := filepath.Join(dir, "disk.raw")
	command := exec.CommandContext(ctx, "/usr/bin/qemu-img", "convert", "-f", format, "-O", "raw", inputPath, outputPath)
	command.Env = []string{"LC_ALL=C"}
	var diagnostic bytes.Buffer
	command.Stderr = &boundedDiagnostic{out: &diagnostic}
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("convert %s disk with qemu-img: %w", format, err)
	}
	return openRegular(outputPath)
}
