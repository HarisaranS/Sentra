package scan

import (
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"
)

func scanCPIOArchive(ctx context.Context, filename string) (Result, error) {
	file, err := openRegular(filename)
	if err != nil {
		return Result{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 128<<20 {
		return Result{}, errors.New("expected a regular CPIO archive of at most 128 MiB")
	}
	var input io.Reader = contextReader{ctx, file}
	var finish func() error
	switch lower := strings.ToLower(filename); {
	case strings.HasSuffix(lower, ".gz"):
		compressed, err := gzip.NewReader(input)
		if err != nil {
			return Result{}, err
		}
		defer compressed.Close()
		input = compressed
	case strings.HasSuffix(lower, ".bz2"):
		input = bzip2.NewReader(input)
	case strings.HasSuffix(lower, ".xz"), strings.HasSuffix(lower, ".lzma"):
		compressed, wait, closeStream, err := openXZ(ctx, input, 64)
		if err != nil {
			return Result{}, err
		}
		defer closeStream()
		input, finish = compressed, wait
	case strings.HasSuffix(lower, ".zst"):
		compressed, err := zstd.NewReader(input, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(maxTarExpanded))
		if err != nil {
			return Result{}, err
		}
		defer compressed.Close()
		input = compressed
	}
	limited := &io.LimitedReader{R: input, N: maxTarExpanded + 1}
	result := Result{SchemaVersion: 1, Packages: []Package{}, Findings: []Finding{}}
	entries, remaining := 50000, uint64(maxTarExpanded)
	paths := make(map[string]bool)
	var metadata osInventoryMetadata
	for entries > 0 {
		entries--
		entry, err := readCPIOEntry(limited)
		if err != nil {
			return Result{}, err
		}
		if entry.name == "TRAILER!!!" {
			if entry.size != 0 {
				return Result{}, errors.New("invalid CPIO trailer")
			}
			if err := finishCPIO(limited); err != nil {
				return Result{}, err
			}
			if finish != nil {
				if err := finish(); err != nil {
					return Result{}, err
				}
			}
			if err := metadata.addTo(ctx, &result); err != nil {
				return Result{}, err
			}
			metadata.npmGraph.apply(&result, true)
			return result, nil
		}
		name, err := archivePath(entry.name)
		if err != nil {
			return Result{}, err
		}
		regular := entry.mode&0170000 == 0100000
		keep := regular && (!excludedPath(name) || installedNPMName(name) != "")
		if keep {
			if name == "." || paths[name] {
				return Result{}, errors.New("invalid or duplicate CPIO member path")
			}
			paths[name] = true
		}
		inventory := keep && artifactInventoryPath(name)
		nested := keep && isNestedPackageArchive(name)
		maxSize := fileLimit(name)
		if inventory {
			maxSize = osInventoryLimit(name)
		} else if nested {
			maxSize = 32 << 20
		}
		data, err := readCPIOData(limited, entry, keep && entry.size <= maxSize)
		if err != nil {
			return Result{}, err
		}
		if !keep {
			continue
		}
		if entry.size > maxSize {
			if inventory {
				return Result{}, fmt.Errorf("OS inventory metadata %q exceeds the size limit", name)
			}
			if nested {
				result.SkippedLarge++
			} else if err := analyzeFile(ctx, name, nil, true, &result); err != nil {
				return Result{}, err
			}
			continue
		}
		if uint64(len(data)) > remaining {
			return Result{}, errors.New("CPIO archive exceeds the expanded scan budget")
		}
		remaining -= uint64(len(data))
		if inventory {
			if err := metadata.store(name, data); err != nil {
				return Result{}, err
			}
		}
		metadata.npmGraph.observeArtifact(name, data, false)
		if isNPMTreeMetadata(name) {
			if err := metadata.npm.store(name, data); err != nil {
				return Result{}, err
			}
			if installedNPMName(name) != "" {
				continue
			}
		}
		if err := analyzeArchiveMember(ctx, name, name, data, nested, 0, &entries, &remaining, &result); err != nil {
			return Result{}, err
		}
	}
	return Result{}, errors.New("CPIO archive exceeds the entry limit")
}

type cpioEntry struct {
	name     string
	size     int64
	mode     uint32
	checksum uint32
	crc      bool
}

func readCPIOEntry(input io.Reader) (cpioEntry, error) {
	const fixedSize = 110
	var header [fixedSize]byte
	if _, err := io.ReadFull(input, header[:]); err != nil {
		return cpioEntry{}, err
	}
	magic := string(header[:6])
	if magic != "070701" && magic != "070702" {
		return cpioEntry{}, errors.New("expected a newc or CRC CPIO archive")
	}
	var fields [13]uint64
	for i := range fields {
		value, err := strconv.ParseUint(string(header[6+i*8:14+i*8]), 16, 32)
		if err != nil {
			return cpioEntry{}, errors.New("invalid hexadecimal CPIO header field")
		}
		fields[i] = value
	}
	nameSize := int(fields[11])
	if nameSize <= 1 || nameSize > 4096 {
		return cpioEntry{}, errors.New("invalid CPIO member name size")
	}
	raw := make([]byte, nameSize)
	if _, err := io.ReadFull(input, raw); err != nil {
		return cpioEntry{}, err
	}
	name := bytes.TrimRight(raw, "\x00")
	if len(name) == nameSize || len(name) == 0 || bytes.IndexByte(name, 0) >= 0 {
		return cpioEntry{}, errors.New("invalid CPIO member name")
	}
	if err := cpioPadding(input, int64(fixedSize+nameSize)); err != nil {
		return cpioEntry{}, err
	}
	return cpioEntry{name: string(name), size: int64(fields[6]), mode: uint32(fields[1]), checksum: uint32(fields[12]), crc: magic == "070702"}, nil
}

type cpioChecksum uint32

func (sum *cpioChecksum) Write(data []byte) (int, error) {
	for _, value := range data {
		*sum += cpioChecksum(value)
	}
	return len(data), nil
}

func readCPIOData(input *io.LimitedReader, entry cpioEntry, keep bool) ([]byte, error) {
	if entry.size >= input.N {
		return nil, errors.New("CPIO archive exceeds the expanded size limit")
	}
	var content io.Reader = input
	var checksum cpioChecksum
	if entry.crc {
		content = io.TeeReader(content, &checksum)
	}
	var data []byte
	if keep {
		data = make([]byte, entry.size)
		if _, err := io.ReadFull(content, data); err != nil {
			return nil, err
		}
	} else if _, err := io.CopyN(io.Discard, content, entry.size); err != nil {
		return nil, err
	}
	if entry.crc && (entry.mode&0170000 == 0100000 || entry.checksum != 0) && uint32(checksum) != entry.checksum {
		return nil, errors.New("CPIO member checksum mismatch")
	}
	return data, cpioPadding(input, entry.size)
}

func cpioPadding(input io.Reader, size int64) error {
	var padding [3]byte
	_, err := io.ReadFull(input, padding[:(4-size%4)%4])
	return err
}

func finishCPIO(input *io.LimitedReader) error {
	var padding [4096]byte
	for {
		n, err := input.Read(padding[:])
		if input.N == 0 || len(bytes.Trim(padding[:n], "\x00")) != 0 {
			return errors.New("invalid data after CPIO trailer")
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
