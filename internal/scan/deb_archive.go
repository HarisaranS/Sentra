package scan

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// scanBinaryPackageArchive reads package identity without extracting payload files or running maintainer scripts.
func scanBinaryPackageArchive(ctx context.Context, filename, ecosystem string) (Result, error) {
	file, err := openRegular(filename)
	if err != nil {
		return Result{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 128<<20 {
		return Result{}, errors.New("expected a regular Debian package of at most 128 MiB")
	}
	var magic [8]byte
	if _, err := io.ReadFull(file, magic[:]); err != nil || string(magic[:]) != "!<arch>\n" {
		return Result{}, errors.New("invalid Debian package archive header")
	}
	var control []byte
	for offset, entries := int64(8), 0; offset < info.Size(); entries++ {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		var header [60]byte
		if entries >= 64 {
			return Result{}, errors.New("too many Debian archive members")
		}
		if _, err := file.ReadAt(header[:], offset); err != nil || string(header[58:]) != "`\n" {
			return Result{}, errors.New("invalid Debian archive member header")
		}
		name := strings.TrimSuffix(strings.TrimSpace(string(header[:16])), "/")
		size, err := strconv.ParseInt(strings.TrimSpace(string(header[48:58])), 10, 64)
		offset += 60
		if err != nil || size < 0 || size > info.Size()-offset || size+size%2 > info.Size()-offset {
			return Result{}, errors.New("invalid Debian archive member size")
		}
		member := io.NewSectionReader(file, offset, size)
		offset += size + size%2
		switch {
		case entries == 0:
			var version [4]byte
			if _, err := io.ReadFull(member, version[:]); name != "debian-binary" || err != nil || string(version[:]) != "2.0\n" {
				return Result{}, errors.New("unsupported Debian package archive version")
			}
		case name == "control.tar" || strings.HasPrefix(name, "control.tar."):
			if control != nil {
				return Result{}, errors.New("duplicate Debian control archive")
			}
			control, err = readDebControl(ctx, name, member)
			if err != nil {
				return Result{}, err
			}
		case name == "data.tar" || strings.HasPrefix(name, "data.tar."):
			if control == nil {
				return Result{}, errors.New("Debian package data precedes control")
			}
			pkg, err := parseBinaryPackageControl(control, ecosystem)
			if err != nil {
				return Result{}, err
			}
			return Result{SchemaVersion: 1, Packages: []Package{pkg}, Findings: []Finding{}}, nil
		}
	}
	return Result{}, errors.New("missing Debian package data member")
}

func readDebControl(ctx context.Context, name string, member io.Reader) ([]byte, error) {
	const limit = 16 << 20
	var input io.Reader = contextReader{ctx, member}
	var finish func() error
	switch name {
	case "control.tar":
	case "control.tar.gz":
		reader, err := gzip.NewReader(input)
		if err != nil {
			return nil, err
		}
		defer reader.Close()
		input = reader
	case "control.tar.zst":
		reader, err := zstd.NewReader(input, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(32<<20))
		if err != nil {
			return nil, err
		}
		defer reader.Close()
		input = reader
	case "control.tar.xz":
		reader, wait, closeStream, err := openXZ(ctx, input, 32)
		if err != nil {
			return nil, err
		}
		defer closeStream()
		input, finish = reader, wait
	default:
		return nil, fmt.Errorf("unsupported Debian control member %q", name)
	}

	expanded, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil {
		return nil, err
	}
	if len(expanded) > limit {
		return nil, errors.New("Debian control archive exceeds the expansion limit")
	}
	if finish != nil {
		if err := finish(); err != nil {
			return nil, err
		}
	}
	stream := tar.NewReader(bytes.NewReader(expanded))
	var control []byte
	for entries := 0; ; entries++ {
		header, err := stream.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if entries >= 1024 {
			return nil, errors.New("too many Debian control archive entries")
		}
		if header.Name != "./control" && header.Name != "control" {
			continue
		}
		if control != nil || header.Typeflag != tar.TypeReg || header.Size <= 0 || header.Size > 1<<20 {
			return nil, errors.New("invalid Debian control file")
		}
		control, err = io.ReadAll(stream)
		if err != nil {
			return nil, err
		}
	}
	if control == nil {
		return nil, errors.New("missing Debian control file")
	}
	return control, nil
}

func parseBinaryPackageControl(control []byte, ecosystem string) (Package, error) {
	values := make(map[string]string, 3)
	lines := bufio.NewScanner(bytes.NewReader(control))
	pastParagraph := false
	for lines.Scan() {
		line := lines.Text()
		if strings.TrimSpace(line) == "" {
			pastParagraph = len(values) > 0
			continue
		}
		if pastParagraph {
			return Package{}, errors.New("unexpected second Debian control paragraph")
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		field, value, ok := strings.Cut(line, ":")
		field = strings.ToLower(field)
		if ok && (field == "package" || field == "version" || field == "architecture" || (ecosystem == "opkg" && field == "license")) {
			if _, exists := values[field]; exists {
				return Package{}, fmt.Errorf("duplicate Debian control field %q", field)
			}
			values[field] = strings.TrimSpace(value)
		}
	}
	if err := lines.Err(); err != nil {
		return Package{}, err
	}
	name, version, arch := values["package"], values["version"], values["architecture"]
	archIdentity := arch
	if ecosystem == "opkg" {
		archIdentity = strings.ReplaceAll(arch, "_", "-")
	}
	if !validDebIdentifier(name) || !validDebIdentifier(archIdentity) || version == "" ||
		strings.ContainsAny(version, " \t\r\n\x00") {
		return Package{}, errors.New("invalid Debian package identity")
	}
	return Package{Ecosystem: ecosystem, Name: name, Version: version, Architecture: arch, License: values["license"], Source: "control"}, nil
}
