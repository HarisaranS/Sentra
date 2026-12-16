package scan

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"regexp"
	"strings"
)

var apkArtifactIdentity = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+_.~-]{0,254}$`)

func scanAPKArchive(ctx context.Context, filename string) (Result, error) {
	file, err := openRegular(filename)
	if err != nil {
		return Result{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 128<<20 {
		return Result{}, errors.New("expected a regular APK archive of at most 128 MiB")
	}
	input := bufio.NewReader(contextReader{ctx, io.NewSectionReader(file, 0, info.Size())})
	magic, err := input.Peek(2)
	if err != nil {
		return Result{}, err
	}
	if string(magic) != "\x1f\x8b" {
		return scanArchive(ctx, filename, nil)
	}
	for segment := 0; segment < 2; segment++ {
		metadata, err := readAPKMetadataSegment(input)
		if err != nil {
			return Result{}, err
		}
		if metadata == nil {
			continue
		}
		payload, err := input.Peek(2)
		if err != nil || string(payload) != "\x1f\x8b" {
			return Result{}, errors.New("missing Alpine APK data segment")
		}
		pkg, err := parseAPKMetadata(string(metadata))
		if err != nil {
			return Result{}, err
		}
		return Result{SchemaVersion: 1, Packages: []Package{pkg}, Findings: []Finding{}}, nil
	}
	return Result{}, errors.New("missing Alpine APK package metadata")
}

func readAPKMetadataSegment(input *bufio.Reader) ([]byte, error) {
	const expandedLimit = 4 << 20
	compressed, err := gzip.NewReader(input)
	if err != nil {
		return nil, err
	}
	defer compressed.Close()
	compressed.Multistream(false)
	limited := &io.LimitedReader{R: compressed, N: expandedLimit + 1}
	stream := tar.NewReader(limited)
	var metadata []byte
	for entries := 0; ; entries++ {
		header, err := stream.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if entries >= 1024 {
			return nil, errors.New("too many Alpine APK control entries")
		}
		if header.Name == ".PKGINFO" || header.Name == "./.PKGINFO" {
			if metadata != nil || header.Typeflag != tar.TypeReg || header.Size <= 0 || header.Size > 1<<20 {
				return nil, errors.New("invalid Alpine APK package metadata")
			}
			metadata, err = io.ReadAll(stream)
			if err != nil {
				return nil, err
			}
		}
	}
	if _, err := io.Copy(io.Discard, limited); err != nil {
		return nil, err
	}
	if limited.N == 0 {
		return nil, errors.New("Alpine APK control segment exceeds the size limit")
	}
	return metadata, nil
}

func parseAPKMetadata(metadata string) (Package, error) {
	fields := make(map[string]string)
	for line := range strings.SplitSeq(metadata, "\n") {
		key, value, found := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !found || (key != "pkgname" && key != "pkgver" && key != "arch" && key != "license") {
			continue
		}
		if _, exists := fields[key]; exists {
			return Package{}, errors.New("duplicate Alpine APK identity field")
		}
		fields[key] = strings.TrimSpace(value)
	}
	for _, key := range []string{"pkgname", "pkgver", "arch"} {
		if !apkArtifactIdentity.MatchString(fields[key]) {
			return Package{}, errors.New("invalid Alpine APK package identity")
		}
	}
	return Package{Ecosystem: "apk", Name: fields["pkgname"], Version: fields["pkgver"], Architecture: fields["arch"], License: fields["license"], Source: ".PKGINFO"}, nil
}
