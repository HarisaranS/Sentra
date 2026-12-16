package scan

import (
	"archive/tar"
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"

	"github.com/klauspost/compress/zstd"
)

func isCondaInventory(filename string) bool {
	return path.Base(path.Dir(filename)) == "conda-meta" && strings.HasSuffix(filename, ".json")
}

var condaPackageName = regexp.MustCompile(`^[a-z0-9_][a-z0-9_.-]{0,254}$`)
var condaArchiveIdentity = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+!-]{0,254}$`)

func scanCondaArchive(ctx context.Context, filename string) (Result, error) {
	file, err := openRegular(filename)
	if err != nil {
		return Result{}, err
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Size() > 128<<20 {
		return Result{}, errors.New("expected a regular Conda package of at most 128 MiB")
	}
	archive, err := zip.NewReader(file, stat.Size())
	if err != nil {
		return Result{}, err
	}
	if len(archive.File) != 3 {
		return Result{}, errors.New("expected a Conda v2 package with three ZIP members")
	}
	var info, payload, descriptor *zip.File
	for _, entry := range archive.File {
		if !entry.Mode().IsRegular() || path.Base(entry.Name) != entry.Name {
			return Result{}, errors.New("invalid Conda ZIP member")
		}
		switch {
		case entry.Name == "metadata.json" && descriptor == nil:
			descriptor = entry
		case strings.HasPrefix(entry.Name, "info-") && strings.HasSuffix(entry.Name, ".tar.zst") && info == nil:
			info = entry
		case strings.HasPrefix(entry.Name, "pkg-") && strings.HasSuffix(entry.Name, ".tar.zst") && payload == nil:
			payload = entry
		default:
			return Result{}, errors.New("unexpected Conda ZIP member")
		}
	}
	if info == nil || descriptor == nil || payload == nil || info.Name[5:] != payload.Name[4:] ||
		info.UncompressedSize64 > 32<<20 || descriptor.UncompressedSize64 > 4096 {
		return Result{}, errors.New("invalid Conda package members")
	}
	if err := checkCondaFormat(ctx, descriptor); err != nil {
		return Result{}, err
	}
	pkg, err := scanCondaMetadata(ctx, info)
	if err != nil {
		return Result{}, err
	}
	return Result{SchemaVersion: 1, Packages: []Package{pkg}, Findings: []Finding{}}, nil
}

func checkCondaFormat(ctx context.Context, descriptor *zip.File) error {
	reader, err := descriptor.Open()
	if err != nil {
		return err
	}
	defer reader.Close()
	raw, err := io.ReadAll(io.LimitReader(contextReader{ctx, reader}, 4097))
	var metadata struct {
		Format int `json:"conda_pkg_format_version"`
	}
	if err != nil || len(raw) > 4096 || json.Unmarshal(raw, &metadata) != nil || metadata.Format != 2 {
		return errors.New("expected Conda package format version 2")
	}
	return nil
}

func scanCondaMetadata(ctx context.Context, info *zip.File) (Package, error) {
	input, err := info.Open()
	if err != nil {
		return Package{}, err
	}
	defer input.Close()
	compressed, err := zstd.NewReader(contextReader{ctx, input}, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(32<<20))
	if err != nil {
		return Package{}, err
	}
	defer compressed.Close()
	bounded := &io.LimitedReader{R: compressed, N: 32<<20 + 1}
	stream := tar.NewReader(bounded)
	var manifest []byte
	for entries := 0; ; entries++ {
		header, err := stream.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Package{}, err
		}
		if entries >= 2048 || header.Size >= bounded.N {
			return Package{}, errors.New("Conda metadata archive exceeds the scan limit")
		}
		if header.Name != "info/index.json" && header.Name != "./info/index.json" {
			continue
		}
		if manifest != nil || header.Typeflag != tar.TypeReg || header.Size <= 0 || header.Size > 1<<20 {
			return Package{}, errors.New("invalid Conda package manifest")
		}
		manifest, err = io.ReadAll(stream)
		if err != nil {
			return Package{}, err
		}
	}
	if _, err := io.Copy(io.Discard, bounded); err != nil {
		return Package{}, err
	}
	if bounded.N == 0 {
		return Package{}, errors.New("Conda metadata archive exceeds the expanded size limit")
	}
	if _, err := io.Copy(io.Discard, contextReader{ctx, input}); err != nil {
		return Package{}, err
	}
	identity := strings.TrimSuffix(strings.TrimPrefix(info.Name, "info-"), ".tar.zst")
	pkg, ok := condaManifest(identity, manifest)
	if !ok {
		return Package{}, errors.New("missing or inconsistent Conda package identity")
	}
	return pkg, nil
}

func condaManifest(identity string, data []byte) (Package, bool) {
	var manifest struct {
		Name, Version, Build, License, Subdir string
	}
	if json.Unmarshal(data, &manifest) != nil || !condaPackageName.MatchString(manifest.Name) ||
		!condaArchiveIdentity.MatchString(manifest.Version) || !condaArchiveIdentity.MatchString(manifest.Build) ||
		identity != manifest.Name+"-"+manifest.Version+"-"+manifest.Build {
		return Package{}, false
	}
	arch := ""
	if condaArchiveIdentity.MatchString(manifest.Subdir) {
		arch = manifest.Subdir
	}
	return Package{Ecosystem: "conda", Name: manifest.Name, Version: manifest.Version, License: manifest.License, Architecture: arch, Source: "info/index.json"}, true
}
