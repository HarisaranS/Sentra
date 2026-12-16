package scan

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"strings"
)

func scanIPKArchive(ctx context.Context, filename string) (Result, error) {
	file, err := openRegular(filename)
	if err != nil {
		return Result{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 128<<20 {
		return Result{}, errors.New("expected a regular IPK archive of at most 128 MiB")
	}
	var magic [2]byte
	if _, err := file.ReadAt(magic[:], 0); err != nil {
		return Result{}, err
	}
	if string(magic[:]) == "!<" {
		return scanBinaryPackageArchive(ctx, filename, "opkg")
	}
	compressed, err := gzip.NewReader(contextReader{ctx, file})
	if err != nil {
		return Result{}, err
	}
	defer compressed.Close()
	limited := &io.LimitedReader{R: compressed, N: maxTarExpanded + 1}
	stream := tar.NewReader(limited)
	var control []byte
	var version, payload bool
	for entries := 0; ; entries++ {
		header, err := stream.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Result{}, err
		}
		if entries >= 64 || header.Typeflag != tar.TypeReg || header.Size >= limited.N {
			return Result{}, errors.New("invalid IPK archive member")
		}
		name := strings.TrimPrefix(header.Name, "./")
		switch {
		case name == "debian-binary":
			if version || header.Size != 4 {
				return Result{}, errors.New("invalid IPK archive version")
			}
			var marker [4]byte
			if _, err := io.ReadFull(stream, marker[:]); err != nil || string(marker[:]) != "2.0\n" {
				return Result{}, errors.New("invalid IPK archive version")
			}
			version = true
		case name == "control.tar" || strings.HasPrefix(name, "control.tar."):
			if control != nil {
				return Result{}, errors.New("duplicate IPK control archive")
			}
			control, err = readDebControl(ctx, name, stream)
			if err != nil {
				return Result{}, err
			}
		case name == "data.tar" || strings.HasPrefix(name, "data.tar."):
			if payload || header.Size == 0 {
				return Result{}, errors.New("invalid IPK data archive")
			}
			payload = true
		default:
			return Result{}, errors.New("unexpected IPK archive member")
		}
	}
	if !version || !payload || control == nil {
		return Result{}, errors.New("incomplete IPK archive")
	}
	var padding [4096]byte
	for {
		n, err := limited.Read(padding[:])
		if limited.N == 0 || len(bytes.Trim(padding[:n], "\x00")) != 0 {
			return Result{}, errors.New("invalid trailing IPK archive data")
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return Result{}, err
		}
	}
	pkg, err := parseBinaryPackageControl(control, "opkg")
	if err != nil {
		return Result{}, err
	}
	return Result{SchemaVersion: 1, Packages: []Package{pkg}, Findings: []Finding{}}, nil
}
