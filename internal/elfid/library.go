// Package elfid identifies on-disk shared objects by content.
package elfid

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path"
	"strings"
)

const MaxLibraryBytes = 64 << 20

func SharedObjectName(filename string) bool {
	base := path.Base(filename)
	stem, version, ok := strings.Cut(base, ".so")
	return ok && stem != "" && (version == "" || len(version) > 1 && version[0] == '.' && version[1] >= '0' && version[1] <= '9')
}

// Digest reads ELF headers and bytes from a regular file. It never reads mapped process memory.
func Digest(ctx context.Context, file *os.File) (string, error) {
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() < 18 || info.Size() > MaxLibraryBytes {
		return "", errors.New("expected a regular ELF file within the library size limit")
	}
	var header [18]byte
	if _, err := file.ReadAt(header[:], 0); err != nil {
		return "", err
	}
	var order binary.ByteOrder
	switch header[5] {
	case 1:
		order = binary.LittleEndian
	case 2:
		order = binary.BigEndian
	}
	if string(header[:4]) != "\x7fELF" || order == nil || order.Uint16(header[16:]) != 3 {
		return "", errors.New("expected an ELF shared object")
	}
	hash := sha256.New()
	if size, err := io.Copy(hash, reader{ctx, io.NewSectionReader(file, 0, info.Size()+1)}); err != nil || size != info.Size() {
		return "", errors.New("could not hash a stable shared object")
	}
	after, err := file.Stat()
	if err != nil || after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) {
		return "", errors.New("shared object changed during hashing")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

type reader struct {
	context.Context
	io.Reader
}

func (r reader) Read(data []byte) (int, error) {
	if err := r.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(data)
}
