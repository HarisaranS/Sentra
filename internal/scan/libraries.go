package scan

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	"sentra/internal/elfid"
)

type LibraryInventory struct {
	SchemaVersion int                  `json:"schema_version"`
	Libraries     map[string][]Package `json:"libraries"`
	Skipped       int                  `json:"skipped"`
}

func InventoryLibraries(ctx context.Context, directory string) (LibraryInventory, error) {
	result := LibraryInventory{SchemaVersion: 1, Libraries: make(map[string][]Package)}
	root, err := elfid.OpenRoot(directory)
	if err != nil {
		return result, err
	}
	defer root.Close()
	status, err := readLibraryMetadata(root, dpkgStatus, maxLockBytes)
	if err != nil {
		return result, fmt.Errorf("read dpkg inventory: %w", err)
	}
	release, err := readLibraryMetadata(root, etcRelease, maxSourceBytes)
	if errors.Is(err, os.ErrNotExist) {
		release, err = readLibraryMetadata(root, osRelease, maxSourceBytes)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return result, err
	}
	distro, version := osIdentity(release)
	packages, err := debPackages(status, distro, version)
	if err != nil {
		return result, err
	}
	if len(packages) == 0 || len(packages) > 25_000 {
		return result, errors.New("expected 1 to 25,000 installed dpkg package records")
	}
	counts := make(map[string]int)
	for _, pkg := range packages {
		counts[pkg.Name]++
	}
	digests := make(map[string]string)
	seen := make(map[struct {
		digest string
		pkg    Package
	}]bool)
	var byteBudget int64 = 2 << 30
	for _, pkg := range packages {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		const info = "var/lib/dpkg/info/"
		filename := info + pkg.Name
		if !validDebIdentifier(pkg.Name) || (pkg.Architecture != "" && !validDebIdentifier(pkg.Architecture)) {
			return result, errors.New("invalid dpkg package name or architecture")
		}
		var list []byte
		var listErr error = os.ErrNotExist
		if pkg.Architecture != "" {
			list, listErr = readLibraryMetadata(root, filename+":"+pkg.Architecture+".list", maxSourceBytes)
		}
		if errors.Is(listErr, os.ErrNotExist) && counts[pkg.Name] == 1 {
			list, listErr = readLibraryMetadata(root, filename+".list", maxSourceBytes)
		}
		if errors.Is(listErr, os.ErrNotExist) {
			result.Skipped++
			continue
		}
		if listErr != nil {
			return result, fmt.Errorf("read dpkg file list: %w", listErr)
		}
		scanner := bufio.NewScanner(bytes.NewReader(list))
		for scanner.Scan() {
			if err := ctx.Err(); err != nil {
				return result, err
			}
			name := scanner.Text()
			if !strings.HasPrefix(name, "/") || path.Clean(name) != name || !elfid.SharedObjectName(name) {
				continue
			}
			digest, known := digests[name]
			if !known {
				if len(digests) >= 25_000 {
					return result, errors.New("library inventory exceeds the path limit")
				}
				var hashErr error
				digest, hashErr = inventoryDigest(ctx, root, name, &byteBudget)
				if hashErr != nil {
					if errors.Is(hashErr, errLibraryBudget) {
						return result, hashErr
					}
					result.Skipped++
				}
				digests[name] = digest
			}
			if digest == "" {
				continue
			}
			key := struct {
				digest string
				pkg    Package
			}{digest, pkg}
			if !seen[key] {
				seen[key] = true
				result.Libraries[digest] = append(result.Libraries[digest], pkg)
				if len(seen) > maxResultRecords {
					return result, errors.New("library ownership inventory exceeds the record limit")
				}
			}
		}
		if err := scanner.Err(); err != nil {
			return result, err
		}
	}
	return result, nil
}

var errLibraryBudget = errors.New("library inventory exceeds the total hashing budget")

func inventoryDigest(ctx context.Context, root *os.File, name string, budget *int64) (string, error) {
	file, err := elfid.OpenBeneath(root, name)
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if info.Size() > elfid.MaxLibraryBytes {
		return "", errors.New("library exceeds the file size limit")
	}
	if info.Size() > *budget {
		return "", errLibraryBudget
	}
	*budget -= info.Size()
	return elfid.Digest(ctx, file)
}

func readLibraryMetadata(root *os.File, name string, limit int64) ([]byte, error) {
	file, err := elfid.OpenBeneath(root, name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	buffer, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(buffer)) > limit {
		return nil, errors.New("library inventory metadata exceeds the size limit")
	}
	return buffer, nil
}

func validDebIdentifier(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range value {
		if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || strings.ContainsRune("+.-", char)) {
			return false
		}
	}
	return true
}
