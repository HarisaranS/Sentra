package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"strings"
)

const (
	ociIndex           = "application/vnd.oci.image.index.v1+json"
	ociManifest        = "application/vnd.oci.image.manifest.v1+json"
	ociConfig          = "application/vnd.oci.image.config.v1+json"
	ociLayer           = "application/vnd.oci.image.layer.v1.tar"
	dockerManifestList = "application/vnd.docker.distribution.manifest.list.v2+json"
	dockerManifest     = "application/vnd.docker.distribution.manifest.v2+json"
	dockerConfig       = "application/vnd.docker.container.image.v1+json"
	dockerLayer        = "application/vnd.docker.image.rootfs.diff.tar.gzip"
	dockerForeignLayer = "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip"
)

type descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Annotations map[string]string `json:"annotations"`
	Platform    *ociPlatform      `json:"platform"`
}

type ociPlatform struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Variant      string `json:"variant"`
}

type ociImageIndex struct {
	MediaType     string       `json:"mediaType"`
	SchemaVersion int          `json:"schemaVersion"`
	Manifests     []descriptor `json:"manifests"`
}

func validOCIPlatform(platform string) bool {
	parts := strings.Split(platform, "/")
	if len(parts) < 2 || len(parts) > 3 {
		return false
	}
	for _, part := range parts {
		if part == "" || strings.ContainsFunc(part, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-')
		}) {
			return false
		}
	}
	return true
}

type ociOpen func(name string) (io.ReadCloser, int64, error)

func scanOCI(ctx context.Context, file io.ReaderAt, entries map[string]archiveEntry, ref, platform string) (Result, error) {
	return scanOCIStore(ctx, func(name string) (io.ReadCloser, int64, error) {
		entry, exists := entries[name]
		if !exists {
			return nil, 0, os.ErrNotExist
		}
		return io.NopCloser(io.NewSectionReader(file, entry.offset, entry.size)), entry.size, nil
	}, ref, platform)
}

func scanOCIDirectory(ctx context.Context, directory, ref, platform string) (Result, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return Result{}, err
	}
	defer root.Close()
	return scanOCIStore(ctx, func(name string) (io.ReadCloser, int64, error) {
		file, err := openOCIRootFile(root, name)
		if err != nil {
			return nil, 0, err
		}
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() {
			file.Close()
			return nil, 0, fmt.Errorf("OCI member %q must be a regular file", name)
		}
		return file, info.Size(), nil
	}, ref, platform)
}

func readOCIJSON(ctx context.Context, open ociOpen, name string, dst any) error {
	file, size, err := open(name)
	if err != nil {
		return err
	}
	defer file.Close()
	if size <= 0 || size > maxSourceBytes {
		return errors.New("OCI metadata exceeds the size limit")
	}
	raw, err := io.ReadAll(io.LimitReader(contextReader{ctx, file}, maxSourceBytes+1))
	if err != nil || int64(len(raw)) != size {
		return errors.New("could not read complete OCI metadata")
	}
	return json.Unmarshal(raw, dst)
}

func scanOCIStore(ctx context.Context, open ociOpen, ref, platform string) (Result, error) {
	var layout struct {
		Version string `json:"imageLayoutVersion"`
	}
	if err := readOCIJSON(ctx, open, "oci-layout", &layout); err != nil || layout.Version != "1.0.0" {
		return Result{}, errors.New("expected OCI image layout version 1.0.0")
	}
	var index ociImageIndex
	if err := readOCIJSON(ctx, open, "index.json", &index); err != nil || index.SchemaVersion != 2 || index.Manifests == nil {
		return Result{}, errors.New("invalid OCI image index")
	}
	var candidates []descriptor
	for _, candidate := range index.Manifests {
		if ref == "" || candidate.Annotations["org.opencontainers.image.ref.name"] == ref {
			candidates = append(candidates, candidate)
		}
	}
	selected, err := selectOCIManifest(ctx, open, candidates, platform)
	if err != nil {
		return Result{}, err
	}
	manifest, config, err := readOCIImageMetadata(ctx, open, selected, nil)
	if err != nil {
		return Result{}, err
	}
	if platform != "" && !ociConfigMatchesPlatform(config, selected.Platform, platform) {
		return Result{}, errors.New("selected OCI image config does not match the platform")
	}

	files := make(map[string]imageFile)
	budget := nestedArchiveBudget{maxZIPScanEntries, maxZIPExpandedBytes}
	for _, layer := range manifest.Layers {
		switch layer.MediaType {
		case ociLayer, ociLayer + "+gzip", ociLayer + "+zstd", dockerLayer, dockerForeignLayer,
			"application/vnd.oci.image.layer.nondistributable.v1.tar",
			"application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
			"application/vnd.oci.image.layer.nondistributable.v1.tar+zstd":
		default:
			return Result{}, fmt.Errorf("unsupported OCI layer media type %q", layer.MediaType)
		}
		blob, digest, err := openOCIBlob(open, layer, maxLayerBytes)
		if err != nil {
			return Result{}, err
		}
		sum := sha256.New()
		layerErr := applyLayer(ctx, io.TeeReader(contextReader{ctx, blob}, sum), files, &budget)
		blob.Close()
		if layerErr != nil {
			// Prefer the digest error when corruption made the layer unreadable.
			if verifyErr := verifyOCIBlob(ctx, open, layer, maxLayerBytes); verifyErr != nil {
				return Result{}, verifyErr
			}
			return Result{}, fmt.Errorf("OCI layer %s: %w", digest, layerErr)
		}
		if err := checkDigest(sum, digest); err != nil {
			return Result{}, err
		}
	}
	result, err := imageResult(ctx, files)
	if err != nil {
		return Result{}, err
	}
	if err := config.scanSecrets(ctx, &result); err != nil {
		return Result{}, err
	}
	result.ImageManifest = selected.Digest
	return result, nil
}

type ociImageManifest struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType"`
	Config        descriptor   `json:"config"`
	Layers        []descriptor `json:"layers"`
}

func readOCIImageMetadata(ctx context.Context, open ociOpen, item descriptor, budget *int64) (ociImageManifest, imageConfig, error) {
	var manifest ociImageManifest
	var config imageConfig
	read := func(desc descriptor) ([]byte, error) {
		if budget != nil {
			if desc.Size <= 0 || desc.Size > *budget {
				return nil, errors.New("OCI platform metadata exceeds the selection limit")
			}
			*budget -= desc.Size
		}
		return readVerifiedOCIJSON(ctx, open, desc)
	}
	raw, err := read(item)
	if err != nil {
		return manifest, config, err
	}
	configType := ociConfig
	if item.MediaType == dockerManifest {
		configType = dockerConfig
	}
	if json.Unmarshal(raw, &manifest) != nil || manifest.SchemaVersion != 2 || manifest.Layers == nil ||
		manifest.Config.MediaType != configType || (manifest.MediaType != "" && manifest.MediaType != item.MediaType) {
		return manifest, config, errors.New("invalid OCI image manifest")
	}
	raw, err = read(manifest.Config)
	if err != nil {
		return manifest, config, err
	}
	if json.Unmarshal(raw, &config) != nil {
		return manifest, config, errors.New("invalid OCI image config")
	}
	return manifest, config, nil
}

func ociConfigMatchesPlatform(config imageConfig, descriptorPlatform *ociPlatform, platform string) bool {
	base := config.OS + "/" + config.Architecture
	return platform == base || platform == base+"/"+config.Variant ||
		(config.Variant == "" && descriptorPlatform != nil && platform == base+"/"+descriptorPlatform.Variant)
}

// OCI indexes are ordered. Require an explicit selector if multiple distinct
// images remain, including when a selector omits an architecture variant.
func selectOCIManifest(ctx context.Context, open ociOpen, candidates []descriptor, platform string) (descriptor, error) {
	type frame struct {
		items []descriptor
		p     *ociPlatform
	}
	stack := []frame{{items: candidates}}
	visited := 0
	var indexBytes int64
	var selected descriptor
	var unqualified []descriptor
	for len(stack) > 0 {
		if err := ctx.Err(); err != nil {
			return descriptor{}, err
		}
		current := &stack[len(stack)-1]
		if len(current.items) == 0 {
			stack = stack[:len(stack)-1]
			continue
		}
		visited++
		if visited > 4096 {
			return descriptor{}, errors.New("OCI image index exceeds descriptor limit")
		}
		item := current.items[0]
		current.items = current.items[1:]
		p := item.Platform
		if p == nil {
			p = current.p
		}
		if platform != "" && p != nil {
			base := p.OS + "/" + p.Architecture
			if platform != base && platform != base+"/"+p.Variant &&
				!((item.MediaType == ociIndex || item.MediaType == dockerManifestList) && p.Variant == "" && strings.HasPrefix(platform, base+"/")) {
				continue
			}
		}
		switch item.MediaType {
		case ociIndex, dockerManifestList:
			if len(stack) >= 8 {
				return descriptor{}, errors.New("OCI image index exceeds nesting limit")
			}
			if item.Size <= 0 || item.Size > 16*maxSourceBytes-indexBytes {
				return descriptor{}, errors.New("OCI image indexes exceed the metadata limit")
			}
			indexBytes += item.Size
			raw, err := readVerifiedOCIJSON(ctx, open, item)
			if err != nil {
				return descriptor{}, err
			}
			var index ociImageIndex
			if json.Unmarshal(raw, &index) != nil || index.SchemaVersion != 2 || index.Manifests == nil ||
				(index.MediaType != "" && index.MediaType != item.MediaType) {
				return descriptor{}, errors.New("invalid nested OCI image index")
			}
			stack = append(stack, frame{items: index.Manifests, p: p})
		case ociManifest, dockerManifest:
			if item.Digest == "" {
				return descriptor{}, errors.New("missing OCI image digest")
			}
			item.Platform = p
			if platform != "" && p == nil {
				unqualified = append(unqualified, item)
				continue
			}
			if selected.Digest != "" && !sameOCIManifest(selected, item) {
				return descriptor{}, errors.New("multiple OCI images match; select a unique image with --ref and --platform")
			}
			selected = item
		}
	}
	if selected.Digest == "" && len(unqualified) != 0 {
		budget := int64(16 * maxSourceBytes)
		type manifestIdentity struct {
			digest, mediaType string
			size              int64
		}
		seen := make(map[manifestIdentity]bool)
		for _, item := range unqualified {
			key := manifestIdentity{item.Digest, item.MediaType, item.Size}
			if seen[key] {
				continue
			}
			seen[key] = true
			_, config, err := readOCIImageMetadata(ctx, open, item, &budget)
			if err != nil {
				return descriptor{}, err
			}
			if !ociConfigMatchesPlatform(config, nil, platform) {
				continue
			}
			if selected.Digest != "" {
				return descriptor{}, errors.New("multiple OCI images match; select a unique image with --ref and --platform")
			}
			selected = item
		}
	}
	if selected.Digest == "" {
		return descriptor{}, errors.New("no OCI image manifest matches the reference and platform")
	}
	return selected, nil
}

func sameOCIManifest(a, b descriptor) bool {
	return a.Digest == b.Digest && a.Size == b.Size && a.MediaType == b.MediaType
}

func readVerifiedOCIJSON(ctx context.Context, open ociOpen, item descriptor) ([]byte, error) {
	blob, digest, err := openOCIBlob(open, item, maxSourceBytes)
	if err != nil {
		return nil, err
	}
	defer blob.Close()
	sum := sha256.New()
	raw, err := io.ReadAll(io.TeeReader(contextReader{ctx, blob}, sum))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) != item.Size {
		return nil, errors.New("truncated OCI metadata blob")
	}
	return raw, checkDigest(sum, digest)
}

func openOCIBlob(open ociOpen, item descriptor, limit int64) (io.ReadCloser, string, error) {
	digest, prefix := strings.CutPrefix(item.Digest, "sha256:")
	decoded, err := hex.DecodeString(digest)
	if !prefix || len(decoded) != sha256.Size || err != nil || digest != strings.ToLower(digest) {
		return nil, "", errors.New("invalid OCI SHA-256 digest")
	}
	if item.Size <= 0 || item.Size > limit {
		return nil, "", fmt.Errorf("invalid OCI blob size: %s", digest)
	}
	reader, size, err := open("blobs/sha256/" + digest)
	if err != nil {
		return nil, "", fmt.Errorf("open OCI blob %s: %w", digest, err)
	}
	if size != item.Size {
		reader.Close()
		return nil, "", fmt.Errorf("invalid OCI blob size: %s", digest)
	}
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(reader, size), reader}, digest, nil
}

func verifyOCIBlob(ctx context.Context, open ociOpen, item descriptor, limit int64) error {
	blob, digest, err := openOCIBlob(open, item, limit)
	if err != nil {
		return err
	}
	defer blob.Close()
	sum := sha256.New()
	n, err := io.Copy(sum, contextReader{ctx, blob})
	if err != nil {
		return err
	}
	if n != item.Size {
		return fmt.Errorf("truncated OCI blob: %s", digest)
	}
	return checkDigest(sum, digest)
}

func checkDigest(sum hash.Hash, digest string) error {
	if hex.EncodeToString(sum.Sum(nil)) != digest {
		return fmt.Errorf("OCI blob digest mismatch: %s", digest)
	}
	return nil
}
