package scan

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/klauspost/compress/zstd"
)

const (
	maxLayerBytes           = 8 << 30
	maxExpandedImageArchive = 8 << 30
	maxEntries              = 200_000
)

type archiveEntry struct {
	offset, size int64
}

type savedImage struct {
	Config   string
	RepoTags []string
	Layers   []string
}

type imageConfig struct {
	ociPlatform
	Config struct {
		User        string   `json:"User"`
		Env         []string `json:"Env"`
		Entrypoint  []string `json:"Entrypoint"`
		Cmd         []string `json:"Cmd"`
		Healthcheck struct {
			Test []string `json:"Test"`
		} `json:"Healthcheck"`
	} `json:"config"`
	History []struct {
		CreatedBy string `json:"created_by"`
	} `json:"history"`
}

func (config imageConfig) analyze(ctx context.Context, result *Result) error {
	for _, field := range []struct {
		name   string
		values []string
	}{
		{"Env", config.Config.Env},
		{"Entrypoint", config.Config.Entrypoint},
		{"Cmd", config.Config.Cmd},
		{"Healthcheck/Test", config.Config.Healthcheck.Test},
	} {
		for index, value := range field.values {
			if err := ctx.Err(); err != nil {
				return err
			}
			source := fmt.Sprintf("image-config.json#/config/%s/%d", field.name, index)
			if err := findSecrets(ctx, []byte(value), source, result); err != nil {
				return err
			}
		}
	}
	for index, entry := range config.History {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := findSecrets(ctx, []byte(entry.CreatedBy), fmt.Sprintf("image-config.json#/history/%d/created_by", index), result); err != nil {
			return err
		}
	}
	user, _, _ := strings.Cut(config.Config.User, ":")
	if (config.OS == "" || config.OS == "linux") && (user == "root" || user == "0") {
		result.Misconfigurations = append(result.Misconfigurations, Misconfiguration{
			Rule: "image-config-root-user", Path: "image-config.json", Pointer: "/config/User",
			Severity: "medium", Message: "The image explicitly configures root as its default runtime user.",
		})
	}
	if recordCount(*result) > maxResultRecords {
		return errors.New("image scan results exceed the record limit")
	}
	return nil
}

type imageFile struct {
	scan Result
	err  error
	data []byte
}

const (
	dpkgStatus = "var/lib/dpkg/status"
	osRelease  = "usr/lib/os-release"
	etcRelease = "etc/os-release"
)

// Image inventories a Docker archive, OCI archive, or OCI layout directory without extraction.
func Image(ctx context.Context, filename, ref string) (Result, error) {
	return ImagePlatform(ctx, filename, ref, "")
}

// ImagePlatform selects an OCI platform described by os/architecture[/variant].
func ImagePlatform(ctx context.Context, filename, ref, platform string) (Result, error) {
	if platform != "" && !validOCIPlatform(platform) {
		return Result{}, errors.New("image platform must be os/architecture[/variant]")
	}
	file, err := openRegular(filename)
	if err != nil {
		return Result{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return Result{}, err
	}
	if info.IsDir() {
		return scanOCIDirectory(ctx, filename, ref, platform)
	}
	if !info.Mode().IsRegular() {
		return Result{}, errors.New("image archive must be a regular file or OCI layout directory")
	}
	var magic [4]byte
	n, err := file.ReadAt(magic[:], 0)
	if err != nil && err != io.EOF {
		return Result{}, err
	}
	if codec := artifactCompression(magic[:n]); codec != "" {
		staged, size, err := stageImageArchive(ctx, file, codec)
		if err != nil {
			return Result{}, err
		}
		defer os.Remove(staged.Name())
		defer staged.Close()
		return scanImageTar(ctx, staged, size, ref, platform)
	}
	return scanImageTar(ctx, file, info.Size(), ref, platform)
}

func artifactCompression(magic []byte) string {
	if len(magic) >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		return "gzip"
	}
	if len(magic) >= 4 && string(magic[:4]) == "\x28\xb5\x2f\xfd" {
		return "zstd"
	}
	return ""
}

func openArtifactCompression(reader io.Reader, codec string) (io.ReadCloser, error) {
	switch codec {
	case "gzip":
		return gzip.NewReader(reader)
	case "zstd":
		decoder, err := zstd.NewReader(reader, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(128<<20))
		if err != nil {
			return nil, err
		}
		return decoder.IOReadCloser(), nil
	default:
		return io.NopCloser(reader), nil
	}
}

func stageImageArchive(ctx context.Context, source io.Reader, codec string) (*os.File, int64, error) {
	stream, err := openArtifactCompression(contextReader{ctx, source}, codec)
	if err != nil {
		return nil, 0, fmt.Errorf("open compressed image archive: %w", err)
	}
	defer stream.Close()
	stage, err := os.CreateTemp("", "sentra-image-*.tar")
	if err != nil {
		return nil, 0, err
	}
	size, err := io.Copy(stage, io.LimitReader(contextReader{ctx, stream}, maxExpandedImageArchive+1))
	if err == nil && size > maxExpandedImageArchive {
		err = errors.New("image archive exceeds the 8 GiB decompression limit")
	}
	if err == nil {
		_, err = stage.Seek(0, io.SeekStart)
	}
	if err != nil {
		stage.Close()
		os.Remove(stage.Name())
		return nil, 0, fmt.Errorf("stage compressed image archive: %w", err)
	}
	return stage, size, nil
}

func scanImageTar(ctx context.Context, file *os.File, size int64, ref, platform string) (Result, error) {
	members := make(map[string]archiveEntry)
	archive := tar.NewReader(file)
	for count := 0; ; count++ {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		header, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Result{}, fmt.Errorf("read Docker archive: %w", err)
		}
		if count >= maxEntries {
			return Result{}, errors.New("too many entries in Docker archive")
		}
		name, err := archivePath(header.Name)
		if err != nil {
			return Result{}, err
		}
		if header.Typeflag != tar.TypeReg {
			continue
		}
		if _, exists := members[name]; exists {
			return Result{}, fmt.Errorf("duplicate Docker archive member %q", name)
		}
		offset, err := file.Seek(0, io.SeekCurrent)
		if err != nil {
			return Result{}, err
		}
		if header.Size > size-offset {
			return Result{}, errors.New("truncated Docker archive member")
		}
		members[name] = archiveEntry{offset, header.Size}
		for key := range header.PAXRecords {
			if strings.HasPrefix(key, "GNU.sparse.") {
				return Result{}, errors.New("sparse Docker archive members are unsupported")
			}
		}
	}
	if _, exists := members["oci-layout"]; exists {
		return scanOCI(ctx, file, members, ref, platform)
	}
	if platform != "" {
		return Result{}, errors.New("--platform requires an OCI image archive or layout directory")
	}
	var manifest []savedImage
	if err := readArchiveJSON(file, members["manifest.json"], &manifest); err != nil {
		return Result{}, fmt.Errorf("read Docker manifest: %w", err)
	}
	image, err := selectImage(manifest, ref)
	if err != nil {
		return Result{}, err
	}
	var config imageConfig
	if image.Config != "" {
		name, err := archivePath(image.Config)
		if err != nil {
			return Result{}, errors.New("invalid Docker config member path")
		}
		if err := readArchiveJSON(file, members[name], &config); err != nil {
			return Result{}, fmt.Errorf("read Docker image config: %w", err)
		}
	}
	files := make(map[string]imageFile)
	budget := nestedArchiveBudget{maxZIPScanEntries, maxZIPExpandedBytes}
	for _, member := range image.Layers {
		name, err := archivePath(member)
		if err != nil {
			return Result{}, err
		}
		entry, exists := members[name]
		if !exists {
			return Result{}, fmt.Errorf("missing Docker layer %q", name)
		}
		content := io.NewSectionReader(file, entry.offset, entry.size)
		if err := applyLayer(ctx, content, files, &budget); err != nil {
			return Result{}, fmt.Errorf("layer %q: %w", name, err)
		}
	}
	result, err := imageResult(ctx, files)
	if err != nil {
		return Result{}, err
	}
	if err := config.analyze(ctx, &result); err != nil {
		return Result{}, err
	}
	return result, nil
}

func selectImage(manifest []savedImage, ref string) (savedImage, error) {
	if ref == "" && len(manifest) == 1 {
		return manifest[0], nil
	}
	var match savedImage
	count := 0
	for _, image := range manifest {
		if ref != "" && slices.Contains(image.RepoTags, ref) {
			match = image
			count++
		}
	}
	if count != 1 {
		return savedImage{}, errors.New("expected one Docker image, use --ref to select a unique tag in a multi-image archive")
	}
	return match, nil
}

func archivePath(name string) (string, error) {
	if name == "" || len(name) > 4096 || strings.ContainsAny(name, "\\\x00") || strings.HasPrefix(name, "/") || slices.Contains(strings.Split(name, "/"), "..") {
		return "", fmt.Errorf("unsafe archive path %q", name)
	}
	return path.Clean(name), nil
}

func applyLayer(ctx context.Context, content io.Reader, files map[string]imageFile, budget *nestedArchiveBudget) error {
	buffer := bufio.NewReader(content)
	magic, _ := buffer.Peek(4)
	stream, err := openArtifactCompression(buffer, artifactCompression(magic))
	if err != nil {
		return err
	}
	defer stream.Close()
	bounded := &io.LimitedReader{R: contextReader{ctx, stream}, N: maxLayerBytes + 1}
	archive := tar.NewReader(bounded)
	changed := make(map[string]imageFile)
	removed := make(map[string]bool)
	opaque := make(map[string]bool)
	replaced := make(map[string]bool)
	seen := make(map[string]bool)
	var records int
	var debFragmentBytes, packageMetadataBytes int64
	var packageMetadataEntries int
	for count := 0; ; count++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		header, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if count >= maxEntries || header.Size >= bounded.N {
			return errors.New("layer exceeds the entry or size limit")
		}
		name, err := archivePath(header.Name)
		if err != nil {
			return err
		}
		base, parent := path.Base(name), path.Dir(name)
		if name == "." && header.Typeflag != tar.TypeDir {
			return errors.New("invalid layer root entry")
		}
		if base == ".wh..wh..opq" {
			opaque[parent] = true
			continue
		}
		if target, whiteout := strings.CutPrefix(base, ".wh."); whiteout {
			if target == "" || target == "." || target == ".." {
				return errors.New("invalid layer whiteout")
			}
			removed[path.Join(parent, target)] = true
			continue
		}
		if seen[name] {
			return fmt.Errorf("duplicate layer entry %q", name)
		}
		seen[name] = true
		for ancestor := path.Dir(name); ancestor != "."; ancestor = path.Dir(ancestor) {
			delete(files, ancestor)
		}
		if header.Typeflag == tar.TypeDir {
			delete(files, name)
			continue
		}
		replaced[name] = true
		npmMetadata := isNPMTreeMetadata(name)
		if header.Typeflag != tar.TypeReg || (!npmMetadata && excludedPath(name)) {
			continue
		}
		limit := fileLimit(name)
		nested := isNestedPackageArchive(name)
		fragment := isDebStatusFragment(name)
		if nested {
			limit = maxNestedArchiveBytes
		} else if artifactInventoryPath(name) {
			limit = osInventoryLimit(name)
		}
		var item imageFile
		if header.Size > limit {
			item.err = analyzeFile(ctx, name, nil, true, &item.scan)
			if artifactInventoryPath(name) {
				item.err = fmt.Errorf("image inventory metadata %q exceeds the size limit", name)
			}
		} else {
			if fragment {
				debFragmentBytes += header.Size
				if debFragmentBytes > maxLockBytes {
					return errors.New("image layer Debian status fragments exceed the size limit")
				}
			}
			if isImagePackageMetadata(name) {
				packageMetadataBytes += header.Size
				packageMetadataEntries++
				if packageMetadataBytes > maxZIPExpandedBytes || packageMetadataEntries > maxZIPScanEntries {
					return errors.New("image layer package metadata exceeds the scan budget")
				}
			}
			data, err := io.ReadAll(archive)
			if err != nil {
				return err
			}
			if artifactInventoryPath(name) || npmMetadata || isNPMLock(name) {
				item.data = data
			}
			if installedNPMName(name) == "" {
				if nested {
					item.err = analyzeArchiveMember(ctx, name, name, data, true, 0, &budget.entries, &budget.expanded, &item.scan)
				} else {
					item.err = analyzeFile(ctx, name, data, false, &item.scan)
				}
			}
		}
		records += recordCount(item.scan)
		if records > maxResultRecords {
			return errors.New("image layer results exceed the record limit")
		}
		if item.err != nil || item.data != nil || recordCount(item.scan)+item.scan.SkippedLarge > 0 {
			changed[name] = item
		}
	}
	// Consume the tail to verify gzip integrity and enforce the decompressed limit.
	if _, err := io.Copy(io.Discard, bounded); err != nil {
		return err
	}
	if bounded.N == 0 {
		return errors.New("layer exceeds the decompressed size limit")
	}
	for name := range files {
		if hiddenByLayer(name, removed, replaced, opaque) {
			delete(files, name)
		}
	}
	for name, item := range changed {
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			if replaced[parent] {
				return fmt.Errorf("layer entry %q has a non-directory ancestor", name)
			}
		}
		files[name] = item
	}
	records = 0
	debFragmentBytes, packageMetadataBytes, packageMetadataEntries = 0, 0, 0
	for name, item := range files {
		records += recordCount(item.scan)
		if isDebStatusFragment(name) {
			debFragmentBytes += int64(len(item.data))
		}
		if item.data != nil && isImagePackageMetadata(name) {
			packageMetadataBytes += int64(len(item.data))
			packageMetadataEntries++
		}
	}
	if packageMetadataBytes > maxZIPExpandedBytes || packageMetadataEntries > maxZIPScanEntries {
		return errors.New("image package metadata exceeds the scan budget")
	}
	if debFragmentBytes > maxLockBytes {
		return errors.New("image Debian status fragments exceed the size limit")
	}
	if records > maxResultRecords {
		return errors.New("image scan results exceed the record limit")
	}
	if len(files) > maxEntries {
		return errors.New("too many analyzed paths in image")
	}
	return nil
}

func hiddenByLayer(name string, removed, replaced, opaque map[string]bool) bool {
	if removed[name] || replaced[name] {
		return true
	}
	for parent := path.Dir(name); ; parent = path.Dir(parent) {
		if opaque[parent] || removed[parent] || replaced[parent] {
			return true
		}
		if parent == "." {
			return false
		}
	}
}

func excludedPath(name string) bool {
	for _, component := range strings.Split(path.Dir(name), "/") {
		if component == ".git" || component == "node_modules" {
			return true
		}
	}
	return false
}

func isImagePackageMetadata(name string) bool {
	return isNPMTreeMetadata(name) || isNPMLock(name) || isNuGetCacheMetadata(name) || isNuGetCacheDiscoveryMetadata(name)
}

func imageResult(ctx context.Context, files map[string]imageFile) (Result, error) {
	result := Result{SchemaVersion: 1, Packages: []Package{}, Findings: []Finding{}}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		item := files[name]
		if item.err != nil {
			return Result{}, item.err
		}
		result.Packages = append(result.Packages, item.scan.Packages...)
		result.Findings = append(result.Findings, item.scan.Findings...)
		result.Misconfigurations = append(result.Misconfigurations, item.scan.Misconfigurations...)
		result.Licenses = append(result.Licenses, item.scan.Licenses...)
		result.SkippedLarge += item.scan.SkippedLarge
	}
	if err := addOSInventory(ctx, &result, func(name string) []byte { return files[name].data }, names...); err != nil {
		return Result{}, err
	}
	var npm npmTreeMetadata
	var npmGraph npmSBOMInput
	for _, name := range names {
		data := files[name].data
		if data == nil {
			continue
		}
		npmGraph.observeArtifact(name, data, false)
		if isNPMTreeMetadata(name) {
			if err := npm.store(name, data); err != nil {
				return Result{}, err
			}
		}
	}
	if err := npm.addTo(ctx, &result); err != nil {
		return Result{}, err
	}
	npmGraph.apply(&result, true)
	return result, nil
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

func readArchiveJSON(file io.ReaderAt, entry archiveEntry, target any) error {
	if entry.size <= 0 || entry.size > maxSourceBytes {
		return errors.New("missing JSON metadata or size limit exceeded")
	}
	data, err := io.ReadAll(io.NewSectionReader(file, entry.offset, entry.size))
	if err != nil {
		return err
	}
	if json.Unmarshal(data, target) != nil {
		return errors.New("invalid archive JSON metadata")
	}
	return nil
}
