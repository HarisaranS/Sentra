package scan

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"regexp"

	"go.yaml.in/yaml/v3"
)

var gemArtifactName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}$`)

func scanGemArchive(ctx context.Context, filename string) (Result, error) {
	const metadataLimit = 2 << 20
	file, err := openRegular(filename)
	if err != nil {
		return Result{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 128<<20 {
		return Result{}, errors.New("expected a regular RubyGem archive of at most 128 MiB")
	}

	stream := tar.NewReader(contextReader{ctx, io.NewSectionReader(file, 0, info.Size())})
	var metadata []byte
	var payload bool
	for entries := 0; ; entries++ {
		header, err := stream.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Result{}, err
		}
		if entries >= 1024 {
			return Result{}, errors.New("too many RubyGem archive members")
		}
		switch header.Name {
		case "data.tar.gz":
			if payload || header.Typeflag != tar.TypeReg || header.Size == 0 {
				return Result{}, errors.New("invalid RubyGem payload member")
			}
			payload = true
		case "metadata", "metadata.gz":
			if metadata != nil || header.Typeflag != tar.TypeReg || header.Size <= 0 || header.Size > metadataLimit {
				return Result{}, errors.New("invalid RubyGem metadata member")
			}
			var input io.Reader = stream
			if header.Name == "metadata.gz" {
				compressed, err := gzip.NewReader(stream)
				if err != nil {
					return Result{}, err
				}
				defer compressed.Close()
				input = compressed
			}
			metadata, err = io.ReadAll(io.LimitReader(input, metadataLimit+1))
			if err != nil {
				return Result{}, err
			}
			if len(metadata) > metadataLimit {
				return Result{}, errors.New("RubyGem metadata exceeds the expansion limit")
			}
		}
	}
	if !payload || len(metadata) == 0 {
		return Result{}, errors.New("RubyGem archive requires metadata and a payload member")
	}
	pkg, err := gemMetadata(metadata)
	if err != nil {
		return Result{}, err
	}
	return Result{SchemaVersion: 1, Packages: []Package{pkg}, Findings: []Finding{}}, nil
}

func gemMetadata(raw []byte) (Package, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	var doc, extra yaml.Node
	if err := decoder.Decode(&doc); err != nil || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return Package{}, errors.New("invalid RubyGem YAML metadata")
	}
	if err := decoder.Decode(&extra); err != io.EOF {
		return Package{}, errors.New("expected one RubyGem YAML document")
	}
	pkg := Package{Ecosystem: "rubygems", Source: "metadata"}
	fields := make(map[string]bool)
	for key, value := range gemMetadataFields(doc.Content[0]) {
		if fields[key] {
			return Package{}, errors.New("duplicate RubyGem metadata field")
		}
		fields[key] = true
		switch key {
		case "name":
			pkg.Name = gemScalar(value)
		case "version":
			pkg.Version = gemScalar(value)
			if value.Kind == yaml.MappingNode {
				for key, node := range gemMetadataFields(value) {
					if key == "version" {
						if pkg.Version != "" {
							return Package{}, errors.New("duplicate RubyGem version")
						}
						pkg.Version = gemScalar(node)
					}
				}
			}
		case "licenses":
			if value.Kind == yaml.SequenceNode && len(value.Content) == 1 {
				pkg.License = gemScalar(value.Content[0])
			}
		}
	}
	if !gemArtifactName.MatchString(pkg.Name) || len(pkg.Version) > 255 || !gemVersion.MatchString(pkg.Version) {
		return Package{}, errors.New("invalid RubyGem name or version")
	}
	return pkg, nil
}

func gemMetadataFields(mapping *yaml.Node) func(func(string, *yaml.Node) bool) {
	return func(yield func(string, *yaml.Node) bool) {
		for i := 0; i+1 < len(mapping.Content); i += 2 {
			if key := gemScalar(mapping.Content[i]); key != "" && !yield(key, mapping.Content[i+1]) {
				return
			}
		}
	}
}

func gemScalar(node *yaml.Node) string {
	if node.Kind == yaml.ScalarNode && node.Tag == "!!str" {
		return node.Value
	}
	return ""
}
