package scan

import (
	"context"
	"errors"
)

func scanPythonEgg(ctx context.Context, filename string) (Result, error) {
	var manifest eggManifest
	result, err := scanArchive(ctx, filename, manifest.observe)
	if err != nil {
		return Result{}, err
	}
	if err := manifest.appendTo(&result, ""); err != nil {
		return Result{}, err
	}
	return result, nil
}

type eggManifest struct {
	pkg Package
	err error
}

func (m *eggManifest) observe(name string, data []byte) {
	if name == "EGG-INFO/PKG-INFO" {
		m.pkg, m.err = pythonPackage(data, name)
	}
}

func (m *eggManifest) appendTo(result *Result, prefix string) error {
	if m.err != nil {
		return m.err
	}
	if m.pkg.Name == "" {
		return errors.New("expected EGG-INFO/PKG-INFO in Python egg archive")
	}
	if recordCount(*result) >= maxResultRecords {
		return errors.New("Python egg inventory exceeds the scan record limit")
	}
	pkg := m.pkg
	pkg.Source = prefix + pkg.Source
	result.Packages = append(result.Packages, pkg)
	return nil
}
