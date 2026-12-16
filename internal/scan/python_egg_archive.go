package scan

import (
	"context"
	"errors"
)

func scanPythonEgg(ctx context.Context, filename string) (Result, error) {
	var pkg Package
	var manifestErr error
	result, err := scanArchive(ctx, filename, func(name string, data []byte) {
		if name == "EGG-INFO/PKG-INFO" {
			pkg, manifestErr = pythonPackage(data, name)
		}
	})
	if err != nil {
		return Result{}, err
	}
	if manifestErr != nil {
		return Result{}, manifestErr
	}
	if pkg.Name == "" {
		return Result{}, errors.New("expected EGG-INFO/PKG-INFO in Python egg archive")
	}
	if recordCount(result) >= maxResultRecords {
		return Result{}, errors.New("Python egg inventory exceeds the scan record limit")
	}
	result.Packages = append(result.Packages, pkg)
	return result, nil
}
