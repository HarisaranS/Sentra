package ingest

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

func (r repository) readProjectObject(org, digest string) ([]byte, error) {
	if r.objects == "" || !tenantID.MatchString(org) || !reportID.MatchString(digest) {
		return nil, errors.New("project object storage is unavailable")
	}
	root, err := os.OpenRoot(filepath.Join(r.objects, org))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	file, err := root.Open(digest)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxReportBytes {
		return nil, errors.New("invalid stored project object")
	}
	return verifyProjectObject(file, digest)
}

func verifyProjectObject(reader io.Reader, digest string) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(reader, maxReportBytes+1))
	if err != nil || len(body) > maxReportBytes || fmt.Sprintf("%x", sha256.Sum256(body)) != digest {
		return nil, errors.New("project object integrity check failed")
	}
	return body, nil
}
