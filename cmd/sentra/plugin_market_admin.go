package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"time"

	"sentra/internal/evidence"
)

const (
	marketPublishers = ".publishers"
	marketApproved   = ".approved"
	marketPublicKey  = "publisher.pem"
	marketEnrollment = "enrollment.json"
	marketAdmission  = "admission.json"
	marketRevoked    = "revoked.json"
	marketWithdrawn  = "withdrawn.json"
)

type marketOperation struct {
	At                time.Time `json:"at"`
	Reason            string    `json:"reason,omitempty"`
	SHA256            string    `json:"sha256,omitempty"`
	Operator          string    `json:"operator,omitempty"`
	CertificateSHA256 string    `json:"certificate_sha256,omitempty"`
}

func runPluginMarketAdmin(ctx context.Context, command string, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("sentra plugin-market "+command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	if command == "fingerprint" {
		key := flags.String("key", "", "publisher Ed25519 public PEM file")
		if err := flags.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if flags.NArg() != 0 || *key == "" {
			fmt.Fprintln(stderr, "Expected an Ed25519 public key with --key.")
			return 2
		}
		public, err := evidence.ReadReportPublicKey(*key)
		if err == nil {
			_, err = fmt.Fprintf(stdout, "%x\n", sha256.Sum256(public))
		}
		if err != nil {
			fmt.Fprintf(stderr, "sentra: %q\n", err.Error())
			return 2
		}
		return 0
	}
	root := flags.String("root", "", "operator-owned managed marketplace directory")
	publisher := flags.String("publisher", "", "publisher identifier")
	var key, fingerprint, release, source, reason string
	switch command {
	case "onboard":
		flags.StringVar(&key, "key", "", "publisher Ed25519 public PEM file")
		flags.StringVar(&fingerprint, "fingerprint", "", "independently verified SHA-256 of the raw public key")
	case "admit":
		flags.StringVar(&release, "release", "", "release identifier from the signed catalog")
		flags.StringVar(&source, "source", "", "publisher's signed release directory")
	case "withdraw":
		flags.StringVar(&release, "release", "", "approved release identifier")
		flags.StringVar(&reason, "reason", "", "optional operator note")
	case "revoke":
		flags.StringVar(&reason, "reason", "", "optional operator note")
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 || *root == "" || !pluginID.MatchString(*publisher) ||
		((command == "admit" || command == "withdraw") && !marketRelease.MatchString(release)) || len(reason) > 1024 {
		fmt.Fprintln(stderr, "Expected a marketplace root, valid publisher and release identifiers where applicable, and a short optional reason.")
		return 2
	}
	var err error
	switch command {
	case "onboard":
		err = onboardMarketPublisher(*root, *publisher, key, fingerprint)
	case "admit":
		var digest string
		digest, err = admitMarketRelease(ctx, *root, *publisher, release, source)
		if err == nil {
			_, err = fmt.Fprintln(stdout, digest)
		}
	case "withdraw":
		err = markMarketRecord(filepath.Join(*root, marketApproved, *publisher, release), marketWithdrawn, marketOperation{Reason: reason})
	case "revoke":
		err = markMarketRecord(filepath.Join(*root, marketPublishers, *publisher), marketRevoked, marketOperation{Reason: reason})
	case "status":
		err = marketPublisherStatus(*root, *publisher, stdout)
	}
	if err != nil {
		fmt.Fprintf(stderr, "sentra: %q\n", err.Error())
		return 2
	}
	return 0
}

func onboardMarketPublisher(root, publisher, keyFile, expected string) error {
	return onboardMarketPublisherWithAudit(root, publisher, keyFile, expected, marketOperation{})
}

func onboardMarketPublisherWithAudit(root, publisher, keyFile, expected string, audit marketOperation) error {
	if !marketDigest.MatchString(expected) {
		return errors.New("onboarding requires a verified publisher fingerprint")
	}
	key, err := evidence.ReadReportPublicKey(keyFile)
	if err != nil {
		return err
	}
	if fmt.Sprintf("%x", sha256.Sum256(key)) != expected {
		return errors.New("publisher key does not match the approved fingerprint")
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return err
	}
	for _, name := range []string{marketApproved, marketPublishers} {
		if err := os.MkdirAll(filepath.Join(root, name), 0700); err != nil {
			return err
		}
	}
	return stagePluginDirectory(filepath.Join(root, marketPublishers, publisher), func(stage string) error {
		if err := os.WriteFile(filepath.Join(stage, marketPublicKey), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0600); err != nil {
			return err
		}
		audit.SHA256 = expected
		return markMarketRecord(stage, marketEnrollment, audit)
	})
}

func admitMarketRelease(ctx context.Context, root, publisher, release, source string) (string, error) {
	return admitMarketReleaseWithAudit(ctx, root, publisher, release, source, marketOperation{})
}

func admitMarketReleaseWithAudit(ctx context.Context, root, publisher, release, source string, audit marketOperation) (string, error) {
	if source == "" {
		return "", errors.New("admission requires a signed release source directory")
	}
	publisherDir := filepath.Join(root, marketPublishers, publisher)
	if _, err := os.Lstat(filepath.Join(publisherDir, marketRevoked)); !errors.Is(err, os.ErrNotExist) {
		return "", errors.New("publisher has been revoked or cannot be checked")
	}
	key, err := evidence.ReadReportPublicKey(filepath.Join(publisherDir, marketPublicKey))
	if err != nil {
		return "", fmt.Errorf("load approved publisher key: %w", err)
	}
	catalog, err := readPublisherFile(filepath.Join(source, "catalog.json"), pluginCatalogLimit, false)
	if err != nil {
		return "", err
	}
	proof, err := readPublisherFile(filepath.Join(source, "catalog.dsse"), pluginProofLimit, false)
	if err != nil {
		return "", err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(catalog))
	index, err := verifiedMarketCatalog(catalog, proof, key, digest, publisher, release)
	if err != nil {
		return "", err
	}
	parent := filepath.Join(root, marketApproved, publisher)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return "", err
	}
	err = stagePluginDirectory(filepath.Join(parent, release), func(stage string) error {
		for id, hash := range index.Plugins {
			if err := ctx.Err(); err != nil {
				return err
			}
			name := id + ".wasm"
			module, err := readPublisherFile(filepath.Join(source, name), pluginModuleLimit, false)
			if err != nil {
				return fmt.Errorf("read signed module %q: %w", id, err)
			}
			if fmt.Sprintf("%x", sha256.Sum256(module)) != hash {
				return fmt.Errorf("plugin %q does not match the signed catalog digest", id)
			}
			if _, err := evaluateWASM(ctx, module, [4]uint64{}); err != nil {
				return fmt.Errorf("validate plugin %q: %w", id, err)
			}
			if err := os.WriteFile(filepath.Join(stage, name), module, 0600); err != nil {
				return err
			}
		}
		if _, err := os.Lstat(filepath.Join(publisherDir, marketRevoked)); !errors.Is(err, os.ErrNotExist) {
			return errors.New("publisher was revoked during release admission")
		}
		if err := writePluginCatalog(stage, catalog, proof); err != nil {
			return err
		}
		audit.SHA256 = digest
		return markMarketRecord(stage, marketAdmission, audit)
	})
	return digest, err
}

func markMarketRecord(directory, name string, operation marketOperation) error {
	file, err := os.CreateTemp(directory, ".market-note-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	operation.At = time.Now().UTC()
	err = json.NewEncoder(file).Encode(operation)
	err = errors.Join(err, file.Close())
	if err != nil {
		return err
	}
	return os.Link(file.Name(), filepath.Join(directory, name))
}

func managedMarketVisible(root *os.Root, publisher, release string) bool {
	key, err := root.Lstat(path.Join(marketPublishers, publisher, marketPublicKey))
	if err != nil || !key.Mode().IsRegular() {
		return false
	}
	_, err = root.Lstat(path.Join(marketPublishers, publisher, marketRevoked))
	if !errors.Is(err, os.ErrNotExist) {
		return false
	}
	approved, err := root.Lstat(path.Join(marketApproved, publisher, release, marketAdmission))
	if err != nil || !approved.Mode().IsRegular() {
		return false
	}
	_, err = root.Lstat(path.Join(marketApproved, publisher, release, marketWithdrawn))
	return errors.Is(err, os.ErrNotExist)
}

type marketStatus struct {
	Publisher   string   `json:"publisher"`
	Fingerprint string   `json:"fingerprint"`
	Active      bool     `json:"active"`
	Releases    []string `json:"visible_releases"`
}

func marketPublisherStatus(directory, publisher string, w io.Writer) error {
	status, err := readMarketPublisherStatus(directory, publisher)
	if err != nil {
		return err
	}
	return json.NewEncoder(w).Encode(status)
}

func readMarketPublisherStatus(directory, publisher string) (marketStatus, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return marketStatus{}, err
	}
	defer root.Close()
	keyInfo, err := root.Lstat(path.Join(marketPublishers, publisher, marketPublicKey))
	if err != nil {
		return marketStatus{}, err
	}
	if !keyInfo.Mode().IsRegular() {
		return marketStatus{}, errors.New("invalid publisher key record")
	}

	key, err := evidence.ReadReportPublicKey(filepath.Join(directory, marketPublishers, publisher, marketPublicKey))
	if err != nil {
		return marketStatus{}, err
	}
	status := marketStatus{Publisher: publisher, Fingerprint: fmt.Sprintf("%x", sha256.Sum256(key)), Releases: []string{}}
	_, err = root.Lstat(path.Join(marketPublishers, publisher, marketRevoked))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return marketStatus{}, err
	}
	status.Active = errors.Is(err, os.ErrNotExist)
	if status.Active {
		releases, err := marketDirectories(root, path.Join(marketApproved, publisher), 256)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return marketStatus{}, err
		}
		for _, release := range releases {
			if marketRelease.MatchString(release) && managedMarketVisible(root, publisher, release) {
				status.Releases = append(status.Releases, release)
			}
		}
		slices.Sort(status.Releases)
	}
	return status, nil
}
