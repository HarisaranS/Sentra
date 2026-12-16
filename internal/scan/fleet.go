package scan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"sentra/internal/evidence"
	"sentra/internal/runtimeobs"
)

type FleetOptions struct {
	Inventory string
	Captures  []string
	HostKeys  string
	MaxAge    time.Duration
}

type FleetReport struct {
	Result
	Hosts            []HostCoverage       `json:"hosts"`
	Observed         []ObservedLibrary    `json:"observed_libraries"`
	InventorySkipped int                  `json:"inventory_skipped"`
	PolicyFailures   []FleetPolicyFailure `json:"policy_failures,omitempty"`
}

type HostCoverage struct {
	Host                    string    `json:"host"`
	CapturedAt              time.Time `json:"captured_at"`
	Processes               int       `json:"processes"`
	EBPFProcesses           int       `json:"ebpf_processes"`
	EBPFProcessesWithEvents int       `json:"ebpf_processes_with_events"`
	Failed                  int       `json:"failed"`
	Unreadable              int       `json:"unreadable"`
	LimitedProcesses        int       `json:"limited_processes"`
	Unmatched               int       `json:"unmatched"`
	Attested                bool      `json:"attested"`
}

type ObservedLibrary struct {
	Host   string    `json:"host"`
	SHA256 string    `json:"sha256"`
	Owners []Package `json:"owners"`
}

func CorrelateFleet(options FleetOptions, now time.Time) (FleetReport, error) {
	result := FleetReport{
		Result: Result{SchemaVersion: 1, Packages: []Package{}, Findings: []Finding{}},
		Hosts:  []HostCoverage{}, Observed: []ObservedLibrary{},
	}
	if len(options.Captures) == 0 || len(options.Captures) > 100 || options.MaxAge <= 0 {
		return result, errors.New("expected 1 to 100 capture files and a positive age limit")
	}
	raw, err := readLocal(options.Inventory, maxLockBytes)
	if err != nil {
		return result, err
	}
	var inventory LibraryInventory
	if json.Unmarshal(raw, &inventory) != nil || inventory.SchemaVersion != 1 || inventory.Libraries == nil ||
		len(inventory.Libraries) > 25_000 || inventory.Skipped < 0 {
		return result, errors.New("invalid library ownership inventory")
	}
	for digest, owners := range inventory.Libraries {
		if !runtimeobs.ValidDigest(digest) || len(owners) == 0 || len(owners) > 128 {
			return result, errors.New("invalid library inventory ownership record")
		}
		for _, pkg := range owners {
			if pkg.Name == "" || pkg.Version == "" || pkg.Ecosystem == "" {
				return result, errors.New("invalid library owner identity")
			}
		}
	}
	result.InventorySkipped = inventory.Skipped
	var keys map[string]string
	if options.HostKeys != "" {
		raw, err := readLocal(options.HostKeys, maxSourceBytes)
		if err != nil {
			return result, err
		}
		if json.Unmarshal(raw, &keys) != nil || len(keys) == 0 {
			return result, errors.New("expected a host identifier to Ed25519 public key path map")
		}
	}
	packages := make(map[Package]bool)
	hosts := make(map[string]bool)
	for _, filename := range options.Captures {
		capture, err := loadCapture(filename, now, options.MaxAge)
		if err != nil {
			return result, fmt.Errorf("capture %q: %w", filename, err)
		}
		if hosts[capture.Host] {
			return result, fmt.Errorf("more than one capture supplied for host %q", capture.Host)
		}
		hosts[capture.Host] = true
		if keys != nil {
			key := keys[capture.Host]
			if key == "" {
				return result, fmt.Errorf("no trusted key configured for host %q", capture.Host)
			}
			if !filepath.IsAbs(key) {
				key = filepath.Join(filepath.Dir(options.HostKeys), key)
			}
			if err := evidence.VerifyBytes(capture.raw, key, filename+".attestation.json"); err != nil {
				return result, fmt.Errorf("verify host %q capture: %w", capture.Host, err)
			}
		}
		coverage := HostCoverage{
			Host: capture.Host, CapturedAt: capture.CapturedAt, Processes: len(capture.Observations),
			Failed: capture.Failed, Attested: keys != nil,
		}
		digests := make(map[string]bool)
		for _, observation := range capture.Observations {
			if observation.Mode == "ebpf" {
				coverage.EBPFProcesses++
				if observation.MmapEvents != nil && *observation.MmapEvents > 0 {
					coverage.EBPFProcessesWithEvents++
				}
			}
			coverage.Unreadable += observation.UnreadableLibraries
			if observation.LibraryCollectionLimited {
				coverage.LimitedProcesses++
			}
			for _, digest := range observation.LibrarySHA256 {
				digests[digest] = true
			}
		}
		ordered := make([]string, 0, len(digests))
		for digest := range digests {
			ordered = append(ordered, digest)
		}
		slices.Sort(ordered)
		for _, digest := range ordered {
			owners := inventory.Libraries[digest]
			if len(owners) == 0 {
				coverage.Unmatched++
				continue
			}
			if len(result.Observed) >= maxResultRecords {
				return result, errors.New("fleet library matches exceed the record limit")
			}
			result.Observed = append(result.Observed, ObservedLibrary{capture.Host, digest, owners})
			if owner, unique := uniqueOwner(owners); unique && !packages[owner] {
				packages[owner] = true
				result.Packages = append(result.Packages, owner)
			}
		}
		result.Hosts = append(result.Hosts, coverage)
	}
	return result, nil
}

type FleetPolicyFailure struct {
	Host   string `json:"host"`
	Reason string `json:"reason"`
}

// CheckFleetPolicy evaluates complete, signed eBPF coverage of the expected hosts.
func (result *FleetReport) CheckFleetPolicy(filename string) error {
	raw, err := readLocal(filename, maxSourceBytes)
	if err != nil {
		return err
	}
	var policy struct {
		Hosts             map[string]int `json:"hosts"`
		RequireMmapEvents bool           `json:"require_mmap_events"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&policy) != nil || decoder.Decode(new(json.RawMessage)) != io.EOF || len(policy.Hosts) == 0 || len(policy.Hosts) > 100 {
		return errors.New("expected a fleet policy with 1 to 100 host entries")
	}
	for host, count := range policy.Hosts {
		if !runtimeobs.ValidHost(host) || count < 1 || count > 16 {
			return errors.New("fleet policy requires valid host IDs and 1 to 16 processes per host")
		}
	}

	failures := make([]FleetPolicyFailure, 0)
	observed := make(map[string]HostCoverage, len(result.Hosts))
	for _, host := range result.Hosts {
		observed[host.Host] = host
		if _, expected := policy.Hosts[host.Host]; !expected {
			failures = append(failures, FleetPolicyFailure{host.Host, "unexpected host"})
		}
	}
	for host, expected := range policy.Hosts {
		coverage, found := observed[host]
		var reason string
		switch {
		case !found:
			reason = "capture missing"
		case !coverage.Attested:
			reason = "capture attestation missing"
		case coverage.Failed > 0 || coverage.Processes != expected || coverage.EBPFProcesses != expected:
			reason = fmt.Sprintf("expected %d eBPF observations without capture failures", expected)
		case policy.RequireMmapEvents && coverage.EBPFProcessesWithEvents != expected:
			reason = fmt.Sprintf("expected file-backed executable mmap events from all %d processes", expected)
		}
		if reason != "" {
			failures = append(failures, FleetPolicyFailure{host, reason})
		}
	}
	slices.SortFunc(failures, func(a, b FleetPolicyFailure) int {
		return strings.Compare(a.Host, b.Host)
	})
	result.PolicyFailures = failures
	return nil
}

func (result *FleetReport) ElevateRuntimeMatches() {
	if result.Vulnerabilities == nil {
		return
	}
	for i := range *result.Vulnerabilities {
		item := &(*result.Vulnerabilities)[i]
		item.Risk.addEvidence(10, "Matching package-owned ELF library observed mapped")
	}
	sortByRisk(*result.Vulnerabilities)
}

func uniqueOwner(owners []Package) (Package, bool) {
	first := owners[0]
	key := installedVersion(first)
	for _, candidate := range owners[1:] {
		if installedVersion(candidate) != key || candidate.Architecture != first.Architecture {
			return Package{}, false
		}
	}
	return first, true
}

type loadedCapture struct {
	runtimeobs.FleetCapture
	raw []byte
}

func loadCapture(filename string, now time.Time, maxAge time.Duration) (loadedCapture, error) {
	data, err := readLocal(filename, maxLockBytes)
	if err != nil {
		return loadedCapture{}, err
	}
	capture := loadedCapture{raw: data}
	if json.Unmarshal(data, &capture.FleetCapture) != nil {
		return loadedCapture{}, errors.New("invalid fleet capture JSON")
	}
	if err := runtimeobs.ValidateCapture(capture.FleetCapture, now, maxAge); err != nil {
		return loadedCapture{}, err
	}
	return capture, nil
}
