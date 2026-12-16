package scan

import (
	"bytes"
	"cmp"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"sentra/internal/evidence"
	"sentra/internal/runtimeobs"
)

type Reachability struct {
	Source  string `json:"source"`
	Package string `json:"package"`
	Symbol  string `json:"symbol"`
	Frames  int    `json:"frames,omitempty"`
	Path    string `json:"path,omitempty"`
	Line    int    `json:"line,omitempty"`
}

type RuntimeMatch struct {
	Mode       string    `json:"mode"`
	ObservedAt time.Time `json:"observed_at"`
}

type goVulnFrame struct {
	Module   string `json:"module"`
	Version  string `json:"version"`
	Package  string `json:"package"`
	Function string `json:"function"`
	Receiver string `json:"receiver"`
	Position *struct {
		Line int `json:"line"`
	} `json:"position"`
}

type goVulnMessage struct {
	Config *struct {
		Protocol  string `json:"protocol_version"`
		Scanner   string `json:"scanner_name"`
		ScanLevel string `json:"scan_level"`
		ScanMode  string `json:"scan_mode"`
		GoVersion string `json:"go_version"`
	} `json:"config"`
	Finding *struct {
		OSV   string         `json:"osv"`
		Trace []*goVulnFrame `json:"trace"`
	} `json:"finding"`
}

type callKey struct {
	ID  string
	Pkg packageVersion
}

type CorrelationSource struct {
	Path        string
	Key         string
	Attestation string
}

func (source CorrelationSource) read(limit int64) ([]byte, error) {
	data, err := readLocal(source.Path, limit)
	if err != nil {
		return nil, err
	}
	if source.Key != "" || source.Attestation != "" {
		if err := evidence.VerifyBytes(data, source.Key, source.Attestation); err != nil {
			return nil, fmt.Errorf("correlation evidence attestation: %w", err)
		}
	}
	return data, nil
}

func ApplyGovulncheck(result *Result, source CorrelationSource) error {
	data, err := source.read(32 << 20)
	if err != nil {
		return err
	}
	calls, err := readGoCalls(data)
	if err != nil {
		return err
	}
	if result.Vulnerabilities != nil {
		for index := range *result.Vulnerabilities {
			item := &(*result.Vulnerabilities)[index]
			if call, ok := calls[callKey{item.ID, installedVersion(item.Package)}]; ok {
				item.Reachability = &call
				item.Risk.addEvidence(15, "Source call trace reaches an affected Go symbol")
			}
		}
		sortByRisk(*result.Vulnerabilities)
	}
	return nil
}

func readGoCalls(data []byte) (map[callKey]Reachability, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	var first goVulnMessage
	if decoder.Decode(&first) != nil || first.Config == nil || first.Finding != nil {
		return nil, errors.New("expected govulncheck configuration at the start of the JSON stream")
	}
	config := first.Config
	if config.Protocol != "v1.0.0" || config.Scanner != "govulncheck" ||
		config.ScanMode != "source" || config.ScanLevel != "symbol" {
		return nil, errors.New("expected govulncheck source-mode symbol analysis with JSON protocol v1")
	}
	calls := make(map[callKey]Reachability)
	for {
		var message goVulnMessage
		err := decoder.Decode(&message)
		if err == io.EOF {
			return calls, nil
		}
		if err != nil || message.Config != nil {
			return nil, errors.New("invalid govulncheck JSON stream")
		}
		finding := message.Finding
		if finding == nil || len(finding.Trace) == 0 || !advisoryID.MatchString(finding.OSV) {
			continue
		}
		symbol, entry := finding.Trace[0], finding.Trace[len(finding.Trace)-1]
		if symbol == nil || entry == nil || symbol.Module == "" || symbol.Package == "" ||
			symbol.Function == "" || entry.Function == "" {
			continue
		}
		if len(finding.Trace) == 1 && (symbol.Position == nil || symbol.Position.Line <= 0) {
			continue
		}
		version := strings.TrimPrefix(symbol.Version, "v")
		if symbol.Module == "stdlib" {
			if strings.HasPrefix(version, "go") {
				version = goRelease(version)
			} else if version == "" {
				version = goRelease(config.GoVersion)
			}
		}
		if _, valid := parseSemver(version); !valid {
			continue
		}
		key := callKey{finding.OSV, packageVersion{"go", symbol.Module, version}}
		if previous, found := calls[key]; found && previous.Frames <= len(finding.Trace) {
			continue
		}
		name := symbol.Function
		if symbol.Receiver != "" {
			name = symbol.Receiver + "." + name
		}
		calls[key] = Reachability{Source: "govulncheck", Package: symbol.Package, Symbol: name, Frames: len(finding.Trace)}
		if len(calls) > maxResultRecords {
			return nil, errors.New("govulncheck evidence exceeds the record limit")
		}
	}
}

func ApplyRuntimeObservation(result *Result, source CorrelationSource) error {
	data, err := source.read(4 << 20)
	if err != nil {
		return err
	}
	var observation runtimeobs.Observation
	if json.Unmarshal(data, &observation) != nil || observation.SchemaVersion != 1 ||
		(observation.Mode != "ebpf" && observation.Mode != "proc") || observation.StartedAt.IsZero() ||
		observation.FinishedAt.Before(observation.StartedAt) || observation.FinishedAt.After(time.Now().Add(time.Minute)) ||
		(observation.Mode == "ebpf" && observation.MmapEvents == nil) {
		return errors.New("invalid Sentra runtime observation")
	}
	digest, err := hex.DecodeString(observation.ExecutableSHA256)
	if err != nil || len(digest) != 32 || observation.ExecutableSHA256 != result.ArtifactSHA256 {
		return errors.New("runtime observation executable digest does not match the scanned artifact")
	}
	result.Runtime = &RuntimeMatch{Mode: observation.Mode, ObservedAt: observation.FinishedAt}
	if result.Vulnerabilities != nil {
		for index := range *result.Vulnerabilities {
			item := &(*result.Vulnerabilities)[index]
			item.Risk.addEvidence(5, "Matching Go executable observed running")
		}
		sortByRisk(*result.Vulnerabilities)
	}
	return nil
}

func sortByRisk(items []Vulnerability) {
	slices.SortStableFunc(items, func(a, b Vulnerability) int {
		return cmp.Compare(b.Risk.Score, a.Risk.Score)
	})
}
