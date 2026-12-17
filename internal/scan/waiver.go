package scan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

type Waiver struct {
	ID         string    `json:"id"`
	ApprovedBy string    `json:"approved_by"`
	Reason     string    `json:"reason"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type WaiverTarget struct {
	Kind      string `json:"kind"`
	Rule      string `json:"rule"`
	Path      string `json:"path"`
	Pointer   string `json:"pointer,omitempty"`
	Document  int    `json:"document,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty"`
	Package   string `json:"package,omitempty"`
	Version   string `json:"version,omitempty"`
}

type WaiverRule struct {
	Waiver
	Target WaiverTarget `json:"target"`
}

type WaiverPolicy struct {
	SchemaVersion int          `json:"schema_version"`
	Waivers       []WaiverRule `json:"waivers"`
}

func ApplyWaivers(result *Result, filename string, now time.Time) error {
	data, err := readLocal(filename, maxSourceBytes)
	if err != nil {
		return err
	}
	var policy WaiverPolicy
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&policy) != nil || decoder.Decode(new(any)) != io.EOF || policy.SchemaVersion != 1 || policy.Waivers == nil {
		return errors.New("invalid waiver policy, expected schema version 1")
	}
	active := make(map[WaiverTarget]*Waiver)
	seen := make(map[string]bool)
	for index := range policy.Waivers {
		rule := &policy.Waivers[index]
		if !advisoryID.MatchString(rule.ID) || strings.TrimSpace(rule.ApprovedBy) == "" ||
			strings.TrimSpace(rule.Reason) == "" || rule.ExpiresAt.IsZero() || seen[rule.ID] || !rule.Target.Valid() {
			return fmt.Errorf("invalid or duplicate waiver at row %d", index+1)
		}
		seen[rule.ID] = true
		if !now.Before(rule.ExpiresAt) {
			continue
		}
		if active[rule.Target] != nil {
			return fmt.Errorf("multiple active waivers for the same target at row %d", index+1)
		}
		active[rule.Target] = &rule.Waiver
	}
	for i := range result.Misconfigurations {
		item := &result.Misconfigurations[i]
		item.Waiver = active[WaiverTarget{Kind: "misconfiguration", Rule: item.Rule, Path: item.Path, Pointer: item.Pointer, Document: item.Document}]
	}
	if result.Vulnerabilities != nil {
		for i := range *result.Vulnerabilities {
			item := &(*result.Vulnerabilities)[i]
			pkg := item.Package
			item.Waiver = active[WaiverTarget{
				Kind: "vulnerability", Rule: item.ID, Path: pkg.Source, Ecosystem: pkg.Ecosystem,
				Package: pkg.Name, Version: pkg.Version,
			}]
		}
	}
	return nil
}

func (target WaiverTarget) Valid() bool {
	if !advisoryID.MatchString(target.Rule) || target.Path == "" {
		return false
	}
	switch target.Kind {
	case "vulnerability":
		return target.Pointer == "" && target.Document == 0 && target.Ecosystem != "" &&
			target.Package != "" && target.Version != ""
	case "misconfiguration":
		return strings.HasPrefix(target.Pointer, "/") && target.Document >= 0 &&
			target.Ecosystem == "" && target.Package == "" && target.Version == ""
	default:
		return false
	}
}

func (result Result) HasUnwaivedVulnerabilities() bool {
	if result.Vulnerabilities == nil {
		return false
	}
	for _, item := range *result.Vulnerabilities {
		if item.Waiver == nil && !item.VEX.Suppresses() {
			return true
		}
	}
	return false
}

func (result Result) HasUnwaivedMisconfigurations() bool {
	for _, item := range result.Misconfigurations {
		if item.Waiver == nil {
			return true
		}
	}
	return false
}
