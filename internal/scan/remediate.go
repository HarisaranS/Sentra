package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

type RemediationPlan struct {
	SchemaVersion  int                 `json:"schema_version"`
	AdvisoryDigest string              `json:"advisory_sha256,omitempty"`
	Files          []RemediationFile   `json:"files"`
	Dependencies   []DependencyUpgrade `json:"dependency_candidates"`
}

type RemediationFile struct {
	Path   string           `json:"path"`
	SHA256 string           `json:"sha256"`
	Fixes  []RemediationFix `json:"fixes"`
}

type RemediationFix struct {
	Rule    string `json:"rule"`
	Pointer string `json:"pointer"`
}

type DependencyUpgrade struct {
	Package    Package  `json:"package"`
	Version    string   `json:"candidate_version"`
	Advisories []string `json:"addressed_advisories"`
}

func PlanRemediation(ctx context.Context, root string, options AdvisoryOptions) (RemediationPlan, error) {
	result, err := Directory(ctx, root)
	if err != nil {
		return RemediationPlan{}, err
	}
	plan := RemediationPlan{SchemaVersion: 1, Files: []RemediationFile{}, Dependencies: []DependencyUpgrade{}}
	examined := make(map[string]bool)
	for _, finding := range result.Misconfigurations {
		if !canRemediate(finding) || examined[finding.Path] {
			continue
		}
		examined[finding.Path] = true
		raw, _, _, err := readRemediationTarget(root, finding.Path)
		if err != nil {
			return RemediationPlan{}, err
		}
		fixes, err := localFixes(finding.Path, raw)
		if err != nil {
			return RemediationPlan{}, err
		}
		if len(fixes) > 0 {
			plan.Files = append(plan.Files, RemediationFile{finding.Path, fmt.Sprintf("%x", sha256.Sum256(raw)), fixes})
		}
	}
	if options.Path != "" {
		if err := MatchAdvisoriesContext(ctx, &result, options); err != nil {
			return RemediationPlan{}, err
		}
		plan.AdvisoryDigest = result.AdvisoryDigest
		upgrades, err := planDependencyUpgrades(ctx, result, options)
		if err != nil {
			return RemediationPlan{}, err
		}
		plan.Dependencies = upgrades
	}
	return plan, nil
}

func canRemediate(finding Misconfiguration) bool {
	if finding.Document != 0 || path.Ext(finding.Path) != ".json" {
		return false
	}
	switch finding.Rule {
	case "k8s-host-namespace", "k8s-privileged-container", "k8s-privilege-escalation":
		return true
	default:
		return false
	}
}

func localFixes(filename string, raw []byte) ([]RemediationFix, error) {
	var scanned Result
	if err := analyzeKubernetesJSON(filename, raw, &scanned); err != nil {
		return nil, err
	}
	fixes := make([]RemediationFix, 0)
	for _, item := range scanned.Misconfigurations {
		if canRemediate(item) {
			fixes = append(fixes, RemediationFix{item.Rule, item.Pointer})
		}
	}
	return fixes, nil
}

func ReadRemediationPlan(filename string) (RemediationPlan, error) {
	raw, err := readLocal(filename, 8<<20)
	if err != nil {
		return RemediationPlan{}, err
	}
	var plan RemediationPlan
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&plan) != nil || decoder.Decode(new(any)) != io.EOF || plan.SchemaVersion != 1 {
		return RemediationPlan{}, errors.New("invalid remediation plan")
	}
	return plan, nil
}

func ApplyRemediation(ctx context.Context, root, selected string, plan RemediationPlan) error {
	var requested *RemediationFile
	for index := range plan.Files {
		item := &plan.Files[index]
		if item.Path == selected {
			if requested != nil {
				return errors.New("remediation plan lists the selected file more than once")
			}
			requested = item
		}
	}
	if requested == nil || len(requested.Fixes) == 0 {
		return errors.New("selected file has no proposed automatic remediation")
	}
	raw, filename, info, err := readRemediationTarget(root, selected)
	if err != nil {
		return err
	}
	if requested.SHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) {
		return errors.New("remediation target changed after the plan was generated")
	}
	approved, err := localFixes(selected, raw)
	if err != nil {
		return err
	}
	allowed := make(map[RemediationFix]bool)
	for _, operation := range approved {
		allowed[operation] = true
	}
	pointers := make(map[string]bool)
	for _, operation := range requested.Fixes {
		if !allowed[operation] || pointers[operation.Pointer] {
			return errors.New("remediation contains an unexpected or repeated operation")
		}
		pointers[operation.Pointer] = true
	}
	patched, err := patchBooleanTokens(raw, pointers)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(filename), ".sentra-remediation-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err := file.Chmod(info.Mode().Perm()); err != nil {
		return err
	}
	_, writeErr := file.Write(patched)
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		return err
	}
	current, _, after, err := readRemediationTarget(root, selected)
	if err != nil || !os.SameFile(info, after) || !bytes.Equal(current, raw) {
		return errors.New("remediation target changed during the update")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return os.Rename(file.Name(), filename)
}

func readRemediationTarget(root, name string) ([]byte, string, os.FileInfo, error) {
	if !filepath.IsLocal(name) || filepath.ToSlash(filepath.Clean(name)) != name || name == "." {
		return nil, "", nil, errors.New("expected a normalized project-relative remediation path")
	}
	absolute, err := filepath.Abs(root)
	if err != nil {
		return nil, "", nil, err
	}
	root, err = filepath.EvalSymlinks(absolute)
	if err != nil {
		return nil, "", nil, err
	}
	filename := filepath.Join(root, filepath.FromSlash(name))
	resolved, err := filepath.EvalSymlinks(filename)
	if err != nil || resolved != filename {
		return nil, "", nil, errors.New("remediation target must be a regular file without symlink components")
	}
	info, err := os.Lstat(filename)
	if err != nil || !info.Mode().IsRegular() {
		return nil, "", nil, errors.New("remediation target is not a regular file")
	}
	raw, err := readLocal(filename, maxSourceBytes)
	return raw, filename, info, err
}

func patchBooleanTokens(raw []byte, targets map[string]bool) ([]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var positions []int
	var visit func(string, int) error
	visit = func(pointer string, depth int) error {
		if depth > 128 {
			return errors.New("remediation JSON exceeds the nesting limit")
		}
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		switch token {
		case json.Delim('{'):
			keys := make(map[string]bool)
			for decoder.More() {
				key, err := decoder.Token()
				name, ok := key.(string)
				if err != nil || !ok || keys[strings.ToLower(name)] {
					return errors.New("malformed or duplicate JSON object member")
				}
				keys[strings.ToLower(name)] = true
				part := strings.ReplaceAll(strings.ReplaceAll(name, "~", "~0"), "/", "~1")
				if err := visit(pointer+"/"+part, depth+1); err != nil {
					return err
				}
			}
		case json.Delim('['):
			for i := 0; decoder.More(); i++ {
				if err := visit(pointer+"/"+strconv.Itoa(i), depth+1); err != nil {
					return err
				}
			}
		default:
			if targets[pointer] {
				if token != true {
					return errors.New("remediation expects an explicit true JSON value")
				}
				positions = append(positions, int(decoder.InputOffset())-4)
			}
			return nil
		}
		_, err = decoder.Token()
		return err
	}
	if err := visit("", 0); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF || len(positions) != len(targets) {
		return nil, errors.New("remediation could not match all JSON values")
	}
	output := make([]byte, 0, len(raw)+len(positions))
	previous := 0
	for _, offset := range positions {
		output = append(output, raw[previous:offset]...)
		output = append(output, "false"...)
		previous = offset + 4
	}
	return append(output, raw[previous:]...), nil
}

func planDependencyUpgrades(ctx context.Context, current Result, options AdvisoryOptions) ([]DependencyUpgrade, error) {
	type candidates struct {
		original   Package
		versions   map[string]bool
		advisories map[string]bool
	}
	grouped := make(map[Package]*candidates)
	var order []Package
	var proposed Result
	for _, match := range *current.Vulnerabilities {
		pkg := match.Package
		if pkg.Ecosystem != "npm" && pkg.Ecosystem != "go" && pkg.Ecosystem != "crates.io" {
			continue
		}
		if grouped[pkg] == nil {
			grouped[pkg] = &candidates{pkg, make(map[string]bool), make(map[string]bool)}
			order = append(order, pkg)
		}
		group := grouped[pkg]
		group.advisories[match.ID] = true
		version := strings.TrimPrefix(match.Fixed, "v")
		present, valid := parseSemver(strings.TrimPrefix(pkg.Version, "v"))
		next, nextValid := parseSemver(version)
		if valid && nextValid && compareSemver(present, next) < 0 && !group.versions[version] {
			group.versions[version] = true
			candidate := pkg
			candidate.Version = version
			proposed.Packages = append(proposed.Packages, candidate)
		}
	}
	upgrades := []DependencyUpgrade{}
	if len(proposed.Packages) == 0 {
		return upgrades, nil
	}
	if err := MatchAdvisoriesContext(ctx, &proposed, options); err != nil {
		return nil, err
	}
	if proposed.AdvisoryDigest != current.AdvisoryDigest {
		return nil, errors.New("advisory database changed during remediation planning")
	}
	blocked := make(map[packageVersion]bool)
	for _, finding := range *proposed.Vulnerabilities {
		blocked[installedVersion(finding.Package)] = true
	}
	for _, pkg := range order {
		group := grouped[pkg]
		var best string
		for version := range group.versions {
			if blocked[packageVersion{pkg.Ecosystem, pkg.Name, version}] {
				continue
			}
			next, _ := parseSemver(version)
			previous, _ := parseSemver(best)
			if best == "" || compareSemver(next, previous) < 0 ||
				compareSemver(next, previous) == 0 && strings.Compare(version, best) < 0 {
				best = version
			}
		}
		if best == "" {
			continue
		}
		ids := make([]string, 0, len(group.advisories))
		for id := range group.advisories {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		upgrades = append(upgrades, DependencyUpgrade{pkg, best, ids})
	}
	return upgrades, nil
}
