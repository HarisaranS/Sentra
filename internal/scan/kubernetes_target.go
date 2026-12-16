package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

const maxKubernetesSnapshot = 32 << 20

var kubernetesNamespace = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// Kubernetes reads an exported workload manifest or list without contacting a cluster.
func Kubernetes(ctx context.Context, filename string) (Result, error) {
	raw, err := readLocal(filename, maxKubernetesSnapshot)
	if err != nil {
		return Result{}, err
	}
	return scanKubernetesSnapshot(ctx, filepath.Base(filename), raw)
}

// KubernetesContext collects a fixed set of workload resources using the
// caller's configured kubectl credentials. It performs only list requests.
func KubernetesContext(ctx context.Context, executable, kubeContext, namespace string, allNamespaces bool) (Result, error) {
	if executable == "" || (!filepath.IsAbs(executable) && executable != "kubectl") ||
		kubeContext == "" || len(kubeContext) > 255 || strings.ContainsAny(kubeContext, "\x00\n\r") {
		return Result{}, errors.New("expected an explicit Kubernetes context and an absolute kubectl path or kubectl")
	}
	if (namespace != "" && !kubernetesNamespace.MatchString(namespace)) || (allNamespaces && namespace != "") {
		return Result{}, errors.New("expected one valid namespace or all namespaces")
	}
	args := []string{"--context=" + kubeContext, "--request-timeout=20s", "get",
		"pods,deployments.apps,statefulsets.apps,daemonsets.apps,replicasets.apps,jobs.batch,cronjobs.batch", "-o", "json"}
	if allNamespaces {
		args = append(args, "--all-namespaces")
	} else if namespace != "" {
		args = append(args, "--namespace="+namespace)
	}
	raw, diagnostic, err := boundedToolCommand(ctx, executable, nil, os.Environ(), maxKubernetesSnapshot, time.Minute, args...)
	if err != nil {
		return Result{}, fmt.Errorf("kubectl workload inventory: %w: %q", err, strings.TrimSpace(diagnostic))
	}
	if !json.Valid(raw) {
		return Result{}, errors.New("kubectl returned an invalid JSON workload inventory")
	}
	return scanKubernetesSnapshot(ctx, "kubectl-workloads.json", raw)
}

func scanKubernetesSnapshot(ctx context.Context, filename string, raw []byte) (Result, error) {
	result := Result{SchemaVersion: 1, Packages: []Package{}, Findings: []Finding{}}
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	objects := 0
	for document := 1; ; document++ {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		var node yaml.Node
		err := decoder.Decode(&node)
		if err == io.EOF {
			break
		}
		if err != nil || document > 1000 {
			return Result{}, fmt.Errorf("invalid Kubernetes document %d or document limit exceeded", document)
		}
		if len(node.Content) == 0 || node.Content[0].ShortTag() == "!!null" {
			continue
		}
		var object map[string]any
		if err := node.Decode(&object); err != nil {
			return Result{}, fmt.Errorf("invalid Kubernetes object at document %d", document)
		}
		version, validVersion := object["apiVersion"].(string)
		kind, validKind := object["kind"].(string)
		if !validVersion || !validKind || version == "" || kind == "" {
			return Result{}, fmt.Errorf("expected apiVersion and kind at Kubernetes document %d", document)
		}
		encoded, err := json.Marshal(object)
		if err != nil {
			return Result{}, err
		}
		if err := analyzeKubernetesObject(filename, encoded, "", document, 0, &result); err != nil {
			return Result{}, err
		}
		objects++
	}
	if objects == 0 {
		return Result{}, errors.New("expected at least one Kubernetes object")
	}
	return result, nil
}
