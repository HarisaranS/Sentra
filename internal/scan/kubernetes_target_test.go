package scan

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func TestKubernetesSnapshotGovernance(t *testing.T) {
	const snapshot = `apiVersion: v1
kind: PodList
items:
- apiVersion: v1
  kind: Pod
  spec:
    hostPID: true
    containers:
    - name: app
      image: example:1
---
apiVersion: v1
kind: Namespace
metadata:
  labels:
    pod-security.kubernetes.io/enforce: privileged
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
- kind: Group
  name: platform-admins
- kind: Group
  name: system:authenticated
`
	filename := filepath.Join(t.TempDir(), "workloads.yaml")
	if err := os.WriteFile(filename, []byte(snapshot), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := Kubernetes(context.Background(), filename)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct {
		rule, pointer string
		document      int
	}{
		{"k8s-host-namespace", "/items/0/spec/hostPID", 1},
		{"k8s-namespace-privileged-pod-security", "/metadata/labels/pod-security.kubernetes.io~1enforce", 2},
		{"k8s-rbac-broad-cluster-admin", "/subjects/1", 3},
	} {
		if !slices.ContainsFunc(result.Misconfigurations, func(item Misconfiguration) bool {
			return item.Rule == want.rule && item.Pointer == want.pointer && item.Document == want.document
		}) {
			t.Fatalf("missing %+v in %+v", want, result.Misconfigurations)
		}
	}
}

func TestKubernetesContextReadOnlyWorkloadList(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX fixture")
	}
	executable := filepath.Join(t.TempDir(), "kubectl")
	const fixture = `#!/bin/sh
set -eu
test "$1" = "--context=test context"
test "$2" = "--request-timeout=20s"
test "$3" = get
test "$4" = pods,deployments.apps,statefulsets.apps,daemonsets.apps,replicasets.apps,jobs.batch,cronjobs.batch
test "$5" = -o
test "$6" = json
test "$7" = --namespace=staging
test "$#" -eq 7
printf '%s' '{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"v1","kind":"Pod","spec":{"hostNetwork":true,"containers":[{"name":"app","image":"test:1"}]}}]}'
`
	if err := os.WriteFile(executable, []byte(fixture), 0700); err != nil {
		t.Fatal(err)
	}
	result, err := KubernetesContext(context.Background(), executable, "test context", "staging", false)
	if err != nil || !slices.ContainsFunc(result.Misconfigurations, func(item Misconfiguration) bool { return item.Rule == "k8s-host-namespace" }) {
		t.Fatalf("unexpected workload scan: %+v, %v", result.Misconfigurations, err)
	}
	if _, err := KubernetesContext(context.Background(), executable, "test context", "staging", true); err == nil {
		t.Fatal("accepted conflicting namespace options")
	}
}
