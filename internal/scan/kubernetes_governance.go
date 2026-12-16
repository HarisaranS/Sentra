package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

func analyzeKubernetesGovernance(filename, kind string, raw []byte, prefix string, document int, result *Result) error {
	var object struct {
		Metadata struct {
			Labels map[string]string
		}
		Rules []struct {
			Verbs, APIGroups, Resources []string
		}
		RoleRef struct {
			APIGroup, Kind, Name string
		}
		Subjects []struct {
			Kind, Name string
		}
	}
	if err := json.Unmarshal(raw, &object); err != nil {
		return fmt.Errorf("%q: invalid Kubernetes governance object at %s: %w", filename, prefix, err)
	}
	add := func(rule, location, severity, message string) {
		result.Misconfigurations = append(result.Misconfigurations, Misconfiguration{
			Rule: rule, Path: filename, Document: document, Pointer: prefix + location, Severity: severity, Message: message,
		})
	}
	switch kind {
	case "Namespace":
		if object.Metadata.Labels["pod-security.kubernetes.io/enforce"] == "privileged" {
			add("k8s-namespace-privileged-pod-security", "/metadata/labels/pod-security.kubernetes.io~1enforce", "medium",
				"The namespace explicitly selects Privileged Pod Security enforcement.")
		}
	case "Role", "ClusterRole":
		for i, rule := range object.Rules {
			if slices.Contains(rule.Verbs, "*") && slices.Contains(rule.APIGroups, "*") && slices.Contains(rule.Resources, "*") {
				add("k8s-rbac-unrestricted-resource-rule", fmt.Sprintf("/rules/%d", i), "high",
					"This RBAC rule grants every verb on every resource across all API groups.")
			}
		}
	case "RoleBinding", "ClusterRoleBinding":
		if object.RoleRef.APIGroup != "rbac.authorization.k8s.io" || object.RoleRef.Kind != "ClusterRole" || object.RoleRef.Name != "cluster-admin" {
			return nil
		}
		for i, subject := range object.Subjects {
			if subject.Kind == "Group" && (subject.Name == "system:authenticated" || subject.Name == "system:unauthenticated" || subject.Name == "system:serviceaccounts") ||
				subject.Kind == "User" && subject.Name == "system:anonymous" ||
				subject.Kind == "ServiceAccount" && subject.Name == "default" {
				add("k8s-rbac-broad-cluster-admin", fmt.Sprintf("/subjects/%d", i), "critical",
					"This binding grants cluster-admin permissions to a broad identity or a default service account.")
			}
		}
	}
	if len(result.Misconfigurations) > maxResultRecords {
		return errors.New("Kubernetes scan exceeds the record limit")
	}
	return nil
}
