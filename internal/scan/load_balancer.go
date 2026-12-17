package scan

import (
	"bytes"
	"encoding/json"
	"errors"
)

type loadBalancerFlag struct {
	path, key string
	value     json.RawMessage
}

func appendLoadBalancerChecks(result *Result, source, filename, prefix string, document int, application bool, flags []loadBalancerFlag) error {
	for _, flag := range flags {
		expected := []byte("false")
		if source == "cloudformation" {
			expected = []byte(`"false"`)
		}
		disabled := bytes.Equal(bytes.TrimSpace(flag.value), expected)
		var literal string
		_ = json.Unmarshal(flag.value, &literal)
		var id, message string
		switch flag.key {
		case "deletion_protection.enabled":
			if !disabled {
				continue
			}
			id, message = "elb-deletion-protection", "Load balancer deletion protection is explicitly disabled."
		case "routing.http.drop_invalid_header_fields.enabled":
			if !application || !disabled {
				continue
			}
			id, message = "elb-invalid-headers", "The application load balancer is explicitly configured to forward invalid HTTP headers."
		case "access_logs.s3.enabled":
			if !application || !disabled {
				continue
			}
			if err := appendAccessLoggingFinding(result, source, filename, prefix+flag.path, document); err != nil {
				return err
			}
			continue
		case "routing.http.desync_mitigation_mode":
			if !application || literal != "monitor" {
				continue
			}
			id, message = "elb-desync-monitor", "The application load balancer monitors HTTP desync without enforcing defensive or strictest mitigation."
		default:
			continue
		}
		if recordCount(*result) >= maxResultRecords {
			return errors.New("load balancer findings exceed the record limit")
		}
		result.Misconfigurations = append(result.Misconfigurations, Misconfiguration{
			Rule: source + "-" + id, Path: filename, Document: document, Pointer: prefix + flag.path,
			Severity: "medium", Message: message,
		})
	}
	return nil
}

func appendAccessLoggingFinding(result *Result, source, filename, pointer string, document int) error {
	if recordCount(*result) >= maxResultRecords {
		return errors.New("load balancer findings exceed the record limit")
	}
	result.Misconfigurations = append(result.Misconfigurations, Misconfiguration{
		Rule: source + "-elb-access-logs-disabled", Path: filename, Document: document, Pointer: pointer,
		Severity: "medium", Message: "Access logging is disabled or missing in the load balancer configuration.",
	})
	return nil
}
