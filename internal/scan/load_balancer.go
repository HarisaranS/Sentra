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
		if !bytes.Equal(bytes.TrimSpace(flag.value), expected) {
			continue
		}
		var id, message string
		switch flag.key {
		case "deletion_protection.enabled":
			id, message = "elb-deletion-protection", "Load balancer deletion protection is explicitly disabled."
		case "routing.http.drop_invalid_header_fields.enabled":
			if !application {
				continue
			}
			id, message = "elb-invalid-headers", "The application load balancer is explicitly configured to forward invalid HTTP headers."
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
