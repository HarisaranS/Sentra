package scan

import (
	"encoding/json"
	"errors"
	"strings"
)

type elbListenerAction struct {
	Type             json.RawMessage
	RedirectProtocol json.RawMessage
}

func checkALBDefaultActions(result *Result, source, filename, pointer string, document int, protocol json.RawMessage, actions []elbListenerAction) error {
	if elbProtocol(protocol) != "HTTP" || len(actions) == 0 {
		return nil
	}
	for _, action := range actions {
		switch elbProtocol(action.Type) {
		case "REDIRECT":
			switch elbProtocol(action.RedirectProtocol) {
			case "HTTPS", "":
				return nil
			}
		case "FORWARD", "FIXED-RESPONSE", "AUTHENTICATE-COGNITO", "AUTHENTICATE-OIDC", "JWT-VALIDATION":
		default:
			return nil
		}
	}
	return appendELBListenerFinding(result, source, "elb-http-no-https-redirect", filename, pointer, document,
		"The HTTP listener's default actions do not redirect requests to HTTPS.")
}

func checkClassicListener(result *Result, source, filename, pointer string, document int, protocol json.RawMessage) error {
	switch elbProtocol(protocol) {
	case "HTTP", "TCP":
		return appendELBListenerFinding(result, source, "elb-classic-listener-unencrypted", filename, pointer, document,
			"The Classic Load Balancer listener accepts unencrypted client traffic.")
	}
	return nil
}

func elbProtocol(raw json.RawMessage) string {
	var value string
	if json.Unmarshal(raw, &value) != nil {
		return ""
	}
	return strings.ToUpper(value)
}

func appendELBListenerFinding(result *Result, source, id, filename, pointer string, document int, message string) error {
	if recordCount(*result) >= maxResultRecords {
		return errors.New("load balancer listener findings exceed the record limit")
	}
	result.Misconfigurations = append(result.Misconfigurations, Misconfiguration{
		Rule: source + "-" + id, Path: filename, Pointer: pointer, Document: document, Severity: "medium", Message: message,
	})
	return nil
}
