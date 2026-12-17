package scan

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

type elbListenerAction struct {
	Type             json.RawMessage
	RedirectProtocol json.RawMessage
}

func checkALBRedirect(result *Result, source, filename, pointer string, document int, protocol json.RawMessage, actions []elbListenerAction, conditional bool) error {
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
	message := "The HTTP listener's default actions do not redirect requests to HTTPS."
	if conditional {
		message = "The conditional rule on this HTTP listener does not redirect requests to HTTPS."
	}
	return appendELBListenerFinding(result, source, "elb-http-no-https-redirect", filename, pointer, document, message)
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

type terraformRedirectIndex struct {
	aliases   map[string]string
	families  map[string]terraformListenerFamily
	protocols map[string]json.RawMessage
	rules     []terraformRedirectRule
	overflow  bool
}

type terraformRedirectRule struct {
	filename, pointer, listener string
	actions                     []elbListenerAction
}

func (index *terraformRedirectIndex) add(key string, protocol json.RawMessage) {
	if index.protocols == nil {
		index.protocols = make(map[string]json.RawMessage)
	}
	if _, duplicate := index.protocols[key]; duplicate {
		index.protocols[key] = nil
	} else if len(index.protocols) >= maxResultRecords {
		index.overflow = true
	} else {
		index.protocols[key] = retainListenerLiteral(protocol)
	}
}

func (index *terraformRedirectIndex) addRule(filename, pointer, listener string, actions []elbListenerAction) error {
	if len(index.rules) >= maxResultRecords {
		return errors.New("Terraform listener rules exceed the scan record limit")
	}
	for i := range actions {
		actions[i].Type = retainListenerLiteral(actions[i].Type)
		actions[i].RedirectProtocol = retainListenerLiteral(actions[i].RedirectProtocol)
	}
	index.rules = append(index.rules, terraformRedirectRule{filename, pointer, listener, actions})
	return nil
}

func (index *terraformRedirectIndex) finish(result *Result) error {
	if index.overflow {
		return errors.New("Terraform listeners exceed the scan record limit")
	}
	for _, rule := range index.rules {
		if err := checkALBRedirect(result, "terraform", rule.filename, rule.pointer, 0, index.resolveTerraform(rule.listener), rule.actions, true); err != nil {
			return err
		}
	}
	return nil
}

func retainListenerLiteral(value json.RawMessage) json.RawMessage {
	if len(value) > 128 {
		return nil
	}
	return slices.Clone(value)
}
