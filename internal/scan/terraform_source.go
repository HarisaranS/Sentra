package scan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclparse"
)

func analyzeTerraformSource(filename string, raw []byte, result *Result) error {
	parser := hclparse.NewParser()
	var file *hcl.File
	var diagnostics hcl.Diagnostics
	if strings.HasSuffix(filename, ".tf.json") {
		file, diagnostics = parser.ParseJSON(raw, filename)
	} else {
		file, diagnostics = parser.ParseHCL(raw, filename)
	}
	if diagnostics.HasErrors() {
		return fmt.Errorf("%q: invalid Terraform configuration at line %d", filename, diagnosticLine(diagnostics))
	}
	resources, _, diagnostics := file.Body.PartialContent(&hcl.BodySchema{
		Blocks: []hcl.BlockHeaderSchema{{Type: "resource", LabelNames: []string{"type", "name"}}},
	})
	if diagnostics.HasErrors() {
		return fmt.Errorf("%q: invalid Terraform resource declaration at line %d", filename, diagnosticLine(diagnostics))
	}
	listeners := result.terraformRedirects
	if listeners == nil {
		listeners = &terraformRedirectIndex{}
	}
	for _, block := range resources.Blocks {
		kind := block.Labels[0]
		if kind != "aws_lb_listener" && kind != "aws_alb_listener" {
			continue
		}
		fields, _, diagnostics := block.Body.PartialContent(&hcl.BodySchema{Attributes: []hcl.AttributeSchema{{Name: "protocol"}, {Name: "for_each"}, {Name: "count"}}})
		var protocol json.RawMessage
		if !diagnostics.HasErrors() && fields != nil && fields.Attributes["for_each"] == nil && fields.Attributes["count"] == nil {
			protocol = terraformAttributeRaw(raw, fields.Attributes["protocol"])
		}
		listeners.add(path.Dir(filename)+"/"+kind+"."+block.Labels[1], protocol)
	}
	for _, block := range resources.Blocks {
		kind, name := block.Labels[0], block.Labels[1]
		rules := literalBooleanRules[kind]
		contextFields := terraformContextFields[kind]
		if len(rules) == 0 && len(contextFields) == 0 && kind != "aws_instance" && kind != "aws_elb" {
			continue
		}
		schema := &hcl.BodySchema{}
		for _, rule := range rules {
			schema.Attributes = append(schema.Attributes, hcl.AttributeSchema{Name: rule.property})
		}
		for _, property := range contextFields {
			schema.Attributes = append(schema.Attributes, hcl.AttributeSchema{Name: property})
		}
		if kind == "aws_lb" || kind == "aws_alb" || kind == "aws_elb" {
			schema.Blocks = []hcl.BlockHeaderSchema{{Type: "access_logs"}, {Type: "dynamic", LabelNames: []string{"name"}}}
		}
		if kind == "aws_instance" {
			schema.Blocks = []hcl.BlockHeaderSchema{{Type: "metadata_options"}}
		}
		switch kind {
		case "aws_lb_listener", "aws_alb_listener":
			schema.Blocks = []hcl.BlockHeaderSchema{{Type: "default_action"}, {Type: "dynamic", LabelNames: []string{"name"}}}
		case "aws_lb_listener_rule", "aws_alb_listener_rule":
			schema.Blocks = []hcl.BlockHeaderSchema{{Type: "action"}, {Type: "dynamic", LabelNames: []string{"name"}}}
		case "aws_elb":
			schema.Blocks = append(schema.Blocks, hcl.BlockHeaderSchema{Type: "listener"})
		}
		content, _, diagnostics := block.Body.PartialContent(schema)
		if diagnostics.HasErrors() {
			return fmt.Errorf("%q: invalid Terraform attributes at line %d", filename, diagnosticLine(diagnostics))
		}
		properties := make(map[string]json.RawMessage, len(content.Attributes))
		for name, attribute := range content.Attributes {
			span := attribute.Expr.Range()
			value := bytes.TrimSpace(raw[span.Start.Byte:span.End.Byte])
			if bytes.Equal(value, []byte("true")) || bytes.Equal(value, []byte("false")) || slices.Contains(contextFields, name) {
				properties[name] = value
			}
		}
		pointer := "/resource/" + terraformPointerToken(kind) + "/" + terraformPointerToken(name)
		var actions []elbListenerAction
		var dynamicAction bool
		classicIndex := 0
		for _, item := range content.Blocks {
			switch item.Type {
			case "dynamic":
				dynamicAction = dynamicAction || (item.Labels[0] == "default_action" || item.Labels[0] == "action")
			case "listener":
				fields, _, diagnostics := item.Body.PartialContent(&hcl.BodySchema{Attributes: []hcl.AttributeSchema{{Name: "lb_protocol"}}})
				if diagnostics.HasErrors() {
					return fmt.Errorf("%q: invalid Terraform listener at line %d", filename, diagnosticLine(diagnostics))
				}
				if err := checkClassicListener(result, "terraform", filename, fmt.Sprintf("%s/listener/%d/lb_protocol", pointer, classicIndex), 0, terraformAttributeRaw(raw, fields.Attributes["lb_protocol"])); err != nil {
					return err
				}
				classicIndex++
			case "default_action", "action":
				fields, _, diagnostics := item.Body.PartialContent(&hcl.BodySchema{
					Attributes: []hcl.AttributeSchema{{Name: "type"}},
					Blocks:     []hcl.BlockHeaderSchema{{Type: "redirect"}, {Type: "dynamic", LabelNames: []string{"name"}}},
				})
				if diagnostics.HasErrors() {
					return fmt.Errorf("%q: invalid Terraform default action at line %d", filename, diagnosticLine(diagnostics))
				}
				action := elbListenerAction{Type: terraformAttributeRaw(raw, fields.Attributes["type"])}
				if len(fields.Blocks) == 1 && fields.Blocks[0].Type == "redirect" {
					redirect, _, diagnostics := fields.Blocks[0].Body.PartialContent(&hcl.BodySchema{Attributes: []hcl.AttributeSchema{{Name: "protocol"}}})
					if diagnostics.HasErrors() {
						return fmt.Errorf("%q: invalid Terraform redirect at line %d", filename, diagnosticLine(diagnostics))
					}
					action.RedirectProtocol = terraformAttributeRaw(raw, redirect.Attributes["protocol"])
				}
				actions = append(actions, action)
			}
		}
		if !dynamicAction {
			if kind == "aws_lb_listener_rule" || kind == "aws_alb_listener_rule" {
				if reference := terraformListenerReference(filename, raw, content.Attributes["listener_arn"]); reference != "" && len(actions) > 0 {
					if err := listeners.addRule(filename, pointer+"/action", path.Dir(filename)+"/"+reference, actions); err != nil {
						return err
					}
				}
			} else if err := checkALBRedirect(result, "terraform", filename, pointer+"/default_action", 0, properties["protocol"], actions, false); err != nil {
				return err
			}
		}
		if kind == "aws_instance" && len(content.Blocks) == 1 {
			fields, _, diagnostics := content.Blocks[0].Body.PartialContent(&hcl.BodySchema{Attributes: []hcl.AttributeSchema{
				{Name: "http_tokens"}, {Name: "http_endpoint"},
			}})
			if diagnostics.HasErrors() {
				return fmt.Errorf("%q: invalid Terraform metadata options at line %d", filename, diagnosticLine(diagnostics))
			}
			var tokens, endpoint json.RawMessage
			for name, attr := range fields.Attributes {
				span := attr.Expr.Range()
				value := bytes.TrimSpace(raw[span.Start.Byte:span.End.Byte])
				if name == "http_tokens" {
					tokens = value
				} else {
					endpoint = value
				}
			}
			if err := appendIMDSFinding(result, "terraform", filename, pointer+"/metadata_options/0/http_tokens", 0, tokens, endpoint); err != nil {
				return err
			}
		}
		if kind == "aws_elb" || ((kind == "aws_lb" || kind == "aws_alb") && defaultOrString(properties["load_balancer_type"], "application")) {
			hasLogs := false
			for index, logs := range content.Blocks {
				if logs.Type == "dynamic" && logs.Labels[0] == "access_logs" {
					hasLogs = true
				}
				if logs.Type != "access_logs" {
					continue
				}
				hasLogs = true
				fields, _, diagnostics := logs.Body.PartialContent(&hcl.BodySchema{Attributes: []hcl.AttributeSchema{{Name: "enabled"}}})
				if diagnostics.HasErrors() {
					return fmt.Errorf("%q: invalid Terraform access_logs block at line %d", filename, diagnosticLine(diagnostics))
				}
				if attribute := fields.Attributes["enabled"]; attribute != nil {
					span := attribute.Expr.Range()
					if bytes.Equal(bytes.TrimSpace(raw[span.Start.Byte:span.End.Byte]), []byte("false")) {
						if err := appendAccessLoggingFinding(result, "terraform", filename, fmt.Sprintf("%s/access_logs/%d/enabled", pointer, index), 0); err != nil {
							return err
						}
					}
				}
			}
			if !hasLogs {
				if err := appendAccessLoggingFinding(result, "terraform", filename, pointer+"/access_logs", 0); err != nil {
					return err
				}
			}
		}
		if err := checkTerraformProperties(filename, kind, pointer, properties, result); err != nil {
			return err
		}
	}
	if result.terraformRedirects == nil {
		return listeners.finish(result)
	}
	return nil
}

func terraformListenerReference(filename string, raw []byte, attribute *hcl.Attribute) string {
	if attribute == nil {
		return ""
	}
	if strings.HasSuffix(filename, ".tf.json") {
		var expression string
		if json.Unmarshal(terraformAttributeRaw(raw, attribute), &expression) == nil {
			if reference, ok := strings.CutPrefix(expression, "${"); ok {
				if listener, ok := strings.CutSuffix(reference, ".arn}"); ok {
					return listener
				}
			}
		}
		return ""
	}
	traversal, diagnostics := hcl.AbsTraversalForExpr(attribute.Expr)
	if diagnostics.HasErrors() || len(traversal) != 3 {
		return ""
	}
	name, nameOK := traversal[1].(hcl.TraverseAttr)
	arn, arnOK := traversal[2].(hcl.TraverseAttr)
	if !nameOK || !arnOK || arn.Name != "arn" {
		return ""
	}
	return traversal.RootName() + "." + name.Name
}

func terraformAttributeRaw(raw []byte, attribute *hcl.Attribute) json.RawMessage {
	if attribute == nil {
		return nil
	}
	span := attribute.Expr.Range()
	return raw[span.Start.Byte:span.End.Byte]
}

func diagnosticLine(diagnostics hcl.Diagnostics) int {
	for _, diagnostic := range diagnostics {
		if diagnostic.Severity == hcl.DiagError && diagnostic.Subject != nil {
			return diagnostic.Subject.Start.Line
		}
	}
	return 1
}
