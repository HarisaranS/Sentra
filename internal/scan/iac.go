package scan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	"go.yaml.in/yaml/v3"
)

func analyzeIaC(filename string, data []byte, result *Result) error {
	switch path.Ext(filename) {
	case ".tf":
		return analyzeTerraformSource(filename, data, result)
	case ".json":
		if strings.HasSuffix(filename, ".tf.json") {
			return analyzeTerraformSource(filename, data, result)
		}
		if err := analyzeKubernetesJSON(filename, data, result); err != nil {
			return err
		}
		if err := analyzeTerraformJSON(filename, data, result); err != nil {
			return err
		}
		return analyzeCloudFormation(filename, data, 0, result)
	case ".yaml", ".yml":
		cloudFormation := bytes.Contains(data, []byte("Resources")) && bytes.Contains(data, []byte("AWS::"))
		if !bytes.Contains(data, []byte("apiVersion")) && !cloudFormation {
			return nil
		}
		decoder := yaml.NewDecoder(bytes.NewReader(data))
		for document := 1; ; document++ {
			var node yaml.Node
			err := decoder.Decode(&node)
			if err == io.EOF {
				return nil
			}
			if err != nil || document > 1000 {
				return fmt.Errorf("%q: malformed infrastructure YAML or document limit exceeded at document %d", filename, document)
			}
			if len(node.Content) == 0 || !infrastructureYAML(node.Content[0]) {
				continue
			}
			var object map[string]any
			if err := node.Decode(&object); err != nil {
				return fmt.Errorf("%q: invalid infrastructure YAML at document %d", filename, document)
			}
			raw, err := json.Marshal(object)
			if err != nil {
				return fmt.Errorf("%q: unsupported infrastructure YAML value at document %d", filename, document)
			}
			if err := analyzeKubernetesObject(filename, raw, "", document, 0, result); err != nil {
				return err
			}
			if err := analyzeCloudFormation(filename, raw, document, result); err != nil {
				return err
			}
		}
	default:
		return nil
	}
}

func infrastructureYAML(node *yaml.Node) bool {
	if node.Kind != yaml.MappingNode {
		return false
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		switch node.Content[index].Value {
		case "apiVersion", "Resources", "<<":
			return true
		}
	}
	return false
}

type terraformModule struct {
	Resources []struct {
		Type   string                     `json:"type"`
		Mode   string                     `json:"mode"`
		Values map[string]json.RawMessage `json:"values"`
	} `json:"resources"`
	Children []terraformModule `json:"child_modules"`
}

type literalBooleanRule struct {
	property, id, message string
	unsafe                bool
}

var literalBooleanRules = map[string][]literalBooleanRule{
	"aws_elb": {
		{"connection_draining", "classic-draining-disabled", "The Classic Load Balancer explicitly disables connection draining.", false},
		{"cross_zone_load_balancing", "classic-cross-zone-disabled", "The Classic Load Balancer explicitly disables cross-zone load balancing.", false},
	},
	"aws_kms_key": {
		{"enable_key_rotation", "kms-rotation-disabled", "An eligible symmetric KMS key explicitly disables automatic rotation.", false},
	},
	"aws_cloudtrail": {
		{"enable_log_file_validation", "cloudtrail-log-validation-disabled", "CloudTrail log file integrity validation is explicitly disabled.", false},
	},
	"aws_ebs_encryption_by_default": {
		{"enabled", "ebs-default-encryption-disabled", "Regional EBS encryption by default is explicitly disabled.", false},
	},
	"aws_db_instance": {
		{"publicly_accessible", "public-rds", "The RDS instance is configured to be publicly accessible.", true},
		{"storage_encrypted", "rds-storage-unencrypted", "RDS storage encryption is explicitly disabled.", false},
		{"deletion_protection", "rds-instance-deletion-protection-disabled", "RDS instance deletion protection is explicitly disabled.", false},
	},
	"aws_rds_cluster": {
		{"deletion_protection", "rds-cluster-deletion-protection-disabled", "RDS cluster deletion protection is explicitly disabled.", false},
		{"storage_encrypted", "rds-cluster-storage-unencrypted", "RDS cluster storage encryption is explicitly disabled.", false},
	},
	"aws_db_proxy": {
		{"require_tls", "rds-proxy-tls-not-required", "The RDS proxy explicitly permits connections without requiring TLS.", false},
	},
	"aws_neptune_cluster": {
		{"deletion_protection", "neptune-deletion-protection-disabled", "Neptune cluster deletion protection is explicitly disabled.", false},
		{"iam_database_authentication_enabled", "neptune-iam-auth-disabled", "Neptune IAM database authentication is explicitly disabled.", false},
		{"copy_tags_to_snapshot", "neptune-snapshot-tags-disabled", "Copying Neptune cluster tags to snapshots is explicitly disabled.", false},
	},
	"aws_dynamodb_table": {
		{"deletion_protection_enabled", "dynamodb-deletion-protection-disabled", "DynamoDB table deletion protection is explicitly disabled.", false},
	},
	"aws_docdb_cluster": {
		{"deletion_protection", "docdb-deletion-protection-disabled", "DocumentDB cluster deletion protection is explicitly disabled.", false},
		{"storage_encrypted", "docdb-unencrypted", "DocumentDB cluster storage encryption is explicitly disabled.", false},
	},
	"aws_redshift_cluster": {
		{"publicly_accessible", "redshift-public-access", "The Redshift cluster is explicitly configured for public access.", true},
		{"encrypted", "redshift-unencrypted", "Redshift cluster encryption is explicitly disabled.", false},
		{"enhanced_vpc_routing", "redshift-enhanced-vpc-routing-disabled", "Redshift enhanced VPC routing is explicitly disabled.", false},
	},
	"aws_efs_file_system": {{"encrypted", "efs-unencrypted", "EFS file system encryption is explicitly disabled.", false}},
	"aws_elasticache_replication_group": {
		{"transit_encryption_enabled", "elasticache-transit-unencrypted", "ElastiCache replication group encryption in transit is explicitly disabled.", false},
	},
	"aws_ebs_volume": {{"encrypted", "ebs-unencrypted", "EBS volume encryption is explicitly disabled.", false}},
	"aws_s3_bucket_public_access_block": {
		{"block_public_acls", "s3-public-access-block", "Blocking public S3 ACLs is explicitly disabled.", false},
		{"block_public_policy", "s3-public-access-block", "Blocking public S3 policies is explicitly disabled.", false},
		{"ignore_public_acls", "s3-public-access-block", "Ignoring public S3 ACLs is explicitly disabled.", false},
		{"restrict_public_buckets", "s3-public-access-block", "Restricting public S3 buckets is explicitly disabled.", false},
	},
}

func analyzeTerraformJSON(filename string, raw []byte, result *Result) error {
	if !bytes.Contains(raw, []byte(`"planned_values"`)) {
		return nil
	}
	var plan struct {
		Format  string `json:"format_version"`
		Planned struct {
			Root *terraformModule `json:"root_module"`
		} `json:"planned_values"`
	}
	if json.Unmarshal(raw, &plan) != nil {
		return fmt.Errorf("%q: invalid Terraform plan JSON", filename)
	}
	if plan.Format == "" {
		return nil
	}
	if !strings.HasPrefix(plan.Format, "1.") {
		return fmt.Errorf("%q: unsupported Terraform plan format", filename)
	}
	if plan.Planned.Root == nil {
		return nil
	}
	type entry struct {
		module  *terraformModule
		pointer string
	}
	pending := []entry{{plan.Planned.Root, "/planned_values/root_module"}}
	listeners := terraformRedirectIndex{}
	s3 := terraformS3Index{}
	for modules := []*terraformModule{plan.Planned.Root}; len(modules) > 0; {
		module := modules[len(modules)-1]
		modules = modules[:len(modules)-1]
		for index := range module.Children {
			modules = append(modules, &module.Children[index])
		}
		for _, resource := range module.Resources {
			if resource.Mode == "managed" && (resource.Type == "aws_lb_listener" || resource.Type == "aws_alb_listener") {
				var arn string
				if json.Unmarshal(resource.Values["arn"], &arn) == nil && arn != "" {
					listeners.add(arn, resource.Values["protocol"])
				}
			}
		}
	}
	if listeners.overflow {
		return errors.New("Terraform listeners exceed the scan record limit")
	}
	for len(pending) > 0 {
		current := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		for index, resource := range current.module.Resources {
			if resource.Mode != "managed" {
				continue
			}
			pointer := fmt.Sprintf("%s/resources/%d/values", current.pointer, index)
			if err := s3.add(resource.Type, filename, pointer, "", resource.Values["bucket"], false); err != nil {
				return err
			}
			if err := checkTerraformProperties(filename, resource.Type, pointer, resource.Values, result, false); err != nil {
				return err
			}
			if resource.Type == "aws_lb_listener_rule" || resource.Type == "aws_alb_listener_rule" {
				var arn string
				if json.Unmarshal(resource.Values["listener_arn"], &arn) == nil {
					if err := checkALBRedirect(result, "terraform", filename, pointer+"/action", 0, listeners.protocols[arn],
						terraformELBActions(resource.Values["action"]), true); err != nil {
						return err
					}
				}
			}
			if resource.Type == "aws_instance" {
				var settings []struct {
					Tokens   json.RawMessage `json:"http_tokens"`
					Endpoint json.RawMessage `json:"http_endpoint"`
				}
				if json.Unmarshal(resource.Values["metadata_options"], &settings) == nil && len(settings) == 1 {
					if err := appendIMDSFinding(result, "terraform", filename, pointer+"/metadata_options/0/http_tokens", 0, settings[0].Tokens, settings[0].Endpoint); err != nil {
						return err
					}
				}
			}
		}
		if recordCount(*result) > maxResultRecords {
			return errors.New("Terraform findings exceed the record limit")
		}
		for index := len(current.module.Children) - 1; index >= 0; index-- {
			pending = append(pending, entry{&current.module.Children[index], fmt.Sprintf("%s/child_modules/%d", current.pointer, index)})
		}
	}
	return s3.finish(result)
}

func terraformPointerToken(value string) string {
	return strings.ReplaceAll(strings.ReplaceAll(value, "~", "~0"), "/", "~1")
}

var rdsClusterRestoreFields = []string{"snapshot_identifier", "replication_source_identifier", "global_cluster_identifier"}

var terraformContextFields = map[string][]string{
	"aws_elb":                         {"desync_mitigation_mode"},
	"aws_lb_listener_rule":            {"listener_arn"},
	"aws_alb_listener_rule":           {"listener_arn"},
	"aws_lb_listener":                 {"protocol"},
	"aws_alb_listener":                {"protocol"},
	"aws_lb":                          {"load_balancer_type", "enable_deletion_protection", "drop_invalid_header_fields", "desync_mitigation_mode"},
	"aws_alb":                         {"load_balancer_type", "enable_deletion_protection", "drop_invalid_header_fields", "desync_mitigation_mode"},
	"aws_iam_account_password_policy": {"minimum_password_length", "password_reuse_prevention"},
	"aws_rds_cluster":                 rdsClusterRestoreFields,
	"aws_ecr_repository":              {"image_tag_mutability"},
	"aws_cloudtrail":                  {"kms_key_id", "cloud_watch_logs_group_arn"},
	"aws_kms_key":                     {"customer_master_key_spec", "custom_key_store_id"},
}

func checkTerraformProperties(filename, kind, pointer string, properties map[string]json.RawMessage, result *Result, source bool) error {
	switch kind {
	case "aws_s3_bucket_versioning":
		const block, field = "versioning_configuration", "status"
		var entries []map[string]json.RawMessage
		if json.Unmarshal(properties[block], &entries) == nil {
			for index, entry := range entries {
				if err := checkTerraformS3Versioning(result, filename, fmt.Sprintf("%s/%s/%d/%s", pointer, block, index, field), field, entry[field]); err != nil {
					return err
				}
			}
		}
	case "aws_lb_listener", "aws_alb_listener":
		if err := checkALBRedirect(result, "terraform", filename, pointer+"/default_action", 0, properties["protocol"],
			terraformELBActions(properties["default_action"]), false); err != nil {
			return err
		}
	case "aws_elb":
		if elbProtocol(properties["desync_mitigation_mode"]) == "MONITOR" {
			if err := appendELBListenerFinding(result, "terraform", "classic-desync-monitor", filename, pointer+"/desync_mitigation_mode", 0,
				"The Classic Load Balancer monitors HTTP desync without defensive or strictest mitigation."); err != nil {
				return err
			}
		}
		var listeners []struct {
			Protocol json.RawMessage `json:"lb_protocol"`
		}
		if json.Unmarshal(properties["listener"], &listeners) == nil {
			for index, listener := range listeners {
				if err := checkClassicListener(result, "terraform", filename, fmt.Sprintf("%s/listener/%d/lb_protocol", pointer, index), 0, listener.Protocol); err != nil {
					return err
				}
			}
		}
	}
	if kind == "aws_lb" || kind == "aws_alb" {
		if err := appendLoadBalancerChecks(result, "terraform", filename, pointer+"/", 0,
			defaultOrString(properties["load_balancer_type"], "application"),
			[]loadBalancerFlag{
				{"enable_deletion_protection", "deletion_protection.enabled", properties["enable_deletion_protection"]},
				{"drop_invalid_header_fields", "routing.http.drop_invalid_header_fields.enabled", properties["drop_invalid_header_fields"]},
				{"desync_mitigation_mode", "routing.http.desync_mitigation_mode", properties["desync_mitigation_mode"]},
			}); err != nil {
			return err
		}
	}
	if kind == "aws_elb" || ((kind == "aws_lb" || kind == "aws_alb") && defaultOrString(properties["load_balancer_type"], "application")) {
		var accessLogs []struct {
			Enabled json.RawMessage `json:"enabled"`
		}
		raw := bytes.TrimSpace(properties["access_logs"])
		if len(raw) > 0 && raw[0] == '[' && json.Unmarshal(raw, &accessLogs) == nil {
			if len(accessLogs) == 0 {
				if err := appendAccessLoggingFinding(result, "terraform", filename, pointer+"/access_logs", 0); err != nil {
					return err
				}
			}
			for index, logs := range accessLogs {
				if bytes.Equal(bytes.TrimSpace(logs.Enabled), []byte("false")) {
					if err := appendAccessLoggingFinding(result, "terraform", filename, fmt.Sprintf("%s/access_logs/%d/enabled", pointer, index), 0); err != nil {
						return err
					}
				}
			}
		}
	}
	for _, rule := range literalBooleanRules[kind] {
		if rule.id == "rds-cluster-storage-unencrypted" && terraformClusterInheritsEncryption(properties) {
			continue
		}
		if rule.id == "kms-rotation-disabled" &&
			(!defaultOrString(properties["customer_master_key_spec"], "SYMMETRIC_DEFAULT") ||
				!defaultOrString(properties["custom_key_store_id"], "")) {
			continue
		}
		raw := properties[rule.property]
		message := rule.message
		if source && rule.id == "s3-public-access-block" &&
			(len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null"))) {
			message = "The S3 public access block setting defaults to false when omitted."
		} else {
			var value *bool
			if json.Unmarshal(raw, &value) != nil || value == nil || *value != rule.unsafe {
				continue
			}
		}
		if recordCount(*result) >= maxResultRecords {
			return errors.New("Terraform findings exceed the record limit")
		}
		result.Misconfigurations = append(result.Misconfigurations, Misconfiguration{
			Rule: "terraform-" + rule.id, Path: filename, Pointer: pointer + "/" + rule.property, Severity: "high", Message: message,
		})
	}
	if kind == "aws_iam_account_password_policy" {
		for _, control := range []struct {
			field, id, message string
			minimum            int
		}{
			{"minimum_password_length", "iam-password-length-below-benchmark", "The IAM account password policy explicitly requires fewer than 14 characters.", 14},
			{"password_reuse_prevention", "iam-password-reuse-below-benchmark", "The IAM account password policy explicitly remembers fewer than 24 previous passwords.", 24},
		} {
			var configured *int
			if json.Unmarshal(properties[control.field], &configured) != nil || configured == nil || *configured >= control.minimum || *configured < 0 {
				continue
			}
			if recordCount(*result) >= maxResultRecords {
				return errors.New("Terraform findings exceed the record limit")
			}
			result.Misconfigurations = append(result.Misconfigurations, Misconfiguration{
				Rule: "terraform-" + control.id, Path: filename, Pointer: pointer + "/" + control.field, Severity: "medium", Message: control.message,
			})
		}
	}
	if kind == "aws_ecr_repository" {
		return appendECRTagFinding(result, "terraform", filename, pointer+"/image_tag_mutability", 0, properties["image_tag_mutability"])
	}
	if kind == "aws_cloudtrail" {
		return appendCloudTrailCheck(result, "terraform", filename, pointer+"/", 0, properties, "kms_key_id", "cloud_watch_logs_group_arn")
	}
	return nil
}

func appendECRTagFinding(result *Result, source, filename, pointer string, document int, value json.RawMessage) error {
	var mode string
	if json.Unmarshal(value, &mode) != nil || (mode != "MUTABLE" && mode != "MUTABLE_WITH_EXCLUSION") {
		return nil
	}
	if recordCount(*result) >= maxResultRecords {
		return errors.New("ECR findings exceed the record limit")
	}
	result.Misconfigurations = append(result.Misconfigurations, Misconfiguration{
		Rule: source + "-ecr-mutable-tags", Path: filename, Pointer: pointer, Document: document,
		Severity: "medium", Message: "The ECR repository explicitly permits mutable image tags.",
	})
	return nil
}

func terraformClusterInheritsEncryption(properties map[string]json.RawMessage) bool {
	for _, name := range rdsClusterRestoreFields {
		if value := bytes.TrimSpace(properties[name]); len(value) != 0 && !bytes.Equal(value, []byte("null")) && !bytes.Equal(value, []byte(`""`)) {
			return true
		}
	}
	return false
}

func appendIMDSFinding(result *Result, source, filename, pointer string, document int, tokens, endpoint json.RawMessage) error {
	var tokenMode string
	if json.Unmarshal(tokens, &tokenMode) != nil || tokenMode != "optional" {
		return nil
	}
	if len(endpoint) > 0 {
		var endpointMode *string
		if json.Unmarshal(endpoint, &endpointMode) != nil || endpointMode != nil && *endpointMode != "enabled" {
			return nil
		}
	}
	if recordCount(*result) >= maxResultRecords {
		return errors.New("IaC findings exceed the record limit")
	}
	result.Misconfigurations = append(result.Misconfigurations, Misconfiguration{
		Rule: source + "-ec2-imdsv1-allowed", Path: filename, Pointer: pointer, Document: document, Severity: "high",
		Message: "The EC2 instance allows metadata requests without an IMDSv2 token when its metadata endpoint is enabled.",
	})
	return nil
}

// An omitted or null property uses the provider default. Unresolved expressions
// and nonmatching explicit options cannot establish eligibility.
func defaultOrString(raw json.RawMessage, expected string) bool {
	if len(raw) == 0 {
		return true
	}
	var value *string
	return json.Unmarshal(raw, &value) == nil && (value == nil || *value == expected)
}

func appendCloudTrailCheck(result *Result, source, filename, pointer string, document int, properties map[string]json.RawMessage, encryptionKey, deliveryGroup string) error {
	for _, check := range []struct {
		field, id, message string
	}{
		{encryptionKey, "cloudtrail-kms-key-unset", "The CloudTrail KMS key is explicitly empty or null."},
		{deliveryGroup, "cloudtrail-cloudwatch-group-unset", "The CloudTrail CloudWatch Logs group is explicitly empty or null."},
	} {
		raw, present := properties[check.field]
		var value *string
		if !present || json.Unmarshal(raw, &value) != nil || value != nil && strings.TrimSpace(*value) != "" {
			continue
		}
		if recordCount(*result) >= maxResultRecords {
			return errors.New("IaC findings exceed the record limit")
		}
		result.Misconfigurations = append(result.Misconfigurations, Misconfiguration{
			Rule: source + "-" + check.id, Path: filename, Pointer: pointer + check.field, Document: document,
			Severity: "medium", Message: check.message,
		})
	}
	return nil
}

func terraformELBActions(raw json.RawMessage) []elbListenerAction {
	var actions []struct {
		Type     json.RawMessage
		Redirect []struct{ Protocol json.RawMessage }
	}
	var defaults []elbListenerAction
	if json.Unmarshal(raw, &actions) == nil {
		for _, action := range actions {
			entry := elbListenerAction{Type: action.Type}
			if len(action.Redirect) == 1 {
				entry.RedirectProtocol = action.Redirect[0].Protocol
			}
			defaults = append(defaults, entry)
		}
	}
	return defaults
}

func checkTerraformS3Versioning(result *Result, filename, pointer, field string, raw json.RawMessage) error {
	value := string(bytes.TrimSpace(raw))
	if !(field == "enabled" && value == "false" || field == "status" && (value == `"Suspended"` || value == `"Disabled"`)) {
		return nil
	}
	if recordCount(*result) >= maxResultRecords {
		return errors.New("Terraform findings exceed the record limit")
	}
	result.Misconfigurations = append(result.Misconfigurations, Misconfiguration{
		Rule: "terraform-s3-versioning-disabled", Path: filename, Pointer: pointer,
		Severity: "medium", Message: "S3 bucket versioning is disabled or suspended.",
	})
	return nil
}
