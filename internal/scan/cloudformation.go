package scan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

var cloudFormationRules = map[string][]literalBooleanRule{
	"AWS::ElasticLoadBalancing::LoadBalancer": {
		{"CrossZone", "classic-cross-zone-disabled", "The Classic Load Balancer explicitly disables cross-zone load balancing.", false},
	},
	"AWS::KMS::Key": {
		{"EnableKeyRotation", "kms-rotation-disabled", "An eligible symmetric KMS key explicitly disables automatic rotation.", false},
	},
	"AWS::CloudTrail::Trail": {
		{"EnableLogFileValidation", "cloudtrail-log-validation-disabled", "CloudTrail log file integrity validation is explicitly disabled.", false},
	},
	"AWS::RDS::DBCluster": {
		{"PubliclyAccessible", "rds-cluster-public-access", "The RDS cluster is explicitly configured for public access.", true},
		{"StorageEncrypted", "rds-cluster-storage-unencrypted", "RDS cluster storage encryption is explicitly disabled.", false},
		{"DeletionProtection", "rds-cluster-deletion-protection-disabled", "RDS cluster deletion protection is explicitly disabled.", false},
	},
	"AWS::RDS::DBInstance": {
		{"DeletionProtection", "rds-instance-deletion-protection-disabled", "RDS instance deletion protection is explicitly disabled.", false},
		{"PubliclyAccessible", "public-rds", "The RDS instance is explicitly configured for public access.", true},
		{"StorageEncrypted", "rds-storage-unencrypted", "RDS storage encryption is explicitly disabled.", false},
	},
	"AWS::RDS::DBProxy": {
		{"RequireTLS", "rds-proxy-tls-not-required", "The RDS proxy explicitly permits connections without requiring TLS.", false},
	},
	"AWS::Neptune::DBCluster": {
		{"DeletionProtection", "neptune-deletion-protection-disabled", "Neptune cluster deletion protection is explicitly disabled.", false},
		{"IamAuthEnabled", "neptune-iam-auth-disabled", "Neptune IAM database authentication is explicitly disabled.", false},
		{"CopyTagsToSnapshot", "neptune-snapshot-tags-disabled", "Copying Neptune cluster tags to snapshots is explicitly disabled.", false},
	},
	"AWS::DynamoDB::Table": {
		{"DeletionProtectionEnabled", "dynamodb-deletion-protection-disabled", "DynamoDB table deletion protection is explicitly disabled.", false},
	},
	"AWS::DocDB::DBCluster": {
		{"DeletionProtection", "docdb-deletion-protection-disabled", "DocumentDB cluster deletion protection is explicitly disabled.", false},
		{"StorageEncrypted", "docdb-unencrypted", "DocumentDB cluster storage encryption is explicitly disabled.", false},
	},
	"AWS::Redshift::Cluster": {
		{"PubliclyAccessible", "redshift-public-access", "The Redshift cluster is explicitly configured for public access.", true},
		{"Encrypted", "redshift-unencrypted", "Redshift cluster encryption is explicitly disabled.", false},
		{"EnhancedVpcRouting", "redshift-enhanced-vpc-routing-disabled", "Redshift enhanced VPC routing is explicitly disabled.", false},
	},
	"AWS::EFS::FileSystem": {
		{"Encrypted", "efs-unencrypted", "EFS file system encryption is explicitly disabled.", false},
	},
	"AWS::ElastiCache::ReplicationGroup": {
		{"TransitEncryptionEnabled", "elasticache-transit-unencrypted", "ElastiCache replication group encryption in transit is explicitly disabled.", false},
	},
	"AWS::EC2::Volume": {
		{"Encrypted", "ebs-unencrypted", "EBS volume encryption is explicitly disabled.", false},
	},
	"AWS::S3::Bucket": {
		{"BlockPublicAcls", "s3-public-access-block", "Blocking public S3 ACLs is explicitly disabled.", false},
		{"BlockPublicPolicy", "s3-public-access-block", "Blocking public S3 policies is explicitly disabled.", false},
		{"IgnorePublicAcls", "s3-public-access-block", "Ignoring public S3 ACLs is explicitly disabled.", false},
		{"RestrictPublicBuckets", "s3-public-access-block", "Restricting public S3 buckets is explicitly disabled.", false},
	},
}

func analyzeCloudFormation(filename string, raw []byte, document int, result *Result) error {
	if !bytes.Contains(raw, []byte(`"Resources"`)) || !bytes.Contains(raw, []byte("AWS::")) {
		return nil
	}
	var template struct {
		Resources map[string]struct {
			Type       string
			Properties map[string]json.RawMessage
		}
	}
	if err := json.Unmarshal(raw, &template); err != nil {
		return fmt.Errorf("%q: invalid CloudFormation template", filename)
	}
	names := make([]string, 0, len(template.Resources))
	for name := range template.Resources {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		resource := template.Resources[name]
		properties := resource.Properties
		pointer := "/Resources/" + strings.ReplaceAll(strings.ReplaceAll(name, "~", "~0"), "/", "~1") + "/Properties/"
		switch resource.Type {
		case "AWS::ElasticLoadBalancingV2::Listener", "AWS::ElasticLoadBalancingV2::ListenerRule":
			field, protocol := "DefaultActions", properties["Protocol"]
			conditional := resource.Type == "AWS::ElasticLoadBalancingV2::ListenerRule"
			if conditional {
				field, protocol = "Actions", nil
				var reference map[string]string
				if json.Unmarshal(properties["ListenerArn"], &reference) == nil && len(reference) == 1 {
					listener := template.Resources[reference["Ref"]]
					if listener.Type == "AWS::ElasticLoadBalancingV2::Listener" {
						protocol = listener.Properties["Protocol"]
					}
				}
			}
			var actions []struct {
				Type           json.RawMessage
				RedirectConfig struct{ Protocol json.RawMessage }
			}
			if json.Unmarshal(properties[field], &actions) == nil {
				var defaults []elbListenerAction
				for _, action := range actions {
					defaults = append(defaults, elbListenerAction{action.Type, action.RedirectConfig.Protocol})
				}
				if err := checkALBRedirect(result, "cloudformation", filename, pointer+field, document, protocol, defaults, conditional); err != nil {
					return err
				}
			}
		case "AWS::ElasticLoadBalancing::LoadBalancer":
			var listeners []struct{ Protocol json.RawMessage }
			if json.Unmarshal(properties["Listeners"], &listeners) == nil {
				for index, listener := range listeners {
					if err := checkClassicListener(result, "cloudformation", filename, fmt.Sprintf("%sListeners/%d/Protocol", pointer, index), document, listener.Protocol); err != nil {
						return err
					}
				}
			}
		}
		if resource.Type == "AWS::ElasticLoadBalancing::LoadBalancer" {
			var draining struct{ Enabled json.RawMessage }
			if json.Unmarshal(properties["ConnectionDrainingPolicy"], &draining) == nil && bytes.Equal(bytes.TrimSpace(draining.Enabled), []byte("false")) {
				if err := appendELBListenerFinding(result, "cloudformation", "classic-draining-disabled", filename, pointer+"ConnectionDrainingPolicy/Enabled", document,
					"The Classic Load Balancer explicitly disables connection draining."); err != nil {
					return err
				}
			}
			raw, present := properties["AccessLoggingPolicy"]
			var policy struct {
				Enabled json.RawMessage `json:"Enabled"`
			}
			location := pointer + "AccessLoggingPolicy"
			disabled := !present
			if present && json.Unmarshal(raw, &policy) == nil && bytes.Equal(bytes.TrimSpace(policy.Enabled), []byte("false")) {
				disabled = true
				location += "/Enabled"
			}
			if disabled {
				if err := appendAccessLoggingFinding(result, "cloudformation", filename, location, document); err != nil {
					return err
				}
			}
		}
		if resource.Type == "AWS::ElasticLoadBalancingV2::LoadBalancer" {
			var attributes []struct {
				Key   string          `json:"Key"`
				Value json.RawMessage `json:"Value"`
			}
			raw, present := properties["LoadBalancerAttributes"]
			application := defaultOrString(properties["Type"], "application")
			if !present || json.Unmarshal(raw, &attributes) == nil && attributes != nil {
				missing := true
				flags := make([]loadBalancerFlag, 0, len(attributes))
				for index, attribute := range attributes {
					if attribute.Key == "" || attribute.Key == "access_logs.s3.enabled" {
						missing = false
					}
					flags = append(flags, loadBalancerFlag{
						fmt.Sprintf("LoadBalancerAttributes/%d/Value", index), attribute.Key, attribute.Value,
					})
				}
				if err := appendLoadBalancerChecks(result, "cloudformation", filename, pointer, document,
					application, flags); err != nil {
					return err
				}
				if application && missing {
					if err := appendAccessLoggingFinding(result, "cloudformation", filename, pointer+"LoadBalancerAttributes", document); err != nil {
						return err
					}
				}
			}
		}
		if resource.Type == "AWS::ECR::Repository" {
			if err := appendECRTagFinding(result, "cloudformation", filename, pointer+"ImageTagMutability", document, properties["ImageTagMutability"]); err != nil {
				return err
			}
		}
		if resource.Type == "AWS::EC2::Instance" {
			var metadata struct {
				Tokens   json.RawMessage `json:"HttpTokens"`
				Endpoint json.RawMessage `json:"HttpEndpoint"`
			}
			if json.Unmarshal(properties["MetadataOptions"], &metadata) == nil {
				if err := appendIMDSFinding(result, "cloudformation", filename, pointer+"MetadataOptions/HttpTokens", document, metadata.Tokens, metadata.Endpoint); err != nil {
					return err
				}
			}
			var interfaces []struct {
				PublicIP json.RawMessage `json:"AssociatePublicIpAddress"`
			}
			if json.Unmarshal(properties["NetworkInterfaces"], &interfaces) == nil {
				for index, item := range interfaces {
					if !bytes.Equal(bytes.TrimSpace(item.PublicIP), []byte("true")) {
						continue
					}
					if recordCount(*result) >= maxResultRecords {
						return fmt.Errorf("%q: CloudFormation findings exceed the record limit", filename)
					}
					result.Misconfigurations = append(result.Misconfigurations, Misconfiguration{
						Rule: "cloudformation-ec2-interface-public-ip", Path: filename, Document: document,
						Pointer:  fmt.Sprintf("%sNetworkInterfaces/%d/AssociatePublicIpAddress", pointer, index),
						Severity: "high", Message: "The EC2 instance requests a public IP address on a network interface.",
					})
				}
			}
		}
		if resource.Type == "AWS::S3::Bucket" {
			var versioning map[string]json.RawMessage
			rawVersioning := properties["VersioningConfiguration"]
			missingVersioning := len(rawVersioning) == 0
			if len(rawVersioning) > 0 && json.Unmarshal(rawVersioning, &versioning) == nil {
				// An intrinsic can supply the entire configuration at deployment.
				missingVersioning = len(versioning) == 0 || bytes.Equal(bytes.TrimSpace(versioning["Status"]), []byte("null"))
			}
			var status string
			_ = json.Unmarshal(versioning["Status"], &status)
			literalStatus := bytes.HasPrefix(bytes.TrimSpace(versioning["Status"]), []byte(`"`))
			if missingVersioning || (literalStatus && status != "Enabled") {
				if recordCount(*result) >= maxResultRecords {
					return fmt.Errorf("%q: CloudFormation findings exceed the record limit", filename)
				}
				rule, message := "cloudformation-s3-versioning-suspended", "S3 bucket versioning is explicitly suspended."
				if status != "Suspended" && !missingVersioning {
					rule, message = "cloudformation-s3-versioning-invalid", "S3 bucket versioning status must be Enabled."
				}
				if missingVersioning {
					rule, message = "cloudformation-s3-versioning-missing", "S3 bucket versioning is not configured."
				}
				result.Misconfigurations = append(result.Misconfigurations, Misconfiguration{
					Rule: rule, Path: filename, Pointer: pointer + "VersioningConfiguration/Status",
					Document: document, Severity: "medium", Message: message,
				})
			}
			properties = nil
			_ = json.Unmarshal(resource.Properties["PublicAccessBlockConfiguration"], &properties)
			if len(properties) == 1 {
				deferred := false
				for key := range properties {
					deferred = key == "Ref" || strings.HasPrefix(key, "Fn::")
				}
				if deferred {
					continue
				}
			}
			pointer += "PublicAccessBlockConfiguration/"
		}
		if resource.Type == "AWS::CloudTrail::Trail" {
			if err := appendCloudTrailCheck(result, "cloudformation", filename, pointer, document, properties, "KMSKeyId", "CloudWatchLogsLogGroupArn"); err != nil {
				return err
			}
		}
		for _, rule := range cloudFormationRules[resource.Type] {
			if rule.id == "rds-cluster-storage-unencrypted" && (properties["SnapshotIdentifier"] != nil || properties["SourceDBClusterIdentifier"] != nil || properties["ReplicationSourceIdentifier"] != nil) {
				continue
			}
			if rule.id == "kms-rotation-disabled" &&
				(!defaultOrString(properties["KeySpec"], "SYMMETRIC_DEFAULT") ||
					!defaultOrString(properties["Origin"], "AWS_KMS")) {
				continue
			}
			rawValue := properties[rule.property]
			var value *bool
			unsafe := json.Unmarshal(rawValue, &value) == nil && value != nil && *value == rule.unsafe
			message := rule.message
			if rule.id == "s3-public-access-block" {
				// CloudFormation intrinsics are objects. Literal values must be boolean true.
				literal := bytes.TrimSpace(rawValue)
				if len(literal) == 0 {
					unsafe = true
					message = "S3 public access block flag is missing and must be set to boolean true."
				} else if literal[0] != '{' && !bytes.Equal(literal, []byte("true")) &&
					!bytes.Equal(literal, []byte("false")) {
					unsafe = true
					message = "S3 public access block flags must be set to boolean true."
				}
			}
			if !unsafe {
				continue
			}
			if recordCount(*result) >= maxResultRecords {
				return fmt.Errorf("%q: CloudFormation findings exceed the record limit", filename)
			}
			result.Misconfigurations = append(result.Misconfigurations, Misconfiguration{
				Rule: "cloudformation-" + rule.id, Path: filename, Pointer: pointer + rule.property,
				Document: document, Severity: "high", Message: message,
			})
		}
	}
	return nil
}
