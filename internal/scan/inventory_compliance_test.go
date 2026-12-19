package scan

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestRootFSOpenWrtInventory(t *testing.T) {
	dir := t.TempDir()
	status := filepath.Join(dir, opkgStatus)
	if err := os.MkdirAll(filepath.Dir(status), 0700); err != nil {
		t.Fatal(err)
	}
	data := "Package: installed\nVersion: 1.2-r3\nArchitecture: aarch64_generic\nLicense: MIT\nStatus: install user installed\n\n" +
		"Package: removed\nVersion: 3.1\nStatus: deinstall ok not-installed"
	if err := os.WriteFile(status, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := RootFS(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	expected := Package{Ecosystem: "opkg", Name: "installed", Version: "1.2-r3", Source: opkgStatus, Architecture: "aarch64_generic", License: "MIT"}
	if len(result.Packages) != 1 {
		t.Fatalf("unexpected package inventory: %+v", result.Packages)
	}
	p := result.Packages[0]
	if p.Ecosystem != expected.Ecosystem || p.Name != expected.Name || p.Version != expected.Version ||
		p.Source != expected.Source || p.Architecture != expected.Architecture || p.License != expected.License {
		t.Fatalf("unexpected installed package: %+v", p)
	}
}

func TestEncryptionComplianceMappings(t *testing.T) {
	for _, test := range []struct {
		file, source string
	}{
		{"stack.json", `{"Resources":{"Fs":{"Type":"AWS::EFS::FileSystem","Properties":{"Encrypted":false}},"Cache":{"Type":"AWS::ElastiCache::ReplicationGroup","Properties":{"TransitEncryptionEnabled":false}},"Other":{"Type":"AWS::EFS::FileSystem","Properties":{"Encrypted":{"Ref":"Enabled"}}}}}`},
		{"main.tf.json", `{"resource":{"aws_efs_file_system":{"fs":{"encrypted":false},"other":{"encrypted":"${var.enabled}"}},"aws_elasticache_replication_group":{"cache":{"transit_encryption_enabled":false}}}}`},
	} {
		t.Run(test.file, func(t *testing.T) {
			var result Result
			if err := analyzeIaC(test.file, []byte(test.source), &result); err != nil {
				t.Fatal(err)
			}
			MapIaCControls(&result)
			expected := map[string]bool{"CT.ELASTICFILESYSTEM.PR.1": true, "CT.ELASTICACHE.PR.5": true}
			for _, finding := range result.Misconfigurations {
				if finding.Control == nil || !expected[finding.Control.Control] {
					t.Fatalf("unexpected finding: %+v", finding)
				}
				delete(expected, finding.Control.Control)
			}
			if len(expected) > 0 {
				t.Fatalf("missing control mappings: %v", expected)
			}
		})
	}
}

func TestTerraformRDSClusterRestores(t *testing.T) {
	source := []byte(`
resource "aws_rds_cluster" "fresh" {
  storage_encrypted = false
  snapshot_identifier = null
}
resource "aws_rds_cluster" "restore" {
  storage_encrypted = false
  snapshot_identifier = var.snapshot
  deletion_protection = false
}
`)
	var result Result
	if err := analyzeIaC("main.tf", source, &result); err != nil {
		t.Fatal(err)
	}
	MapIaCControls(&result)
	findings := result.Misconfigurations
	if len(findings) != 2 || findings[0].Control == nil || findings[1].Control == nil ||
		findings[0].Control.Control != "CT.RDS.PR.16" || findings[1].Control.Control != "CT.RDS.PR.3" {
		t.Fatalf("unexpected cluster restore findings: %+v", findings)
	}
}

func TestKubernetesExplicitHardeningControls(t *testing.T) {
	var result Result
	spec := []byte(`{"apiVersion":"v1","kind":"Pod","spec":{
		"securityContext":{"runAsNonRoot":false,"runAsUser":0},
		"containers":[{"name":"app","securityContext":{"appArmorProfile":{"type":"Unconfined"}}}],
		"initContainers":[{"name":"setup","securityContext":{"appArmorProfile":{"type":"RuntimeDefault"}}}]
	}}`)
	if err := analyzeKubernetesJSON("pod.json", spec, &result); err != nil {
		t.Fatal(err)
	}
	MapIaCControls(&result)
	expected := map[string]string{
		"/spec/securityContext/runAsNonRoot":                      "Restricted / Running as Non-root",
		"/spec/securityContext/runAsUser":                         "Restricted / Running as Non-root user",
		"/spec/containers/0/securityContext/appArmorProfile/type": "Baseline / AppArmor",
	}
	for _, finding := range result.Misconfigurations {
		if finding.Control == nil || finding.Control.Control != expected[finding.Pointer] {
			t.Fatalf("unexpected Kubernetes finding: %+v", finding)
		}
		delete(expected, finding.Pointer)
	}
	if len(expected) > 0 {
		t.Fatalf("missing Kubernetes findings: %v", expected)
	}
}

func TestRedshiftSecurityHubControls(t *testing.T) {
	for _, fixture := range []struct{ name, content string }{
		{"cluster.tf.json", `{"resource":{"aws_redshift_cluster":{"example":{"publicly_accessible":true,"encrypted":false,"enhanced_vpc_routing":false},"secure":{"publicly_accessible":false,"encrypted":true,"enhanced_vpc_routing":true}}}}`},
		{"cluster.json", `{"Resources":{"Example":{"Type":"AWS::Redshift::Cluster","Properties":{"PubliclyAccessible":true,"Encrypted":false,"EnhancedVpcRouting":false}},"Deferred":{"Type":"AWS::Redshift::Cluster","Properties":{"PubliclyAccessible":{"Ref":"Public"}}}}}`},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			var result Result
			if err := analyzeIaC(fixture.name, []byte(fixture.content), &result); err != nil {
				t.Fatal(err)
			}
			MapIaCControls(&result)
			want := map[string]bool{"Redshift.1": true, "Redshift.7": true, "Redshift.10": true}
			for _, finding := range result.Misconfigurations {
				if finding.Control == nil || finding.Control.Framework != "AWS Security Hub CSPM" || !want[finding.Control.Control] {
					t.Fatalf("unexpected finding: %+v", finding)
				}
				delete(want, finding.Control.Control)
			}
			if len(want) != 0 {
				t.Fatalf("missing controls: %v", want)
			}
		})
	}
}

func TestSwiftRegistryPins(t *testing.T) {
	source := []byte(`{"version":3,"pins":[
		{"identity":"Mona.Linked_List","kind":"registry","location":"","state":{"version":"1.2.3"}},
		{"identity":"mona.linked_list","kind":"registry","location":"","state":{"version":"1.2.3"}},
		{"identity":"mona.bad--name","kind":"registry","location":"","state":{"version":"2.0.0"}},
		{"identity":"mona.Kelvin","kind":"registry","location":"","state":{"version":"2.0.0"}},
		{"identity":"source","kind":"remoteSourceControl","location":"https://github.com/Mona/Linked_List.git","state":{"version":"1.2.3"}},
		{"identity":"mona.unversioned","kind":"registry","location":"","state":{"revision":"abc"}}
	]}`)
	packages, err := swiftPackages("Package.resolved", source)
	if err != nil || len(packages) != 2 {
		t.Fatalf("unexpected Swift inventory: %+v, %v", packages, err)
	}
	if packages[0].Ecosystem != "swift-registry" || packages[0].Name != "mona.linked_list" || packages[0].Version != "1.2.3" ||
		packages[1].Ecosystem != "swifturl" || packages[1].Name != "https://github.com/mona/linked_list" {
		t.Fatalf("unexpected Swift identities: %+v", packages)
	}
}

func TestDatabaseProtectionSecurityHubControls(t *testing.T) {
	for _, fixture := range []struct{ name, content string }{
		{"database.tf.json", `{"resource":{"aws_dynamodb_table":{"example":{"deletion_protection_enabled":false}},"aws_docdb_cluster":{"example":{"deletion_protection":false,"storage_encrypted":false}}}}`},
		{"database.json", `{"Resources":{"KeyValue":{"Type":"AWS::DynamoDB::Table","Properties":{"DeletionProtectionEnabled":false}},"Document":{"Type":"AWS::DocDB::DBCluster","Properties":{"DeletionProtection":false,"StorageEncrypted":false}}}}`},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			var result Result
			if err := analyzeIaC(fixture.name, []byte(fixture.content), &result); err != nil {
				t.Fatal(err)
			}
			MapIaCControls(&result)
			want := map[string]bool{"DynamoDB.6": true, "DocumentDB.1": true, "DocumentDB.5": true}
			for _, finding := range result.Misconfigurations {
				if finding.Control == nil || finding.Control.Framework != "AWS Security Hub CSPM" || !want[finding.Control.Control] {
					t.Fatalf("unexpected finding: %+v", finding)
				}
				delete(want, finding.Control.Control)
			}
			if len(want) != 0 {
				t.Fatalf("missing controls: %v", want)
			}
		})
	}
}

func TestFleetAcceptancePolicy(t *testing.T) {
	policy := filepath.Join(t.TempDir(), "fleet.json")
	if err := os.WriteFile(policy, []byte(`{"hosts":{"node-a":2,"node-b":1},"require_mmap_events":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	report := FleetReport{Hosts: []HostCoverage{
		{Host: "node-a", Processes: 2, EBPFProcesses: 2, EBPFProcessesWithEvents: 2, Attested: true},
		{Host: "node-b", Processes: 1, EBPFProcesses: 1, EBPFProcessesWithEvents: 1, Attested: true},
	}}
	if err := report.CheckFleetPolicy(policy); err != nil || len(report.PolicyFailures) != 0 {
		t.Fatalf("complete signed fleet failed: %+v, %v", report.PolicyFailures, err)
	}
	report.Hosts[0].EBPFProcessesWithEvents = 1
	report.Hosts[1].Host = "node-extra"
	if err := report.CheckFleetPolicy(policy); err != nil || len(report.PolicyFailures) != 3 {
		t.Fatalf("incomplete fleet policy: %+v, %v", report.PolicyFailures, err)
	}
	for i, host := range []string{"node-a", "node-b", "node-extra"} {
		if report.PolicyFailures[i].Host != host {
			t.Fatalf("unexpected policy order: %+v", report.PolicyFailures)
		}
	}
}

func TestRDSProxyAndNeptuneControls(t *testing.T) {
	for _, fixture := range []struct{ name, content string }{
		{"database.tf.json", `{"resource":{"aws_db_proxy":{"example":{"require_tls":false}},"aws_neptune_cluster":{"example":{"deletion_protection":false,"iam_database_authentication_enabled":false,"copy_tags_to_snapshot":false},"unknown":{"iam_database_authentication_enabled":"${var.auth}"}}}}`},
		{"database.json", `{"Resources":{"Proxy":{"Type":"AWS::RDS::DBProxy","Properties":{"RequireTLS":false}},"Neptune":{"Type":"AWS::Neptune::DBCluster","Properties":{"DeletionProtection":false,"IamAuthEnabled":false,"CopyTagsToSnapshot":false}}}}`},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			var result Result
			if err := analyzeIaC(fixture.name, []byte(fixture.content), &result); err != nil {
				t.Fatal(err)
			}
			MapIaCControls(&result)
			want := map[string]bool{"RDS.43": true, "Neptune.4": true, "Neptune.7": true, "Neptune.8": true}
			for _, finding := range result.Misconfigurations {
				if finding.Control == nil || finding.Control.Framework != "AWS Security Hub CSPM" || !want[finding.Control.Control] {
					t.Fatalf("unexpected finding: %+v", finding)
				}
				delete(want, finding.Control.Control)
			}
			if len(want) != 0 {
				t.Fatalf("missing controls: %v", want)
			}
		})
	}
}

func TestCISAWSFoundationMappings(t *testing.T) {
	for _, test := range []struct {
		filename string
		source   string
		expected map[string]string
	}{
		{"main.tf", `
resource "aws_instance" "enabled" {
  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }
}
resource "aws_instance" "disabled" {
  metadata_options {
    http_endpoint = "disabled"
    http_tokens   = "optional"
  }
}
resource "aws_instance" "unknown" {
  metadata_options {
    http_endpoint = var.metadata
    http_tokens   = "optional"
  }
}
resource "aws_cloudtrail" "example" {
  enable_log_file_validation = false
}
resource "aws_ebs_encryption_by_default" "example" {
  enabled = false
}
`, map[string]string{"EC2.8": "5.7", "CloudTrail.4": "3.2", "EC2.7": "5.1.1"}},
		{"plan.json", `{"format_version":"1.2","planned_values":{"root_module":{"resources":[
			{"type":"aws_instance","mode":"managed","values":{"metadata_options":[{"http_endpoint":"enabled","http_tokens":"optional"}]}},
			{"type":"aws_instance","mode":"managed","values":{"metadata_options":[{"http_tokens":"required"}]}}
		]}}}`, map[string]string{"EC2.8": "5.7"}},
		{"stack.yml", `
Resources:
  Host:
    Type: AWS::EC2::Instance
    Properties:
      MetadataOptions:
        HttpTokens: optional
  Deployment:
    Type: AWS::EC2::Instance
    Properties:
      MetadataOptions:
        HttpTokens:
          Ref: TokenSetting
  Trail:
    Type: AWS::CloudTrail::Trail
    Properties:
      EnableLogFileValidation: false
`, map[string]string{"EC2.8": "5.7", "CloudTrail.4": "3.2"}},
	} {
		t.Run(test.filename, func(t *testing.T) {
			var result Result
			if err := analyzeIaC(test.filename, []byte(test.source), &result); err != nil {
				t.Fatal(err)
			}
			MapIaCControls(&result)
			if len(result.Misconfigurations) != len(test.expected) {
				t.Fatalf("unexpected findings: %+v", result.Misconfigurations)
			}
			for _, finding := range result.Misconfigurations {
				if finding.Control == nil || len(finding.Benchmarks) != 1 ||
					finding.Benchmarks[0].Framework != "CIS AWS Foundations Benchmark v5.0.0" ||
					finding.Benchmarks[0].Control != test.expected[finding.Control.Control] {
					t.Fatalf("unexpected primary control or crosswalk: %+v", finding)
				}
				delete(test.expected, finding.Control.Control)
			}
		})
	}
}

func TestIAMAccountPasswordPolicyBenchmarks(t *testing.T) {
	for _, fixture := range []struct {
		path, source string
	}{
		{"main.tf", `
resource "aws_iam_account_password_policy" "weak" {
  minimum_password_length   = 13
  password_reuse_prevention = 23
}
resource "aws_iam_account_password_policy" "at_threshold" {
  minimum_password_length   = 14
  password_reuse_prevention = 24
}
resource "aws_iam_account_password_policy" "unresolved" {
  minimum_password_length = var.length
}
`},
		{"main.tf.json", `{"resource":{"aws_iam_account_password_policy":{
			"weak":{"minimum_password_length":13,"password_reuse_prevention":23},
			"at_threshold":{"minimum_password_length":14,"password_reuse_prevention":24}
		}}}`},
		{"plan.json", `{"format_version":"1.2","planned_values":{"root_module":{"resources":[
			{"type":"aws_iam_account_password_policy","mode":"managed","values":{"minimum_password_length":13,"password_reuse_prevention":23}},
			{"type":"aws_iam_account_password_policy","mode":"managed","values":{"minimum_password_length":14,"password_reuse_prevention":24}},
			{"type":"aws_iam_account_password_policy","mode":"managed","values":{"minimum_password_length":null}}
		]}}}`},
	} {
		t.Run(fixture.path, func(t *testing.T) {
			var result Result
			if err := analyzeIaC(fixture.path, []byte(fixture.source), &result); err != nil {
				t.Fatal(err)
			}
			MapIaCControls(&result)
			expected := map[string]string{"IAM.15": "1.7", "IAM.16": "1.8"}
			for _, finding := range result.Misconfigurations {
				if finding.Control == nil || len(finding.Benchmarks) != 1 ||
					finding.Benchmarks[0].Framework != "CIS AWS Foundations Benchmark v5.0.0" ||
					finding.Benchmarks[0].Control != expected[finding.Control.Control] {
					t.Fatalf("unexpected password policy finding: %+v", finding)
				}
				delete(expected, finding.Control.Control)
			}
			if len(expected) > 0 {
				t.Fatalf("missing IAM control mappings: %v", expected)
			}
		})
	}
}

func TestCloudTrailAndKMSBenchmarkMappings(t *testing.T) {
	for _, test := range []struct {
		filename, source string
	}{
		{"keys.tf", `
resource "aws_cloudtrail" "audit" {
  kms_key_id = ""
  cloud_watch_logs_group_arn = null
}
resource "aws_cloudtrail" "dependent" {
  kms_key_id = aws_kms_key.audit.arn
  cloud_watch_logs_group_arn = var.log_group
}
resource "aws_kms_key" "audit" {
  enable_key_rotation = false
}
resource "aws_kms_key" "custom" {
  enable_key_rotation = false
  custom_key_store_id = var.external_store
}
resource "aws_kms_key" "asymmetric" {
  enable_key_rotation = false
  customer_master_key_spec = "RSA_2048"
}
`},
		{"stack.json", `{"Resources":{
"Audit":{"Type":"AWS::CloudTrail::Trail","Properties":{"KMSKeyId":null,"CloudWatchLogsLogGroupArn":""}},
"Other":{"Type":"AWS::CloudTrail::Trail","Properties":{"KMSKeyId":{"Ref":"Key"},"CloudWatchLogsLogGroupArn":{"Fn::GetAtt":["Logs","Arn"]}}},
"Key":{"Type":"AWS::KMS::Key","Properties":{"EnableKeyRotation":false,"KeySpec":"SYMMETRIC_DEFAULT"}},
"ExternalKey":{"Type":"AWS::KMS::Key","Properties":{"EnableKeyRotation":false,"Origin":"EXTERNAL"}},
"Deferred":{"Type":"AWS::KMS::Key","Properties":{"EnableKeyRotation":false,"KeySpec":{"Ref":"Algorithm"}}}
}}`},
	} {
		t.Run(test.filename, func(t *testing.T) {
			var result Result
			if err := analyzeIaC(test.filename, []byte(test.source), &result); err != nil {
				t.Fatal(err)
			}
			MapIaCControls(&result)
			want := map[string]string{"CloudTrail.2": "3.5", "CloudTrail.5": "3.4", "KMS.4": "3.6"}
			for _, finding := range result.Misconfigurations {
				if finding.Control == nil || len(finding.Benchmarks) != 1 || finding.Benchmarks[0].Control != want[finding.Control.Control] {
					t.Fatalf("unexpected finding: %+v", finding)
				}
				delete(want, finding.Control.Control)
			}
			if len(want) != 0 {
				t.Fatalf("missing benchmark controls: %v", want)
			}
		})
	}
}

func TestECRMutableTagControl(t *testing.T) {
	for _, fixture := range []struct {
		path, source, pointerSuffix string
	}{
		{"main.tf", `
resource "aws_ecr_repository" "mutable" {
  image_tag_mutability = "MUTABLE_WITH_EXCLUSION"
}
resource "aws_ecr_repository" "immutable" {
  image_tag_mutability = "IMMUTABLE"
}
resource "aws_ecr_repository" "unknown" {
  image_tag_mutability = var.tag_mode
}
`, "/image_tag_mutability"},
		{"plan.json", `{"format_version":"1.2","planned_values":{"root_module":{"resources":[
			{"type":"aws_ecr_repository","mode":"managed","values":{"image_tag_mutability":"MUTABLE"}},
			{"type":"aws_ecr_repository","mode":"managed","values":{"image_tag_mutability":null}}
		]}}}`, "/image_tag_mutability"},
		{"stack.yml", `
Resources:
  Mutable:
    Type: AWS::ECR::Repository
    Properties:
      ImageTagMutability: MUTABLE
  Unknown:
    Type: AWS::ECR::Repository
    Properties:
      ImageTagMutability:
        Ref: TagMode
`, "/ImageTagMutability"},
	} {
		t.Run(fixture.path, func(t *testing.T) {
			var result Result
			if err := analyzeIaC(fixture.path, []byte(fixture.source), &result); err != nil {
				t.Fatal(err)
			}
			MapIaCControls(&result)
			if len(result.Misconfigurations) != 1 {
				t.Fatalf("unexpected findings: %+v", result.Misconfigurations)
			}
			finding := result.Misconfigurations[0]
			if finding.Control == nil || finding.Control.Control != "ECR.2" || !strings.HasSuffix(finding.Pointer, fixture.pointerSuffix) {
				t.Fatalf("unexpected registry finding: %+v", finding)
			}
		})
	}
}

func TestLoadBalancerCompliance(t *testing.T) {
	fixtures := map[string]string{
		"main.tf": `resource "aws_lb" "app" {
			enable_deletion_protection = false
			drop_invalid_header_fields = false
			desync_mitigation_mode = "monitor"
		}
		resource "aws_lb" "network" {
			load_balancer_type = "network"
			drop_invalid_header_fields = false
			enable_deletion_protection = var.enabled
			desync_mitigation_mode = var.mode
		}`,
		"template.json": `{"Resources":{"App":{"Type":"AWS::ElasticLoadBalancingV2::LoadBalancer","Properties":{"LoadBalancerAttributes":[
			{"Key":"access_logs.s3.enabled","Value":"false"},
			{"Key":"routing.http.desync_mitigation_mode","Value":"monitor"},
			{"Key":"deletion_protection.enabled","Value":"false"},
			{"Key":"routing.http.drop_invalid_header_fields.enabled","Value":"false"},
			{"Key":"routing.http.drop_invalid_header_fields.enabled","Value":{"Ref":"Configured"}}
		]}}}}`,
	}
	for name, raw := range fixtures {
		t.Run(name, func(t *testing.T) {
			var result Result
			if err := analyzeIaC(name, []byte(raw), &result); err != nil {
				t.Fatal(err)
			}
			MapIaCControls(&result)
			want := 4
			if name == "template.json" {
				want = 4
			}
			if len(result.Misconfigurations) != want {
				t.Fatalf("unexpected literal findings: %+v", result.Misconfigurations)
			}
			controls := map[string]bool{}
			for _, finding := range result.Misconfigurations {
				if finding.Control == nil || finding.Pointer == "" {
					t.Fatalf("missing location or mapping: %+v", finding)
				}
				controls[finding.Control.Control] = true
			}
			if !controls["ELB.4"] || !controls["ELB.6"] || !controls["ELB.12"] || (name == "template.json" && !controls["ELB.5"]) {
				t.Fatalf("wrong control mapping: %v", controls)
			}
		})
	}
}

func TestTerraformALBAccessLogging(t *testing.T) {
	for name, raw := range map[string]string{
		"main.tf": `resource "aws_lb" "app" {
 access_logs { enabled = false }
}`,
		"main.tf.json": `{"resource":{"aws_alb":{"app":{"access_logs":[{"enabled":false}]}}}}`,
		"plan.json": `{"format_version":"1.2","planned_values":{"root_module":{"resources":[
		  {"mode":"managed","type":"aws_lb","values":{"access_logs":[{"enabled":false}]}},
		  {"mode":"managed","type":"aws_lb","values":{"load_balancer_type":"network","access_logs":[{"enabled":false}]}},
		  {"mode":"managed","type":"aws_lb","values":{"access_logs":[{"enabled":null}]}},
		  {"mode":"managed","type":"aws_lb","values":{"access_logs":[{"enabled":true}]}}
		]}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			var result Result
			if err := analyzeIaC(name, []byte(raw), &result); err != nil {
				t.Fatal(err)
			}
			MapIaCControls(&result)
			if len(result.Misconfigurations) != 1 {
				t.Fatalf("expected one finding: %+v", result.Misconfigurations)
			}
			finding := result.Misconfigurations[0]
			if finding.Control == nil || finding.Control.Control != "ELB.5" || !strings.HasSuffix(finding.Pointer, "/access_logs/0/enabled") {
				t.Fatalf("unexpected finding: %+v", finding)
			}
		})
	}
}

func TestMissingAndClassicLoadBalancerLogging(t *testing.T) {
	fixtures := map[string]string{
		"main.tf": `resource "aws_lb" "missing" {}
resource "aws_elb" "missing" {}
resource "aws_elb" "off" {
  access_logs { enabled = false }
}
resource "aws_elb" "default_enabled" {
  access_logs { bucket = "logs" }
}
resource "aws_lb" "unknown" {
  dynamic "access_logs" {
    for_each = var.logs
    content { enabled = true }
  }
}
resource "aws_lb" "network" { load_balancer_type = "network" }`,
		"template.json": `{"Resources":{
		  "Alb":{"Type":"AWS::ElasticLoadBalancingV2::LoadBalancer","Properties":{"LoadBalancerAttributes":[]}},
		  "Classic":{"Type":"AWS::ElasticLoadBalancing::LoadBalancer"},
		  "ClassicOff":{"Type":"AWS::ElasticLoadBalancing::LoadBalancer","Properties":{"AccessLoggingPolicy":{"Enabled":false}}},
		  "ClassicOn":{"Type":"AWS::ElasticLoadBalancing::LoadBalancer","Properties":{"AccessLoggingPolicy":{"Enabled":true}}},
		  "ClassicUnknown":{"Type":"AWS::ElasticLoadBalancing::LoadBalancer","Properties":{"AccessLoggingPolicy":{"Ref":"Policy"}}},
		  "AlbUnknown":{"Type":"AWS::ElasticLoadBalancingV2::LoadBalancer","Properties":{"LoadBalancerAttributes":{"Ref":"Attributes"}}}
		}}`,
	}
	for name, raw := range fixtures {
		t.Run(name, func(t *testing.T) {
			var result Result
			if err := analyzeIaC(name, []byte(raw), &result); err != nil {
				t.Fatal(err)
			}
			MapIaCControls(&result)
			if len(result.Misconfigurations) != 3 {
				t.Fatalf("expected three ELB.5 findings: %+v", result.Misconfigurations)
			}
			for _, finding := range result.Misconfigurations {
				if finding.Control == nil || finding.Control.Control != "ELB.5" {
					t.Fatalf("unexpected control: %+v", finding)
				}
			}
		})
	}
}

func TestELBListenerCompliance(t *testing.T) {
	for name, raw := range map[string]string{
		"listeners.tf": `resource "aws_lb_listener" "forward" {
 protocol = "HTTP"
 default_action { type = "forward" }
}
resource "aws_alb_listener" "redirect" {
 protocol = "HTTP"
 default_action {
  type = "redirect"
  redirect { protocol = "HTTPS" }
 }
}
resource "aws_lb_listener" "unknown" {
 protocol = "HTTP"
 default_action {
  type = "redirect"
  redirect { protocol = var.destination }
 }
}
resource "aws_elb" "classic" {
 access_logs { bucket = "logs" }
 listener { lb_protocol = "tcp" }
 listener { lb_protocol = "SSL" }
}`,
		"listeners.tf.json": `{"resource":{
		  "aws_lb_listener":{"forward":{"protocol":"HTTP","default_action":[{"type":"forward"}]}},
		  "aws_elb":{"classic":{"access_logs":[{"bucket":"logs"}],"listener":[{"lb_protocol":"http"},{"lb_protocol":"https"}]}}
		}}`,
		"plan.json": `{"format_version":"1.2","planned_values":{"root_module":{"resources":[
		  {"mode":"managed","type":"aws_lb_listener","values":{"protocol":"HTTP","default_action":[{"type":"redirect","redirect":[{"protocol":"HTTP"}]}]}},
		  {"mode":"managed","type":"aws_elb","values":{"listener":[{"lb_protocol":"TCP"},{"lb_protocol":"HTTPS"}]}}
		]}}}`,
		"template.json": `{"Resources":{
		  "Forward":{"Type":"AWS::ElasticLoadBalancingV2::Listener","Properties":{"Protocol":"HTTP","DefaultActions":[{"Type":"forward"}]}},
		  "Redirect":{"Type":"AWS::ElasticLoadBalancingV2::Listener","Properties":{"Protocol":"HTTP","DefaultActions":[{"Type":"redirect","RedirectConfig":{"Protocol":"HTTPS"}}]}},
		  "Unknown":{"Type":"AWS::ElasticLoadBalancingV2::Listener","Properties":{"Protocol":"HTTP","DefaultActions":{"Ref":"Actions"}}},
		  "Classic":{"Type":"AWS::ElasticLoadBalancing::LoadBalancer","Properties":{"AccessLoggingPolicy":{"Enabled":true},"Listeners":[{"Protocol":"HTTP"},{"Protocol":"SSL"},{"Protocol":{"Ref":"Protocol"}}]}}
		}}`,
	} {
		t.Run(name, func(t *testing.T) {
			var result Result
			if err := analyzeIaC(name, []byte(raw), &result); err != nil {
				t.Fatal(err)
			}
			MapIaCControls(&result)
			found := map[string]int{}
			for _, item := range result.Misconfigurations {
				if item.Control == nil || item.Pointer == "" {
					t.Fatalf("missing control or pointer: %+v", item)
				}
				found[item.Control.Control]++
			}
			if len(found) != 2 || found["ELB.1"] != 1 || found["ELB.3"] != 1 {
				t.Fatalf("unexpected listener findings: %+v", result.Misconfigurations)
			}
		})
	}
}

func TestConditionalALBRedirectCoverage(t *testing.T) {
	fixtures := map[string]string{
		"listener.tf": `resource "aws_lb_listener_rule" "forward" {
 listener_arn = aws_lb_listener.http.arn
 action { type = "forward" }
}
resource "aws_lb_listener_rule" "unknown" {
 listener_arn = var.listener
 action { type = "forward" }
}
resource "aws_lb_listener_rule" "secure" {
 listener_arn = aws_lb_listener.http.arn
 action {
  type = "redirect"
  redirect { protocol = "HTTPS" }
 }
}
resource "aws_lb_listener" "http" {
 protocol = "HTTP"
 default_action {
  type = "redirect"
  redirect { protocol = "HTTPS" }
 }
}`,
		"listener.tf.json": `{"resource":{"aws_lb_listener":{"http":{"protocol":"HTTP","default_action":[{"type":"redirect","redirect":[{"protocol":"HTTPS"}]}]}},
		"aws_lb_listener_rule":{"forward":{"listener_arn":"${aws_lb_listener.http.arn}","action":[{"type":"forward"}]}}}}`,
		"plan.json": `{"format_version":"1.2","planned_values":{"root_module":{"resources":[
			{"mode":"managed","type":"aws_lb_listener","values":{"arn":"fixture","protocol":"HTTP","default_action":[{"type":"redirect","redirect":[{"protocol":"HTTPS"}]}]}},
			{"mode":"managed","type":"aws_lb_listener_rule","values":{"listener_arn":"fixture","action":[{"type":"forward"}]}},
			{"mode":"managed","type":"aws_lb_listener_rule","values":{"listener_arn":"unknown","action":[{"type":"forward"}]}}
		]}}}`,
		"template.json": `{"Resources":{
			"Http":{"Type":"AWS::ElasticLoadBalancingV2::Listener","Properties":{"Protocol":"HTTP","DefaultActions":[{"Type":"redirect","RedirectConfig":{"Protocol":"HTTPS"}}]}},
			"Secure":{"Type":"AWS::ElasticLoadBalancingV2::Listener","Properties":{"Protocol":"HTTPS"}},
			"Forward":{"Type":"AWS::ElasticLoadBalancingV2::ListenerRule","Properties":{"ListenerArn":{"Ref":"Http"},"Actions":[{"Type":"forward"}]}},
			"SecureForward":{"Type":"AWS::ElasticLoadBalancingV2::ListenerRule","Properties":{"ListenerArn":{"Ref":"Secure"},"Actions":[{"Type":"forward"}]}},
			"Unknown":{"Type":"AWS::ElasticLoadBalancingV2::ListenerRule","Properties":{"ListenerArn":{"Ref":"Parameter"},"Actions":[{"Type":"forward"}]}}
		}}`,
	}
	for name, raw := range fixtures {
		t.Run(name, func(t *testing.T) {
			var result Result
			if err := analyzeIaC(name, []byte(raw), &result); err != nil {
				t.Fatal(err)
			}
			MapIaCControls(&result)
			if len(result.Misconfigurations) != 1 {
				t.Fatalf("expected one conditional bypass finding: %+v", result.Misconfigurations)
			}
			item := result.Misconfigurations[0]
			if item.Control == nil || item.Control.Control != "ELB.1" || !strings.Contains(item.Message, "conditional rule") {
				t.Fatalf("unexpected finding: %+v", item)
			}
		})
	}
}

func TestELBRedirectAcrossTerraformModuleFiles(t *testing.T) {
	for _, conflict := range []bool{false, true} {
		root := t.TempDir()
		for name, body := range map[string]string{
			"a-rule.tf.json": `{"resource":{"aws_lb_listener_rule":{"forward":{"listener_arn":"${aws_lb_listener.http.arn}","action":[{"type":"forward"}]}}}}`,
			"z-listener.tf":  `resource "aws_lb_listener" "http" { protocol = "HTTP" }`,
			"child/rule.tf": `resource "aws_lb_listener_rule" "forward" {
				listener_arn = aws_lb_listener.http.arn
				action { type = "forward" }
			}`,
		} {
			file := filepath.Join(root, name)
			if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if conflict {
			if err := os.WriteFile(filepath.Join(root, "duplicate.tf"), []byte(`resource "aws_lb_listener" "http" { protocol = "HTTPS" }`), 0600); err != nil {
				t.Fatal(err)
			}
		}
		for _, scan := range []func(context.Context, string) (Result, error){Infrastructure, Directory, RootFS} {
			result, err := scan(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			if conflict {
				if len(result.Misconfigurations) != 0 {
					t.Fatalf("duplicate listener supplied scope: %+v", result.Misconfigurations)
				}
			} else if len(result.Misconfigurations) != 1 || result.Misconfigurations[0].Path != "a-rule.tf.json" {
				t.Fatalf("incorrect cross-file resolution: %+v", result.Misconfigurations)
			}
		}
	}
}

func TestELBRedirectAcrossTerraformPlanModules(t *testing.T) {
	const plan = `{"format_version":"1.2","planned_values":{"root_module":{"child_modules":[
		{"resources":[{"mode":"managed","type":"aws_lb_listener_rule","values":{"listener_arn":"fixture","action":[{"type":"forward"}]}}]},
		{"resources":[{"mode":"managed","type":"aws_lb_listener","values":{"arn":"fixture","protocol":"HTTP","default_action":[{"type":"redirect","redirect":[{"protocol":"HTTPS"}]}]}}]}
	]}}}`
	var result Result
	if err := analyzeIaC("plan.json", []byte(plan), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Misconfigurations) != 1 || result.Misconfigurations[0].Pointer != "/planned_values/root_module/child_modules/0/resources/0/values/action" {
		t.Fatalf("incorrect cross-module ARN resolution: %+v", result.Misconfigurations)
	}
}

func TestALBListenerModuleOutputsAndIndexes(t *testing.T) {
	root := t.TempDir()
	fixtures := map[string]string{
		"main.tf": `module "edge" { source = "./edge" }
resource "aws_lb_listener_rule" "via_module" {
 listener_arn = module.edge.http
 action { type = "forward" }
}
resource "aws_lb_listener_rule" "bad_index" {
 listener_arn = module.edge.absent
 action { type = "forward" }
}
resource "aws_lb_listener_rule" "bad_key" {
 listener_arn = module.edge.unknown
 action { type = "forward" }
}
resource "aws_lb_listener_rule" "valid_key" {
 listener_arn = module.edge.keyed
 action { type = "forward" }
}`,
		"edge/listener.tf": `resource "aws_lb_listener" "counted" {
 count = 2
 protocol = "HTTP"
}
resource "aws_lb_listener" "named" {
 for_each = { primary = "x" }
 protocol = "HTTP"
}
output "http" { value = aws_lb_listener.counted[1].arn }
output "absent" { value = aws_lb_listener.counted[2].arn }
output "keyed" { value = aws_lb_listener.named["primary"].arn }
output "unknown" { value = aws_lb_listener.named["missing"].arn }`,
	}
	for name, body := range fixtures {
		filename := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filename, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := Infrastructure(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Misconfigurations) != 2 ||
		result.Misconfigurations[0].Pointer != "/resource/aws_lb_listener_rule/via_module/action" ||
		result.Misconfigurations[1].Pointer != "/resource/aws_lb_listener_rule/valid_key/action" {
		t.Fatalf("unexpected indexed listener scope: %+v", result.Misconfigurations)
	}
}

func TestALBIndexedModuleAndComputedReferences(t *testing.T) {
	root := t.TempDir()
	child := filepath.Join(root, "edge")
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	for filename, raw := range map[string]string{
		filepath.Join(root, "main.tf"): `module "edge" {
 source = "./edge"
 count = 1 + 1
}
module "keyed" {
 source = "./edge"
 for_each = { "primary/edge" = true }
}
resource "aws_lb_listener_rule" "selected" {
 listener_arn = (1 < 2 ? module.edge[1 + 0].http : module.edge[9].http)
 action { type = "forward" }
}
resource "aws_lb_listener_rule" "keyed" {
 listener_arn = module.keyed["primary/edge"].http
 action { type = "forward" }
}
resource "aws_lb_listener_rule" "missing" {
 listener_arn = module.edge[2].http
 action { type = "forward" }
}
resource "aws_lb_listener_rule" "unknown" {
 listener_arn = module.edge[var.index].http
 action { type = "forward" }
}`,
		filepath.Join(child, "main.tf"): `resource "aws_lb_listener" "http" {
 count = 2 * 2
 protocol = "HTTP"
}
output "http" { value = aws_lb_listener.http[1 + 2].arn }`,
	} {
		if err := os.WriteFile(filename, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := Infrastructure(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Misconfigurations) != 2 ||
		result.Misconfigurations[0].Pointer != "/resource/aws_lb_listener_rule/selected/action" ||
		result.Misconfigurations[1].Pointer != "/resource/aws_lb_listener_rule/keyed/action" {
		t.Fatalf("unexpected static reference resolution: %+v", result.Misconfigurations)
	}
}

func TestClassicLoadBalancerAdditionalControls(t *testing.T) {
	for name, raw := range map[string]string{
		"main.tf": `resource "aws_elb" "classic" {
 connection_draining = false
 cross_zone_load_balancing = false
 desync_mitigation_mode = "monitor"
 access_logs { bucket = "logs" }
}
resource "aws_elb" "unknown" {
 connection_draining = var.draining
 cross_zone_load_balancing = true
 desync_mitigation_mode = "defensive"
 access_logs { bucket = "logs" }
}`,
		"template.json": `{"Resources":{"Classic":{"Type":"AWS::ElasticLoadBalancing::LoadBalancer","Properties":{
		"CrossZone":false,"ConnectionDrainingPolicy":{"Enabled":false},"AccessLoggingPolicy":{"Enabled":true}
		}},"Unknown":{"Type":"AWS::ElasticLoadBalancing::LoadBalancer","Properties":{
		"CrossZone":{"Ref":"CrossZone"},"ConnectionDrainingPolicy":{"Ref":"Policy"},"AccessLoggingPolicy":{"Enabled":true}
		}}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			var result Result
			if err := analyzeIaC(name, []byte(raw), &result); err != nil {
				t.Fatal(err)
			}
			MapIaCControls(&result)
			controls := map[string]int{}
			for _, finding := range result.Misconfigurations {
				if finding.Control == nil || finding.Pointer == "" {
					t.Fatalf("missing mapping or pointer: %+v", finding)
				}
				controls[finding.Control.Control]++
			}
			want := 2
			if name == "main.tf" {
				want++
				if controls["ELB.14"] != 1 {
					t.Fatalf("missing desync mapping: %v", controls)
				}
			}
			if len(result.Misconfigurations) != want || controls["ELB.7"] != 1 || controls["ELB.9"] != 1 {
				t.Fatalf("unexpected controls: %v", controls)
			}
		})
	}
}

func TestCloudFormationMissingS3Versioning(t *testing.T) {
	source := []byte(`{"Resources":{
		"Empty":{"Type":"AWS::S3::Bucket","Properties":{"VersioningConfiguration":{}}},
		"Missing":{"Type":"AWS::S3::Bucket","Properties":{}},
		"NullStatus":{"Type":"AWS::S3::Bucket","Properties":{"VersioningConfiguration":{"Status":null}}},
		"Enabled":{"Type":"AWS::S3::Bucket","Properties":{"VersioningConfiguration":{"Status":"Enabled"}}},
		"Deferred":{"Type":"AWS::S3::Bucket","Properties":{"VersioningConfiguration":{"Ref":"Settings"}}}
	}}`)
	var result Result
	if err := analyzeIaC("stack.json", source, &result); err != nil {
		t.Fatal(err)
	}
	MapIaCControls(&result)
	want := map[string]bool{
		"/Resources/Empty/Properties/VersioningConfiguration/Status":      true,
		"/Resources/Missing/Properties/VersioningConfiguration/Status":    true,
		"/Resources/NullStatus/Properties/VersioningConfiguration/Status": true,
	}
	for _, finding := range result.Misconfigurations {
		if finding.Rule == "cloudformation-s3-public-access-block" {
			continue
		}
		if finding.Rule != "cloudformation-s3-versioning-missing" || !want[finding.Pointer] ||
			finding.Control == nil || finding.Control.Control != "CT.S3.PR.11" {
			t.Fatalf("unexpected finding: %+v", finding)
		}
		delete(want, finding.Pointer)
	}
	if len(want) > 0 {
		t.Fatalf("missing findings: %v", want)
	}
}

func TestTerraformS3Versioning(t *testing.T) {
	fixtures := map[string]string{
		"main.tf": `
resource "aws_s3_bucket" "legacy" {
  versioning { enabled = false }
}
resource "aws_s3_bucket_versioning" "suspended" {
  versioning_configuration { status = "Suspended" }
}
resource "aws_s3_bucket_versioning" "unknown" {
  versioning_configuration { status = var.status }
}
resource "aws_s3_bucket" "managed_separately" {}
`,
		"main.tf.json": `{"resource":{
			"aws_s3_bucket":{"legacy":{"versioning":[{"enabled":false}]}},
			"aws_s3_bucket_versioning":{"disabled":{"versioning_configuration":[{"status":"Disabled"}]},"enabled":{"versioning_configuration":[{"status":"Enabled"}]}}
		}}`,
		"plan.json": `{"format_version":"1.2","planned_values":{"root_module":{"resources":[
			{"mode":"managed","type":"aws_s3_bucket_versioning","values":{"versioning_configuration":[{"status":"Disabled"}]}},
			{"mode":"managed","type":"aws_s3_bucket_versioning","values":{"versioning_configuration":[{"status":"Suspended"}]}},
			{"mode":"managed","type":"aws_s3_bucket_versioning","values":{"versioning_configuration":[{"status":null}]}}
		]}}}`,
	}
	for name, source := range fixtures {
		t.Run(name, func(t *testing.T) {
			var result Result
			if err := analyzeIaC(name, []byte(source), &result); err != nil {
				t.Fatal(err)
			}
			MapIaCControls(&result)
			result.Misconfigurations = slices.DeleteFunc(result.Misconfigurations, func(finding Misconfiguration) bool {
				return finding.Rule == "terraform-s3-public-access-block-missing"
			})
			if len(result.Misconfigurations) != 2 {
				t.Fatalf("unexpected findings: %+v", result.Misconfigurations)
			}
			for _, finding := range result.Misconfigurations {
				if finding.Rule != "terraform-s3-versioning-disabled" || finding.Control == nil || finding.Control.Control != "CT.S3.PR.11" {
					t.Fatalf("unexpected versioning finding: %+v", finding)
				}
			}
		})
	}
}

func TestPythonLockfileNamesInFilesystemScan(t *testing.T) {
	root := t.TempDir()
	lock := []byte("lock-version = \"1.0\"\n[[packages]]\nname = \"Example_Package\"\nversion = \"1.2.3\"\n")
	for name, contents := range map[string][]byte{
		"pylock.ci.toml":        lock,
		"pylock..toml":          []byte("unrelated TOML"),
		"pylock.ci.backup.toml": []byte("unrelated TOML"),
	} {
		if err := os.WriteFile(filepath.Join(root, name), contents, 0600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := Directory(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Packages) != 1 || result.Packages[0].Name != "example-package" ||
		result.Packages[0].Source != "pylock.ci.toml" {
		t.Fatalf("unexpected Python inventory: %+v", result.Packages)
	}
}

func TestTerraformS3PublicAccessBlockDefaults(t *testing.T) {
	fixtures := map[string]string{
		"main.tf": `resource "aws_s3_bucket_public_access_block" "example" {
  block_public_acls = false
  ignore_public_acls = var.enabled
  restrict_public_buckets = true
}`,
		"main.tf.json": `{"resource":{"aws_s3_bucket_public_access_block":{"example":{
			"block_public_acls":false,"ignore_public_acls":"${var.enabled}","restrict_public_buckets":true
		}}}}`,
		"plan.json": `{"format_version":"1.2","planned_values":{"root_module":{"resources":[
			{"mode":"managed","type":"aws_s3_bucket_public_access_block","values":{"block_public_acls":false,"ignore_public_acls":null,"restrict_public_buckets":true}}
		]}}}`,
	}
	for name, source := range fixtures {
		t.Run(name, func(t *testing.T) {
			var result Result
			if err := analyzeIaC(name, []byte(source), &result); err != nil {
				t.Fatal(err)
			}
			MapIaCControls(&result)
			want := map[string]bool{"block_public_acls": true}
			if name != "plan.json" {
				want["block_public_policy"] = true
			}
			for _, finding := range result.Misconfigurations {
				flag := filepath.Base(finding.Pointer)
				if finding.Control == nil || finding.Control.Control != "CT.S3.PR.1" || !want[flag] {
					t.Fatalf("unexpected finding: %+v", finding)
				}
				delete(want, flag)
			}
			if len(want) != 0 {
				t.Fatalf("missing S3 findings: %v", want)
			}
		})
	}
}

func TestTerraformMissingBucketPublicAccessBlock(t *testing.T) {
	root := t.TempDir()
	for name, source := range map[string]string{
		"buckets.tf": `resource "aws_s3_bucket" "protected" {}
resource "aws_s3_bucket" "missing" {}`,
		"blocks.tf": `resource "aws_s3_bucket_public_access_block" "example" {
  bucket = aws_s3_bucket.protected.id
  block_public_acls = true
  block_public_policy = true
  ignore_public_acls = true
  restrict_public_buckets = true
}`,
		"plan.json": `{"format_version":"1.2","planned_values":{"root_module":{"resources":[
			{"mode":"managed","type":"aws_s3_bucket","values":{"bucket":"protected"}},
			{"mode":"managed","type":"aws_s3_bucket","values":{"bucket":"missing"}},
			{"mode":"managed","type":"aws_s3_bucket_public_access_block","values":{"bucket":"protected"}}
		]}}}`,
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := Infrastructure(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	MapIaCControls(&result)
	want := map[string]string{"buckets.tf": "/resource/aws_s3_bucket/missing", "plan.json": "/planned_values/root_module/resources/1/values"}
	for _, finding := range result.Misconfigurations {
		if finding.Rule != "terraform-s3-public-access-block-missing" || finding.Control == nil ||
			finding.Control.Control != "CT.S3.PR.1" || finding.Pointer != want[finding.Path] {
			t.Fatalf("unexpected finding: %+v", finding)
		}
		delete(want, finding.Path)
	}
	if len(want) != 0 {
		t.Fatalf("missing findings: %v", want)
	}
}
