package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCloudFormationInfrastructure(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"db.yaml":     "Resources:\n  Database:\n    Type: AWS::RDS::DBInstance\n    Properties:\n      PubliclyAccessible: true\n      StorageEncrypted: !Ref Encrypt\n",
		"bucket.json": `{"Resources":{"Bucket":{"Type":"AWS::S3::Bucket","Properties":{"PublicAccessBlockConfiguration":{"BlockPublicPolicy":false,"BlockPublicAcls":true,"IgnorePublicAcls":true,"RestrictPublicBuckets":true}}}}}`,
	}
	for filename, input := range files {
		if err := os.WriteFile(filepath.Join(dir, filename), []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
	}
	report, err := Infrastructure(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	findings := report.Misconfigurations
	if len(findings) != 3 || findings[0].Rule != "cloudformation-s3-versioning-missing" ||
		findings[1].Pointer != "/Resources/Bucket/Properties/PublicAccessBlockConfiguration/BlockPublicPolicy" ||
		findings[2].Rule != "cloudformation-public-rds" || findings[2].Document != 1 {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}

func TestCloudFormationVersioningControl(t *testing.T) {
	var result Result
	template := []byte(`{"Resources":{
		"Invalid":{"Type":"AWS::S3::Bucket","Properties":{"VersioningConfiguration":{"Status":"Off"}}},
		"Suspended":{"Type":"AWS::S3::Bucket","Properties":{"VersioningConfiguration":{"Status":"Suspended"}}},
		"Intrinsic":{"Type":"AWS::S3::Bucket","Properties":{"VersioningConfiguration":{"Status":{"Ref":"Mode"}}}},
		"Enabled":{"Type":"AWS::S3::Bucket","Properties":{"VersioningConfiguration":{"Status":"Enabled"}}}
	}}`)
	if err := analyzeIaC("buckets.json", template, &result); err != nil {
		t.Fatal(err)
	}
	MapIaCControls(&result)
	var findings []Misconfiguration
	for _, finding := range result.Misconfigurations {
		if finding.Control != nil && finding.Control.Control == "CT.S3.PR.11" {
			findings = append(findings, finding)
		}
	}
	if len(findings) != 2 {
		t.Fatalf("unexpected versioning findings: %+v", findings)
	}
	for i, rule := range []string{"cloudformation-s3-versioning-invalid", "cloudformation-s3-versioning-suspended"} {
		if findings[i].Rule != rule || findings[i].Control == nil || findings[i].Control.Control != "CT.S3.PR.11" {
			t.Fatalf("unexpected versioning finding: %+v", findings[i])
		}
	}
}

func TestCloudFormationS3PublicAccessBlockLiteralTypes(t *testing.T) {
	var result Result
	template := []byte(`{"Resources":{"Bucket":{"Type":"AWS::S3::Bucket","Properties":{
		"VersioningConfiguration":{"Status":"Enabled"},
		"PublicAccessBlockConfiguration":{"BlockPublicAcls":"true","BlockPublicPolicy":{"Ref":"Enabled"},"IgnorePublicAcls":true,"RestrictPublicBuckets":1}
	}}}}`)
	if err := analyzeIaC("bucket.json", template, &result); err != nil {
		t.Fatal(err)
	}
	MapIaCControls(&result)
	if len(result.Misconfigurations) != 2 {
		t.Fatalf("unexpected findings: %+v", result.Misconfigurations)
	}
	for i, flag := range []string{"BlockPublicAcls", "RestrictPublicBuckets"} {
		finding := result.Misconfigurations[i]
		if finding.Control == nil || finding.Control.Control != "CT.S3.PR.1" ||
			finding.Pointer != "/Resources/Bucket/Properties/PublicAccessBlockConfiguration/"+flag {
			t.Fatalf("unexpected finding: %+v", finding)
		}
	}
}

func TestCloudFormationMissingS3PublicAccessBlock(t *testing.T) {
	var result Result
	template := []byte(`{"Resources":{
		"Missing":{"Type":"AWS::S3::Bucket","Properties":{"VersioningConfiguration":{"Status":"Enabled"}}},
		"Partial":{"Type":"AWS::S3::Bucket","Properties":{"VersioningConfiguration":{"Status":"Enabled"},"PublicAccessBlockConfiguration":{"BlockPublicAcls":true,"IgnorePublicAcls":true,"RestrictPublicBuckets":true}}},
		"Deferred":{"Type":"AWS::S3::Bucket","Properties":{"VersioningConfiguration":{"Status":"Enabled"},"PublicAccessBlockConfiguration":{"Fn::If":["Enabled",{},{}]}}}
	}}`)
	if err := analyzeIaC("bucket.json", template, &result); err != nil {
		t.Fatal(err)
	}
	MapIaCControls(&result)
	counts := map[string]int{}
	for _, finding := range result.Misconfigurations {
		if finding.Control == nil || finding.Control.Control != "CT.S3.PR.1" {
			t.Fatalf("unexpected finding: %+v", finding)
		}
		counts[strings.Split(finding.Pointer, "/")[2]]++
	}
	if len(counts) != 2 || counts["Missing"] != 4 || counts["Partial"] != 1 {
		t.Fatalf("unexpected findings: %+v", result.Misconfigurations)
	}
}
