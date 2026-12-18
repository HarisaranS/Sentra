package scan

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestCloudFormationInfrastructure(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"db.yaml":     "Resources:\n  Database:\n    Type: AWS::RDS::DBInstance\n    Properties:\n      PubliclyAccessible: true\n      StorageEncrypted: !Ref Encrypt\n",
		"bucket.json": `{"Resources":{"Bucket":{"Type":"AWS::S3::Bucket","Properties":{"PublicAccessBlockConfiguration":{"BlockPublicPolicy":false,"BlockPublicAcls":true}}}}}`,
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
		"Suspended":{"Type":"AWS::S3::Bucket","Properties":{"VersioningConfiguration":{"Status":"Suspended"}}},
		"Intrinsic":{"Type":"AWS::S3::Bucket","Properties":{"VersioningConfiguration":{"Status":{"Ref":"Mode"}}}},
		"Enabled":{"Type":"AWS::S3::Bucket","Properties":{"VersioningConfiguration":{"Status":"Enabled"}}}
	}}`)
	if err := analyzeIaC("buckets.json", template, &result); err != nil {
		t.Fatal(err)
	}
	MapIaCControls(&result)
	findings := result.Misconfigurations
	if len(findings) != 1 || findings[0].Pointer != "/Resources/Suspended/Properties/VersioningConfiguration/Status" ||
		findings[0].Control == nil || findings[0].Control.Control != "CT.S3.PR.11" {
		t.Fatalf("unexpected versioning findings: %+v", findings)
	}
}
