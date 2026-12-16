package scan

import "testing"

func TestTerraformSourceCompliance(t *testing.T) {
	cases := map[string]string{
		"database.tf":      "resource \"aws_db_instance\" \"example\" {\n publicly_accessible = true\n storage_encrypted = var.encrypt\n}",
		"database.tf.json": `{"resource":{"aws_db_instance":{"example":{"publicly_accessible":true,"storage_encrypted":"${var.encrypt}"}}}}`,
	}
	for filename, source := range cases {
		t.Run(filename, func(t *testing.T) {
			var result Result
			if err := analyzeIaC(filename, []byte(source), &result); err != nil {
				t.Fatal(err)
			}
			MapIaCControls(&result)
			f := result.Misconfigurations
			if len(f) != 1 || f[0].Pointer != "/resource/aws_db_instance/example/publicly_accessible" || f[0].Control == nil || f[0].Control.Control != "CT.RDS.PR.23" {
				t.Fatalf("unexpected findings: %+v", f)
			}
		})
	}
}
