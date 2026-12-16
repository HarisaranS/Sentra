package scan

import "testing"

func TestKubernetesHostPortAndSeccompControls(t *testing.T) {
	var result Result
	manifest := []byte(`{"apiVersion":"v1","kind":"Pod","spec":{
		"securityContext":{"seccompProfile":{"type":"Unconfined"}},
		"containers":[{"name":"example","ports":[{"hostPort":8080},{"hostPort":0}]}]
	}}`)
	if err := analyzeKubernetesJSON("pod.json", manifest, &result); err != nil {
		t.Fatal(err)
	}
	MapIaCControls(&result)
	f := result.Misconfigurations
	if len(f) != 2 || f[0].Control == nil || f[0].Control.Control != "Baseline / Seccomp" ||
		f[1].Control == nil || f[1].Control.Control != "Baseline / Host Ports" || f[1].Pointer != "/spec/containers/0/ports/0/hostPort" {
		t.Fatalf("unexpected findings: %+v", f)
	}
}

func TestKubernetesBaselineAdditionalControls(t *testing.T) {
	var result Result
	body := []byte(`{"apiVersion":"v1","kind":"Pod","spec":{"containers":[
		{"name":"host","securityContext":{"windowsOptions":{"hostProcess":true}}},
		{"name":"proc","securityContext":{"procMount":"Unmasked","capabilities":{"add":["NET_BIND_SERVICE","NET_RAW"]}}}
	]}}`)
	if err := analyzeKubernetesJSON("pod.json", body, &result); err != nil {
		t.Fatal(err)
	}
	MapIaCControls(&result)
	expected := []string{"k8s-host-process", "k8s-proc-mount", "k8s-baseline-capability"}
	if len(result.Misconfigurations) != len(expected) {
		t.Fatalf("unexpected findings: %+v", result.Misconfigurations)
	}
	for index, finding := range result.Misconfigurations {
		if finding.Rule != expected[index] || finding.Control == nil {
			t.Fatalf("missing mapped finding: %+v", finding)
		}
	}
}

func TestKubernetesSELinuxControlMapping(t *testing.T) {
	raw := []byte(`{"apiVersion":"v1","kind":"Pod","spec":{
		"securityContext":{"seLinuxOptions":{"type":"unconfined_t","user":"root"}},
		"containers":[{"name":"app","securityContext":{"seLinuxOptions":{"type":"container_t"}}}],
		"initContainers":[{"name":"init","securityContext":{"seLinuxOptions":{"role":"custom"}}}]
	}}`)
	var result Result
	if err := analyzeKubernetesJSON("pod.json", raw, &result); err != nil {
		t.Fatal(err)
	}
	MapIaCControls(&result)
	want := map[string]bool{
		"/spec/securityContext/seLinuxOptions/type":                  true,
		"/spec/securityContext/seLinuxOptions/user":                  true,
		"/spec/initContainers/0/securityContext/seLinuxOptions/role": true,
	}
	for _, finding := range result.Misconfigurations {
		if !want[finding.Pointer] || finding.Control == nil || finding.Control.Control != "Baseline / SELinux" {
			t.Fatalf("unexpected finding: %+v", finding)
		}
		delete(want, finding.Pointer)
	}
	if len(want) != 0 {
		t.Fatalf("missing SELinux controls: %v", want)
	}
}

func TestKubernetesProbeHostOverrides(t *testing.T) {
	raw := []byte(`{"apiVersion":"v1","kind":"Pod","spec":{
		"containers":[{"name":"app","livenessProbe":{"httpGet":{"host":"example.invalid"}},"startupProbe":{"tcpSocket":{"host":""}}}],
		"initContainers":[{"name":"init","lifecycle":{"preStop":{"httpGet":{"host":"fixture.invalid"}}}}]
	}}`)
	var result Result
	if err := analyzeKubernetesJSON("pod.json", raw, &result); err != nil {
		t.Fatal(err)
	}
	MapIaCControls(&result)
	findings := result.Misconfigurations
	if len(findings) != 2 || findings[0].Pointer != "/spec/containers/0/livenessProbe/httpGet/host" ||
		findings[1].Pointer != "/spec/initContainers/0/lifecycle/preStop/httpGet/host" ||
		findings[0].Control == nil || findings[1].Control == nil ||
		findings[0].Control.Control != "Baseline / Host Probes and Lifecycle Hooks (v1.34+)" {
		t.Fatalf("unexpected probe controls: %+v", findings)
	}
}
