package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

type Misconfiguration struct {
	Control    *ControlReference  `json:"control,omitempty"`
	Benchmarks []ControlReference `json:"benchmarks,omitempty"`
	Rule       string             `json:"rule"`
	Path       string             `json:"path"`
	Document   int                `json:"document,omitempty"`
	Pointer    string             `json:"pointer"`
	Severity   string             `json:"severity"`
	Message    string             `json:"message"`
	Waiver     *Waiver            `json:"waiver,omitempty"`
}

type selinuxSettings struct {
	Type string `json:"type"`
	User string `json:"user"`
	Role string `json:"role"`
}

type securityProfile struct {
	Type string `json:"type"`
}

type windowsOptions struct {
	HostProcess bool `json:"hostProcess"`
}

var baselineCapabilities = []string{
	"AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD",
	"NET_BIND_SERVICE", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT",
}

type probeNetworkAction struct {
	HTTPGet struct {
		Host string `json:"host"`
	} `json:"httpGet"`
	TCPSocket struct {
		Host string `json:"host"`
	} `json:"tcpSocket"`
}

type containerSettings struct {
	LivenessProbe  probeNetworkAction `json:"livenessProbe"`
	ReadinessProbe probeNetworkAction `json:"readinessProbe"`
	StartupProbe   probeNetworkAction `json:"startupProbe"`
	Lifecycle      struct {
		PostStart probeNetworkAction `json:"postStart"`
		PreStop   probeNetworkAction `json:"preStop"`
	} `json:"lifecycle"`

	Ports []struct {
		HostPort int `json:"hostPort"`
	} `json:"ports"`

	SecurityContext struct {
		Windows      windowsOptions `json:"windowsOptions"`
		ProcMount    string         `json:"procMount"`
		Capabilities struct {
			Add []string `json:"add"`
		} `json:"capabilities"`
		Seccomp                  *securityProfile `json:"seccompProfile"`
		AppArmor                 *securityProfile `json:"appArmorProfile"`
		SELinux                  selinuxSettings  `json:"seLinuxOptions"`
		RunAsNonRoot             *bool            `json:"runAsNonRoot"`
		Privileged               bool             `json:"privileged"`
		AllowPrivilegeEscalation *bool            `json:"allowPrivilegeEscalation"`
		RunAsUser                *int             `json:"runAsUser"`
	} `json:"securityContext"`
}

func analyzeKubernetesJSON(filename string, data []byte, result *Result) error {
	return analyzeKubernetesObject(filename, data, "", 0, 0, result)
}

func analyzeKubernetesObject(filename string, data []byte, prefix string, document, depth int, result *Result) error {
	if depth > 40 {
		return fmt.Errorf("%q: Kubernetes List nesting exceeds the limit", filename)
	}
	var resource struct {
		APIVersion string            `json:"apiVersion"`
		Kind       string            `json:"kind"`
		Spec       json.RawMessage   `json:"spec"`
		Items      []json.RawMessage `json:"items"`
	}
	if json.Unmarshal(data, &resource) != nil {
		return nil
	}

	switch resource.APIVersion + "/" + resource.Kind {
	case "v1/List", "v1/PodList", "apps/v1/DeploymentList", "apps/v1/StatefulSetList", "apps/v1/DaemonSetList", "apps/v1/ReplicaSetList", "batch/v1/JobList", "batch/v1/CronJobList", "v1/NamespaceList",
		"rbac.authorization.k8s.io/v1/RoleList", "rbac.authorization.k8s.io/v1/ClusterRoleList", "rbac.authorization.k8s.io/v1/RoleBindingList", "rbac.authorization.k8s.io/v1/ClusterRoleBindingList":
		if resource.Items == nil {
			return fmt.Errorf("%q: invalid Kubernetes list at %s/items", filename, prefix)
		}
		for index, item := range resource.Items {
			if err := analyzeKubernetesObject(filename, item, fmt.Sprintf("%s/items/%d", prefix, index), document, depth+1, result); err != nil {
				return err
			}
		}
		return nil
	}
	fields := []string{"spec"}
	switch resource.APIVersion + "/" + resource.Kind {
	case "v1/Namespace", "rbac.authorization.k8s.io/v1/Role", "rbac.authorization.k8s.io/v1/ClusterRole", "rbac.authorization.k8s.io/v1/RoleBinding", "rbac.authorization.k8s.io/v1/ClusterRoleBinding":
		return analyzeKubernetesGovernance(filename, resource.Kind, data, prefix, document, result)
	case "v1/Pod":
	case "apps/v1/Deployment", "apps/v1/StatefulSet", "apps/v1/DaemonSet", "apps/v1/ReplicaSet", "batch/v1/Job":
		fields = append(fields, "template", "spec")
	case "batch/v1/CronJob":
		fields = append(fields, "jobTemplate", "spec", "template", "spec")
	default:
		return nil
	}

	spec := resource.Spec
	pointer := prefix + "/spec"
	for _, field := range fields[1:] {
		var object map[string]json.RawMessage
		if json.Unmarshal(spec, &object) != nil || object[field] == nil {
			return fmt.Errorf("%q: invalid Kubernetes object at %s", filename, pointer)
		}
		spec = object[field]
		pointer += "/" + field
	}
	var pod struct {
		SecurityContext struct {
			Windows      windowsOptions   `json:"windowsOptions"`
			Seccomp      *securityProfile `json:"seccompProfile"`
			AppArmor     *securityProfile `json:"appArmorProfile"`
			SELinux      selinuxSettings  `json:"seLinuxOptions"`
			RunAsNonRoot *bool            `json:"runAsNonRoot"`
			RunAsUser    *int             `json:"runAsUser"`
		} `json:"securityContext"`
		OS struct {
			Name string `json:"name"`
		} `json:"os"`
		HostNetwork bool `json:"hostNetwork"`
		HostPID     bool `json:"hostPID"`
		HostIPC     bool `json:"hostIPC"`
		Volumes     []struct {
			HostPath *struct{} `json:"hostPath"`
		} `json:"volumes"`
		Containers          []containerSettings `json:"containers"`
		InitContainers      []containerSettings `json:"initContainers"`
		EphemeralContainers []containerSettings `json:"ephemeralContainers"`
	}
	if json.Unmarshal(spec, &pod) != nil || pod.Containers == nil {
		return fmt.Errorf("%q: invalid Kubernetes pod spec at %s", filename, pointer)
	}
	add := func(rule, location, severity, message string) {
		result.Misconfigurations = append(result.Misconfigurations, Misconfiguration{
			Rule: "k8s-" + rule, Path: filename, Document: document, Pointer: pointer + location, Severity: severity, Message: message,
		})
	}
	checkExplicitHardening := func(location string, appArmor *securityProfile, nonRoot *bool, uid *int, label selinuxSettings) {
		if appArmor != nil && appArmor.Type == "Unconfined" {
			add("apparmor-unconfined", location+"/appArmorProfile/type", "medium", "The security context explicitly disables AppArmor confinement.")
		}
		if nonRoot != nil && !*nonRoot {
			add("non-root-disabled", location+"/runAsNonRoot", "medium", "The security context explicitly permits running as root.")
		}
		if uid != nil && *uid == 0 {
			add("root-container", location+"/runAsUser", "medium", "The security context explicitly requests UID 0.")
		}
		switch label.Type {
		case "", "container_t", "container_init_t", "container_kvm_t", "container_engine_t":
		default:
			add("selinux-options", location+"/seLinuxOptions/type", "medium", "The security context requests an SELinux type outside the Baseline allowlist.")
		}
		if label.User != "" {
			add("selinux-options", location+"/seLinuxOptions/user", "medium", "The security context explicitly sets an SELinux user.")
		}
		if label.Role != "" {
			add("selinux-options", location+"/seLinuxOptions/role", "medium", "The security context explicitly sets an SELinux role.")
		}
	}
	checkExplicitHardening("/securityContext", pod.SecurityContext.AppArmor, pod.SecurityContext.RunAsNonRoot, pod.SecurityContext.RunAsUser, pod.SecurityContext.SELinux)

	if pod.SecurityContext.Windows.HostProcess {
		add("host-process", "/securityContext/windowsOptions/hostProcess", "high", "The pod requests Windows HostProcess mode.")
	}
	if pod.OS.Name != "windows" && pod.SecurityContext.Seccomp != nil && pod.SecurityContext.Seccomp.Type == "Unconfined" {
		add("seccomp-unconfined", "/securityContext/seccompProfile/type", "medium", "The pod explicitly disables seccomp filtering.")
	}
	for _, namespace := range []struct {
		enabled bool
		field   string
	}{
		{pod.HostNetwork, "hostNetwork"}, {pod.HostPID, "hostPID"}, {pod.HostIPC, "hostIPC"},
	} {
		if namespace.enabled {
			add("host-namespace", "/"+namespace.field, "high", "The pod shares a host namespace.")
		}
	}
	for i, volume := range pod.Volumes {
		if volume.HostPath != nil {
			add("host-path", fmt.Sprintf("/volumes/%d/hostPath", i), "high", "The pod mounts a path from the host filesystem.")
		}
	}
	for _, group := range []struct {
		field      string
		containers []containerSettings
	}{
		{"containers", pod.Containers}, {"initContainers", pod.InitContainers}, {"ephemeralContainers", pod.EphemeralContainers},
	} {
		for i, container := range group.containers {
			containerPath := fmt.Sprintf("/%s/%d", group.field, i)
			if group.field != "ephemeralContainers" {
				for _, check := range []struct {
					path   string
					action probeNetworkAction
				}{
					{"/livenessProbe", container.LivenessProbe},
					{"/readinessProbe", container.ReadinessProbe},
					{"/startupProbe", container.StartupProbe},
					{"/lifecycle/postStart", container.Lifecycle.PostStart},
					{"/lifecycle/preStop", container.Lifecycle.PreStop},
				} {
					if check.action.HTTPGet.Host != "" {
						add("probe-host-override", containerPath+check.path+"/httpGet/host", "medium", "A probe or lifecycle hook explicitly overrides its HTTP destination host.")
					}
					if check.action.TCPSocket.Host != "" {
						add("probe-host-override", containerPath+check.path+"/tcpSocket/host", "medium", "A probe or lifecycle hook explicitly overrides its TCP destination host.")
					}
				}
			}
			location := containerPath + "/securityContext"
			if container.SecurityContext.Windows.HostProcess {
				add("host-process", location+"/windowsOptions/hostProcess", "high", "The container requests Windows HostProcess mode.")
			}
			if container.SecurityContext.ProcMount == "Unmasked" {
				add("proc-mount", location+"/procMount", "medium", "The container requests an unmasked proc mount.")
			}
			for index, capability := range container.SecurityContext.Capabilities.Add {
				if !slices.Contains(baselineCapabilities, capability) {
					add("baseline-capability", fmt.Sprintf("%s/capabilities/add/%d", location, index), "medium", "The container adds a capability outside the Baseline allowlist.")
				}
			}
			if seccomp := container.SecurityContext.Seccomp; pod.OS.Name != "windows" && seccomp != nil && seccomp.Type == "Unconfined" {
				add("seccomp-unconfined", location+"/seccompProfile/type", "medium", "The container explicitly disables seccomp filtering.")
			}
			for index, port := range container.Ports {
				if port.HostPort > 0 {
					add("host-port", fmt.Sprintf("%s/ports/%d/hostPort", containerPath, index), "medium", "The container binds a port on the host.")
				}
			}
			if container.SecurityContext.Privileged {
				add("privileged-container", location+"/privileged", "high", "The container requests privileged mode.")
			}
			if option := container.SecurityContext.AllowPrivilegeEscalation; option != nil && *option {
				add("privilege-escalation", location+"/allowPrivilegeEscalation", "medium", "The container explicitly permits privilege escalation.")
			}
			checkExplicitHardening(location, container.SecurityContext.AppArmor, container.SecurityContext.RunAsNonRoot, container.SecurityContext.RunAsUser, container.SecurityContext.SELinux)
		}
	}
	if len(result.Misconfigurations) > maxResultRecords {
		return errors.New("Kubernetes scan exceeds the record limit")
	}
	return nil
}
