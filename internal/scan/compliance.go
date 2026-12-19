package scan

type ControlReference struct {
	Framework string `json:"framework"`
	Control   string `json:"control"`
	URL       string `json:"url"`
}

const (
	cloudTrailControls = "https://docs.aws.amazon.com/securityhub/latest/userguide/cloudtrail-controls.html"
	kmsControls        = "https://docs.aws.amazon.com/securityhub/latest/userguide/kms-controls.html"
	ec2Controls        = "https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html"
	iamControls        = "https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html"
)

// IaCControl identifies the published control associated with a supported rule.
func IaCControl(rule string) *ControlReference {
	const pss = "https://kubernetes.io/docs/concepts/security/pod-security-standards/"
	const rds = "https://docs.aws.amazon.com/controltower/latest/controlreference/rds-rules.html"
	const redshift = "https://docs.aws.amazon.com/securityhub/latest/userguide/redshift-controls.html"
	const dynamodb = "https://docs.aws.amazon.com/securityhub/latest/userguide/dynamodb-controls.html"
	const docdb = "https://docs.aws.amazon.com/securityhub/latest/userguide/documentdb-controls.html"
	const rdsSecurityHub = "https://docs.aws.amazon.com/securityhub/latest/userguide/rds-controls.html"
	const neptune = "https://docs.aws.amazon.com/securityhub/latest/userguide/neptune-controls.html"
	switch rule {
	case "terraform-classic-draining-disabled", "cloudformation-classic-draining-disabled":
		return &ControlReference{"AWS Security Hub CSPM", "ELB.7", "https://docs.aws.amazon.com/securityhub/latest/userguide/elb-controls.html#elb-7"}
	case "terraform-classic-cross-zone-disabled", "cloudformation-classic-cross-zone-disabled":
		return &ControlReference{"AWS Security Hub CSPM", "ELB.9", "https://docs.aws.amazon.com/securityhub/latest/userguide/elb-controls.html#elb-9"}
	case "terraform-classic-desync-monitor":
		return &ControlReference{"AWS Security Hub CSPM", "ELB.14", "https://docs.aws.amazon.com/securityhub/latest/userguide/elb-controls.html#elb-14"}
	case "terraform-elb-http-no-https-redirect", "cloudformation-elb-http-no-https-redirect":
		return &ControlReference{"AWS Security Hub CSPM", "ELB.1", "https://docs.aws.amazon.com/securityhub/latest/userguide/elb-controls.html#elb-1"}
	case "terraform-elb-classic-listener-unencrypted", "cloudformation-elb-classic-listener-unencrypted":
		return &ControlReference{"AWS Security Hub CSPM", "ELB.3", "https://docs.aws.amazon.com/securityhub/latest/userguide/elb-controls.html#elb-3"}
	case "cloudformation-elb-access-logs-disabled", "terraform-elb-access-logs-disabled":
		return &ControlReference{"AWS Security Hub CSPM", "ELB.5", "https://docs.aws.amazon.com/securityhub/latest/userguide/elb-controls.html#elb-5"}
	case "terraform-elb-desync-monitor", "cloudformation-elb-desync-monitor":
		return &ControlReference{"AWS Security Hub CSPM", "ELB.12", "https://docs.aws.amazon.com/securityhub/latest/userguide/elb-controls.html#elb-12"}
	case "terraform-elb-invalid-headers", "cloudformation-elb-invalid-headers":
		return &ControlReference{"AWS Security Hub CSPM", "ELB.4", "https://docs.aws.amazon.com/securityhub/latest/userguide/elb-controls.html#elb-4"}
	case "terraform-elb-deletion-protection", "cloudformation-elb-deletion-protection":
		return &ControlReference{"AWS Security Hub CSPM", "ELB.6", "https://docs.aws.amazon.com/securityhub/latest/userguide/elb-controls.html#elb-6"}
	case "terraform-ecr-mutable-tags", "cloudformation-ecr-mutable-tags":
		return &ControlReference{"AWS Security Hub CSPM", "ECR.2", "https://docs.aws.amazon.com/securityhub/latest/userguide/ecr-controls.html"}
	case "terraform-iam-password-length-below-benchmark":
		return &ControlReference{"AWS Security Hub CSPM", "IAM.15", iamControls}
	case "terraform-iam-password-reuse-below-benchmark":
		return &ControlReference{"AWS Security Hub CSPM", "IAM.16", iamControls}
	case "terraform-cloudtrail-log-validation-disabled", "cloudformation-cloudtrail-log-validation-disabled":
		return &ControlReference{"AWS Security Hub CSPM", "CloudTrail.4", cloudTrailControls}
	case "terraform-cloudtrail-kms-key-unset", "cloudformation-cloudtrail-kms-key-unset":
		return &ControlReference{"AWS Security Hub CSPM", "CloudTrail.2", cloudTrailControls}
	case "terraform-cloudtrail-cloudwatch-group-unset", "cloudformation-cloudtrail-cloudwatch-group-unset":
		return &ControlReference{"AWS Security Hub CSPM", "CloudTrail.5", cloudTrailControls}
	case "terraform-kms-rotation-disabled", "cloudformation-kms-rotation-disabled":
		return &ControlReference{"AWS Security Hub CSPM", "KMS.4", kmsControls}
	case "terraform-ebs-default-encryption-disabled":
		return &ControlReference{"AWS Security Hub CSPM", "EC2.7", ec2Controls}
	case "terraform-ec2-imdsv1-allowed", "cloudformation-ec2-imdsv1-allowed":
		return &ControlReference{"AWS Security Hub CSPM", "EC2.8", ec2Controls}
	case "terraform-rds-proxy-tls-not-required", "cloudformation-rds-proxy-tls-not-required":
		return &ControlReference{"AWS Security Hub CSPM", "RDS.43", rdsSecurityHub}
	case "terraform-neptune-deletion-protection-disabled", "cloudformation-neptune-deletion-protection-disabled":
		return &ControlReference{"AWS Security Hub CSPM", "Neptune.4", neptune}
	case "terraform-neptune-iam-auth-disabled", "cloudformation-neptune-iam-auth-disabled":
		return &ControlReference{"AWS Security Hub CSPM", "Neptune.7", neptune}
	case "terraform-neptune-snapshot-tags-disabled", "cloudformation-neptune-snapshot-tags-disabled":
		return &ControlReference{"AWS Security Hub CSPM", "Neptune.8", neptune}
	case "terraform-dynamodb-deletion-protection-disabled", "cloudformation-dynamodb-deletion-protection-disabled":
		return &ControlReference{"AWS Security Hub CSPM", "DynamoDB.6", dynamodb}
	case "terraform-docdb-deletion-protection-disabled", "cloudformation-docdb-deletion-protection-disabled":
		return &ControlReference{"AWS Security Hub CSPM", "DocumentDB.5", docdb}
	case "terraform-docdb-unencrypted", "cloudformation-docdb-unencrypted":
		return &ControlReference{"AWS Security Hub CSPM", "DocumentDB.1", docdb}
	case "terraform-redshift-public-access", "cloudformation-redshift-public-access":
		return &ControlReference{"AWS Security Hub CSPM", "Redshift.1", redshift}
	case "terraform-redshift-unencrypted", "cloudformation-redshift-unencrypted":
		return &ControlReference{"AWS Security Hub CSPM", "Redshift.10", redshift}
	case "terraform-redshift-enhanced-vpc-routing-disabled", "cloudformation-redshift-enhanced-vpc-routing-disabled":
		return &ControlReference{"AWS Security Hub CSPM", "Redshift.7", redshift}
	case "k8s-probe-host-override":
		return &ControlReference{"Kubernetes Pod Security Standards", "Baseline / Host Probes and Lifecycle Hooks (v1.34+)", pss}
	case "k8s-selinux-options":
		return &ControlReference{"Kubernetes Pod Security Standards", "Baseline / SELinux", pss}
	case "k8s-host-namespace":
		return &ControlReference{"Kubernetes Pod Security Standards", "Baseline / Host Namespaces", pss}
	case "k8s-host-process":
		return &ControlReference{"Kubernetes Pod Security Standards", "Baseline / HostProcess", pss}
	case "k8s-proc-mount":
		return &ControlReference{"Kubernetes Pod Security Standards", "Baseline / /proc Mount Type", pss}
	case "k8s-baseline-capability":
		return &ControlReference{"Kubernetes Pod Security Standards", "Baseline / Capabilities", pss}
	case "k8s-host-port":
		return &ControlReference{"Kubernetes Pod Security Standards", "Baseline / Host Ports", pss}
	case "k8s-seccomp-unconfined":
		return &ControlReference{"Kubernetes Pod Security Standards", "Baseline / Seccomp", pss}
	case "k8s-host-path":
		return &ControlReference{"Kubernetes Pod Security Standards", "Baseline / HostPath Volumes", pss}
	case "k8s-privileged-container":
		return &ControlReference{"Kubernetes Pod Security Standards", "Baseline / Privileged Containers", pss}
	case "k8s-privilege-escalation":
		return &ControlReference{"Kubernetes Pod Security Standards", "Restricted / Privilege Escalation", pss}
	case "k8s-apparmor-unconfined":
		return &ControlReference{"Kubernetes Pod Security Standards", "Baseline / AppArmor", pss}
	case "k8s-non-root-disabled":
		return &ControlReference{"Kubernetes Pod Security Standards", "Restricted / Running as Non-root", pss}
	case "k8s-root-container":
		return &ControlReference{"Kubernetes Pod Security Standards", "Restricted / Running as Non-root user", pss}
	case "terraform-public-rds", "cloudformation-public-rds":
		return &ControlReference{"AWS Control Tower", "CT.RDS.PR.23", rds}
	case "terraform-rds-storage-unencrypted", "cloudformation-rds-storage-unencrypted":
		return &ControlReference{"AWS Control Tower", "CT.RDS.PR.24", rds}
	case "terraform-ebs-unencrypted", "cloudformation-ebs-unencrypted":
		return &ControlReference{"AWS Control Tower", "CT.EC2.PR.7", "https://docs.aws.amazon.com/controltower/latest/controlreference/ec2-rules.html"}
	case "cloudformation-rds-cluster-public-access":
		return &ControlReference{"AWS Control Tower", "CT.RDS.PR.29", rds}
	case "cloudformation-rds-cluster-storage-unencrypted", "terraform-rds-cluster-storage-unencrypted":
		return &ControlReference{"AWS Control Tower", "CT.RDS.PR.16", rds}
	case "cloudformation-rds-cluster-deletion-protection-disabled", "terraform-rds-cluster-deletion-protection-disabled":
		return &ControlReference{"AWS Control Tower", "CT.RDS.PR.3", rds}
	case "cloudformation-rds-instance-deletion-protection-disabled", "terraform-rds-instance-deletion-protection-disabled":
		return &ControlReference{"AWS Control Tower", "CT.RDS.PR.13", rds}
	case "cloudformation-ec2-interface-public-ip":
		return &ControlReference{"AWS Control Tower", "CT.EC2.PR.8", "https://docs.aws.amazon.com/controltower/latest/controlreference/ec2-rules.html"}
	case "cloudformation-s3-versioning-suspended", "cloudformation-s3-versioning-missing", "cloudformation-s3-versioning-invalid", "terraform-s3-versioning-disabled":
		return &ControlReference{"AWS Control Tower", "CT.S3.PR.11", "https://docs.aws.amazon.com/controltower/latest/controlreference/s3-rules.html"}
	case "terraform-s3-public-access-block-missing", "terraform-s3-public-access-block", "cloudformation-s3-public-access-block":
		return &ControlReference{"AWS Control Tower", "CT.S3.PR.1", "https://docs.aws.amazon.com/controltower/latest/controlreference/s3-rules.html"}
	case "terraform-efs-unencrypted", "cloudformation-efs-unencrypted":
		return &ControlReference{"AWS Control Tower", "CT.ELASTICFILESYSTEM.PR.1", "https://docs.aws.amazon.com/controltower/latest/controlreference/efs-rules.html"}
	case "terraform-elasticache-transit-unencrypted", "cloudformation-elasticache-transit-unencrypted":
		return &ControlReference{"AWS Control Tower", "CT.ELASTICACHE.PR.5", "https://docs.aws.amazon.com/controltower/latest/controlreference/elasticache-rules.html"}
	}
	return nil
}

// IaCBenchmarks adds benchmark references without changing the primary rule control.
func IaCBenchmarks(rule string) []ControlReference {
	const cis = "CIS AWS Foundations Benchmark v5.0.0"
	switch rule {
	case "terraform-iam-password-length-below-benchmark":
		return []ControlReference{{cis, "1.7", iamControls}}
	case "terraform-iam-password-reuse-below-benchmark":
		return []ControlReference{{cis, "1.8", iamControls}}
	case "terraform-cloudtrail-log-validation-disabled", "cloudformation-cloudtrail-log-validation-disabled":
		return []ControlReference{{cis, "3.2", cloudTrailControls}}
	case "terraform-cloudtrail-kms-key-unset", "cloudformation-cloudtrail-kms-key-unset":
		return []ControlReference{{cis, "3.5", cloudTrailControls}}
	case "terraform-cloudtrail-cloudwatch-group-unset", "cloudformation-cloudtrail-cloudwatch-group-unset":
		return []ControlReference{{cis, "3.4", cloudTrailControls}}
	case "terraform-kms-rotation-disabled", "cloudformation-kms-rotation-disabled":
		return []ControlReference{{cis, "3.6", kmsControls}}
	case "terraform-ebs-default-encryption-disabled":
		return []ControlReference{{cis, "5.1.1", ec2Controls}}
	case "terraform-ec2-imdsv1-allowed", "cloudformation-ec2-imdsv1-allowed":
		return []ControlReference{{cis, "5.7", ec2Controls}}
	default:
		return nil
	}
}

func MapIaCControls(result *Result) {
	for index := range result.Misconfigurations {
		finding := &result.Misconfigurations[index]
		finding.Control = IaCControl(finding.Rule)
		finding.Benchmarks = IaCBenchmarks(finding.Rule)
	}
}
