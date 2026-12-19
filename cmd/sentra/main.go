package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"sentra/internal/evidence"
	"sentra/internal/ingest"

	"sentra/internal/report"
	"sentra/internal/runtimeobs"
	"sentra/internal/scan"
	"sentra/web"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return runWithReport(ctx, args, stdout, stderr, report.Write)
}

func runWithReport(ctx context.Context, args []string, stdout, stderr io.Writer, writeReport func(io.Writer, string, scan.Result) error) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprintln(stdout, "Usage: sentra <fs|repo|iac|kubernetes|rootfs|image|archive|rpm|vm|mobile|sbom|sbom-diff|staged|changes|import-osv|attest|verify-attestation|verify-release|verify-image|install-release|sync-db|binary|runtime|agent|runtime-fleet|library-inventory|runtime-correlate|reachability|remediation-plan|remediation-npm|remediation-apply|github-publish|ticket-publish|webhook-publish|webhook-dispatch|plugin-market|serve|dashboard> [options] TARGET")
		return 0
	}
	if len(args) > 0 && args[0] == "dashboard" {
		flags := flag.NewFlagSet("dashboard", flag.ContinueOnError)
		flags.SetOutput(stderr)
		db := flags.String("db", "", "local advisory database for repository scans")
		if err := flags.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
			return 0
		} else if err != nil || flags.NArg() != 0 {
			return 2
		}
		if err := web.Serve(ctx, *db, stdout, func(ctx context.Context, args []string, out, diagnostic io.Writer) int {
			return runWithReport(ctx, args, out, diagnostic, web.WriteScanReport)
		}); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		return 0
	}
	if len(args) > 0 && (args[0] == "attest" || args[0] == "verify-attestation") {
		return runEvidence(args, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "import-osv" {
		if len(args) != 2 || args[1] == "-h" || args[1] == "--help" {
			fmt.Fprintln(stderr, "Usage: sentra import-osv DIRECTORY")
			if len(args) == 2 {
				return 0
			}
			return 2
		}
		data, err := scan.ImportOSV(ctx, args[1])
		if err == nil {
			_, err = stdout.Write(data)
		}
		if err != nil {
			fmt.Fprintf(stderr, "sentra: %q\n", err.Error())
			return 2
		}
		return 0
	}
	if len(args) > 0 && args[0] == "verify-image" {
		return runVerifyImage(ctx, args[1:], stdout, stderr)
	}
	if len(args) > 0 && (args[0] == "verify-release" || args[0] == "install-release") {
		return runRelease(ctx, args, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "sbom-diff" {
		return runSBOMDiff(ctx, args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "sync-db" {
		return runSync(ctx, args[1:], stderr)
	}
	if len(args) > 0 && args[0] == "remediation-npm" {
		return runNPMProposal(ctx, args[1:], stdout, stderr)
	}
	if len(args) > 0 && (args[0] == "remediation-plan" || args[0] == "remediation-apply") {
		return runRemediation(ctx, args[0], args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "reachability" {
		return runReachability(ctx, args[1:], stdout, stderr)
	}
	if len(args) > 0 && (args[0] == "runtime-fleet" || args[0] == "library-inventory" || args[0] == "runtime-correlate") {
		return runFleet(ctx, args[0], args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "agent" {
		return runAgent(ctx, args[1:], stderr)
	}
	if len(args) > 0 && args[0] == "runtime" {
		return runRuntime(ctx, args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "webhook-dispatch" {
		return runWebhookDispatch(ctx, args[1:], stderr)
	}
	if len(args) > 0 && args[0] == "webhook-publish" {
		return runWebhook(ctx, args[1:], stderr)
	}
	if len(args) > 0 && args[0] == "ticket-publish" {
		return runTicketPublish(ctx, args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "github-publish" {
		return runGitHubPublish(ctx, args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "plugin-market" {
		return runPluginMarket(ctx, args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "serve" {
		return runServer(ctx, args[1:], stderr)
	}
	if len(args) == 0 || (args[0] != "fs" && args[0] != "repo" && args[0] != "iac" && args[0] != "kubernetes" && args[0] != "rootfs" && args[0] != "image" && args[0] != "archive" && args[0] != "rpm" && args[0] != "vm" && args[0] != "mobile" && args[0] != "sbom" && args[0] != "staged" && args[0] != "binary" && args[0] != "changes") {
		fmt.Fprintln(stderr, "Usage: sentra <fs|repo|iac|kubernetes|rootfs|image|archive|rpm|vm|mobile|sbom|sbom-diff|staged|changes|import-osv|attest|verify-attestation|verify-release|verify-image|install-release|sync-db|binary|runtime|agent|runtime-fleet|library-inventory|runtime-correlate|reachability|remediation-plan|remediation-npm|remediation-apply|github-publish|ticket-publish|webhook-publish|webhook-dispatch|plugin-market|serve|dashboard> [options] TARGET")
		return 2
	}
	flags := flag.NewFlagSet("sentra "+args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	format := flags.String("format", "table", "report format: table, json, sarif, cyclonedx, spdx, template")
	secretRules := flags.String("secret-rules", "", "trusted JSON custom secret rules for source and file scans")

	templateFile := flags.String("template-file", "", "trusted local Go text template for --format template")
	var kubeLive, kubeAllNamespaces bool
	var kubeExecutable, kubeNamespace string
	if args[0] == "kubernetes" {
		flags.BoolVar(&kubeLive, "live", false, "read workloads from the named Kubernetes context")
		flags.BoolVar(&kubeAllNamespaces, "all-namespaces", false, "read workloads from every namespace in live mode")
		flags.StringVar(&kubeExecutable, "kubectl", "kubectl", "kubectl executable or its absolute path")
		flags.StringVar(&kubeNamespace, "namespace", "", "Kubernetes namespace in live mode")
	}

	var debugfs, erofs, guestfish, aapt string
	var vmCaches scan.VMCachePaths
	if args[0] == "mobile" {
		flags.StringVar(&aapt, "aapt2", "", "absolute path to trusted Android AAPT2 for binary APK manifests")
	}
	if args[0] == "vm" {
		flags.Func("pnpm-store", "additional pnpm virtual store path inside the VM disk (repeatable)", func(value string) error {
			vmCaches.PNPM = append(vmCaches.PNPM, value)
			return nil
		})
		flags.Func("nuget-cache", "additional NuGet global packages path inside the VM disk (repeatable)", func(value string) error {
			vmCaches.NuGet = append(vmCaches.NuGet, value)
			return nil
		})
		flags.Func("nuget-env", "guest environment NAME=VALUE for NuGet.Config path expansion (repeatable)", func(value string) error {
			name, assigned, ok := strings.Cut(value, "=")
			if !ok || name == "" || assigned == "" {
				return errors.New("expected a guest environment assignment NAME=VALUE")
			}
			if vmCaches.NuGetEnv == nil {
				vmCaches.NuGetEnv = make(map[string]string)
			}
			if previous, exists := vmCaches.NuGetEnv[name]; exists && previous != assigned {
				return errors.New("conflicting guest environment assignments")
			}
			vmCaches.NuGetEnv[name] = assigned
			return nil
		})
		flags.StringVar(&guestfish, "guestfish", "/usr/bin/guestfish", "absolute path to trusted guestfish for XFS and Btrfs")
		flags.StringVar(&erofs, "dump-erofs", "/usr/bin/dump.erofs", "absolute path to trusted dump.erofs with --cat support")
		flags.StringVar(&debugfs, "debugfs", "/usr/sbin/debugfs", "absolute path to the trusted e2fsprogs debugfs executable")
	}
	var goCalls, runtimeFile scan.CorrelationSource
	flags.StringVar(&goCalls.Path, "govulncheck", "", "correlate trusted source-mode govulncheck JSON evidence")
	flags.StringVar(&goCalls.Key, "govulncheck-key", "", "trusted Ed25519 public key for reachability evidence")
	flags.StringVar(&goCalls.Attestation, "govulncheck-attestation", "", "DSSE attestation of reachability evidence")
	if args[0] == "binary" {
		flags.StringVar(&runtimeFile.Path, "runtime-evidence", "", "correlate a Sentra observation by executable SHA-256")
		flags.StringVar(&runtimeFile.Key, "runtime-key", "", "trusted Ed25519 public key for runtime evidence")
		flags.StringVar(&runtimeFile.Attestation, "runtime-attestation", "", "DSSE attestation of runtime evidence")
	}
	var pythonTool string
	if args[0] == "fs" {
		flags.StringVar(&pythonTool, "python-reachability", "", "trusted Python executable for direct source call analysis")
	}
	pluginName := flags.String("plugin", "", "signed WASM policy plugin ID")
	pluginCatalog := flags.String("plugin-catalog", "", "local signed plugin catalog")
	pluginKey := flags.String("plugin-key", "", "trusted catalog publisher Ed25519 key")
	pluginAttestation := flags.String("plugin-attestation", "", "DSSE attestation for the plugin catalog")
	regoPolicy := flags.String("rego-policy", "", "evaluate local Rego data.sentra.allow against the final scan report")
	opaExecutable := flags.String("opa", "", "absolute path to a trusted OPA v1 executable")
	vexFile := flags.String("vex", "", "apply a trusted local OpenVEX v0.2.0 document")
	ignoreFile := flags.String("ignore-file", "", "exclude exact finding IDs using an explicit local file")
	waivers := flags.String("waivers", "", "apply time-limited local waivers to vulnerability and configuration gates")
	failOnMisconfiguration := flags.Bool("fail-on-misconfig", false, "exit with status 1 if a misconfiguration is found")
	failOnSecret := flags.Bool("fail-on-secret", false, "exit with status 1 if a potential secret is found")
	failOnVulnerability := flags.Bool("fail-on-vulnerability", false, "exit with status 1 if a vulnerability is found")
	db := flags.String("db", "", "local advisory database JSON")
	sourceRPMRelease := flags.String("source-rpm-rhel-release", "", "explicit RHEL release of a standalone source RPM")
	imageRepository := flags.String("image-repository", "", "bind an OCI manifest digest to an explicit registry repository for digest VEX matching")
	rhelCPE := flags.String("rhel-product-cpe", "", "explicit RHEL product or add-on repository CPE, comma-separated")
	dbMaxAge := flags.Duration("db-max-age", 0, "reject a synced advisory database older than this duration")
	dbTrust := flags.String("db-release-policy", "", "require pinned Cosign and SLSA verification of the advisory snapshot")
	dbKey := flags.String("db-key", "", "trusted hex Ed25519 public key file")
	dbSignature := flags.String("db-signature", "", "detached hex Ed25519 signature file")
	internetFacing := flags.Bool("internet-facing", false, "include internet exposure in vulnerability risk scores")
	production := flags.Bool("production", false, "include production asset context in vulnerability risk scores")
	var ref, from, to, registryPolicy, registryRef, imagePlatform string
	if args[0] == "repo" {
		flags.StringVar(&ref, "ref", "HEAD", "local Git commit or ref")
	}
	if args[0] == "changes" {
		flags.StringVar(&from, "from", "", "base Git commit or ref")
		flags.StringVar(&to, "to", "HEAD", "target Git commit or ref")
	}
	if args[0] == "image" {
		flags.StringVar(&ref, "ref", "", "select an image by tag")
		flags.StringVar(&imagePlatform, "platform", "", "select an OCI platform as os/architecture[/variant]")
		flags.StringVar(&registryPolicy, "registry-policy", "", "require keyless registry verification of the scanned OCI manifest")
		flags.StringVar(&registryRef, "registry-ref", "", "immutable registry reference of the scanned OCI manifest")
	}
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 1 || (!report.Supported(*format) && *format != "template") || ((*format == "template") != (*templateFile != "")) {
		fmt.Fprintln(stderr, "Expected one target and a supported report format.")
		return 2
	}
	if args[0] == "kubernetes" && !kubeLive && (kubeAllNamespaces || kubeNamespace != "" || kubeExecutable != "kubectl") {
		fmt.Fprintln(stderr, "Kubernetes connection options require --live.")
		return 2
	}

	if args[0] == "changes" && (from == "" || to == "") {
		fmt.Fprintln(stderr, "The changes command requires a base commit and a target commit.")
		return 2
	}
	if *vexFile != "" && *db == "" {
		fmt.Fprintln(stderr, "OpenVEX import requires --db.")
		return 2
	}
	if *dbMaxAge < 0 || (*db == "" && *dbMaxAge > 0) {
		fmt.Fprintln(stderr, "A positive advisory age limit requires --db.")
		return 2
	}
	if (*dbKey == "") != (*dbSignature == "") || (*db == "" && (*dbKey != "" || *dbTrust != "" || goCalls.Path != "" || pythonTool != "" || *failOnVulnerability || *internetFacing || *production)) {
		fmt.Fprintln(stderr, "Advisory verification requires --db, --db-key and --db-signature. Vulnerability gating and risk context require --db.")
		return 2
	}
	for _, input := range []scan.CorrelationSource{goCalls, runtimeFile} {
		if (input.Key == "") != (input.Attestation == "") || (input.Path == "" && input.Key != "") {
			fmt.Fprintln(stderr, "Evidence verification requires the evidence file, public key, and attestation.")
			return 2
		}
	}
	if *secretRules != "" {
		switch args[0] {
		case "fs", "repo", "rootfs", "archive", "image", "mobile", "staged", "changes":
		default:
			fmt.Fprintln(stderr, "This target does not support custom secret rules.")
			return 2
		}
		configured, err := scan.WithSecretRules(ctx, *secretRules)
		if err != nil {
			fmt.Fprintf(stderr, "sentra: %q\n", err.Error())
			return 2
		}
		ctx = configured
	}

	// Resolve a symlink in the explicitly selected root before walking its entries.
	root := flags.Arg(0)
	var err error
	if !kubeLive {
		root, err = filepath.EvalSymlinks(root)
		if err != nil {
			fmt.Fprintf(stderr, "sentra: %q\n", err.Error())
			return 2
		}
	}
	var result scan.Result
	gitSBOM := *format == "cyclonedx" || *format == "spdx" || *vexFile != ""
	switch args[0] {
	case "repo":
		result, err = scan.Repository(ctx, root, ref)
	case "iac":
		result, err = scan.Infrastructure(ctx, root)
	case "kubernetes":
		if kubeLive {
			result, err = scan.KubernetesContext(ctx, kubeExecutable, root, kubeNamespace, kubeAllNamespaces)
		} else {
			result, err = scan.Kubernetes(ctx, root)
		}
	case "binary":
		result, err = scan.GoBinary(root)
	case "rpm":
		result, err = scan.RPMArtifact(ctx, root)
	case "vm":
		result, err = scan.VMDiskWithCachePaths(ctx, root, debugfs, erofs, guestfish, vmCaches)
	case "mobile":
		result, err = scan.Mobile(ctx, root, aapt)
	case "archive":
		result, err = scan.Archive(ctx, root)
	case "image":
		result, err = scan.ImagePlatform(ctx, root, ref, imagePlatform)
	case "sbom":
		result, err = scan.SBOM(root)
	case "changes":
		if gitSBOM {
			result, err = scan.ChangesWithSBOM(ctx, root, from, to)
		} else {
			result, err = scan.Changes(ctx, root, from, to)
		}
	case "staged":
		if gitSBOM {
			result, err = scan.StagedWithSBOM(ctx, root)
		} else {
			result, err = scan.Staged(ctx, root)
		}
	case "rootfs":
		result, err = scan.RootFS(ctx, root)
	default:
		result, err = scan.Directory(ctx, root)
	}
	if err == nil && *sourceRPMRelease != "" {
		if args[0] != "rpm" && (args[0] != "archive" || !strings.HasSuffix(strings.ToLower(root), ".rpm")) {
			err = errors.New("source RPM release requires the rpm or archive target for an RPM file")
		} else {
			err = scan.AddSourceRPMRHELScope(&result, *sourceRPMRelease)
		}
	}

	if err == nil && *imageRepository != "" {
		err = scan.AddOCIImageIdentity(&result, *imageRepository)
	}

	if err == nil && (registryPolicy != "" || registryRef != "") {
		_, digest, pinned := strings.Cut(registryRef, "@")
		if registryPolicy == "" || !pinned || result.ImageManifest == "" || digest != result.ImageManifest {
			err = errors.New("registry policy requires a registry reference matching the scanned OCI manifest digest")
		} else {
			var verified evidence.VerifiedImage
			verified, err = verifyImage(ctx, registryPolicy, registryRef)
			if err == nil {
				result.ImageVerification = &verified
			}
		}
	}
	if err == nil && *rhelCPE != "" && *db == "" {
		err = errors.New("RHEL product CPE selection requires --db")
	}
	if err == nil && *db != "" {
		var productCPEs []string
		if *rhelCPE != "" {
			for value := range strings.SplitSeq(*rhelCPE, ",") {
				productCPEs = append(productCPEs, strings.TrimSpace(value))
			}
		}
		err = scan.MatchAdvisoriesContext(ctx, &result, scan.AdvisoryOptions{Path: *db, PublicKey: *dbKey, Signature: *dbSignature, ReleasePolicy: *dbTrust, MaxAge: *dbMaxAge, RHELProductCPEs: productCPEs,
			RiskContext: scan.RiskContext{InternetFacing: *internetFacing, Production: *production},
		})
	}
	if err == nil && goCalls.Path != "" {
		err = scan.ApplyGovulncheck(&result, goCalls)
	}
	if err == nil && pythonTool != "" {
		err = scan.ApplyPythonReachability(ctx, root, pythonTool, &result)
	}
	if err == nil && runtimeFile.Path != "" {
		err = scan.ApplyRuntimeObservation(&result, runtimeFile)
	}
	if err == nil && *vexFile != "" {
		err = scan.ApplyOpenVEX(&result, *vexFile)
	}
	if err == nil && *ignoreFile != "" {
		err = scan.ApplyIgnoreFile(&result, *ignoreFile)
	}
	if err == nil && *waivers != "" {
		err = scan.ApplyWaivers(&result, *waivers, time.Now())
	}
	if err != nil {
		fmt.Fprintf(stderr, "sentra: %q\n", err.Error())
		return 2
	}
	scan.MapIaCControls(&result)
	regoAllowed := true
	if *regoPolicy != "" || *opaExecutable != "" {
		regoAllowed, err = evaluateRego(ctx, *opaExecutable, *regoPolicy, result)
		if err != nil {
			fmt.Fprintf(stderr, "sentra: %q\n", err.Error())
			return 2
		}
	}
	pluginAllowed := true
	if *pluginName != "" || *pluginCatalog != "" || *pluginKey != "" || *pluginAttestation != "" {
		pluginAllowed, err = runSignedPlugin(ctx, *pluginName, *pluginCatalog, *pluginKey, *pluginAttestation, result)
		if err != nil {
			fmt.Fprintf(stderr, "sentra: %q\n", err.Error())
			return 2
		}
	}
	if *format != "json" && *format != "table" && result.SkippedLarge > 0 {
		fmt.Fprintf(stderr, "sentra: skipped %d oversized files\n", result.SkippedLarge)
	}
	if *format != "json" && *format != "table" && result.SkippedComponents > 0 {
		fmt.Fprintf(stderr, "sentra: skipped %d unsupported or unversioned SBOM components\n", result.SkippedComponents)
	}
	if result.UnsupportedAdvisoryRanges > 0 {
		fmt.Fprintf(stderr, "sentra: advisory database contains %d unsupported ranges; matching uses supported ranges and exact versions\n", result.UnsupportedAdvisoryRanges)
	}
	if *format == "template" {
		err = renderTemplate(stdout, *templateFile, result)
	} else {
		err = writeReport(stdout, *format, result)
	}
	if err != nil {
		fmt.Fprintf(stderr, "sentra: %q\n", err.Error())
		return 2
	}
	if !regoAllowed || !pluginAllowed || (*failOnSecret && len(result.Findings) != 0) || (*failOnVulnerability && result.HasUnwaivedVulnerabilities()) ||
		(*failOnMisconfiguration && result.HasUnwaivedMisconfigurations()) {
		return 1
	}
	return 0
}

func runEvidence(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("sentra "+args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	key := flags.String("key", "", "Ed25519 private PKCS#8 PEM key")
	var attestation string
	if args[0] == "verify-attestation" {
		flags.Lookup("key").Usage = "trusted Ed25519 public PEM key"
		flags.StringVar(&attestation, "attestation", "", "DSSE envelope to verify")
	}
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 1 || *key == "" || (args[0] == "verify-attestation" && attestation == "") {
		fmt.Fprintln(stderr, "Expected key options and one report file.")
		return 2
	}
	var err error
	if args[0] == "attest" {
		err = evidence.Sign(stdout, flags.Arg(0), *key, time.Now())
	} else {
		err = evidence.Verify(flags.Arg(0), *key, attestation)
	}
	if err != nil {
		fmt.Fprintf(stderr, "sentra: %q\n", err.Error())
		return 2
	}
	return 0
}

func runServer(ctx context.Context, args []string, stderr io.Writer) int {
	var config ingest.Config
	flags := flag.NewFlagSet("sentra serve", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&config.Listen, "listen", "127.0.0.1:8443", "TLS listen address")
	flags.StringVar(&config.Cert, "tls-cert", "", "server TLS certificate PEM")
	flags.StringVar(&config.Key, "tls-key", "", "server TLS private key PEM")
	flags.StringVar(&config.ClientCA, "client-ca", "", "trusted client CA PEM")
	flags.StringVar(&config.Tokens, "tokens", "", "JSON map of tenant IDs to token hashes")
	flags.StringVar(&config.RuntimeKeys, "runtime-keys", "", "require signed runtime captures using tenant and host key mappings")
	flags.StringVar(&config.ReportKeys, "report-keys", "", "require report attestations using a JSON map of tenant IDs to public key files")
	flags.StringVar(&config.Directory, "store", "", "private directory for immutable reports")
	flags.StringVar(&config.SAMLFile, "saml-config", "", "trusted tenant SAML and SCIM configuration")
	flags.StringVar(&config.TrendDSNFile, "trend-postgres-dsn-file", "", "optional separate PostgreSQL backend for project time-series data")
	flags.BoolVar(&config.TrendTimescale, "trend-timescale", false, "store separate project trends in a TimescaleDB hypertable")
	flags.StringVar(&config.ProjectS3, "project-s3", "", "S3-compatible project report storage configuration")
	flags.StringVar(&config.ProjectObjects, "project-objects", "", "private content-addressed directory for project report bodies")
	flags.StringVar(&config.ProjectsFile, "projects", "", "organization, team, and project configuration for PostgreSQL")
	flags.StringVar(&config.SSOFile, "oidc-config", "", "trusted tenant OIDC and SCIM configuration")
	flags.StringVar(&config.PostgresDSNFile, "postgres-dsn-file", "", "trusted file containing a PostgreSQL DSN")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 || config.Cert == "" || config.Key == "" || config.ClientCA == "" || config.Tokens == "" || (config.Directory == "") == (config.PostgresDSNFile == "") {
		fmt.Fprintln(stderr, "Ingestion requires --tls-cert, --tls-key, --client-ca, --tokens and one of --store or --postgres-dsn-file.")
		return 2
	}
	if err := ingest.Serve(ctx, config); err != nil {
		fmt.Fprintf(stderr, "sentra: %q\n", err.Error())
		return 2
	}
	return 0
}

func runSync(ctx context.Context, args []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("sentra sync-db", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configFile := flags.String("config", "", "trusted JSON advisory sync configuration")
	interval := flags.Duration("refresh-interval", 0, "repeat refresh attempts at this interval until stopped")
	history := flags.String("rhel-csaf-history", "", "Linux path to persistent Red Hat CSAF/VEX discovery history")
	replay := flags.Bool("rhel-csaf-replay", false, "rebuild the snapshot from local Red Hat history without fetching Red Hat data")
	liveBatch := flags.Int("rhel-csaf-live-batch", 0, "changed documents per feed per sync with persistent history")
	backfillBatch := flags.Int("rhel-csaf-backfill-batch", 0, "historical documents per feed per sync (defaults to discovery limit)")
	backfill := flags.Int("rhel-csaf-backfill-year", 0, "backfill active Red Hat CSAF and VEX documents by advisory or CVE identifier year")
	discover := flags.Int("rhel-csaf-discover", 0, "discover up to this many recently changed documents per Red Hat CSAF and VEX index")
	output := flags.String("output", "", "path to the local advisory snapshot")
	archiveDir := flags.String("archive-dir", "", "read NAME.zip files from this directory without networking")
	ecosystems := flags.String("ecosystems", "npm,Go", "comma-separated OSV ecosystems, or empty for vendor-only sync")
	jsrURL := flags.String("jsr-feed-url", "", "trusted HTTPS URL for a JSR OSV ZIP")
	jsrDigest := flags.String("jsr-feed-sha256", "", "optional pinned SHA-256 for the JSR ZIP")
	csafIDs := flags.String("rhel-csaf-ids", "", "download selected Red Hat RHSA and CVE documents, comma-separated")
	csafDirectory := flags.String("rhel-csaf-dir", "", "read trusted local Red Hat CSAF and VEX JSON documents")
	rpmVendors := flags.String("rpm-vendors", "", "comma-separated vendor release feeds, for example fedora:44,rhel:9,almalinux:9")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if (*output == "" && *configFile == "") || flags.NArg() != 0 || *interval < 0 {
		fmt.Fprintln(stderr, "Usage: sentra sync-db (--output PATH | --config PATH) [--ecosystems npm,Go] [--rpm-vendors fedora:44,rhel:9] [--rhel-csaf-dir DIR] [--rhel-csaf-ids RHSA-2022:8832,CVE-2022-43548] [--jsr-feed-url URL] [--rhel-csaf-discover N] [--rhel-csaf-history PATH] [--rhel-csaf-replay] [--rhel-csaf-live-batch N] [--rhel-csaf-backfill-year YYYY] [--rhel-csaf-backfill-batch N] [--refresh-interval DURATION]")
		return 2
	}
	var names, vendors, documents []string
	if strings.TrimSpace(*ecosystems) != "" {
		names = strings.Split(*ecosystems, ",")
		for index := range names {
			names[index] = strings.TrimSpace(names[index])
		}
	}
	if strings.TrimSpace(*rpmVendors) != "" {
		vendors = strings.Split(*rpmVendors, ",")
		for index := range vendors {
			vendors[index] = strings.TrimSpace(vendors[index])
		}
	}
	if strings.TrimSpace(*csafIDs) != "" {
		for id := range strings.SplitSeq(*csafIDs, ",") {
			documents = append(documents, strings.TrimSpace(id))
		}
	}
	options := scan.SyncOptions{Output: *output, Ecosystems: names, ArchiveDir: *archiveDir, RPMVendors: vendors, RHELCSAFDir: *csafDirectory,
		RHELCSAFIDs: documents, RHELCSAFDiscover: *discover, RHELCSAFHistory: *history, RHELCSAFReplay: *replay, RHELCSAFLiveBatch: *liveBatch, RHELCSAFBackfillYear: *backfill, RHELCSAFBackfillBatch: *backfillBatch, JSRFeedURL: *jsrURL, JSRFeedSHA256: *jsrDigest}
	var err error
	if *configFile != "" {
		var overrides bool
		flags.Visit(func(f *flag.Flag) {
			if f.Name != "config" && f.Name != "refresh-interval" {
				overrides = true
			}
		})
		if overrides {
			fmt.Fprintln(stderr, "Use --config with --refresh-interval or supply individual sync options.")
			return 2
		}
		options, err = scan.ReadSyncConfig(*configFile)
	}
	if err == nil {
		if *interval > 0 {
			err = scan.RefreshAdvisories(ctx, options, *interval, func(err error) {
				fmt.Fprintf(stderr, "sentra: advisory refresh failed: %q\n", err.Error())
			})
		} else {
			err = scan.SyncAdvisories(ctx, options)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "sentra: %q\n", err.Error())
		return 2
	}
	return 0
}

func runSBOMDiff(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("sentra sbom-diff", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var before, after scan.AdvisoryOptions
	flags.StringVar(&before.Path, "before-db", "", "previous advisory snapshot")
	flags.StringVar(&after.Path, "after-db", "", "current advisory snapshot")
	flags.StringVar(&before.PublicKey, "before-key", "", "previous snapshot's trusted hex Ed25519 public key")
	flags.StringVar(&after.PublicKey, "after-key", "", "current snapshot's trusted hex Ed25519 public key")
	flags.StringVar(&before.Signature, "before-signature", "", "previous snapshot's detached signature")
	flags.StringVar(&after.Signature, "after-signature", "", "current snapshot's detached signature")
	rhelCPE := flags.String("rhel-product-cpe", "", "explicit RHEL product or add-on repository CPE, comma-separated")
	gate := flags.Bool("fail-on-added", false, "exit with status 1 when the new snapshot adds a match")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 1 || before.Path == "" || after.Path == "" ||
		(before.PublicKey == "") != (before.Signature == "") || (after.PublicKey == "") != (after.Signature == "") {
		fmt.Fprintln(stderr, "Expected an SBOM and both database paths. Signature verification requires the key and signature for that database.")
		return 2
	}
	if *rhelCPE != "" {
		for value := range strings.SplitSeq(*rhelCPE, ",") {
			before.RHELProductCPEs = append(before.RHELProductCPEs, strings.TrimSpace(value))
		}
		after.RHELProductCPEs = before.RHELProductCPEs
	}
	delta, err := scan.CompareSBOM(ctx, flags.Arg(0), before, after)
	if err == nil {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		err = encoder.Encode(delta)
	}
	if err != nil {
		fmt.Fprintf(stderr, "sentra: %q\n", err.Error())
		return 2
	}
	if *gate && len(delta.Added) > 0 {
		return 1
	}
	return 0
}

func runRelease(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("sentra "+args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	filename := flags.String("policy", "", "trusted JSON release policy")
	var output string
	var executable bool
	if args[0] == "install-release" {
		flags.StringVar(&output, "output", "", "destination to replace atomically after verification")
		flags.BoolVar(&executable, "executable", false, "make the installed artifact owner-executable")
	}
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *filename == "" || flags.NArg() != 1 || (args[0] == "install-release" && output == "") {
		fmt.Fprintln(stderr, "Expected a policy and one artifact. Installation also requires --output.")
		return 2
	}
	policy, err := evidence.ReadReleasePolicy(*filename)
	if err == nil {
		var verified evidence.VerifiedRelease
		if output == "" {
			verified, err = evidence.VerifyRelease(ctx, flags.Arg(0), policy)
		} else {
			verified, err = evidence.InstallRelease(ctx, flags.Arg(0), output, policy, executable)
		}
		if err == nil {
			err = json.NewEncoder(stdout).Encode(verified)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "sentra: %q\n", err.Error())
		return 2
	}
	return 0
}

func runRuntime(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("sentra runtime", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var options runtimeobs.Options
	flags.BoolVar(&options.HashLibraries, "hash-libraries", false, "hash on-disk executable ELF library mappings")
	flags.IntVar(&options.PID, "pid", 0, "PID in this Linux process namespace")
	flags.StringVar(&options.Mode, "mode", "ebpf", "observation mode: ebpf or proc")
	flags.DurationVar(&options.Duration, "duration", 5*time.Second, "capture duration of 1 to 300 whole seconds")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "Usage: sentra runtime --pid PID [--mode ebpf|proc] [--duration 5s]")
		return 2
	}
	observation, err := runtimeobs.Observe(ctx, options)
	if err == nil {
		err = json.NewEncoder(stdout).Encode(observation)
	}
	if err != nil {
		fmt.Fprintf(stderr, "sentra: %q\n", err.Error())
		return 2
	}
	return 0
}

func runReachability(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("sentra reachability", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var options scan.GoReachabilityOptions
	flags.StringVar(&options.Tool, "tool", "govulncheck", "trusted govulncheck executable")
	flags.StringVar(&options.Database, "vulndb", "", "local Go vulnerability database directory")
	timeout := flags.Duration("timeout", 5*time.Minute, "maximum source analysis duration")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 1 || options.Database == "" || *timeout <= 0 {
		fmt.Fprintln(stderr, "Usage: sentra reachability --vulndb DIRECTORY [--tool GOVULNCHECK] GO_SOURCE_ROOT")
		return 2
	}
	options.SourceRoot = flags.Arg(0)
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	data, err := scan.RunGoReachability(ctx, options)
	if err == nil {
		_, err = stdout.Write(data)
	}
	if err != nil {
		fmt.Fprintf(stderr, "sentra: %q\n", err.Error())
		return 2
	}
	return 0
}

func verifyImage(ctx context.Context, policyPath, reference string) (evidence.VerifiedImage, error) {
	policy, err := evidence.ReadReleasePolicy(policyPath)
	if err != nil {
		return evidence.VerifiedImage{}, err
	}
	return evidence.VerifyRegistryImage(ctx, reference, policy)
}

func runVerifyImage(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("sentra verify-image", flag.ContinueOnError)
	flags.SetOutput(stderr)
	policy := flags.String("policy", "", "trusted JSON keyless image policy")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *policy == "" || flags.NArg() != 1 {
		fmt.Fprintln(stderr, "Usage: sentra verify-image --policy POLICY REGISTRY/REPOSITORY@sha256:DIGEST")
		return 2
	}
	result, err := verifyImage(ctx, *policy, flags.Arg(0))
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintf(stderr, "sentra: %q\n", err.Error())
		return 2
	}
	return 0
}
