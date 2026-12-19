# Sentra

Sentra scans software dependencies, secrets, infrastructure, and release artifacts. It can match known vulnerabilities offline and export a software bill of materials (SBOM).

## Run the dashboard

From the Sentra checkout, with Go 1.26.12 or later:

```sh
CGO_ENABLED=0 go build -trimpath -o sentra ./cmd/sentra &&
./sentra sync-db --output /tmp/sentra-advisories.json &&
./sentra dashboard --db /tmp/sentra-advisories.json
```

Open [Sentra Dashboard](http://127.0.0.1:8765). Choose a target, run the scan, then download the JSON findings report or CycloneDX SBOM.

| Try | Scan inputs |
| --- | --- |
| Public GitHub repository | `https://github.com/HarisaranS/Browser_based_Parser` |
| Local Docker image | `frikky/shuffle:app_sdk` if the image is already in Docker |
| Pull and scan Docker image | `frikky/shuffle:app_sdk` to download it first |
| Live Kubernetes workloads | A context from `kubectl config get-contexts -o name` and an optional namespace |

Local file scans use absolute paths on the machine running Sentra. Git scans require Git. Direct image scans require access to Docker. The default advisory sync covers npm and Go. See the [feed guide](USAGE.md#sync-and-match-advisories) for other ecosystems. Run `./sentra dashboard` for scans without advisory matching.

Live Kubernetes scans use the kubeconfig and read permissions of the dashboard process. Choose a namespace, leave it blank to use the context default, or select **All namespaces**. Sentra lists workloads without changing them.

## Verify live eBPF

On a Linux host with `bpftrace`, syscall tracepoints, and working `sudo`, run this from the checkout. It builds the test as your user and elevates only the test process.

```sh
(
  sentra_ebpf_dir="$(mktemp -d /tmp/sentra-ebpf.XXXXXX)" || exit 1
  trap 'rm -rf -- "$sentra_ebpf_dir"' EXIT
  go test -c -o "$sentra_ebpf_dir/runtimeobs.test" ./internal/runtimeobs &&
    sudo -- env -u SENTRA_LIVE_EBPF_HELPER SENTRA_LIVE_EBPF_TEST=1 \
      "$sentra_ebpf_dir/runtimeobs.test" -test.run '^TestLiveEBPFFileBackedMmap$' -test.count=1 -test.v
)
```

A pass confirms the tracer captured file-backed executable mappings from the test process.

## CLI and deployment

```sh
./sentra --help
./sentra fs --format json . > /tmp/sentra-report.json
./deploy/ci/check-release.sh
```

The release check runs Go tests, vet, a build, and CLI and CI smoke tests.

- [Scan commands, policy, and SBOMs](USAGE.md#feature-and-command-guide)
- [Helm](USAGE.md#deploy-the-control-plane-with-helm), [systemd](USAGE.md#install-and-verify-systemd-services), and [runtime monitoring with the privileged Linux eBPF smoke test](USAGE.md#observe-a-process-and-correlate-go-findings)
- [CI integrations](USAGE.md#run-sentra-in-ci), [SDKs](USAGE.md#use-a-project-api-sdk), and [VS Code](sdk/vscode/README.md)
