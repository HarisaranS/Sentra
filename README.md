# Sentra

Sentra scans software dependencies, artifacts, secrets, and infrastructure. It also provides runtime monitoring and a self-hosted control plane.

## Build and scan

Requires Go 1.26.12 or later. Git scans also require Git.

```sh
CGO_ENABLED=0 go build -trimpath -o sentra ./cmd/sentra
./sentra --help
./sentra fs --format json ./project > /tmp/sentra-report.json
```

Replace `./project` with the directory you want to scan.

## Verify

```sh
./deploy/ci/check-release.sh
```

## Use Sentra

- [All commands and examples](USAGE.md#feature-and-command-guide)
- [Advisory updates and offline matching](USAGE.md#sync-and-match-advisories)
- [Helm deployment](USAGE.md#deploy-the-control-plane-with-helm) and [systemd services](USAGE.md#install-and-verify-systemd-services)
- [Runtime and eBPF](USAGE.md#observe-a-process-and-correlate-go-findings)
- [CI integrations](USAGE.md#run-sentra-in-ci), [SDKs](USAGE.md#use-a-project-api-sdk), and [VS Code](sdk/vscode/README.md)

## Scan from your browser

```sh
./sentra sync-db --output /tmp/sentra-advisories.json
./sentra dashboard --db /tmp/sentra-advisories.json
```

Open [Sentra Dashboard](http://127.0.0.1:8765), choose a scan type, run it, and download its CycloneDX SBOM. Use a public GitHub URL, an absolute local path, or a Kubernetes context, depending on the scan type. Omit `--db` for inventory, secret, and configuration checks without advisory matching. You can also open a local JSON report or SBOM.

For an image such as `frikky/shuffle:app_sdk`, choose **Local Docker image** or **Pull and scan Docker image**. The dashboard uses your Docker connection and removes the temporary scan archive. Pulled images stay in Docker.
