# Sentra usage guide

Sentra is a Go supply-chain scanner with an offline CLI, runtime agents, and a self-hosted control plane. The scanner, agent, and control plane build as one executable.

## Feature and command guide

| Task | Commands | Instructions |
| --- | --- | --- |
| Scan source and Git changes | `fs`, `repo`, `staged`, `changes` | [Scan local artifacts](#scan-local-artifacts) |
| Scan deployed artifacts and infrastructure | `rootfs`, `image`, `archive`, `rpm`, `vm`, `mobile`, `binary`, `iac`, `kubernetes` | [Artifact scans](#scan-local-artifacts), [Kubernetes](#scan-kubernetes-workloads) |
| Manage advisories and SBOMs | `sync-db`, `import-osv`, `sbom`, `sbom-diff` | [Advisory matching](#sync-and-match-advisories), [SBOM export](#export-an-sbom-with-its-dependency-graph) |
| Apply policies and exceptions | Scan flags for Rego, OpenVEX, waivers, ignores, custom rules, and plugins | [Rego](#gate-scans-with-rego), [OpenVEX](#import-an-openvex-assessment), [Waivers](#apply-local-finding-waivers), [Ignore rules](#exclude-findings-with-a-local-ignore-file), [Secret rules](#use-custom-secret-rules), [Plugins](#run-a-signed-webassembly-policy-plugin) |
| Sign and verify artifacts | `attest`, `verify-attestation`, `verify-release`, `install-release`, `verify-image` | [Reports](#sign-and-verify-reports), [Releases and images](#verify-and-install-signed-releases) |
| Observe runtime and assess reachability | `runtime`, `runtime-fleet`, `library-inventory`, `runtime-correlate`, `reachability`, `agent` | [Runtime evidence](#observe-a-process-and-correlate-go-findings), [Continuous agents](#run-a-continuous-agent) |
| Remediate and notify | `remediation-plan`, `remediation-npm`, `remediation-apply`, `github-publish`, `ticket-publish`, `webhook-publish`, `webhook-dispatch` | [Remediation](#prepare-and-apply-remediation), [Webhooks](#deliver-waiver-re-review-reminders) |
| Operate the control plane and marketplace | `serve`, `plugin-market` | [Console](#operate-the-web-console), [Helm deployment](#deploy-the-control-plane-with-helm), [Marketplace](#operate-a-managed-marketplace) |
| Integrate Sentra | Go, Python, and TypeScript SDKs, GitHub Actions, GitLab CI, and VS Code | [SDKs](#use-a-project-api-sdk), [CI](#run-sentra-in-ci), [VS Code](#scan-from-vs-code) |

## Build

Use Go 1.26.12 or later. The staged scanner also needs Git.

```sh
CGO_ENABLED=0 go build -trimpath -o sentra ./cmd/sentra
go test ./...
```

For a source snapshot with incomplete Git metadata, add `-buildvcs=false`.

Run `deploy/ci/check-release.sh` to run tests and vet, build the release binary, and smoke-test a local scan.

## Run your first scan

After building the binary from the repository root, scan a local project and save the inventory as JSON. Replace `./project` with your project directory.

```sh
./sentra --help
./sentra fs --format json ./project > /tmp/sentra-report.json
```

Add `--db /path/to/advisories.json` to match inventory against a local advisory snapshot. The [advisory instructions](#sync-and-match-advisories) explain how to create one. With a findings gate enabled, exit code 1 means the gate failed and the report is still available. Exit code 2 means the scan or configuration failed.

## Scan local artifacts

```sh
./sentra fs --format sarif --fail-on-secret --fail-on-misconfig ./project > /tmp/sentra.sarif
./sentra rootfs --format cyclonedx ./unpacked-rootfs > /tmp/rootfs.bom.json
./sentra image --ref app:test --format json ./saved-image.tar
./sentra staged --fail-on-secret --fail-on-misconfig ./repo
./sentra changes --from main --to HEAD --fail-on-misconfig ./repo
./sentra binary --format cyclonedx ./go-executable
```

- `fs` scans local source trees. It inventories npm v1–v3 locks, versioned Go modules from `vendor/modules.txt`, installed Python `.dist-info/METADATA` records, Python `pylock.toml`, crates.io crates in `Cargo.lock`, and Composer lockfiles. License metadata is included when declared in a supported package record.
- `rootfs` adds installed dpkg, text-format APK, and OpenWrt opkg package inventory for an unpacked Linux root filesystem.
- `image` reads a local Docker archive, OCI archive, or OCI layout directory without extracting files. It resolves nested OCI indexes and Docker Schema 2 manifest lists, verifies manifests, configs, and layers against their SHA-256 descriptors, and scans the merged regular files after applying layer whiteouts. It also checks the selected image configuration’s environment values, entrypoint, command, and health-check arguments, and build-history commands for potential credentials. It reports an explicit root runtime user for Linux images. Gzip and Zstandard image archives are staged in a temporary file with an 8 GiB expanded-size limit and scanned without extracting members.
- `staged` scans Git blobs for added, modified, or type-changed regular files in the index. It works on the staged snapshot, including when the working tree has further edits. It scans each changed lockfile in full and inventories supported package archives under the same scan limits as a full tree scan. `changes` does the same between two committed Git revisions and can be called from CI or a pre-push hook.
- `binary` reads build information from a local Go executable. It inventories versioned dependencies and the Go standard library without running the executable. Local replacements and unversioned modules are excluded.
- `sbom` reads CycloneDX 1.4–1.7 JSON or XML and SPDX 2.2/2.3 JSON or tag-value for offline vulnerability matching. SBOM input may be compressed with gzip or Zstandard. Sentra accepts supported versioned package URLs and Sentra ecosystem properties in CycloneDX. Reports count skipped unsupported or unversioned components.

Credential checks cover private-key headers, GitHub token formats, and AWS access key IDs. Findings carry locations and rules. Kubernetes JSON and multi-document YAML checks cover Pods, selected workloads, and Lists. They flag shared host namespaces, hostPath volumes, privileged mode, explicit privilege escalation, and explicit UID 0. Scan rendered manifests for Helm projects. Terraform plan JSON checks flag explicitly public RDS instances, disabled RDS/EBS encryption, and disabled S3 public-access blocking settings. Use `iac` for Terraform HCL, Terraform JSON configuration and plans, and CloudFormation. Use `--rego-policy` with a trusted OPA v1 executable to apply a custom policy.

The source walk skips descendant symlinks, `.git`, and `node_modules`. The `fs` target separately inventories installed npm manifests for discovered pnpm workspace members, including their configured virtual stores and workspace exclusions. Credential scanning skips files containing NUL bytes. Source files are limited to 1 MiB and lockfiles to 16 MiB. A malformed, unsupported, or oversized npm lockfile fails the scan. Scan stable local inputs and write reports outside scanned directories.

Output formats are `table`, `json`, `sarif`, `cyclonedx`, and `spdx`. SPDX 2.3 JSON exports the package inventory. CycloneDX includes the package inventory and any matched advisories. A CI gate returns status 1 after writing the report when its finding type is present. Usage, scan, trust, and output errors return status 2.

### Scan a committed tree or infrastructure only

```sh
./sentra repo --ref HEAD --format json ./repository
./sentra iac --fail-on-misconfig ./manifests
./sentra iac --fail-on-misconfig ./infra/main.tf
./sentra fs --format template --template-file ./report.tmpl ./project
```

Standalone ZIP scans inventory legacy Python source distributions when the archive filename, its top-level metadata path, and the declared package name and version agree.

Full filesystem and committed-tree scans inventory recognized package archives under a shared entry and expansion budget. The repository scanner reads only regular blobs from the selected local commit. It ignores worktree changes and skips submodules and symbolic links. Committed trees inventory tracked pnpm workspace members and installed package manifests. When an npm manifest or workspace configuration is added, modified, or deleted, `staged` and `changes` include the selected snapshot’s installed npm inventory, including tracked member-local virtual stores. The IaC-only scanner checks Kubernetes and CloudFormation templates in JSON and YAML, plus Terraform HCL, Terraform JSON configuration, and Terraform JSON plans. Terraform source checks inspect literal boolean properties without evaluating variables, providers, or modules. CloudFormation checks explicit RDS public access and encryption settings, EBS encryption, and S3 public-access block flags, explicitly suspended S3 bucket versioning, and explicitly disabled RDS instance or cluster deletion protection. Intrinsic expressions are left unresolved. The template receives the collected `.Packages`, `.Findings`, `.Vulnerabilities`, `.Misconfigurations`, and `.Licenses`, with a bounded output size. Use a trusted local template. For example, `{{range .Packages}}{{println .Name .Version .License}}{{end}}` shows package names, versions, and declared licenses.

Sentra inventories resolved NuGet packages from `packages.lock.json`, NuGet v3 restore graphs in `project.assets.json`, and legacy UTF-8 and UTF-16 `packages.config` manifests and registry-origin RubyGems entries from `Gemfile.lock` when the source block uses only `https://rubygems.org`. NuGet and RubyGems OSV advisory imports currently match explicit affected versions and count unsupported ranges. Restore graphs containing NuGet error diagnostics fail the scan because their package inventory may be incomplete. Filesystem, rootfs, tar, CPIO, ZIP, Docker, and OCI scans inventory installed packages from a NuGet global packages cache. The scan matches each extracted `.nuspec` to its ID and version directory and looks for NuGet’s `.nupkg.metadata` extraction marker. When a matching copy of the archive also exists, the inventory keeps the installed manifest as its source. Filesystem, rootfs, archive, container image, and Git JSON reports include `nuget_cache_roots` for populated caches discovered from `NuGet.Config` and literal assignments in the scanned `/etc/environment`. Container scans use the merged filesystem after applying whiteouts. The Git targets use tracked regular files from the selected snapshot. Staged and commit-diff scans refresh the NuGet cache inventory when the change touches a cache manifest, extraction marker, `NuGet.Config`, or `etc/environment`. NuGet names and versions are normalized before matching. These inventories also round-trip through supported SBOM formats. Full source scans inventory explicit SPDX license headers from the first 40 lines of text files in JSON and table reports. License headers are recorded as declarations.

Sentra also inventories resolved Maven coordinates from Gradle's `gradle.lockfile`, `buildscript-gradle.lockfile`, and legacy per-configuration files in `gradle/dependency-locks/`. Maven advisory imports match exact affected versions and count unsupported ranges. Sentra reads the lockfile without running Gradle.

Sentra inventories pnpm lockfile versions 5.4, 6.0, and 9.0 from their package records, including both documents of a split v9 lockfile. It matches integrity-bearing npm coordinates and skips explicit tarball, Git, and directory resolutions. The scanner reads the lockfile without running pnpm.

### Scan ZIP and JVM artifacts

Run `sentra archive --format json ./release.jar` or point the command at a ZIP deployment bundle. The scanner reads regular entries in place and applies the existing file analyzers. Maven coordinates are read from matching `META-INF/maven/<group>/<artifact>/pom.properties` records, including records under `WEB-INF/classes` and `BOOT-INF/classes`. Nested JAR, WAR, and EAR entries are scanned recursively up to three levels and share the entry and expansion budgets, and their paths appear in findings and package sources. Standard `requirements.txt` files contribute unconditional exact Python pins. Includes, direct URLs, version ranges, and environment markers remain outside that inventory.

CloudFormation findings cover explicitly public RDS clusters and explicitly disabled encryption for clusters without a restore or replication reference. Those findings carry AWS Control Tower CT.RDS.PR.29 and CT.RDS.PR.16 references, respectively.

### Scan deployment archives

The `archive` target scans ZIP and Java JAR, WAR, and EAR artifacts, uncompressed tar and tar compressed with gzip, bzip2, XZ, or Zstandard without extracting files. Tar scans include recognized root filesystem package databases, nested Java archive and Python wheel metadata, and Python source distribution metadata whose `PKG-INFO` matches its top-level project and version directory. Python inventory recognizes legacy `.egg-info` metadata and standalone ZIP-format `.egg` packages. Standalone and nested NuGet `.nupkg` and `.snupkg` archives provide package ID, version, and declared license from their UTF-8 or UTF-16 root `.nuspec` manifest. Debian `.deb`, `.udeb`, and `.ddeb` packages provide the binary package name, version, and architecture from their control metadata. OpenWrt `.ipk` packages provide opkg identity and architecture. The archive target also accepts standalone RPMs through the existing RPM header scanner. XZ-compressed archives require the `xz` executable. npm tarballs provide public package identity and license from `package/package.json`. Cargo `.crate` archives provide package identity and declared license from their root `Cargo.toml`. RubyGem `.gem` archives provide package identity and a single declared license from their metadata without loading Ruby objects or running package code. Alpine APK v2 archives provide package identity, architecture, and license from the control segment. The scanner also inventories standalone newc and CRC CPIO archives, including gzip, bzip2, XZ, LZMA, and Zstandard variants. LZMA-compressed tar archives are also supported through the host xz executable. Standalone SquashFS filesystem artifacts use the Linux VM inventory reader and require unsquashfs. Standalone Debian packages use the generic `deb` ecosystem because the artifact alone cannot establish its distribution release.

Conda inventory reads format 2 `.conda` packages, legacy Conda `.tar.bz2` packages, and installed `conda-meta/*.json` metadata.

```sh
./sentra archive --format json ./build.tar.zst
./sentra archive --format json ./Library.1.2.3.nupkg
```

### Scan VM disks and mobile artifacts

```sh
./sentra vm --format json ./root.ext4
./sentra vm --format json ./root.xfs
./sentra vm --format json ./root.btrfs
./sentra vm --dump-erofs /usr/bin/dump.erofs --format json ./root.erofs
./sentra rpm --format json ./application.rpm
./sentra mobile --format json ./application.aab
./sentra mobile --aapt2 /usr/bin/aapt2 --format json ./application.apk
```

The VM target inventories Debian, Alpine, and RPM package databases from ext2, ext3, ext4, SquashFS, EROFS, XFS, and Btrfs. The supported VM filesystems also inventory distroless Debian status fragments when the standard package database is absent. It accepts standalone filesystems, raw MBR and GPT disks with 512-byte logical sectors, standalone QCOW2 v2/v3 images, and standalone monolithic sparse and stream-optimized VMDK images with an inline grain directory. The scanner opens originals read-only and uses temporary files for conversion and extraction. Install trusted e2fsprogs, util-linux, and QEMU tools at `/usr/sbin/debugfs`, `/usr/sbin/sfdisk`, and `/usr/bin/qemu-img`, respectively. `--debugfs` accepts an alternate absolute path. Wrapped input size, wrapped virtual disk size, and cumulative partition extraction each have a 2 GiB limit. The wrapped formats supported here exclude backing chains, external extents, and encryption. SquashFS requires `/usr/bin/unsquashfs`. EROFS requires `dump.erofs` with `--cat` and `--ls` support. Set `--dump-erofs` to its absolute path when it is installed elsewhere.

XFS and Btrfs require a working libguestfs installation with `/usr/bin/guestfish`, its appliance, and QEMU. Use `--guestfish` for another trusted absolute path. Sentra stages each filesystem, then mounts it read-only inside a network-disabled helper appliance with log replay disabled. It reads only known OS inventory paths. Btrfs scanning covers single-device filesystems and checks the default volume and the conventional `root` and `@` paths. Each staged XFS or Btrfs filesystem shares the 2 GiB input limit.

The supported VM filesystems also inventory installed npm packages under conventional application and global `node_modules` paths. The scan reads matching manifests, including scoped and nested installs and pnpm’s default `.pnpm` virtual store, under a 2,048-directory and 16 MiB manifest budget. Sentra discovers literal `virtual-store-dir` settings in `.npmrc` at conventional application paths and at directories marked by a regular `pnpm-workspace.yaml`. Workspace discovery checks up to 128 directories, up to five levels below the filesystem root, and skips hidden directories, dependency trees, and common system directories. Sentra reads the workspace `packages` list and scans matching member installs and member-local `.npmrc` settings. It supports literal paths, component globs with POSIX character classes, recursive `**`, comma-separated brace alternatives and ranges, extglob groups (`@()`, `?()`, `+()`, `*()`, and `!()`), and `!` exclusions. Member discovery checks up to 256 directories and eight levels below workspace roots. For additional stores, pass their path inside the VM filesystem, such as `sentra vm --pnpm-store /vendor/pnpm-store disk.img`. Repeat the flag for additional stores.

VM scans inventory extracted NuGet packages from `/.nuget/packages`, `/root/.nuget/packages`, and `/home/*/.nuget/packages`. A package needs the extraction marker and a matching `.nuspec`; the scan leaves cached package archives unopened. For additional locations, pass the path inside the disk, for example `sentra vm --nuget-cache /opt/ci/nuget-packages disk.img`. Repeat the flag to scan multiple caches. Sentra also discovers literal `globalPackagesFolder` paths in project and conventional user `NuGet.Config` files. Relative paths resolve from the config directory. For a NuGet setting such as `%CACHE_ROOT%/packages`, Sentra reads literal assignments from the guest’s `/etc/environment`. Use repeatable `--nuget-env CACHE_ROOT=/opt/ci` flags to override guest values. Sentra reads no variables from the scanner host environment. An unresolved path can also be supplied directly with `--nuget-cache`.

VM scans also inventory Python packages from `pylock.toml` and named lockfiles such as `pylock.ci.toml`, plus `uv.lock`, `poetry.lock`, `Pipfile.lock`, and pinned entries in `requirements.txt` found within bounded application directory discovery. VM application discovery also covers `Cargo.lock`, `composer.lock`, installed Composer and Conda records, Go vendor manifests, RubyGems and Gradle lockfiles, Dart Pub, SwiftPM, Bun, Deno, Yarn Classic and Berry, pnpm, and the supported NuGet lock, restore, runtime, and installed cache formats.

The mobile target inventories APK, AAB, and IPA ZIP layouts. Sentra reads Android package IDs and requested permissions from text XML and AAB protobuf manifests, and bundle IDs from XML or binary IPA property lists. Supply `--aapt2` with a trusted absolute executable path to decode APK binary manifests.

### Scan RPM and dependency lockfiles

The scanner reads Composer-installed packages from `vendor/composer/installed.json` files in either Composer’s v1 array or v2 package-list format, and from `composer.lock`.

On Linux, the `rootfs`, `image`, and `vm` targets read RPM databases from `/usr/lib/sysimage/rpm` or `/var/lib/rpm` using trusted `/usr/bin/rpm`. Sentra queries a private copy of the database and its SQLite WAL when present. The installed RPM tool supplies SQLite, NDB, or read-only Berkeley DB support. The `rpm` target inventories a standalone package header without installing the package. Reported fields include epoch, version, release, architecture, declared license, and the RPM modularity label when present. JSON reports retain the full label, and CycloneDX exports preserve it through the `sentra:package:rpm_module` property. The advisory ecosystem is `rpm:<ID>:<VERSION_ID>` when installed OS metadata provides both fields, or `rpm` for standalone artifact inventory and inventories without OS identity.

Sentra inventories exact pins from public PyPI records in `uv.lock`, `Pipfile.lock`, and `poetry.lock`. Yarn Classic contributes exact npm and Yarn registry pins, and Yarn Berry contributes npm package locators. Swift Package Manager `Package.resolved` versions 1–3 contribute HTTPS repository dependencies pinned to a semantic version. Registry pins contribute canonical `scope.package-name` identities to a separate `swift-registry` inventory. Public SwiftURL advisories still apply to repository identities. Local dependencies and revision-only pins are excluded. Swift advisory matching accepts exact versions and semantic version ranges from the OSV `SwiftURL` ecosystem. Dart and Flutter `pubspec.lock` contributes exact public Pub registry pins and supports matching OSV `Pub` advisories. Published .NET `*.deps.json` manifests contribute NuGet package versions for their selected runtime target. Deno `deno.lock` versions 2, 4, and 5 contribute npm inventory. Versions 4 and 5 also contribute JSR pins. The npm feed matches npm entries from Deno and Bun’s `bun.lock` text format. Explicitly scoped JSR advisory records match JSR entries.

CloudFormation scans also map explicit EC2 network interface public IP assignment to AWS Control Tower CT.EC2.PR.8.

## Sync and match advisories

`sync-db` downloads the public npm and Go OSV ZIP snapshots over HTTPS. Sentra validates and normalizes both feeds before atomically replacing the local database. Failed downloads and invalid snapshots leave the previous database in place. Project contents and package lists stay local. Scans use the local file offline.

```sh
./sentra sync-db --output /tmp/advisories.json
./sentra fs --db /tmp/advisories.json --db-max-age 36h --fail-on-vulnerability ./project
```

Use `--ecosystems` to choose from `npm`, `Go`, `crates.io`, `PyPI`, `Packagist`, `NuGet`, `RubyGems`, `Maven`, `SwiftURL`, and `Pub`. The default remains npm and Go. For air-gapped builds, place the downloaded archives at `npm.zip` and `Go.zip` and use `sync-db --archive-dir DIRECTORY --output PATH`. An archive imported from disk has no verified fetch time and does not satisfy `--db-max-age`. The freshness gate measures the age of the last successful online sync.

Select RPM feeds with `--rpm-vendors`. AlmaLinux and Rocky Linux releases 8–10 use their BaseOS and AppStream repositories. Fedora releases with a published Everything x86_64 updates repository use that repository’s updateinfo. Sentra validates each gzip or zstd updateinfo payload against the size and SHA-256 published in its HTTPS repository index.

```sh
./sentra sync-db --ecosystems '' --rpm-vendors fedora:44,rhel:8,rhel:9,rhel:10 --output /tmp/rpm-advisories.json
./sentra rootfs --db /tmp/rpm-advisories.json --format json ./rootfs
```

Fedora, AlmaLinux, and Rocky Linux repository results use the applicable distribution and release, package architecture, and RPM version. A modular erratum also requires the installed package’s module name, stream, and context. Sentra gets those values from the RPM header and permits earlier module build versions within that same context.

RHEL sync uses Red Hat’s published OSV records through the OSV archive. RHEL 8 and 9 are scoped to standard BaseOS and AppStream product records. RHEL 10 is scoped to the exact installed minor release. The archive omits architecture and modular stream identity from these product records. The OSV path imports standard nonmodular ranges. Red Hat CSAF/VEX provides a separate path for modular records. Findings include a CVSS 3 base score when the archive provides a valid vector. To normalize a previously downloaded Red Hat OSV archive offline, name it `Red Hat.zip` in the directory supplied to `--archive-dir`.

For RHEL RPM advisories, including modular advisories, select Red Hat documents by RHSA or CVE ID, or import a directory of trusted Red Hat CSAF/VEX JSON files. RHSA downloads require the vendor’s published SHA-256 sidecar. VEX downloads use the public Red Hat HTTPS endpoint and contribute to the snapshot’s source digest.

```sh
./sentra sync-db --ecosystems '' --rhel-csaf-ids RHSA-2022:8832,CVE-2022-43548 --output /tmp/rhel-modular.json
./sentra sync-db --ecosystems '' --rhel-csaf-dir ./redhat-documents --output /tmp/rhel-modular.json
```

Sentra follows CSAF component relationships to the RHEL product and binary RPM. Fixed records require an exact binary architecture and RPM version. Unversioned binary packages declared known affected in VEX apply across the supported binary architectures. Architecture-specific fixes and known-not-affected statuses keep their narrower scope. Modular RPMs also require a matching module name, stream, and context. Source RPMs and ambiguous modular records are skipped. Imports from a local CSAF directory carry no online freshness timestamp.

Extended-support advisories require explicit product evidence from the scanned system’s repositories or Red Hat metadata. Pass the advisory’s EUS, E4S, AUS, or TUS CPE with `--rhel-product-cpe` when scanning or comparing an SBOM. Sentra matches that CPE only to an RPM from the same installed minor release. When a supported extended product is selected for a release, the vendor results for that release are scoped to the selected CPE.

```sh
./sentra rootfs --db /tmp/rhel.json --rhel-product-cpe 'cpe:/a:redhat:rhel_eus:8.4::appstream' /path/to/rootfs
```

Automate JSR matching with an approved HTTPS endpoint that publishes an OSV-shaped ZIP of JSR records. Each record identifies `affected[].package.ecosystem` as `JSR` and uses a scoped name such as `@scope/package`. Sentra supports exact versions and SemVer ranges. An optional `--jsr-feed-sha256` pins the archive digest. Remote archive contents are validated before the snapshot is replaced.

```sh
./sentra sync-db --ecosystems '' --jsr-feed-url https://advisories.example.org/JSR.zip --output /tmp/jsr-advisories.json
```

For offline JSR matching, use `sentra import-osv` on trusted JSON records or `sync-db --archive-dir DIRECTORY --ecosystems JSR` on a local `JSR.zip`. Online JSR sync requires an explicitly configured feed URL.

Red Hat OSV imports handle multiple affected intervals, inclusive last-affected versions, and exclusive limits. Modular Red Hat OSV records without sufficient stream identity are counted as unsupported. RHEL 7 ELS, RHEL 10 EUS, and CodeReady Builder CSAF/VEX findings require an explicit product CPE. CodeReady Builder coverage is additive to the base RHEL product.

The CSAF/VEX source reports skipped statuses by reason and product status. For OCI findings, Sentra matches the repository and verified manifest SHA-256. Pass `--image-repository` when scanning an OCI image archive, or supply repository-qualified, digest-pinned OCI package URLs in an SBOM. A repository-qualified OCI package URL with a publisher release in an SBOM can match explicit release evidence. The repository, release, and tag qualifier must agree. This evidence stays separate from digest matches and from version ordering. A tag-only OCI package URL in an SBOM can match publisher evidence for the same repository, tag, and architecture qualifier. Sentra reports those matches separately from digest and release matches. Local archive tags do not create publisher tag identities, and rolling aliases such as latest and stable remain unresolved. Unversioned repository statuses are reported separately in JSON and table output when the repository is inventoried and its product CPE is explicitly selected with `--rhel-product-cpe`. A repository notice describes publisher evidence at product scope. It does not change vulnerability gating or declare the scanned image digest affected. For layered RPM products, pass the specific product CPE when its repositories are part of the scanned workload.

A fixed RPM missing its PURL architecture can use an explicit CSAF architecture branch or a matching binary PURL on the same relationship. Both sources must agree when present. An unqualified fix with no such evidence stays unsupported.

Sentra also checks whether a fix without architecture duplicates an explicit Red Hat binary fix for the same CVE, original product CPE, RPM name, EVR, and module. It counts a corroborated record as covered because the matching binary fix is already in the snapshot. Source RPMs cannot corroborate a binary fix.

Source RPM advisories require source-package identity. To match a standalone source RPM, use `sentra rpm --source-rpm-rhel-release 9 --db SNAPSHOT FILE.src.rpm` with the actual Red Hat release, or provide an RPM package URL with the release and `arch=src` or `arch=nosrc` in an SBOM. Source and binary architectures are matched separately.

To discover Red Hat documents automatically, pass `--rhel-csaf-discover N`. Sentra reads the published CSAF and binary-aware VEX change and active-document indexes, selects up to `N` currently active documents from each by most recent change, and combines them with any explicit IDs. It verifies RHSA checksums, records the index and document digests, and matches offline. Each refresh replaces this rolling discovery window. Add `--rhel-csaf-history PATH` on Linux to retain coverage across refreshes. The first run starts with the newest documents in each feed. Subsequent runs reuse locally digest-checked documents, fetch additions and revisions within the per-feed budget, and remove documents that disappear from Red Hat’s active indexes. The snapshot counts pending documents and omits its freshness timestamp while the backlog drains. This cache starts at the first sync’s discovery window.

Use `--rhel-csaf-backfill-year YYYY` with the same history path to load older, currently active advisories and VEX records whose RHSA or CVE identifiers name that year. This scans the active indexes even when a document is absent from the change indexes. Each run fetches up to `N` historical documents per feed in addition to its normal change budget. Use `--rhel-csaf-backfill-batch N` for larger historical batches and `--rhel-csaf-live-batch N` for larger incremental batches with persistent history. The equivalent JSON fields are `rhel_csaf_backfill_batch` and `rhel_csaf_live_batch`. Repeat the sync, or set `rhel_csaf_backfill_year` in the scheduled configuration, until `backfill_cached_documents` equals `backfill_active_documents` and `pending_backfill` is zero or omitted. Live changes can still be pending after the selected year is complete. Completed documents remain in history and follow normal updates and withdrawals after the flag is removed. History uses a small manifest plus digest-addressed files in the adjacent `.documents` directory. Existing inline histories migrate on the next successful sync. Keep both the manifest and its directory when moving or backing up a history. Each input document is limited to 64 MiB and the normalized JSON snapshot to 1.5 GiB. Total raw document storage can exceed either bound. Curated CSAF directories and RPM vendor feeds remain available for coverage outside the selected year.

```sh
./sentra sync-db --ecosystems '' --rhel-csaf-discover 12 --rhel-csaf-history /tmp/rhel-history.json --rhel-csaf-backfill-year 2022 --rhel-csaf-backfill-batch 512 --output /tmp/rhel-advisories.json
```

To reprocess cached CSAF/VEX documents without fetching Red Hat feeds, use `sync-db --ecosystems '' --rhel-csaf-history PATH --rhel-csaf-replay --output SNAPSHOT`. A replay checks each cached document digest and publishes an offline snapshot without an online freshness timestamp.

### Schedule advisory refresh

`sync-db --config PATH` reads a trusted JSON configuration. An example for a configured JSR feed is:

```json
{
  "output": "/var/lib/sentra-advisory/advisories.json",
  "jsr_feed_url": "https://advisories.example.org/JSR.zip"
}
```

Run `sentra sync-db --config /etc/sentra/advisory-sync.json --refresh-interval 6h` for an immediate refresh followed by nonoverlapping retries at six-hour intervals. A failed attempt leaves the prior snapshot available. For persistent host scheduling, the [systemd timer](deploy/systemd/sentra-advisory-sync.timer) invokes the [one-shot service](deploy/systemd/sentra-advisory-sync.service) every six hours with jitter. The service uses a dedicated `sentra-advisory` account and state directory. Set `rhel_csaf_discover` and `rhel_csaf_history` in the same configuration to refresh persistent RHEL history on the timer. Store the history under `/var/lib/sentra-advisory` so the service can write it.

To combine vendor and OSV feeds in a single snapshot, supply both `--rpm-vendors` and `--ecosystems`. A failed or invalid feed leaves the previous snapshot in place.

Populate a directory with OSV JSON records from your approved source. Import happens locally. Place the generated database outside the input directory.

```sh
./sentra import-osv ./osv-records > /tmp/advisories.json
./sentra fs --db /tmp/advisories.json --fail-on-vulnerability --format json ./project
./sentra sbom --db /tmp/advisories.json --format json /tmp/rootfs.bom.json
```

The OSV importer converts supported npm, Go, and crates.io exact versions and SemVer intervals, and exact PyPI, Packagist, NuGet, and RubyGems versions. PyPI, RubyGems, and NuGet ecosystem intervals use their respective version ordering, including PEP 440 and four-component NuGet versions. Unsupported intervals are counted and surfaced in scan reports. It skips withdrawn records and counts unsupported intervals, including Git ranges, while retaining usable exact versions. Reports display the count so partial advisory coverage is visible. Add distro-specific dpkg and APK advisories to the normalized schema independently.

```json
{
  "schema_version": 1,
  "advisories": [
    {
      "id": "EXAMPLE-001",
      "ecosystem": "npm",
      "package": "@example/library",
      "npm_ranges": [{"introduced": "1.0.0", "fixed": "1.2.3"}],
      "severity": "high",
      "cvss": 7.5,
      "epss": 0.12,
      "kev": false
    },
    {
      "id": "EXAMPLE-002",
      "ecosystem": "deb:debian:12",
      "package": "example",
      "affected_versions": ["2.0-1"],
      "severity": "medium",
      "fixed_version": "2.0-2"
    }
  ]
}
```

Use exact versions for dpkg, APK, PyPI, Packagist, NuGet, and RubyGems advisories. Alpine package ecosystems use `apk:alpine:<major.minor>` when release metadata is present. PyPI package names are normalized before matching. Use `go_ranges` for Go and `crate_ranges` for crates.io SemVer intervals. The package namespace is `deb:<ID>:<VERSION_ID>` from the scanned system’s `os-release`, or `deb` if distro metadata is missing. npm ranges use an inclusive `introduced` and an exclusive `fixed` or `limit` endpoint, or an inclusive `last_affected`. An introduced value of `0` leaves the lower bound open. RPM snapshots accept exact affected versions and `rpm_ranges` using RPM epoch-version-release ordering. Scope each RPM advisory to the scanned distro and release. Ranges use inclusive `introduced`, exclusive `fixed`, or inclusive `last_affected`. Use `0` for an open lower bound.

Matches include a triage score from available CVSS or advisory severity, EPSS, known-exploitation status, and the optional `--internet-facing` and `--production` flags. JSON reports identify the database by SHA-256. Accuracy depends on advisory coverage and freshness. A zero-match report covers the inventoried ecosystems and supplied snapshot.

Use `--db-key PUBLIC_KEY_HEX --db-signature SIGNATURE_HEX` with `--db` to enforce detached Ed25519 verification of the exact database bytes. Both files contain hexadecimal bytes. Supply the public key through a trusted channel. A signature mismatch fails before a report is written. With only `--db`, the caller is trusting the local file directly.

## Compare advisory snapshots against an existing SBOM

Keep the previous snapshot before refreshing the database. Compare it with the new snapshot against the same CycloneDX BOM to identify added, removed, or changed matches without rescanning the artifact.

```sh
./sentra sbom-diff --before-db /tmp/advisories-previous.json \
  --after-db /tmp/advisories.json --fail-on-added /tmp/rootfs.bom.json
```

A removed match means it is absent from the new snapshot for that package version. Expired, withdrawn, or unsupported advisory data can change the result independently of remediation.

## Deliver waiver re-review reminders

An authenticated tenant reader can fetch `GET /v1/waivers/reminders`. The response includes the IDs and expiry timestamps of effective waivers due within seven days. It excludes waiver reasons and finding details.

Use an operator-managed scheduler to fetch the feed with the tenant's normal API credentials, then run `sentra webhook-publish --url https://receiver.example/waivers --key webhook.key reminders.json`. The owner-only key file contains a hex-encoded 32-byte shared secret. The sender posts one event per unexpired waiver with `X-Sentra-Signature` containing the HMAC-SHA256 of the request body and a stable `Idempotency-Key`. The receiver should verify the signature and deduplicate by that key. A failed delivery exits nonzero so the scheduler can retry. The sender does not follow redirects.

### Subscribe to webhook events and schedule reminders

Create an owner-only operator configuration at `/etc/sentra/webhooks.json` with destination URLs, provider settings, signing-key files, and exact event types. The CLI never derives destinations from event payloads. Set `provider` to `slack` for a Slack incoming webhook or `teams` for a Microsoft Teams incoming webhook. Chat endpoints are secret bearer destinations, so restrict access to the configuration file. Omit `key_file` for chat providers. The default `webhook` provider continues to require an owner-only signing key.

```json
{
  "subscriptions": [
    {"url":"https://receiver.example/sentra","key_file":"/etc/sentra/webhook.key","events":["waiver.expiring","scan.completed"]},
    {"url":"https://hooks.slack.com/services/WORKSPACE/BOT/TOKEN","provider":"slack","events":["waiver.expiring","scan.completed"]}
  ],
  "waiver_feed": {
    "url":"https://sentra.example/v1/waivers/reminders",
    "token_file":"/etc/sentra/reminder.token",
    "client_certificate":"/etc/sentra/reminder.crt",
    "client_key":"/etc/sentra/reminder.key",
    "ca_file":"/etc/sentra/control-plane-ca.pem"
  }
}
```

Run `sentra webhook-dispatch --config /etc/sentra/webhooks.json event.json` to publish a local event such as `{"type":"scan.completed","id":"scan-123","data":{"status":"complete"}}`. Event data is sent to matching subscriptions. To deliver waiver reminders, omit the event file. The CLI fetches the feed using mTLS and the tenant token, and keeps those credentials out of delivery requests.

For daily reminders, create the dedicated `sentra-reminders` service account, grant it read access to the configuration and credentials, and install the `sentra-waiver-reminders.service` and `sentra-waiver-reminders.timer` units from `deploy/systemd`. Enable and start the timer with systemd. Receivers should deduplicate retries using the idempotency key.



For automatic server events, add an `audit_feed` object with the same credential fields as `waiver_feed`, use the `/v1/audit` URL, and provide a tenant credential with audit-read permission. Subscribe to exact event types such as `audit.report-uploaded`, `audit.waiver-approved`, or `audit.runtime-uploaded`. Generic webhook subscriptions receive signed JSON. Slack and Teams subscriptions receive a concise message containing the event type and event ID. Install and enable the `sentra-audit-webhooks` systemd timer, or invoke `webhook-dispatch --audit --config /etc/sentra/webhooks.json` from an external scheduler.

The audit dispatcher polls every ten minutes. The systemd service uses an owner-only checkpoint in its state directory and reads retained audit events oldest-first. Each successful page advances the checkpoint atomically. A failed page is retried on the next run, so receivers must deduplicate retries. It sends only the event type, audit ID, and storage timestamp. Receivers should deduplicate by the idempotency key. With `--state`, each run processes up to 1,000 events and resumes on the next run. A new checkpoint starts at the oldest retained event. The checkpoint is bound to the configuration bytes. Without `--state`, manual dispatch uses the one-hour lookback.

## Apply local finding waivers

Set `--waivers policy.json` to apply exact, time-limited waivers to vulnerability and misconfiguration CI gates. JSON and SARIF retain the finding and mark an active waiver. Expired waivers leave the finding eligible to fail the gate. Use a reviewed policy file and keep approvals in version control.

```json
{
  "schema_version": 1,
  "waivers": [{
    "id": "WAIVER-001",
    "approved_by": "security-team",
    "reason": "Temporary migration exception",
    "expires_at": "2027-01-15T00:00:00Z",
    "target": {
      "kind": "misconfiguration",
      "rule": "k8s-host-namespace",
      "path": "workloads/pod.yaml",
      "document": 1,
      "pointer": "/spec/hostPID"
    }
  }]
}
```

For `kind: vulnerability`, use the advisory ID as `rule` and supply the finding's exact source path, ecosystem, package, and version instead of a pointer and document.

## Sign and verify reports

Supply an Ed25519 PKCS#8 private key and distribute its corresponding public PEM key to verifiers.

```sh
./sentra attest --key report-signing.pem scan.json > scan.attestation.json
./sentra verify-attestation --key report-public.pem --attestation scan.attestation.json scan.json
```

The in-toto statement binds the exact report bytes with a SHA-256 digest and is signed in a DSSE envelope. The timestamp comes from the signer’s clock. Verification authenticates the report and signature against the supplied key. It provides no independent proof of when, where, or how the scan ran.

## Verify and install signed releases

Use separate Cosign bundles for the file signature and the SLSA v1 in-toto attestation. Provide an independently trusted ECDSA P-256 public key in the local policy. The optional `provenance_key` pins a distinct builder signing key. Relative file paths are resolved from the policy directory.

```json
{
  "key": "release.pub",
  "provenance_key": "builder.pub",
  "signature_bundle": "artifact.sigstore.json",
  "provenance_bundle": "provenance.sigstore.json",
  "builder": "https://build.example.com/sentra",
  "build_type": "https://build.example.com/go-release",
  "source_uri": "git+https://git.example.com/sentra",
  "source_digest": "gitCommit:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
}
```

```sh
./sentra verify-release --policy release-policy.json ./candidate
./sentra install-release --policy release-policy.json --output ./installed --executable ./candidate
./sentra fs --db ./signed-db.json --db-release-policy ./db-release-policy.json ./project
```

The verifier uses your pinned key for the artifact signature and the DSSE provenance signature. It checks the artifact SHA-256, SLSA predicate type, builder, build type, and exact source dependency digest. Installation verifies a private copy before publishing it atomically. Matching verifies the exact advisory database bytes it will parse. The pinned-key path works offline. Use the keyless path below for Fulcio identity, Rekor transparency proofs, and OCI signature discovery. Higher-level SLSA certification and version rollback policy remain separate concerns. The live OSV sync still relies on HTTPS and does not produce Cosign or SLSA evidence.

### Verify keyless releases and registry images

Pin a trusted Cosign CLI, a Sigstore trusted-root JSON file, the exact certificate identity, and the OIDC issuer. The optional provenance identity and issuer must be specified together. Use the same builder, build type, and source revision fields as a keyed policy. For keyless policies, an omitted `external_parameters` expects an empty object. Specify the complete expected object when the build includes external parameters.

```json
{
  "keyless": {
    "cosign": "/usr/local/bin/cosign",
    "trusted_root": "trusted_root.json",
    "identity": "https://github.com/example/sentra/.github/workflows/release.yml@refs/tags/v1.0.0",
    "issuer": "https://token.actions.githubusercontent.com"
  },
  "builder": "https://build.example.com/sentra",
  "build_type": "https://build.example.com/go-release",
  "source_uri": "git+https://git.example.com/sentra",
  "source_digest": "gitCommit:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "external_parameters": {}
}
```

For local blobs, add `signature_bundle` and `provenance_bundle` paths and use `verify-release`, `install-release`, or `--db-release-policy`. For images, Sentra asks Cosign to find the signature and SLSA attestation in the registry and requires an immutable digest. It verifies the provenance expectations against the attestation returned by Cosign.

```sh
./sentra verify-image --policy image-policy.json "$IMAGE_DIGEST_REF"
./sentra image --registry-policy image-policy.json --registry-ref "$IMAGE_DIGEST_REF" ./image-oci.tar
```

Registry verification uses the installed Cosign CLI and its registry credential helpers. The scan gate requires the validated OCI archive manifest digest to match the verified registry digest. Export the intended platform manifest for this check. A Docker save archive does not establish that digest. Sentra does not grant a SLSA build level or independently assess the build platform.

## Observe a process and correlate Go findings

```sh
./sentra runtime --pid 1234 --mode proc --duration 5s > runtime.json
./sentra runtime --pid 1234 --mode ebpf --duration 5s > runtime-ebpf.json
./sentra reachability --vulndb /path/to/go-vulndb ./go-project > calls.json
./sentra binary --db advisories.json --govulncheck calls.json \
  --runtime-evidence runtime.json --format json ./go-executable
```

- `runtime` observes one Linux process. It records the executable digest and fingerprints of executable file mappings without collecting process memory, raw paths, or mapping addresses. Proc mode samples `/proc`. eBPF mode uses a system-installed bpftrace to count successful file-backed executable mmap calls and samples mappings at the start and end. Run eBPF mode on a Linux host with access to the system mmap tracepoints and the privileges required by its bpftrace version. Failed captures return an error.
- `reachability` runs a trusted `govulncheck` using a local [Go vulnerability database directory](https://go.dev/doc/security/vuln/database), cached project modules, and the local Go toolchain with cgo disabled. Use `--tool` to select the executable. The resulting JSON records the Go toolchain and scan mode. Use evidence from the same source revision and build context as the artifact you are assessing.
- The scanner correlates a source-mode call trace using the exact advisory ID, module, and version. Package-only findings and binary symbol mentions do not get a source reachability boost. An execution observation must match the scanned Go executable by SHA-256. Execution of the artifact and static reachability are separate risk inputs. Neither establishes exploitation or proves that the vulnerable function ran. Mapping fingerprints do not yet attribute native shared libraries to package versions. To enforce attestation verification of the exact imported bytes, pair `--govulncheck-key` with `--govulncheck-attestation`, or `--runtime-key` with `--runtime-attestation`. The attestation format is the same as `sentra attest`.

For PyPI advisories with reviewed, fully qualified `python_symbols`, add `--python-reachability /usr/bin/python3` to an `fs` scan with `--db`. Sentra uses Python's isolated standard-library AST parser and does not import or execute project modules. It finds direct top-level calls after supported imports and leaves dynamic dispatch, calls inside functions, and ambiguous installed versions as unknown.

### Correlate shared libraries across nodes

Build an ownership inventory from a trusted Debian-family root filesystem. On each Linux node, supply a unique host ID and an explicit PID allowlist. The collector uses a bounded pool for eBPF captures and also offers `--mode proc`. File hashing uses the target process's filesystem root, checks the mapped device and inode, and reads the executable ELF file from disk. This path requires Linux with `openat2` support. The capture contains executable and shared-object digests, timestamps, and coverage counts.

```sh
./sentra library-inventory ./trusted-rootfs > library-owners.json
./sentra runtime-fleet --host node-a --pids 1234,5678 --mode ebpf > node-a.json
./sentra runtime-fleet --host node-b --pids 2345 --mode proc > node-b.json
./sentra runtime-correlate --inventory library-owners.json --db advisories.json node-a.json node-b.json
```

A partial capture writes its successful observations and exits with status 1. The report counts unreadable libraries, processes that hit collection limits, and hashes missing from the ownership inventory. An exact digest with multiple possible owners is listed for review and does not elevate a package finding. Only a unique owner joins to advisories. The evidence establishes that matching bytes were observed mapped, without inferring that a vulnerable symbol ran.

For signed offline transfer, run `sentra attest` on each capture to create `<filename>.attestation.json`. Supply `--host-keys hosts.json` to `runtime-correlate` to require verification against a local JSON map of host IDs to trusted Ed25519 public key paths. The default maximum capture age is 24 hours.

Pass `--fleet-policy fleet.json` with `--host-keys` to gate an acceptance run. A policy such as `{"hosts":{"node-a":2,"node-b":2},"require_mmap_events":true}` requires signed captures for exactly those hosts and two successful eBPF observations per host. Set `require_mmap_events` on a validation run with a workload expected to generate file-backed executable mappings. The CLI writes coverage and policy failures to JSON before returning status 1 for a coverage failure. Invalid configuration, signatures, and input files return status 2.

## Ingest reports

Provide a server TLS key pair, a CA for client certificates, and a JSON object mapping tenant IDs to SHA-256 hashes of independently generated bearer tokens. The store directory must be private and is created with mode 0700 if absent. Its parent must already exist.

```sh
./sentra serve --tls-cert server.pem --tls-key server-key.pem \
  --client-ca client-ca.pem --tokens tenant-token-hashes.json --store ./report-store
```

The default listener is `127.0.0.1:8443`. The service requires TLS 1.3, a verified client certificate, and a valid tenant token. Send a Sentra JSON report with `POST /v1/reports`, `Content-Type: application/json`, and `Authorization: Bearer <token>`. The response returns its content digest and a `Location` for retrieval with `GET /v1/reports/{id}`. Repeated uploads of the same bytes return the same report ID. Each token can retrieve reports only from its own tenant. This service uses local filesystem storage.

Supply `--report-keys tenant-report-keys.json` to require signed reports from every configured tenant. The file maps each tenant to its trusted Ed25519 public PEM key. Send the DSSE envelope emitted by `sentra attest` as standard base64 in the `Sentra-Attestation` request header. The service verifies the tenant key and exact request body before storing the proof and report. Retrieve the original proof at `GET /v1/reports/{id}/attestation` with the same tenant credentials.

For central runtime ingestion, supply `--runtime-keys runtime-keys.json`. Its shape is a JSON object mapping each tenant to a map of host IDs to distinct trusted Ed25519 public key files. The service accepts captures up to 24 hours old at `POST /v1/runtime-captures` with the same mTLS and bearer credentials and a base64 `Sentra-Attestation` header. Retrieve the exact capture at `GET /v1/runtime-captures/{id}` and its proof at `GET /v1/runtime-captures/{id}/attestation`. Save the proof next to the capture with the expected filename to verify it during correlation.

## Run a continuous agent

Use one agent per enrolled host. Each target has a service-maintained PID file and an expected executable SHA-256. The agent checks the digest before collecting mappings, so a reused PID for a different executable does not enter the capture.

```json
{
  "host": "node-a",
  "server": "https://sentra.example.net:8443",
  "ca": "ca.pem",
  "client_cert": "node-a.pem",
  "client_key": "node-a-key.pem",
  "token_file": "node-a.token",
  "signing_key": "node-a-signing.pem",
  "spool": "/var/lib/sentra-agent",
  "mode": "proc",
  "capture_seconds": 5,
  "interval_seconds": 30,
  "targets": [{"pid_file": "/run/example.pid", "executable_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]
}
```

```sh
./sentra agent --config /etc/sentra/agent.json --once
./sentra agent --config /etc/sentra/agent.json
```

The agent signs captures, queues them in a private directory, and sends them over mTLS with its tenant token. It retries unacknowledged captures after the configured interval. An acknowledgement must name the exact capture digest. The 32-event spool survives restarts and pauses collection while full. Captures about to exceed the server's 24-hour window are removed with a log entry. Token changes take effect on the next delivery attempt. Restart to reload target definitions, certificate material, or the signing key.

The [systemd service](deploy/systemd/sentra-agent.service) is a proc-mode example. Set its user to one that can read the selected processes and agent credentials. eBPF mode requires a separately configured privileged service on a host with accessible syscall tracepoints. Sentra does not elevate itself.

### Enroll and manage an agent remotely

Provision each host with its own client certificate from the configured mTLS CA and a locally held Ed25519 signing key. As a tenant administrator, register the host using the SHA-256 fingerprint of the DER-encoded leaf certificate and the 32 raw Ed25519 public-key bytes encoded as hex:

```http
PUT /v1/agents/node-a
Content-Type: application/json

{"certificate_sha256":"<64 hex characters>","signing_public_key":"<64 hex characters>"}
```

Publish the first policy with `PUT /v1/agents/node-a/policy`:

```json
{
  "revision": 1,
  "enabled": true,
  "interval_seconds": 30,
  "executable_sha256": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
}
```

Use `GET /v1/agents/node-a` or the administrator’s Managed agents tab to inspect the current policy. Increment the revision by one for each API update. Set `enabled` to false to pause the host and block new uploads server-side. Registration and policy changes use administrator bearer authentication in addition to mTLS. Authentication and signing keys are pinned per host. For key or certificate replacement, register a new host identity and disable the old policy.

In the agent config set `"managed_tenant": "example"` and omit `token_file`. The agent authenticates with its client certificate, polls the policy before each capture, and applies only the intersection with its local digest allowlist. A remote policy can slow collection. Local PID files, mode, and the minimum interval are still controlled on the host. Collection pauses when policy retrieval fails. Queued captures remain on disk while the policy is disabled and may be retried when re-enabled.

To exercise a real eBPF attachment, run the following on a Linux host where the test runner can attach bpftrace to syscall tracepoints. It starts a temporary process that performs file-backed executable mappings and asserts that the tracer sees them.

```sh
SENTRA_LIVE_EBPF_TEST=1 go test ./internal/runtimeobs -run '^TestLiveEBPFFileBackedMmap$' -count=1
```

## Prepare and apply remediation

```sh
./sentra remediation-plan --db advisories.json ./project > remediation.json
./sentra remediation-apply --plan remediation.json --file manifests/pod.json ./project
./sentra remediation-npm --package lodash --db advisories.json --cache /path/to/npm-cache \
  --output ./npm-proposal ./project
```

- A plan can propose disabling explicit privileged mode, privilege escalation, or host namespace sharing in Kubernetes JSON. Review the operational effect before applying it. Apply changes one selected file and checks the original SHA-256 and proposed locations again. The edit preserves unrelated JSON bytes. Terraform plan JSON and Kubernetes YAML are scan inputs only.
- Dependency candidates are advisory-reported later versions checked against the same snapshot. The npm command resolves one direct dependency in an isolated temporary directory from a trusted local cache, with package scripts and npm networking disabled. It rescans the resulting public-registry lockfile and rejects newly matched advisories. The new output directory contains the proposed manifest and lockfile for review. It leaves the original project files untouched. Git, local, private registry, workspace, and override dependencies are outside this workflow.

### Publish remediation work from CI

Run publication after the workflow reviews or validates a proposal and pushes its changes to a branch. Supply a repository-scoped GitHub token from a private file. Sentra sends the specified title and Markdown body.

```sh
./sentra github-publish --repo acme/project --kind draft-pr --head sentra/fix-lodash \
  --base main --title "Update lodash" --body-file proposal.md --token-file ./github.token

./sentra github-publish --repo acme/project --kind issue --key "project:widget:rule-123" \
  --title "Review remediation for widget" --body-file ticket.md --token-file ./github.token
```

Pull requests reuse an open matching head and base. Issues reuse the matching Sentra key in their Markdown. Serialize issue publication for the same key in CI to avoid a race between GitHub lookup and creation. The token needs pull request or issue write permissions for the selected operation.

### Open remediation tickets in Jira or Linear

Supply a private token file and the reviewed description. The finding key must stay the same when CI retries the same ticket.

```sh
./sentra ticket-publish --provider jira --jira-site https://acme.atlassian.net \
  --jira-project SEC --jira-type-id 10001 --jira-email automation@example.net \
  --title "Review dependency update" --body-file ticket.txt \
  --key "project:widget:rule-123" --token-file ./jira.token

./sentra ticket-publish --provider linear --linear-team 00000000-0000-0000-0000-000000000001 \
  --title "Review dependency update" --body-file ticket.md \
  --key "project:widget:rule-123" --token-file ./linear.token
```

Jira uses an Atlassian Cloud API token and an issue label derived from the finding key. Its search index can lag after creation. Serialize independent jobs for the same key and allow the issue to become searchable before retrying after an ambiguous result. Linear uses a stable issue UUID scoped to the destination team and a personal API key. Grant the service credential permission to read and create issues in the selected project or team.

### Gate scans with Rego

Supply an absolute path to a trusted OPA v1 executable and a local `.rego` module. Sentra gives the policy the final scan result, including applied waivers. The decision must be a boolean at `data.sentra.allow`. A false decision returns exit code 1 and preserves the scan report. Invalid or undefined decisions return exit code 2. The evaluator has a deadline and disables network built-ins.

```rego
package sentra

default allow := false

allow if {
    count(input.findings) == 0
}
```

```sh
./sentra fs --rego-policy gate.rego --opa /usr/local/bin/opa --format json ./project
```

### Review a visual Rego policy

Open **Rego policies** in the console. An analyst or administrator can select gates for potential secrets, unwaived vulnerabilities, and unwaived misconfigurations. The console shows the generated Rego and its digest. A separate administrator approves or rejects that exact digest and records a reason. Sentra exports the most recently submitted policy with an audited approval. Older approvals and rejections remain in the review history. Local authoring of arbitrary Rego remains available through `fs --rego-policy`.

CI can download the approved policy and pass it to the Rego gate:

```sh
curl --fail --silent --show-error --cacert ca.pem --cert scanner.pem --key scanner.key \
  --header @scanner-authorization.header \
  https://sentra.example.net:8443/v1/rego-policies/effective --output approved.rego
./sentra fs --opa /usr/local/bin/opa --rego-policy approved.rego --format json ./project
```

Keep the file containing the `Authorization: Bearer …` header private. An empty approval history returns HTTP 404.

## Operate the web console

Open the HTTPS origin served by `sentra serve` with a trusted client certificate in the browser. Sign in with a tenant token. The console shows paginated scan reports, signed runtime captures, waiver requests and decisions, and administrator audit events.

The `--tokens` JSON file accepts legacy tenant-to-hash entries or named tenant accounts:

```json
{
  "example": {
    "security-lead": {"sha256": "<64 hex characters>", "role": "admin"},
    "operator": {"sha256": "<64 hex characters>", "role": "analyst"},
    "node-uploader": {"sha256": "<64 hex characters>", "role": "agent"}
  }
}
```

`viewer` reads tenant records. `analyst` can also request an exact, time-limited waiver. `scanner` can upload scan reports, `agent` can upload runtime captures, and `admin` can also decide other actors' requests and read audit events. The console retains the token in memory only. Use distinct tokens and actor IDs. A tenant administrator cannot approve their own request.

An authorized CI reader can download `GET /v1/waivers/effective` using the same mTLS and bearer authentication, save the response as JSON, and supply it to `sentra fs --waivers`. Approval decisions are recorded in the local audit ledger. Expired and rejected requests are excluded from the effective policy.

### Use PostgreSQL storage

Start `sentra serve` with `--postgres-dsn-file /etc/sentra/postgres.dsn` in place of `--store`. The connection file contains a PostgreSQL DSN. Use a private file and verified TLS for remote database connections. Startup creates `sentra_objects_v1` when needed. The database stores scan reports, signed captures, attestations, waivers, audit events, managed agent state, and provisioned users. Static bearer hashes and trust keys remain in their configured files. Use a fresh database for this mode or retain the existing filesystem store. Existing filesystem records are not imported automatically.

### Enable OpenID Connect and SCIM

Register `https://sentra.example.net:8443/auth/callback` as an OIDC redirect URI. Configure `sentra serve --oidc-config /etc/sentra/oidc.json` with:

```json
{
  "tenant": "example",
  "issuer": "https://identity.example.net",
  "origin": "https://sentra.example.net:8443",
  "client_id": "sentra",
  "client_secret": "<provider client secret>",
  "session_key_hex": "<32 random bytes encoded as 64 hex characters>"
}
```

For the configured tenant, give the provisioning client a dedicated `provisioner` bearer credential and a trusted mTLS client certificate. Provision users at `/scim/v2/Users` with `externalId` equal to the OIDC subject and a display `userName`. The supported SCIM subset includes create, get, list, replace, patch `active`, and deactivate. The console sign-in uses authorization code flow with PKCE and a client-certificate-bound session. It grants viewer access to active SCIM users. Deactivation invalidates existing sessions. SCIM also supports creating, listing, replacing, patching, and deleting groups with provisioned users as members. Group membership is provisioned for directory synchronization. SSO grants viewer access, and administrator actions use tenant credentials. SCIM bulk operations and nested groups remain outside this integration.

### Enable SAML 2.0 instead of OIDC

Set `sentra serve --saml-config /etc/sentra/saml.json` and provision users through the same SCIM endpoints. Configure the IdP to return a persistent NameID matching the user's SCIM `externalId`. Sentra initiates sign-in with a signed Redirect AuthnRequest and accepts the correlated POST response. It rejects reused assertions and binds the console session to the verified mTLS client certificate.

```json
{
  "tenant": "example",
  "origin": "https://sentra.example.net:8443",
  "idp_metadata": "trusted-idp.xml",
  "sp_certificate": "saml-sp.pem",
  "sp_private_key": "saml-sp.key",
  "session_key_hex": "<32 random bytes encoded as 64 hex characters>"
}
```

Import the Sentra service provider metadata from `/auth/saml/metadata` using a client certificate. The entity ID is the full metadata URL and the assertion consumer URL ends in `/auth/saml/acs`. Supply a trusted IdP metadata document and a dedicated RSA certificate and key of at least 2048 bits. Multi-replica deployments share PostgreSQL for replay detection. Use one identity protocol per deployment.

## Deploy the control plane with Helm

Build a Sentra image with [the Containerfile](deploy/helm/Containerfile) using a trusted, digest-pinned Go builder image with CA certificates. Push it to your registry and record the published digest. The chart deploys the control plane using an existing PostgreSQL server and Kubernetes Secret.

The Secret must contain `tls.crt`, `tls.key`, `client-ca.pem`, `tokens.json`, and `postgres.dsn`. Add the selected identity and signing configuration files and any referenced keys to the same Secret. Traffic reaches Sentra over mTLS. Use TCP passthrough if you place a load balancer in front of it.

```sh
# Files in ./sentra-secrets must use the names above.
kubectl create namespace sentra --dry-run=client -o yaml | kubectl apply -f -
kubectl --namespace sentra create secret generic sentra-credentials \
  --from-file=./sentra-secrets

helm lint deploy/helm/sentra --strict \
  --set image.repository=registry.example.net/sentra \
  --set-string image.digest="$SENTRA_IMAGE_DIGEST" \
  --set credentialsSecret=sentra-credentials

helm upgrade --install sentra deploy/helm/sentra --namespace sentra --wait --timeout 5m \
  --set image.repository=registry.example.net/sentra \
  --set-string image.digest="$SENTRA_IMAGE_DIGEST" \
  --set credentialsSecret=sentra-credentials
```

Set `identity.oidc=true` or `identity.saml=true` for the respective configuration. The chart runs the control plane without a Kubernetes API token and with a read-only root filesystem. Runtime agents remain separately installed on their Linux hosts.

Check the rollout and forward the service locally. The probe uses a client certificate and a server name covered by the server certificate.

```sh
kubectl --namespace sentra rollout status deployment/sentra-sentra --timeout=5m
kubectl --namespace sentra port-forward service/sentra-sentra 8443:8443
```

In a second terminal, substitute the certificate's DNS name for `sentra.example.net`.

```sh
curl --fail --cacert ca.pem --cert scanner.pem --key scanner.key \
  --resolve sentra.example.net:8443:127.0.0.1 https://sentra.example.net:8443/auth/options
```

The base chart was exercised on a disposable kind cluster with PostgreSQL 16. The test checked client certificate and bearer token enforcement, uploaded a report, restarted the Sentra deployment, and retrieved the stored report. The test used a local image loaded by digest and temporary credentials.

### Install and verify systemd services

Build the binary and install it at the path used by the unit files. Create the dedicated service users and provision the configuration for each service you intend to run. The configuration and credentials should be readable by the corresponding service user.

```sh
CGO_ENABLED=0 go build -trimpath -o sentra ./cmd/sentra
sudo install -m 0755 sentra /usr/local/bin/sentra
getent passwd sentra-reminders >/dev/null || \
  sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin sentra-reminders
sudo install -m 0644 deploy/systemd/sentra-waiver-reminders.service \
  deploy/systemd/sentra-waiver-reminders.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start sentra-waiver-reminders.service
sudo journalctl -u sentra-waiver-reminders.service -n 30 --no-pager
sudo systemctl enable --now sentra-waiver-reminders.timer
systemctl list-timers 'sentra-*'
```

The example uses the waiver reminder configuration documented under [webhook subscriptions](#subscribe-to-webhook-events-and-schedule-reminders). Use the corresponding service and timer names for audit delivery or advisory refresh. The managed agent uses `sentra-agent.service` directly. Its shipped unit runs without BPF capabilities. Run the [live eBPF test](#enroll-and-manage-an-agent-remotely) on a Linux host with the privileges required by its bpftrace installation.

## Organize assets into projects

Start the PostgreSQL-backed control plane with `--projects /etc/sentra/projects.json`. Existing Sentra tenants act as organizations. Configure teams and projects in the startup file:

```json
{
  "example": {
    "name": "Example",
    "teams": {
      "engineering": {
        "name": "Engineering",
        "projects": {"checkout": "Checkout"}
      }
    }
  }
}
```

An organization administrator can register an asset using `PUT /v1/teams/engineering/projects/checkout/assets/service` with `{"kind":"repo","reference":"https://git.example.net/service"}`. The asset ID stays bound to that reference. A `project-scanner` can then send a scan report to `POST /v1/teams/engineering/projects/checkout/assets/service/scans`. Where report verification is enabled, supply the same `Sentra-Attestation` header used by the report API.

Assign a named credential the `project-viewer` or `project-scanner` role with a `projects` array of grants such as `["engineering/checkout"]` or `["engineering/*"]`. A project-scanner can upload only within its grants. A project-viewer can browse those projects in the console and via the API. Organization-wide roles keep their existing scope.

The project API exposes the authorized hierarchy, assets, scans, original report and proof, and normalized findings. Findings store their category, rule, location, severity, risk score, and waiver reference. The report, attestation, and findings share a transaction. Retrying the same report for the same asset returns its existing scan ID. Existing tenant-level reports remain accessible through the original API. Project-scoped inventory uses the new routes. With Helm, set `projects=true` and add `projects.json` to the credentials Secret.

### Store project report objects and query trends

Set `sentra serve --project-objects /var/lib/sentra/report-objects` with PostgreSQL project inventory enabled. New project report bodies go to a private filesystem object store keyed by SHA-256 within each organization. PostgreSQL retains scan and finding metadata and attestations. Existing inline reports remain readable. Keep the database and object directory together when backing up or moving the service. A failed database transaction after an object write may leave an unreferenced file.

Use `--project-s3 /etc/sentra/s3.json` to write new project reports to an existing S3-compatible bucket. The configuration contains `endpoint` (an HTTPS origin), `bucket`, and `region` (the signing region). Provide `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` in the service environment, plus `AWS_SESSION_TOKEN` when required. Restart the service to load rotated credentials. The bucket needs object read and conditional write support under `sentra/reports/`. Sentra uses path-style requests, verifies SHA-256 on reads, and leaves PostgreSQL metadata and attestations in place. Keep `--project-objects` configured alongside S3 if existing scans reference the filesystem store.

Query `GET /v1/teams/{team}/projects/{project}/assets/{asset}/scans/trend?days=30` for UTC daily scan counts, total and unwaived finding counts, and the highest unwaived vulnerability risk. A dedicated PostgreSQL metrics table stores one sample per accepted scan. The project schema migration backfills existing project reports, and subsequent uploads record their samples in the scan transaction. The endpoint accepts 1 to 90 days and uses the same read grants as project scan history. Days without scans are omitted.

Set `--trend-postgres-dsn-file /etc/sentra/trend.dsn` to serve project trends from a separate PostgreSQL database dedicated to the Sentra deployment. The DSN file contains the connection string. Scan uploads still commit their metrics in the project database. On a trend read, Sentra copies committed samples for the requested asset and time window to the secondary database using idempotent batches, then aggregates there. A secondary outage affects configured trend reads and leaves project ingestion available.

Add `--trend-timescale` to use a TimescaleDB hypertable for the secondary store. The secondary database must already have TimescaleDB 2.13 or newer installed and preloaded. Sentra creates a separate hypertable with seven-day chunks and replays committed project samples as they are queried. In Helm, enable `projects`, `trendPostgres`, and `trendTimescale`, and add `trend.dsn` to the control-plane Secret.

### Read IaC control references

Sentra adds control references to supported IaC findings in JSON, table, and SARIF reports and in the project's normalized findings API. Initial mappings cover selected Kubernetes Pod Security Standards checks, including host ports, explicit unconfined seccomp and AppArmor, SELinux label options, Kubernetes v1.34+ probe and lifecycle host overrides, root execution settings, HostProcess, unmasked proc mounts, and added capabilities, and AWS Control Tower RDS, EBS, S3, EFS, and ElastiCache controls. AWS Security Hub CSPM mappings cover explicit mutable ECR image tags (ECR.2) in Terraform and CloudFormation, and Redshift public access, encryption at rest, and enhanced VPC routing. They also cover explicitly disabled DynamoDB and DocumentDB deletion protection and DocumentDB storage encryption. Additional controls cover RDS Proxy TLS and Neptune deletion protection, IAM database authentication, and copying tags to snapshots. CIS AWS Foundations Benchmark v5.0.0 references cover explicit IAM account password length and reuse settings (1.7 and 1.8), CloudTrail log validation (3.2), explicit empty CloudWatch Logs and KMS settings on trails (3.4 and 3.5), disabled automatic rotation for eligible symmetric KMS keys (3.6), Terraform EBS encryption by default (5.1.1), and explicit EC2 IMDSv1 allowances (5.7). The scanner leaves unresolved configuration expressions unassessed. Sentra preserves the primary AWS Security Hub reference and exposes the additional benchmark references in reports and normalized project findings. These references link observed findings to controls. Complete benchmark assessment requires coverage of the other controls and the deployed environment.

AWS load balancer findings include ELB.1 for HTTP listeners whose declared default actions do not redirect to HTTPS and ELB.3 for plaintext Classic Load Balancer front-end listeners. ELB.1 also checks conditional rules when their HTTP listener can be resolved within the same Terraform module directory or CloudFormation template, or matched by exact listener ARN across modules in a Terraform plan. Terraform source scans follow direct outputs from scanned local modules, including module and listener instances with statically known count or object keys. Constant index expressions and boolean conditionals can resolve without evaluating variables, providers, or remote modules. Unresolved references require deployment review.

## Use a project API SDK

The repository includes [a Go client](sdk/client.go), [a Python client](sdk/python/sentra_client.py), and [a Node client with TypeScript declarations](sdk/typescript/sentra.d.mts). Each uses HTTPS with client certificate verification and a tenant or project-scoped bearer token. They expose organization lookup, asset and scan pages, report upload, and normalized findings. Pass the returned cursor as `after` to fetch the next page. Build the Python wheel from `sdk/python` or pack the Node module from `sdk/typescript` for local distribution.

## Run a signed WebAssembly policy plugin

A local publisher catalog maps plugin IDs to the lowercase SHA-256 of adjacent `.wasm` files. Sign the catalog with the publisher's Ed25519 key. The scanner verifies the catalog signature and selected module digest before loading it.

```json
{"schema_version":1,"plugins":{"block-secrets":"<64 hex characters>"}}
```

```sh
./sentra attest --key publisher-private.pem ./plugins/catalog.json > ./plugins/catalog.dsse
./sentra fs --plugin block-secrets --plugin-catalog ./plugins/catalog.json \
  --plugin-key publisher-public.pem --plugin-attestation ./plugins/catalog.dsse ./project
```

The module exports `sentra_policy_v1(i32,i32,i32,i32) -> i32`. The inputs are the potential secret count, unwaived vulnerability count, unwaived misconfiguration count, and highest unwaived vulnerability risk score. Return 1 to allow or 0 to deny. The interpreter gives the module no host functions, a linear memory ceiling, and a deadline. A denial returns exit code 1 after producing the report. Signature, module, and execution errors return exit code 2. The [example module](sdk/wasm/no-secrets.wat) implements the policy ABI and denies scans containing potential secrets.

### Distribute signed plugins

Publish a release from a directory containing policy WASM modules named `PLUGIN.wasm`. The command stages the catalog, its Ed25519 attestation, and modules together, then prints the catalog SHA-256. Release IDs are immutable within the marketplace directory. Keep the publisher's private key outside the served directory.

```sh
./sentra plugin-market publish --root ./market --publisher example --release 1.0.0 \
  --source ./modules --key publisher-private.pem
./sentra plugin-market serve --root ./market --tls-cert market.pem --tls-key market-key.pem
```

The server defaults to `127.0.0.1:8444` and serves release names at `GET /v1/releases`. The listing is a discovery aid. Trust a publisher's Ed25519 public key through an independent channel. Inspect a release against that key, and pin its reviewed catalog SHA-256 when installing.

```sh
./sentra plugin-market inspect --url https://plugins.example.com --publisher example \
  --release 1.0.0 --key publisher-public.pem
./sentra plugin-market install --url https://plugins.example.com --publisher example \
  --release 1.0.0 --key publisher-public.pem --catalog-sha256 REVIEWED_SHA256 \
  --plugin block-secrets --destination ./installed-policy
```

Installation enforces HTTPS, rejects redirects, matches the signed publisher and release, validates the module digest, and stages files into a new destination. The existing scanner uses `./installed-policy/catalog.json` and `./installed-policy/catalog.dsse` for offline verification on every execution.

### Operate a managed marketplace

An operator with write access to a private marketplace directory approves publishers and releases. Obtain and verify the Ed25519 fingerprint independently with the publisher. The `fingerprint` command prints SHA-256 of the raw public key so both sides can compare it.

```sh
./sentra plugin-market fingerprint --key publisher-public.pem
./sentra plugin-market onboard --root ./managed --publisher example \
  --key publisher-public.pem --fingerprint VERIFIED_PUBLISHER_FINGERPRINT
./sentra plugin-market admit --root ./managed --publisher example --release 1.0.0 \
  --source ./submission/example/1.0.0
./sentra plugin-market serve --managed --root ./managed --tls-cert market.pem --tls-key market-key.pem
./sentra plugin-market status --root ./managed --publisher example
```

The publisher creates the submission with `plugin-market publish` and transfers the signed directory to the operator. Admission verifies the enrolled key, signed publisher and release IDs, every module digest, and the policy ABI before making the release visible. Public distribution endpoints handle reads. Local administrative commands run under filesystem access controls. Managed mode serves only admitted releases and checks publication status on every request.

```sh
./sentra plugin-market withdraw --root ./managed --publisher example --release 1.0.0 --reason "superseded policy"
./sentra plugin-market revoke --root ./managed --publisher example --reason "key retired"
```

Withdrawal blocks new downloads for one release. Revocation blocks the publisher's releases and further admissions. The operation records retain timestamps and optional notes. Already installed offline policies require operator action to remove. Publisher and release IDs remain reserved after withdrawal or revocation. Onboard a replacement key under a new publisher ID.

### Host and administer the marketplace over HTTPS

Start the managed service with `--admin-config /etc/sentra-market/admin.json` to enable remote administration. The configuration supplies a PEM CA for operator client certificates and pins each approved leaf certificate to an operator ID. Each pin is the lowercase SHA-256 of the complete DER certificate. The server logs the authenticated operator and certificate pin in the local operation records. Restart it after changing the CA or pins.

```json
{"client_ca":"operators-ca.pem","operators":{"<64 lowercase hex characters>":"release-operator"}}
```

| Method and path | JSON request |
| --- | --- |
| `PUT /admin/v1/publishers/{publisher}` | `public_key_pem` and the independently verified Ed25519 key `fingerprint` |
| `PUT /admin/v1/publishers/{publisher}/releases/{release}` | `files`, a map of filenames to standard base64 contents for the catalog, attestation, and WASM modules |
| `GET /admin/v1/publishers/{publisher}` | Publisher status. No request body. |
| `POST /admin/v1/publishers/{publisher}/releases/{release}/withdraw` | An object with an optional `reason` |
| `POST /admin/v1/publishers/{publisher}/revoke` | An object with an optional `reason` |

Connect with an approved client certificate and send mutation bodies as `application/json`. The remote release submission limit is 24 MiB for the encoded JSON. Public discovery and download continue to work without a client certificate. The TLS session reaches Sentra directly. When placing it behind a load balancer, use TLS passthrough for these endpoints.

In Helm, set `marketplace.enabled=true`, provide `marketplace.existingClaim` for persistent records, and name the TLS Secret with `marketplace.credentialsSecret`. Set `marketplace.remoteAdmin=true` and include `admin.json` and the referenced CA file in that Secret to enable the API. The chart uses one marketplace replica with a Recreate rollout and an internal HTTPS Service on port 8444. The HTTPS readiness probe checks that the release directory can be read. The HTTPS liveness probe checks that the service responds independently of release storage. On shutdown the service allows up to 20 seconds for in-flight requests to finish. Preserve the volume when replacing the service.

Point `sentra image` at an OCI layout directory or a Docker or OCI archive. OCI descriptors are checked against SHA-256 as Sentra reads each manifest, config, and layer, including gzip and Zstandard layers and locally available OCI nondistributable and Docker foreign layers. Use `--ref` to select a tag and `--platform linux/arm64/v8` to select an image in a multi-platform layout. Sentra follows nested OCI indexes and Docker Schema 2 manifest lists and verifies each index blob it reads. Platform selection uses descriptor metadata and verifies the selected config. When descriptor metadata yields no match, Sentra checks the verified configs of unannotated candidates within a 16 MiB metadata budget. A scan fails if multiple distinct candidates remain ambiguous. Root filesystem, Docker, and OCI scans inventory embedded Java and Android library archives, Python wheels and eggs, and NuGet packages within shared archive budgets. Image, root filesystem, and standalone tar, CPIO, and ZIP scans also inventory Debian package control files in distroless `/var/lib/dpkg/status.d/` when the standard status database is absent. Image, rootfs, tar, CPIO, and ZIP scans also inventory versioned npm package manifests under `node_modules` when the manifest name matches the installation path. Docker and OCI images, rootfs, tar, CPIO, and ZIP scans also honor pnpm workspace member patterns and exclusions and scan member-local virtual stores declared in `.npmrc`. Package and license results follow image whiteouts.

## Scan Kubernetes workloads

Use `sentra kubernetes --format json workloads.json` to scan an exported Kubernetes object, typed list, or multi-document YAML file. The scanner checks workload security settings and explicit namespace and RBAC settings found in the supplied export.

Use `sentra kubernetes --live --namespace staging CONTEXT` to list pods, controllers, and batch workloads through the caller's configured kubectl credentials. The context is mandatory. Omitting the namespace uses the context's default namespace. Pass `--all-namespaces` to include every namespace. Live collection reads workload metadata and pod specifications. It does not collect Secret objects or change cluster resources.

## Use custom secret rules

Pass `--secret-rules rules.json` with a supported source, image, or archive target. Match expressions use Go regular expressions and are evaluated per line. An optional path expression limits each rule to matching scan paths. Findings contain the rule ID, path, and line.

```json
{"rules":[{"id":"example-token","pattern":"DEMO_[A-Z0-9]{12}","path_pattern":"[.]env$"}]}
```

## Export an SBOM with its dependency graph

```sh
sentra sbom --format cyclonedx vendor-bom.json > sentra-bom.json
sentra sbom --db advisories.json --vex reviewed.openvex.json \
  --fail-on-vulnerability sentra-bom.json
```

JSON SBOM exports in CycloneDX and SPDX retain a single declared subject, explicit relationships between local components, and separate component occurrences from a supported SBOM input. Exported relationships use local references. Sentra preserves RPM modularity labels in SPDX through the `LocationRef-sentra-rpm-module` external reference. Edges to missing components are omitted. The OpenVEX document remains an explicit input on the next scan. Filesystem and committed Git scans can also emit a dependency graph for npm projects with a v2 or v3 lockfile. Sentra follows workspace links declared in the root lockfile and resolves dependencies using locked installation paths. Packages found outside that graph remain separate inventory occurrences. If the same package version appears both inside and outside the graph, product-scoped OpenVEX leaves the finding active. A versioned root is required for scoped VEX.

Root filesystem, Docker and OCI image, and standalone tar, ZIP, and CPIO scans use a lockfile at the artifact root or a single nested npm project. A root lockfile takes precedence over nested ones. Multiple nested projects without a root lockfile retain a flat inventory. An installed npm manifest is associated with a lockfile node only when its installation path, name, and version agree. Additional copies and packages from other sources remain independent inventory entries. Image scans build the graph from the final filesystem after layer replacements and whiteouts. When `--image-repository` supplies an OCI digest identity, it is retained as a separate SBOM component and the npm project remains the graph subject. VM disk scans discover npm lockfiles and project manifests within the existing bounded filesystem search, then build each graph within its own partition. Packages on other partitions remain outside the selected subject. Disks with more than one eligible partition subject export a flat inventory.

To verify a VM round trip, export with `sentra vm --format cyclonedx disk.img` or `--format spdx`, then reimport the result with the same advisory snapshot and the trusted `--vex` file. Check that a workspace dependency has the expected `vex.product` and that an unrelated package still fails `--fail-on-vulnerability`. EROFS requires a `dump.erofs` build with `--cat`. XFS and single-device Btrfs use the read-only guestfish appliance. Supply local tool paths with `--dump-erofs` and `--guestfish` when the tools are installed outside their default locations.

For `staged` and `changes`, SBOM exports use the captured staging index or the selected target commit when the snapshot has a supported npm root lockfile. These exports include unchanged packages as graph context. Vulnerability gates and scan findings still use the change scan's inventory. Reimporting the exported SBOM runs a new advisory match against the full exported inventory. Pass `--vex` to use this same snapshot context with other output formats.

## Import an OpenVEX assessment

```sh
sentra fs --db advisories.json --vex reviewed.openvex.json --fail-on-vulnerability --format json ./project
```

Use `--vex` to explicitly trust a local OpenVEX v0.2.0 JSON document. Sentra reads it offline and matches vulnerability names or aliases against existing advisory matches. Direct matches require versioned Package URLs. For a subcomponent statement, run `sentra image --image-repository registry.example.com/team/app --db advisories.json --vex reviewed.openvex.json ./image-layout`. The statement's parent must identify the supplied repository and the exact verified OCI manifest digest. Every eligible subcomponent must also match the finding's package identity and version. The report records the parent Package URL in `vex.product`. A CycloneDX JSON or XML SBOM can also establish the parent via its versioned `metadata.component` Package URL. With `sentra sbom --db advisories.json --vex reviewed.openvex.json bom.json`, Sentra follows explicit `dependsOn` links from that subject. Every occurrence of a subcomponent's package identity must be reachable, including when multiple inventory entries collapse into one finding. SPDX 2.2/2.3 JSON and tag-value SBOMs can establish the parent when the document describes exactly one package and declares explicit `DEPENDS_ON` or inverse `DEPENDENCY_OF` relationships. Product hashes, mutable OCI tags, subpaths, and unsupported Package URL qualifiers are outside this matching scope.

`fixed` and justified `not_affected` take the match out of the built-in vulnerability gate and WASM vulnerability counts. Findings and their VEX evidence remain in the report. Custom Rego policies can inspect `vex.status` when deciding whether to allow a report. Conflicting statuses for the same supported package identity and vulnerability make the scan fail. A VEX assessment can change whether CI blocks a build, so pass only documents you trust for the scanned products.

## Exclude findings with a local ignore file

Pass `--ignore-file /path/to/sentra.ignore` with a scan command. Use one finding kind and exact, case-sensitive ID per line. Blank lines and comments beginning with `#` are allowed. Entries apply across the scan target. Sentra reads this file only when explicitly requested.

```text
vulnerability CVE-2024-12345
misconfiguration k8s-host-namespace
secret example-token
```

Excluded findings are removed before report rendering, compliance mapping, and policy evaluation. Use `--waivers` for time-limited exceptions that should remain visible in the report.

## Run Sentra in CI

Use the [GitHub Actions composite action](deploy/ci/github/action.yml) from a checked-out copy of Sentra, or include [the GitLab template](deploy/ci/gitlab.yml) and extend `.sentra-scan`. Build or provision a trusted Sentra executable in the job before invoking either entry point. Both use the same Linux runner and accept a local advisory snapshot, release policy, and custom secret rule file.

```sh
SENTRA_BINARY=./sentra SENTRA_TARGET=./project SENTRA_REPORT=sentra-report.json \
  sh deploy/ci/scan.sh
```

Set the GitHub Action’s `vex` input or the GitLab job’s `SENTRA_VEX` variable to apply a trusted OpenVEX document. Supply a local advisory snapshot through `db` or `SENTRA_DB` as well.

Use mode `staged` to scan the Git index or `changes` to scan a commit range. Changes mode requires `git-from` or `SENTRA_GIT_FROM`. The target commit defaults to `HEAD` and can be set with `git-to` or `SENTRA_GIT_TO`. Supply trusted exceptions through `ignore-file` and `waivers` in GitHub Actions or `SENTRA_IGNORE_FILE` and `SENTRA_WAIVERS` in GitLab.

The runner writes a JSON report for both clean scans and policy violations. Findings fail CI by default. Set `SENTRA_BLOCK_FINDINGS=false` to collect the report without a findings gate.

## Scan from VS Code

The [VS Code extension](sdk/vscode/README.md) runs an installed Sentra binary on demand in a trusted workspace and converts findings with local source locations into editor diagnostics.

## Product status

See the [blueprint verification matrix](BLUEPRINT-VERIFICATION.md) for implemented areas and remaining release checks.

Sentra provides offline scanning, supply-chain verification, runtime collection, project-scoped inventory, tenant governance, CI remediation and ticket publication, a self-hosted chart, source SDKs, and a self-hosted marketplace with operator-managed publisher enrollment and signed release distribution. Live provider integrations, Kubernetes deployments, installed systemd services, and privileged eBPF depend on the target environment. The verification matrix records the scope of the available test evidence.
