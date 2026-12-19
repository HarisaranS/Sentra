# Sentra blueprint verification

This inventory maps blueprint section 14 to repository evidence. Local suites cover fixtures and available integration harnesses. Production acceptance requires deployment evidence from the intended environment.

| Blueprint requirement | Evidence and outstanding coverage |
| --- | --- |
| Scan targets, scanner classes, and reports | CLI and scanner suites exercise filesystem, Git, container, VM, Kubernetes, SBOM, and IaC entry points, offline advisory matching, secrets, licenses, and reports. Real disk tests verify Cargo, Composer, Pub, SwiftPM, Yarn Classic, pnpm, and legacy Gradle lockfiles, legacy and modern NuGet lockfiles, .NET restore and runtime manifests, installed Composer and Conda metadata, and Go vendor manifests on ext4, SquashFS, EROFS, XFS, and Btrfs. Exhaustive ecosystem, artifact, and competitor parity remains open. |
| Offline operation, custom Rego and secret rules, ignore files, and VEX | Local entry points are implemented. Tests cover rule loading, ignore scope, OpenVEX scope, and SBOM round trips. Live OPA interoperability remains separate from the evaluator harness. |
| Risk context and runtime correlation | Risk scoring, signed runtime evidence, and fleet correlation have local test coverage. Production eBPF event capture and correlation remain open. |
| Visual policy builder and approval | Console workflow and governance tests cover independent approvals and digest binding. Hosted identity and policy workflows still need end-to-end validation. |
| Compliance mapping and audit output | Supported IaC rules carry control references in scanner output. Benchmark-wide coverage and deployed-state assessment remain open. |
| Time-boxed waivers and reminders | Tests cover active and expired waivers and governance workflows. A tenant-scoped seven-day feed, signed webhook publisher, and daily systemd timer support scheduled reminders. Hosted scheduled delivery still needs acceptance evidence. |
| Remediation, tickets, and secret rotation | Dependency and IaC remediation and GitHub, Jira, and Linear publication paths exist. Automated secret rotation and production provider interoperability remain open. |
| Supply-chain verification | Local verification paths cover signed releases, advisory snapshots, scan attestations, registry evidence, and plugin catalogs. Production release and registry interoperability remain open. |
| Incremental Git scanning | The scanner supports staged and commit-range scans, including shared CI runner entry points. Hook behavior depends on the caller's setup. |
| Continuous SBOM advisory re-evaluation | SBOM import and export, advisory diffing, and managed runtime inventory exist. Continuous hosted re-evaluation still needs acceptance evidence. |
| AI finding explanations | The blueprint's AI explanation workflow remains open. |
| Multi-tenant RBAC, SSO, and SCIM | Local governance tests exercise organization and project permissions, OIDC, SAML, and SCIM. Production provider and deployment acceptance remain open. |
| Public API, webhooks, ticketing, and chat | Project APIs, SDKs, and ticket publication exist. Waiver reminders have a signed webhook publisher. Operator-configured subscriptions route local event envelopes by exact type. A scheduled audit dispatcher publishes selected durable server events and resumes from a private checkpoint. Local Slack and Teams incoming webhook adapters cover event and waiver delivery. Provider interoperability and hosted delivery still need acceptance evidence. |
| Signed plugin marketplace | Local tests cover signing, publisher administration, and distribution flows. Managed production rollout remains open. |

A finished release requires clearing the remaining checklist items, verifying a hosted rollout, and collecting production eBPF evidence on the target fleet.
