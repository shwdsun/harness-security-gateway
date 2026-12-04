# Documentation guide

Start with the [product overview](../README.md) for HSG's purpose and quickstart,
then use [core concepts](concepts.md) for the exact terminology (`Binding`,
`Run`, `TargetRevision`, Runner, and reference IDs).

## Three-tier documentation structure

| Tier | Purpose | Index |
| --- | --- | --- |
| `docs/` | Active product overviews, design laws, architecture, wire/state protocols, and operational guides | This guide |
| `docs/evidence/` | Dated real-service acceptance/verification reports, engineering case study, comparison protocol, and drift ledger | [Evidence index](evidence/README.md) |
| `docs/archive/` | Chronological development logs and superseded Codex v1–v3 profiles and early experiments preserved for provenance | [Archive index](archive/README.md) |

## Single Source of Truth (SSOT)

- **Code and evidence outrank prose:** Go source, deterministic tests, and recorded evidence govern over prose on conflict.
- **Current readiness and support boundaries:** [implementation-status.md](implementation-status.md) is the SSOT for runnable workflows, current capability status, dates, and support boundaries; other active docs link to it instead of duplicating status summaries.
- **Active contracts and vocabulary:** Active normative docs in `docs/` ([design-principles.md](design-principles.md), [architecture.md](architecture.md), [access-control.md](access-control.md), [connector-protocol.md](connector-protocol.md), [runner-protocol.md](runner-protocol.md), [target-manifest.md](target-manifest.md), [codex-profile-v4.md](codex-profile-v4.md), and deployment/credential specs) own current design and wire/state contracts; [concepts.md](concepts.md) owns terminology and reference IDs; [milestones.md](milestones.md) owns delivery goals.
- **Evidence vs. archive updates:** Dated reports in `docs/evidence/` apply strictly to their named baselines; historical logs and superseded v1–v3 contracts belong in `docs/archive/`. When a baseline changes, update [implementation-status.md](implementation-status.md) and add a new dated report in `docs/evidence/` rather than rewriting old snapshots or appending chronological logs to active specs.

## Product overview and roadmap

| Document | Focus |
| --- | --- |
| [Product scope](positioning.md) | Target user, first private Discord-to-Codex workflow, frozen non-goals, and competitive gate |
| [Core concepts](concepts.md) | Vocabulary (`Binding`, `Run`, `TargetRevision`, Runner), lifetimes, version domains, and [reference identifiers](concepts.md#planning-test-and-design-identifiers) |
| [Current implementation status](implementation-status.md) | Canonical readiness snapshot, runnable workflows, implemented boundaries, credential-isolation state, and dated summary |
| [Delivery roadmap](milestones.md) | Delivery goals (`M0`–`M3`), credential-isolated messaging criteria, pilot requirements, and engineering workflow |

## Design, architecture, and protocols

| Document | Focus |
| --- | --- |
| [Design principles](design-principles.md) | Core design laws separating identity, intent, and authority from model behavior |
| [First principles](first-principles.md) | Axioms (`A0`–`A5`), forced consequences (`F1`–`F11`), explicit falsifiers, and where derivation stops |
| [Architecture](architecture.md) | Component ownership, trust domains, lifecycle boundaries, persistence, and concurrency across `agentd`, `sandboxd`, Connector, and Runner |
| [Codebase map](codebase-map.md) | Binary entry points (`cmd/`) and `internal/` package layout |
| [Access control](access-control.md) | Exact Binding Authorization (EBA) model, Linux peer-credential boundary, replay/eviction bounds, and falsification cases |
| [Connector protocol v1](connector-protocol.md) | Dedicated Unix socket (`SO_PEERCRED`) boundary and strict HTTP/JSON operations between Connector and `agentd` |
| [Harness Runner Protocol v1 (HRP/1)](runner-protocol.md) | Stdin/stdout JSON Lines contract between `sandboxd` and ephemeral Runners, plus default-build disabled Codex conformance |
| [Target manifests and Runner state](target-manifest.md) | Local `TargetManifest` v1/v2 schemas, closed `runner_state` (`none` vs `persistent`), and canonical fingerprint domains |

## Operations, connectors, and change verification

| Document | Focus |
| --- | --- |
| [Private Discord Connector v1](discord-connector.md) | REST-polling ingress, snowflake normalization, pre-Core filters, durable cursor/chunk receipts, and rate-limit pacing |
| [Deployment and artifact lifecycle](deployment.md) | Runnable local paths (`make demo-security`, mock runbook), experimental paths, component placement, and artifact rules |
| [Local mock runbook](runbook.md) | Step-by-step rootless Docker simulation workflow, configuration checks, and offline `hgwctl` utilities |
| [Content evolution and verification scope](content-evolution-and-verification.md) | Change-impact matrix, evidence reuse rules, and extension boundaries for future content types |
| [Contributing guide](../CONTRIBUTING.md) | Human contributor workflow, verification tiers, and PR red lines |

## Credential isolation and experimental Codex integration

Read the [current credential boundary](implementation-status.md#credential-isolation)
before evaluating or running experimental Codex paths.

| Document | Focus |
| --- | --- |
| [Codex Profile v4 (isolated authentication)](codex-profile-v4.md) | Current experimental owner-only authentication/runtime contract (`credential-isolated-candidate`), per-Run provider auth and lifetime obligations, startup checks, and boundaries |
| [Credential source lifecycle](credential-source-lifecycle.md) | Sandbox store occupancy, generation binding, one-way revocation, startup retirement, and Linux local held-file/`BorrowForOwner` contract |
| [Credential source enrollment](credential-source-enrollment.md) | `linux-ext4-source/v1` filesystem UUID and opaque handle proofs, canonical digests, and atomic enrollment storage |

## Evidence, formal pilot, and archive

- **[Evidence (`docs/evidence/README.md`)](evidence/README.md)** — Canonical index of dated real-service acceptance and verification reports, engineering case study, [comparison protocol](evidence/competitive-bakeoff.md) ([`bakeoff/cases.json`](../bakeoff/cases.json)), and drift ledger.
- **[Formal recovery pilot](../formal/recovery/README.md)** — Active optional formal-methods experiment (`formalpilot` build tag) checking uncertain container creation recovery with a Z3 inductive invariant and Go trace replay.
- **[Archive (`docs/archive/README.md`)](archive/README.md)** — Chronological implementation/planning logs, superseded Codex profiles v1–v3, and early canary/integration records preserved for historical provenance.
