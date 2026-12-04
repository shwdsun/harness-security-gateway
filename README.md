# Harness Security Gateway

[![CI](https://github.com/shwdsun/harness-security-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/shwdsun/harness-security-gateway/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Harness Security Gateway (HSG) is a small, self-hosted gateway for requesting
coding work through private messaging. Its intended first workflow is to send
a task in Discord, run it with Codex inside a locally approved environment,
and receive the result in the same conversation.

The gateway checks who may request work and records each accepted task. It
keeps execution settings under the local operator's control: a message cannot
choose a host path, container image, credential, or network policy. Codex
remains responsible for reasoning and tools; HSG supplies the surrounding
authorization and execution boundary.

> **Pre-alpha status:** HSG is in early development; no supported installer or personal pilot exists yet.
> Today you can run the offline security demo and a local rootless-Docker mock workflow; a fixed experimental
> Discord-to-Codex deployment with isolated credentials passed bounded real-service checks. See [current implementation status](docs/implementation-status.md) and the [evidence index](docs/evidence/README.md).

## Try the offline demonstration

Requires Go 1.26.10+ (Go 1.27 users need 1.27.3+) to include the
[certificate-chain verification fix](https://go.dev/doc/devel/release#go1.26.10).
Full repository tests and `go vet ./...` target Linux (`SO_PEERCRED`, `flock`,
`openat2`); `make demo-security` runs standalone on any Go platform.

```bash
go test ./...
go vet ./...
make demo-security
```

The demonstration exercises production decoding, policy, and SQLite storage
with synthetic input—no Docker, Discord account, or provider credentials
needed. It checks five properties: rejecting execution settings in strict wire
input, refusing unsupported control actions (`select_target`, for example),
authorizing the exact sender/conversation pair, preserving acceptance across a
crash, and deduplicating exact replays while rejecting changed content under one
event ID.

For a container-based simulation, follow the [local mock runbook](docs/runbook.md)
in a prepared rootless Docker environment using a deterministic mock harness (no
coding model is contacted).

## How it works

```text
private message -> platform connector -> authorization and task record
                -> approved execution environment -> coding harness -> reply
```

A **harness** is the coding-agent program around a model, such as Codex: it
manages the model conversation, files, and tools. HSG runs that program rather
than adding another agent loop.

| Component | Responsibility | Code name |
| --- | --- | --- |
| Platform connector | Observe messages and send replies through one platform account | Connector (e.g., Discord Connector) |
| Gateway service | Check local authorization rules and store accepted tasks and replies | `agentd`, also called Core |
| Execution service | Resolve the approved environment, manage containers, and reconcile cleanup | `sandboxd`, also called sandbox owner |
| Per-task adapter | Translate one accepted task to the harness and report its outcome | Runner |

An **authorization rule** (`Binding`) connects one connector, sender,
conversation, and action to one approved execution target. A **task record** (`Run`)
stores an accepted request and its lifecycle. An **execution target** describes
the locally configured workspace, image, policies, and limits; its
`TargetRevision` identifies an immutable version of those settings.
The [core concepts](docs/concepts.md) explain these terms and their lifetimes.

## Security boundary

- **Exact binding:** Local policy authorizes an exact connector, sender, conversation, and action tuple together.
- **Closed input:** Message input cannot supply paths, images, commands, mounts, env vars, credentials, plugins, or runtime options.
- **Durable once:** Acceptance is recorded before execution; replays deduplicate and uncertain container creation reconciles rather than retrying as a new creation.
- **Fixed reply target:** Reply destinations come from the accepted task; model output cannot choose another recipient.
- **Isolated trust domains:** Credentials, storage, runtime sockets, and workspaces have separate owners. In the isolated-authentication candidate (`Codex Profile v4`), reusable provider credentials stay outside the Runner in bounded checks—see [credential isolation](docs/implementation-status.md#credential-isolation).

Authorization and containment are enforced by code and operating-system
boundaries rather than model compliance; see [architecture](docs/architecture.md)
and [access control](docs/access-control.md) for exact assumptions and limits.

## Current capabilities and roadmap

| Capability | Summary and key limit |
| --- | --- |
| Authorization and replay | Tested on production decoding, policy, and SQLite code; deduplication relies on receipt retention and a single database lineage |
| Durable task and reply lifecycle | Crash-recovery tested; a failure between platform acceptance and local receipt storage can duplicate an unrecorded reply chunk |
| Container lifecycle and recovery | Rootless Docker lifecycle and cleanup reconciliation tested against controlled runtimes (plus the local mock runbook); optional formal recovery model checks an abstract invariant separately |
| Discord and isolated Codex path | Experimental components passed bounded real-service checks in one fixed deployment; no supported installer or general deployment claim |

Default builds use the simulated mock Runner and omit experimental Codex
execution (no approved production Codex target is shipped). See
[implementation status](docs/implementation-status.md) for current evidence and
the [deployment guide](docs/deployment.md) for prerequisites. Next goals in the
[delivery roadmap](docs/milestones.md):

- Establish repeatable installation, updates, and recovery with predictable operator effort before a personal pilot.
- Keep artifact, runtime, and deployment verification current as inputs evolve.
- Measure security benefit and operating cost against simpler alternatives before expanding beyond one private Discord-to-Codex text workflow (extra platforms, attachments, dynamic plugins, memory services, and multi-host scheduling remain out of scope).

## Read the documentation

| Reader goal | Start here |
| --- | --- |
| Understand the product and terminology | [Product scope](docs/positioning.md), then [core concepts](docs/concepts.md) |
| Run the supported local examples | [Deployment paths](docs/deployment.md) and [mock runbook](docs/runbook.md) |
| Review implementation and security contracts | [Design principles](docs/design-principles.md), [architecture](docs/architecture.md), and [access control](docs/access-control.md) |
| Assess the engineering and research work | [Engineering case study](docs/evidence/engineering-case-study.md), linking code, counterexamples, and July–October 2026 research |
| Contribute or navigate the code | [Contributing guide](CONTRIBUTING.md) and [codebase map](docs/codebase-map.md) |

The [documentation index](docs/README.md) organizes active specs and guides in
`docs/`, verification reports and studies in `docs/evidence/`, and historical
logs and superseded profiles in `docs/archive/`.

Product code lives in `cmd/` and `internal/`; `config/` contains local examples,
`runners/mock/` contains test images, and `formal/recovery/` contains the recovery
model and its assumptions. HSG is developed independently with AI assistance,
with human ownership of scope, acceptance, and release decisions.

## Security and license

Please report vulnerabilities through
[GitHub private vulnerability reporting](https://github.com/shwdsun/harness-security-gateway/security/advisories/new),
with the metadata-only fallback in [SECURITY.md](SECURITY.md) if that form is
unavailable.

Licensed under the [Apache License 2.0](LICENSE). Third-party dependency notices
are recorded in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
