# Product position and scope

Harness Security Gateway (HSG) is a personal Messaging-to-Harness Security
Gateway. Its practical goal is sending coding work from private messaging,
running it in a pre-approved environment, and replying in the same conversation.
Security, minimal scope, and clear module boundaries serve that everyday use;
see [core concepts](concepts.md) for terminology.

## Category

> A small, self-hosted policy and isolation gateway from authenticated
> messaging identities to pre-approved coding-harness targets.

Forwarding a Discord or WhatsApp message to a coding agent is not novel; vendor
products and community bridges already provide connectivity. HSG tests a
narrower claim: an untrusted messaging entry point can trigger useful work
without gaining authority over the workspace, model credentials, execution
runtime, or target configuration.

The intended authority chain is:

```text
platform connector observes a message
  -> gateway checks the exact local authorization rule
  -> execution service resolves the approved environment
  -> a per-task Runner invokes the coding harness
```

Neither the message, model, Connector, nor Runner may select an arbitrary host
path, image, mount, command, environment, network policy, credential, runtime,
plugin, skill, or MCP server.

## First product path

```text
private Discord -> Discord Connector -> gateway
                -> execution service -> immutable Codex target -> text reply
```

The initial product scope is single-host, single-operator, and text-only.
Execution is limited to one live task per exact authorization/session scope.

## Frozen non-goals

Product scope remains frozen while the core Discord-to-Codex path matures. The
following remain outside the current product scope:

- Claude Code or WhatsApp production integrations;
- attachments, buttons, remote approvals, or rich message schemas;
- dynamic skills, plugins, MCP servers, mounts, images, or network rules;
- schedulers, memory systems, agent orchestration, or workflow DSLs;
- Kubernetes, multi-host operation, high availability, or service registries.

## Current status and limits

HSG is pre-alpha and developed independently with AI assistance under human
ownership of scope and acceptance; default builds are mock-only, with no
supported installer or approved production Codex target. Earlier
credential-exposed experiments are distinct from the isolated-authentication
candidate, and the optional formal recovery pilot checks only its stated
abstract model. See [implementation status](implementation-status.md) for
canonical readiness and runnable paths, the [evidence index](evidence/README.md)
for dated reports, the
[engineering case study](evidence/engineering-case-study.md) for code-to-design
traceability, and the [historical archive](archive/README.md) for earlier
records.

## Competitive gate

Claude Code Channels, OpenClaw, and NanoClaw are evaluated against the same
functional, isolation, replay, credential, egress, and crash cases in the
[comparison protocol](evidence/competitive-bakeoff.md). The project continues
only if it delivers a material, repeatable security property that simpler
alternatives do not. If an existing system satisfies the threat model with lower
operating cost, HSG should pivot to a small security test suite or stop; a broad
feature race is not a success condition.

## Future integration boundary

Other harnesses and tool-server integrations remain future work. Any adopted
compatibility protocol would sit inside the per-task adapter; it would not
replace message authorization, task lifecycle, or container reconciliation.
Executable integrations must be fixed and reviewed with their target, never
selected by chat content or discovered from an untrusted repository. Earlier
exploratory protocol labels are retained in the
[planning history](archive/milestone-history.md#earlier-exploratory-compatibility-note)
rather than presented as current product dependencies.
