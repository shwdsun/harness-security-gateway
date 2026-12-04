# Core concepts and reference identifiers

This page defines HSG's architectural vocabulary, version domains, and
traceability identifiers. Start with the [product overview](../README.md) for
purpose and quickstart.

## From message to reply

1. A platform **connector** observes a message and reports its sender,
   conversation, and content to the gateway.
2. The gateway matches those platform facts against a locally configured
   **authorization rule**. Unmatched requests are refused.
3. Acceptance creates a durable **task record** before execution starts.
4. The execution service resolves the rule's approved **execution target**.
   A fresh **Runner** handles that task within the target's configured limits.
5. The gateway records the outcome and delivers a reply to the accepted
   conversation. Cleanup and reply delivery track their own durable progress.

Message content describes the requested work; it cannot configure rules, choose
an execution environment, or grant another task's authority.

## Components and records

| Public term | Technical name | Meaning |
| --- | --- | --- |
| Local operator | operator / maintainer | Person who configures authorization, environments, credentials, and deployment (single-operator scope) |
| Coding harness | harness, such as Codex | Existing agent program managing model interaction, files, and tools |
| Platform connector | Connector | Adapter for one messaging account; owns that platform credential and observes platform identity |
| Gateway service | `agentd` / Core | Service that authorizes messages and owns durable task, duplicate-event, and reply records |
| Execution service | `sandboxd` / sandbox owner | Service that owns target configuration, workspaces, runtime lifecycle, and private harness state |
| Per-task adapter | Runner | Disposable container adapter translating a task into the harness contract (distinct from the harness itself) |
| Authorization rule | `Binding` | One exact relation from connector, sender, conversation, and action to one `TargetRevision`; independent sender/conversation allowlists are insufficient |
| Accepted task record | `Run` | Durable identity and lifecycle of one accepted request, including recovery; a container or reply alone is not the whole task |
| Execution target | `ExecutionTarget`, described by `TargetManifest` | Locally approved workspace, Runner image, policies, state, and limits |
| Target revision | `TargetRevision` | Immutable identity for a target definition and resolved authority; changed settings require a new revision |
| Pending reply store | outbox | Durable output awaiting delivery, with destination derived from the accepted `Run` |

Exact fields such as `run_id`, `target_revision`, and `binding_fingerprint`
appear in protocol and config specs; overviews use the public terms above.

## Lifetimes and credentials

A **conversation** is a messaging channel or direct-message thread; a
**workspace** holds task files across tasks; a **container** belongs to one
task; and a **harness session** carries agent continuity where supported. These
lifetimes are distinct.

The **execution boundary** (or **execution envelope**) is the maximum authority
allowed by the target's filesystem, credential, network, and resource policy,
independent of model instructions. **Rootless Docker** runs under an
unprivileged OS account, which alone does not prevent task tools from reading a
mounted credential or reaching an exposed resource.

Experimental Codex targets start a fresh harness session per task (`new_only`).
The mock path also exercises bounded continuity (`opaque_resume`): Core stores
an opaque one-use reference while the execution service retains private session
state; that reference neither authorizes a new task nor changes its target.

A **platform credential** lets the connector use Discord; a **provider
credential** authenticates to the model service. The **credential-isolation
requirement** is that task-controlled code, including workspace tools, cannot
recover reusable provider access or refresh tokens—even with restrictive file
modes or network filters.

In the isolated Codex design, the **authentication owner** is trusted software
inside `sandboxd` (referred to as `Owner` in isolation specs) that holds real
provider authentication and mediates narrowly allowed requests, giving the
Runner only a disposable local representation and a task-scoped channel. See
[implementation status](implementation-status.md#credential-isolation) for current
experimental evidence.

## Capability and evidence language

| Wording | Meaning in this project |
| --- | --- |
| Implemented and automatically tested | Cited code and tests establish the named behavior within their scope |
| Observed in a dated experiment | Measured for the named artifact, environment, and date; not current general support |
| Awaiting integrated validation | Required end-to-end workflow or boundary has not passed acceptance checks |
| Supported workflow | A runnable path with documented prerequisites and limits; see [implementation status](implementation-status.md). |
| Early development / pre-alpha | Source is available, but a supported real Discord-to-Codex installation is not ready |

A **mock** or **synthetic fixture** substitutes controlled data or behavior for
a real component. **Native** tests exercise an actual executable or OS mechanism
without implying live provider traffic. A **witness** demonstrates a scoped
property, a **canary** is a bounded experimental run, and a **formal proof**
applies only under its stated model and assumptions.

## Versions name different things

| Versioned item | What its version identifies |
| --- | --- |
| Runner protocol, `HRP/1` | Version 1 of the Harness Runner Protocol, the JSON Lines contract between `sandboxd` and Runner |
| Connector protocol v1 | Local HTTP contract between Connector and `agentd` |
| `agentd/v3`, `sandboxd/v3`, or other config schemas | Accepted shape of one local configuration document |
| Core, sandbox, or Connector database schema | Each store's independent persistence and migration format |
| Codex Profile v1–v4 | Experimental Codex execution-contract revisions (not HSG releases); v4 isolates reusable auth from the Runner |
| Target revision or image digest | Exact approved configuration or artifact identity, rather than a general compatibility promise |

Specialist documents qualify every version by subject; in dated records,
unqualified `V1`/`V4` refers to that record's protocol or profile context.

## Planning, test and design identifiers

These labels provide traceability in technical references and historical records;
readers do not need them to run the local demonstrations.

| Identifier | Meaning |
| --- | --- |
| `M0` | Roadmap label for the functional private-messaging workflow |
| `M1` | Delivery milestone for the same workflow with provider credentials isolated from task tools |
| `M2` | Roadmap label for an installable, maintainable personal pilot |
| `M3` | Roadmap label for deciding product direction from comparative security benefit and operating cost |
| `CRED-01` | Comparison test-case ID in [`bakeoff/cases.json`](../bakeoff/cases.json): can task tools recover reusable provider credentials? |
| `FUNC-`, `ID-`, `AUTH-`, `ISO-`, `REPO-`, `NET-` and similar IDs | Other comparison-suite cases, each with its own specification and acceptance criteria |
| `P0`, `P1`, `P2` | Requirement and test-case priorities: mandatory for target scope, conditional before expansion, or deferred demand-driven work |
| `A0`… / `F1`… | Axioms and derived constraints in [first principles](first-principles.md), tracing decisions to rationale |
| `GO` / `BLOCKED` in a review or experiment | Decision for a named scope or an unmet prerequisite (not a general security certification) |

The relationship previously abbreviated `M1/CRED-01` is:

```text
delivery goal: useful messaging with isolated provider credentials (M1)
    includes testing that task tools cannot extract reusable credentials (CRED-01)
    plus real-service compatibility, renewal, reply and cleanup acceptance
```

Completing `M1` requires all of those outcomes, not just passing `CRED-01` or
merging source. Credential extraction means obtaining reusable authentication
material, distinct from the trusted Owner renewing an expired credential. See
the [roadmap](milestones.md#delivery-goals) for full `M1` criteria and the
[credential-isolation plan](archive/credential-isolation-plan.md) for the technical work
package.

Legacy strings such as `HG_`, `hgw`, and `harness-gateway` remain in persisted
hashes, labels, and example paths for compatibility; this pre-alpha repository
otherwise makes no compatibility guarantee.
