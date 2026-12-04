# Deployment and artifact lifecycle

A **deployment** installs and configures the services for an actual workflow.
An **artifact** is a reviewed binary, container image or other fixed execution
input. The [core concepts](concepts.md) explain component names and evidence
terms; the versioned Codex profiles below are experimental execution contracts,
not product releases.

This document explains what can be run from this repository today, where each
component is intended to live, and when external artifacts may be acquired. It
is a deployment contract and roadmap, not a claim that a production
Discord-to-Codex release exists.

The authoritative implementation status remains
[implementation-status.md](implementation-status.md). Trust boundaries and
protocol behavior remain authoritative in [architecture.md](architecture.md),
[connector-protocol.md](connector-protocol.md), and
[runner-protocol.md](runner-protocol.md).

## Supported paths today

| Path | Components | Credentials or network | Claim |
| --- | --- | --- | --- |
| Offline witness | production decoders, policy, service, and Core store with synthetic input | none required | five narrow deterministic security properties |
| Local mock runbook | fake Connector, `agentd`, `sandboxd`, rootless Docker, and one mock Runner container per Run | no platform/model credential; a controlled registry may be needed before execution | protocol, persistence, and local runtime integration under the runbook's stated limits |
| Archived V3 Codex experiment | fake Connector, ordinary `agentd`, opt-in `sandboxd` (`sandboxd/codex-v1`) and fixed native Runner | dedicated provider credential and explicitly approved fixed upstream operations | dated 2026-09-11 credential-exposed local observation (see [historical archive](archive/README.md)); not current or supported |
| Real Discord to Codex | fixed experimental isolated profile; no supported installer | dedicated platform and provider credentials | bounded fixed-deployment verification only (see [implementation status](implementation-status.md#credential-isolation) and the [evidence index](evidence/README.md)); no general support or production claim |

Use `make demo-security` for the first path. Use the
[local mock runbook](runbook.md) for the second. The runbook is deliberately
manual: its checks are part of the experiment and must not be hidden by an
installer.

Earlier opt-in credential-exposed V3 experiments—including the controlled
provider canary and fixed `sandboxd` startup checks—are omitted from the
default build and preserved in the [historical archive](archive/README.md).
Those dated observations leave production placement gates open and do not
satisfy credential isolation; see [implementation status](implementation-status.md)
for current readiness.

The default local mock path retains v1 resumable Runner state. An explicit
`sandboxd/v3` no-state example and a build-time fixed `new-only` mock artifact
are also available; see the [optional runbook path](runbook.md#optional-v3-no-state-mock).
Both use the same control plane and runtime adapter. The new path has local
fake-runtime and real child-process tests, not a new live-container attestation.

Dated private vertical-slice experiments proved that a Discord message can
reach an installed Codex CLI and return a verified reply (see
[implementation status](implementation-status.md) and the
[evidence index](evidence/README.md), alongside earlier V3 records in the
[historical archive](archive/README.md)). Such connectivity evidence does not
turn the default mock implementation into a deployable target or generalize
beyond those exact tested artifacts and environments.

## Intended topology

```text
messaging platform
       |
       v
long-running Connector       platform credential only
       |
       | dedicated Unix socket
       v
long-running agentd          Core database and exact Bindings
       |
       | dedicated Unix socket
       v
long-running sandboxd        target/workspace state + one exact rootless socket
       |
       | fixed create request; --pull=never; HRP/1 over pipes
       v
ephemeral Runner container   one Run + one workspace + bounded harness authority
       |
       +-- thin HRP adapter -> pinned Codex/Claude/other harness
       |
       +-- reviewed provider transport
             -> runtime-owned operation endpoint -> model provider
```

Containerization is a packaging choice around a trust boundary, not the trust
boundary itself. The following placement rules are normative:

- One Connector instance owns one platform account/token. It is long-running
  and may be a container or a dedicated host service, but it receives neither
  a workspace, model credential, Core database, nor runtime socket.
- `agentd` is a long-running service and the only online Core database owner.
  It receives neither platform/model credentials, workspaces, nor a container
  runtime socket.
- `sandboxd` is a long-running service next to the operator-selected rootless
  runtime. It alone receives the exact local runtime socket. Putting it inside
  a container that receives that socket does not reduce the socket's authority
  and is not an isolation claim.
- A Runner is disposable and belongs to exactly one Run. It receives no
  platform credential, Core database, other target, or runtime socket. The
  current runtime starts it with a digest reference, fixed entrypoint and
  arguments, `--pull=never`, no network, a read-only root filesystem, dropped
  capabilities, and bounded mounts/resources. A future networked target
  requires new runtime support plus a different reviewed profile and
  TargetRevision; configuration alone cannot enable it.
- Provider access requires enforcement of the target's reviewed operations and
  lifetime. The opt-in canary and fixed daemon factory use a runtime-owned Unix/TLS endpoint and
  a relay inside a network-none container. Its V3 `credential-exposed-personal`
  contract still binds the dedicated credential file into that container;
  native tools can read it. Operation mediation does not establish credential
  hiding. The separately versioned V4 candidate below implements the stronger
  credential boundary. Merely allowing a hostname is not operation mediation.

Production placement requires distinct service identities and private path and
socket permissions. Running every process under one UID, using a broad shared
group, exposing a rootful/remote/proxied Docker endpoint, or mounting the host's
live checkout is outside the intended deployment boundary.

## Harness and Connector packaging

Harness-specific behavior belongs in the Runner artifact:

```text
runner-codex  = thin HRP adapter + pinned Codex package + fixed profile
runner-claude = thin HRP adapter + pinned Claude executable + fixed profile
```

The image and immutable TargetManifest select this combination. Adding a
harness therefore adds a reviewed Runner artifact and target revision, not a
vendor branch in `agentd` and not a message-selectable plugin.

The [Codex Profile v3](archive/codex-profile-v3.md) candidate fixes the native companion host,
package manifest and bundled helpers with the CLI. Its reusable configuration
and pre-readiness package checks are implemented; it has no approved production
image or target. Package composition and native settings belong to this
versioned artifact, while local credential/workspace mappings remain separate
operator inputs. System sandbox prerequisites require environment evidence;
the package recipe never changes host security settings.

The [Codex Profile v4](codex-profile-v4.md) candidate uses a distinct isolated Runner
artifact. Reusable provider auth and the fixed trusted refresh helper stay in
the Owner domain; the Runner receives a Run-scoped channel and non-secret local
auth representation. Native CLI, launcher, companion host and helper artifacts
require immutable installation, separate from service-owned mutable storage.
Bounded synthetic native and failure scopes have evidence. A fixed deployment
passed [real-service acceptance on October 19](evidence/real-service-acceptance-2026-10-19.md),
including qualified natural-renewal and finite real-token observations.
The existing `deploy/codex` bundle describes V3 and does not package or approve
this isolated-authentication candidate. Completing the credential-isolated
messaging milestone does not itself activate a production target.

Platform-specific behavior belongs in a Connector artifact. A Discord
Connector image or binary contains the reviewed Connector implementation and
its pinned libraries, but not its bot token or an execution target. Adding a
platform implements the same closed Connector protocol; it does not change the
Runner or grant platform input more authority.

Fixed instructions that adapt a harness's behavior to private messaging are
part of the Runner/target profile. Their exact bytes and native harness mapping
must be content-bound by the profile fingerprint and adapter identity. They are
not a prompt assembled by the Connector; changing them requires a new adapter
identity, image digest, and immutable target revision.

## Intended configuration ownership

Configuration follows the component whose authority it describes:

| Owner | Operator-provisioned configuration or state | Excluded |
| --- | --- | --- |
| Connector | one platform account, stable platform scope, cursor/spool, and platform credential in Connector-private storage | target, workspace, model credential, runtime options |
| `agentd` | exact Binding and policy revision; Core database of events, Runs, outbox, and opaque session refs | platform/model credentials, target implementation, workspace paths exposed to messages |
| `sandboxd` | immutable target manifests, resolved policy/profile refs, workspace roots/locks, private vendor sessions, and exact runtime endpoint | platform credential and Core database |
| Runner artifact/profile | fixed adapter, harness executable, native instruction mapping, entrypoint, and content-bound behavior | deployment secrets and message-selected configuration |
| Auth boundary | provider credential slot/generation and narrowly mediated provider access, once a reviewed profile exists | Connector, Core, workspace, and image layers |

The Connector therefore does not specialize or configure a sandbox. It sends
authenticated platform facts through the closed protocol. `agentd` resolves
the already configured exact Binding, and `sandboxd` resolves the immutable
target. Any operator UI or future provisioning tool may edit these owned
configuration sources offline, but it must not collapse them into one shared
option map or permit a message to supply their values.

## Artifact-acquisition boundary

There are two deliberately separate phases.

### Build and provision

Only a trusted operator or controlled build system may:

1. fetch version-pinned source, base images, language modules, Connector
   libraries, or harness distributions;
2. build and test a fixed Connector or Runner artifact;
3. inspect and record the resulting image repository digest and relevant build
   evidence;
4. publish to or preload from an operator-controlled registry/cache; and
5. configure a new immutable TargetRevision that names the exact locally
   available digest and closed policy/profile references.

Networked acquisition is permitted in this phase only as an explicit operator
action. An offline, verified cache is preferable where practical. A version
pin or lock file alone is not provenance; production release work still needs
a documented source/trust policy, build receipt, vulnerability response, and
repeatable verification appropriate to each artifact.

Secrets are not build inputs. Platform tokens, provider login state, and local
credential-slot bindings are provisioned separately into their documented
trust domains and must not appear in image layers, source control, build logs,
or public configuration.

### Run

At message/Run time, HSG must not:

- build or pull an image;
- run a package manager or self-update a harness;
- download a Connector/Runner library, skill, plugin, MCP server, or config;
- accept an image, version, path, command, environment, mount, credential, or
  network option from a message; or
- silently replace a missing digest with a tag or newer artifact.

The selected digest must already exist in the attested rootless image store;
otherwise the Run fails closed. Provider requests made by a future, already
admitted and explicitly network-enabled target are runtime execution, not
artifact acquisition, and remain subject to that target's credential and
egress policy.

The current mock image is stricter: `make mock-image` invokes the build with
network disabled, and the final image is `scratch` plus the compiled mock
binary. A future real Connector or Codex Runner may need controlled acquisition
during its build, but never on receipt of a message.

## Lifecycle and change control

The intended release flow is:

```text
review inputs/profile
  -> build and test artifact
  -> record/preload exact digest
  -> configure immutable revision and exact Binding
  -> start long-running services
  -> admit durable Run
  -> create one preloaded Runner with --pull=never
  -> stream HRP/1
  -> prove stop/removal and reconcile durable state
```

Updating a Connector, adapter, harness executable, fixed instruction profile,
skill bundle, credential binding, egress profile, base image, or runtime policy
is a deployment change. Where it changes target semantics or authority, it
requires a newly reviewed artifact/profile and TargetRevision; it is never an
in-place command issued by chat.

The MVP does not ship dynamic skills or plugins. A future fixed skill bundle
may be built into or otherwise content-bound by a TargetRevision. A message can
invoke only authority that the operator preauthorized; it cannot install or
select such a bundle.

## Why there is no turnkey deployment yet

A Compose file or one-shot install script would currently imply decisions that
have not yet been proved for general operation: production packaging and
approved Codex image distribution, cross-UID host service ownership and secret
provisioning, registry trust, repeatable installation, upgrades, and rollback,
and live-traffic quota calibration. Hiding those choices would make the
prototype easier to start but harder to assess safely.

The [offline fixed-target bundle](../deploy/codex/README.md) provides a bounded
V3 assembly recipe, pinned measured native inputs, and review-only separate
service-identity templates (including `02710` socket-directory preparation)
without network acquisition or creating any account, credential, runtime, or
service; repeated assembly, source provenance, and live identity isolation
remain separate gates. Separately, the
[offline native identity witness](../internal/localhttp/testdata/identity-witness/README.md)
checks distinct kernel UIDs, Linux permission boundaries, and production Unix
peer authentication inside one rootless container using synthetic state, without
establishing host service accounts, a new runtime owner, or credential
transitions. Even with the bounded experimental results recorded in
[implementation status](implementation-status.md), production deployment remains
open. A turnkey installer becomes appropriate only after that exact path has
repeatable provisioning, rollback, and adversarial evidence. Until then, use the
credential-free flows or an explicitly scoped fixed-Codex experiment,
preserving each manual precondition as observable evidence.
