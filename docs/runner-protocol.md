# Harness Runner Protocol v1 (HRP/1)

The execution service (`sandboxd`) speaks this protocol to the per-task adapter
(**Runner**), which invokes the coding harness. A `Run` is the accepted task
record. [Core concepts](concepts.md) distinguish these components and the
independent protocol, profile and configuration versions used below.

HRP/1 is the adapter contract intended to let `sandboxd` run different
harnesses without knowing vendor CLI flags or event formats. In default
`mock-only` builds, the shipped target uses a deterministic mock Runner and a
disabled V1 Codex conformance cut exists in code, while no Claude Code adapter
exists; opt-in Linux/amd64 `codexintegration` builds enable the experimental
[Codex Profile v4](codex-profile-v4.md) isolated path (`0.4.0-new-only`). A
future deployable provider target would package one harness and a thin
fixed-entrypoint adapter in a reviewed OCI image.

The protocol is an adapter contract, not a permission negotiation mechanism.
All image, mount, network, auth, resource, and sandbox decisions come from the
operator-approved TargetManifest before the container starts.

## Transport and lifecycle

- One ephemeral container handles one Run.
- UTF-8 JSON Lines are exchanged over stdin/stdout.
- stdout is protocol-only; the adapter captures and translates harness output.
- stderr is bounded local diagnostics and is never forwarded verbatim.
- The runner has no listening port and receives no control-plane/runtime socket.
- Duplicate JSON keys, unknown fields, invalid UTF-8, excessive depth, excessive
  line length, and events beyond configured limits are protocol violations.
- Exactly one terminal event is accepted.

The container rootfs and entrypoint are fixed by an image digest. The currently
implemented mock runtime mount contract is:

```text
/workspace          the one target workspace, ro or rw by approved policy
/state              only for persistent Runner state, rw
/tmp                bounded tmpfs
```

Those are the only currently implemented filesystem surfaces. Static
harness-adapter configuration is baked into the reviewed, digest-pinned image;
V1 does not mount `/config/config.json` or accept a dynamic config path. The
archived `new_only` Codex Profile v1 instead required no persistent `/state` at
all. [TargetManifest v2](target-manifest.md) expresses that narrower state
choice and is integrated through the explicit `sandboxd/v3` local mock path.
`none` receives no state mount; workspace persistence is independent. In
default `mock-only` builds, real Codex profiles remain disabled by their
separate image/auth/network gates, whereas opt-in Linux/amd64
`codexintegration` builds enable experimental
[Codex Profile v4](codex-profile-v4.md) (`0.4.0-new-only`).

The default mock image always returns a synthetic session token. Use its
separate `new-only` Dockerfile target for `new_only` manifests; that executable
has a build-time fixed policy and no remote/runtime selection mechanism.

There is deliberately no generic auth mount. Credential delivery is part of a
harness-specific reviewed policy and must pass a tool-read canary.

## Disabled default-build Codex cut (V1 conformance)

`internal/codexadapter` and `cmd/codex-runner` implement the first
credential-free V1 conformance cut (disabled in default `mock-only` builds).
Its exact HRP identity is family `codex`,
version `0.1.0-new-only`, with no advertised optional features. A syntactically
valid `run.start` is accepted into the lifecycle before policy or launch work,
so every outcome is a valid `run.started` sequence 1 followed by exactly one
completed, failed, or cancelled sequence 2. Resume input is denied and success
never emits a session token.

The adapter builds one closed `codex exec` invocation. The Run contributes only
the prompt bytes, passed on child stdin; it cannot contribute a model, path,
flag, environment value, auth choice, sandbox mode, feature, or output target.
The selected model name is supplied at runner build time. The adapter now
accepts only the sealed `gpt-5.6-sol` alias with explicit `medium` reasoning;
an empty or different value fails before readiness. That removes an ambient
model or effort default but does not make a provider alias an immutable
server-side model revision.

The V1 conformance process contract includes:

- fixed candidate binary path `/usr/local/bin/codex`, workspace `/workspace`,
  inner `workspace-write` sandbox, no approvals, no tool network, no login
  shell, untrusted-project mode, and zero project-instruction bytes;
- `--json`, `--ephemeral`, strict config, ignored user config/rules, disabled
  web/apps/browser/computer/image tools, hooks, plugins, multi-agent, memories,
  goals, remote plugin discovery, skill search/dependency install, and bundled
  workspace dependencies;
- ChatGPT-only login with file-only credential storage;
- in that V1 layout, a writable but disposable `/tmp/hgw-codex-home`, created or
  attested before launch as an owner-only `0700` non-symlink directory
  containing either nothing or only one owner-only, single-link regular `0600`
  `auth.json`, with `CODEX_SQLITE_HOME=/tmp/hgw-codex-runner`; neither variable
  enters the model tool environment;
- user-prompt-free argv, bounded and non-forwarded JSONL/stderr diagnostics, and
  active child cancellation on the first diagnostic-limit violation;
- a pre-created owner-only final-output inode. Success requires the path still
  names that same regular single-link inode, exact mode, bounded nonblank UTF-8
  without NUL, zero child error, and no pinned Codex final-write failure marker.

No executable Codex target is shipped in the default `mock-only` build or
selectable from mock `sandboxd` examples. The default Docker runtime accepts
only `builtin.none` auth/network profiles and `--network none`; it explicitly
rejects the `0.1.0-new-only` adapter's expressible runner/profile-ref
projection, and there is no approved default-build image/manifest, auth-file
bind, or provider egress profile for this adapter. Earlier V1–V3
work—including the archived [Codex Profile v1](archive/codex-profile-v1.md)
contract (which `TargetManifest` v1 could not express because it required a
persistent `state_ref`, while v2's `none` path in default builds is integrated
for mock only) and the archived
[candidate checker](archive/codex-candidate-preflight.md)—does not unlock
runtime execution or produce a revision-security pin. Instead, opt-in
Linux/amd64 `codexintegration` builds enable experimental
[Codex Profile v4](codex-profile-v4.md) (`sandboxd/codex-isolated-v2`, adapter
`0.4.0-new-only`), which holds reusable provider credentials in the Owner
domain rather than using the V1 `/tmp/hgw-codex-home/auth.json` bind layout;
see [implementation status](implementation-status.md#credential-isolation) for its
bounded experimental scope. For the disabled `0.1.0-new-only` V1 conformance
cut above, an image would still need to prove, rather than infer, that
repository config, managed or system skills, hooks, plugins, MCP, and other
extension sources do not enter the model context; the earlier CLI `0.148`
system-skill canary failed, and no exact `0.151` image canary closes that V1
gate, so default-build Codex execution remains failed closed.

Those V1 conformance checks also established general runtime-quiescence lessons:
the launcher signals the original process group with TERM then KILL, but a
detached descendant can leave that group, so adapter exit alone is not
sufficient quiescence evidence. The generic controller stages each terminal
privately in sandbox schema v8+ and publishes it, its successor session, and lock
release in one transaction only after the runtime cleanup boundary succeeds.
Fake-runtime cleanup-failure and restart tests verify that no terminal enters
the execution-wire snapshot early and the original candidate survives, while
container-level tests cover leader-exits-first and `setsid` descendants. For a
V1 image gate, retained-inode write behavior, credential refresh/lifetime,
exact residual writes, and model-control versus tool-egress separation remain
unclosed in default builds; see [Codex Profile v4](codex-profile-v4.md) and
[implementation status](implementation-status.md) for current opt-in
experimental status and bounded acceptance. There is no Codex-specific release
branch.

## Startup handshake

The first runner frame (shown using the V1 conformance cut's `0.1.0-new-only`
identity) is:

```json
{"protocol":"hrp/1","type":"runner.ready","adapter":{"family":"codex","version":"0.1.0-new-only"},"features":[]}
```

Features describe protocol behavior; they never grant filesystem, network, or
credential authority. `sandboxd` checks the frame against the pinned manifest.

The archived private-messaging V2 candidate uses the same HRP/1 shape and empty
feature set with adapter `0.2.0-new-only` (while the opt-in experimental
[Codex Profile v4](codex-profile-v4.md) build reports `0.4.0-new-only`). Its
fixed, non-secret developer instruction appears in argv; the untrusted user
prompt does not. That semantic change requires a different TargetRevision even
though the wire protocol is unchanged.

It then sends exactly one start frame:

```json
{"protocol":"hrp/1","type":"run.start","run_id":"01JEXAMPLE","target_revision":"project-codex-r1","input":{"media_type":"text/plain","text":"Inspect the project"},"session":{"mode":"new"},"deadline_unix_ms":1786900000000}
```

For a future adapter revision that advertises resume, a resume request is
resolved by `sandboxd`, never supplied by chat. The current Codex adapter does
not advertise this feature and rejects resume mode:

```json
{"session":{"mode":"resume","token":"vendor-token-known-only-inside-the-sandbox-domain"}}
```

The vendor token never leaves the sandbox domain. `sandboxd` maps it to a random
opaque `SessionRef` bound to the exact target revision and to the
domain-separated digest of the complete Core authorization scope. `agentd`
stores only that opaque reference under its six-field scope. The digest is a
control-plane invariant between `agentd` and `sandboxd`; it is never emitted in
HRP/1 and is not exposed to the runner.

## Events

Every Run event has the same `run_id` and a contiguous `seq` beginning at one.

```json
{"protocol":"hrp/1","type":"run.started","run_id":"01JEXAMPLE","seq":1}
```

Sanitized progress is optional:

```json
{"protocol":"hrp/1","type":"run.progress","run_id":"01JEXAMPLE","seq":2,"kind":"status","text":"Inspecting the project"}
```

V1 progress kinds are only `status` and `output_delta`. The runner cannot choose
who sees progress; `agentd` owns presentation policy.

Success contains bounded plain text. A `new_only` target must omit the vendor
session token; every successful `opaque_resume` Run (both initial and resumed)
must return a non-empty successor token:

```json
{"protocol":"hrp/1","type":"run.completed","run_id":"01JEXAMPLE","seq":3,"output":{"media_type":"text/plain","text":"Inspection complete"},"session_token":"opaque-vendor-token"}
```

`sandboxd` replaces that private token with a freshly generated one-use public
`SessionRef` in the durable execution result. Empty, missing, or mode-inconsistent
tokens are rejected before a successful terminal event is committed.

Failure uses a closed error-code set:

```json
{"protocol":"hrp/1","type":"run.failed","run_id":"01JEXAMPLE","seq":3,"error":{"code":"harness_error","message":"Sanitized bounded message"}}
```

V1 runner error codes are `input_rejected`, `invalid_session`, `policy_denied`,
`harness_error`, and `runner_internal`. Container exits, timeouts, output-limit
violations, and malformed protocol are classified independently by `sandboxd`;
runner claims are not trusted.

Typed artifacts remain outside HRP/1. A future authorized content extension
follows the [content evolution contract](content-evolution-and-verification.md);
it does not require both Codex and Claude text conformance as a sequencing gate.
Workspace patches can initially be computed and bounded by `sandboxd`, rather
than accepting a runner-supplied host path.

## Cancellation and deadlines

`sandboxd` is the enforcement authority. On cancel or deadline it signals the
container, waits a short fixed grace period, then kills the container through
the runtime. The adapter may translate `SIGTERM` into harness-native graceful
cancellation and emit `run.cancelled`, but correctness never depends on it.

An interrupted writable Run is not automatically retried. In particular, an
uncertain container create is never followed by a second create. On the same
host boot, one absent intent lookup does not release the workspace lock; only
cleanup of the exact verified container, or an absent lookup after a host boot
change for a non-legacy boot-tagged intent, can do so. Legacy pending intents
without a boot ID require explicit operator recovery. Supported automatic
migration never creates that state: a non-empty pre-v3 sandbox database is
rejected unchanged and requires reviewed cold migration.

## Forbidden fields

Neither HRP/1 nor `agentd -> sandboxd` may contain user-selected image, argv,
entrypoint, shell command, host/container path, environment map, mount, network
mode, proxy credential, API key, Linux capability, device, UID/GID, runtime
socket, sandbox bypass, vendor flags, raw platform payload, raw stderr, or an
open-ended `options`/`metadata` object.

## Evolution

- Unknown fields are rejected within HRP/1.
- Incompatible changes use a new protocol name such as `hrp/2`.
- A new optional feature gets a closed schema understood by `sandboxd` and the
  adapter before a target may require it.
- `sandboxd` never transparently forwards an extension it does not understand.
- A new harness should require only a new conforming image and TargetManifest;
  vendor branches in `agentd` are a design failure.
