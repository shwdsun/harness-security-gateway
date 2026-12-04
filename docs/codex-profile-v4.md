# Experimental Codex execution with isolated authentication (Codex Profile v4)

This reference defines HSG's experimental isolated-authentication Codex execution
contract (`credential-isolated-candidate`). **Codex Profile v4** is a revision of the
Codex contract, not a general HSG release or deployment guarantee. Its **Owner**
is trusted authentication software inside `sandboxd` outside the task's Runner;
reusable provider tokens stay there, while the Runner receives only a disposable
local authentication representation and a task-scoped channel (earlier profiles
remain `credential-exposed-personal`).

See [core concepts](concepts.md) for components, credentials, and version labels;
[implementation status](implementation-status.md#credential-isolation) for current
readiness and support limits; the [evidence index](evidence/README.md) for dated
real-service results; and the [delivery decision](milestones.md#source-integration-decision--2026-10-08)
and [credential-isolated messaging goal](milestones.md#credential-isolated-messaging)
for acceptance scope.

## Immutable authority

| Field | Fixed value |
| --- | --- |
| Profile | `codex.chatgpt-personal-messaging-isolated-v4` |
| Adapter | `codex` / `0.4.0-new-only` / `hrp/1`, no optional features |
| Policy / auth | `codex.locked-tools-isolated-v4` / `codex.owner-auth-v1` |
| Local config schema | `sandboxd/codex-isolated-v2` |
| Contract SHA-256 | `8edb914c08502d5b19682bdbdf661414e76301cf8ea61c91561b707d17219edc` |
| Owner launcher SHA-256 | `94427818c0c718c5e9791807cfc803751229c93f825948a220bece2293733ed7` |

[Codex Profile v4](../internal/codexprofile/isolated_v4.go) inherits the exact V3 six-file
native tool package, fixed CLI 0.151.0/model/effort, developer instructions,
300-second rw workspace, 2,000-byte output limit, network policy and disposable
new-only Runner state. It changes auth placement and lifecycle, with a separate
profile fingerprint and runtime/daemon pin domains. A distinct Runner executable
selects Codex Profile v4 at build time. Messages, HRP input and repository files cannot select
a profile, auth source, artifact, launcher, command or provider.

The [example](../config/sandboxd.codex-isolated.example.json) contains deliberately
unresolved artifact/authority hashes. It grants no enrollment or activation.
Only the Linux/amd64 `codexintegration` build accepts native execution. A changed
contract/pin requires a new TargetRevision and independently approved Binding
scope; existing immutable enrollment is not silently migrated.

## Credential and launch path

The controller acquires its usual exact enrolled HeldSource and retains original
health, locks and durable occupancy. It selects one Owner-only borrow from the
sealed auth profile. A shared, exact Run/fingerprint/binding Claim consumes one
Create attempt; copies, retries and Close cannot restore that authority. The
controller's metadata handle has no credential-reading method.

After durable intent, the runtime constructs and registers the provider before
credential/native work. It creates only a new random local representation in a
separate private `client-seed/local/auth.json`. The real enrolled source is never
used as a Runner bind. The local seed gets its own transient HeldSource/object
proof/Handoff; that proof is neither an enrollment nor the original Owner proof.
Native readiness and accepted persistence complete before container Create.

The inert bootstrap verifies the exact container policy, provider socket/CA,
mapped UID/capabilities/PID/cgroup/bootstrap executable, local seed object and
initial content digest, then revalidates both the original Owner capability and
the separate seed handoff. Only then does it Open the prepared provider and
release the existing ten-second permit. Open performs no native readiness work.

The native client may update its disposable local auth file. Inference/catalog
must match the current local access/account pair before the provider substitutes
Owner-chosen real auth. Client Refresh is entirely local. Only a valid actual
upstream 401 can authorize one native Owner recovery; there is no inference
replay or extra refresh/connection budget. Recovery uncertainty taints the
original shared HeldSource. See
[Per-Run provider authentication and lifetime obligations](#per-run-provider-authentication-and-lifetime-obligations)
for the concurrent/late-response, budget, cancellation, and persistence rules.

## Per-Run provider authentication and lifetime obligations

The private [adapter](../internal/codexprovider/isolated_linux_amd64.go) composes
the existing `Endpoint` and the native Owner consumer. Construction creates only
the closed endpoint and a random local representation; the runtime must register
that resource before `Prepare`/`Open`, where `Prepare` resolves Owner readiness
while admission stays closed and `Open` enables admission without native
readiness work. The one-time client seed encodes fictional `account`, `subject`,
and `email` claims alongside independently random local access and refresh
values with a fresh timestamp; Owner auth is never an input to its encoding.
Local values match strictly against their issuing instance, and client JWT
claims grant no authority.

Accepted `Inference` and `Catalog` requests receive Owner-chosen upstream auth
in a separate request copy. Client `Refresh` validates the local value and
rotates only the local representation, even without prior rejection; the adapter
never uses that request to authorize real OAuth. Recovery follows:

```text
Ready(owner version 0, local 0)
  -> valid upstream 401: fence new old-auth requests; force native once
  -> verified persistence + full join: owner version 1, await local Refresh
  -> client Refresh: issue local 1, ready again
```

The original failing request receives a sanitized `401` and is never resent by
the adapter. Further old local auth receives local `401` until the native client
refreshes it. Concurrent and late upstream responses carry their original
in-memory `ownerVersion` (unrelated to durable enrolled generation) and cannot
spend another recovery or revoke the newer representation. A second `401` from
the current recovered Owner fails closed and invalidates the original shared
`HeldSource`. `403`/`429`, transport or policy failures, timeouts, or SSE body
text never authorize recovery.

`Refresh` is limited to one admitted HTTP request and `Catalog` to two. Because
a malformed local value may consume the `Refresh` slot without issuing new auth,
the adapter checks the `Endpoint`'s admission counter before starting recovery;
if that slot is already spent, the Run stops without useless Owner refresh or
marking the local mistake as credential corruption. A legitimate `Refresh`
admitted after recovery began waits for the joined result and can still finish.
Initial local auth is fresh so ordinary startup does not spend that slot.

Recovery runs synchronously under the existing 45-second exchange cancellation,
with no detached task or larger retry budget. `Close` cancels admission and
joins native work, `Endpoint` workers, and any outstanding `Open`; timeout
retains the resource entry. Auth health stays separate: the concrete consumer
invalidates the controller's original `HeldSource`, whose close path must retire
the generation before source close and durable release. Successful `Close`
establishes joined resources, not healthy credentials; no second taint table,
service, or Core/HRP field is needed. Local responses carry private provenance
so diagnostics do not report an actual upstream refresh or status for them.

Runtime wiring must separate pre-Create preparation from fast bootstrap
admission: the existing permit phase allows 10 seconds, whereas native readiness
can take up to 60 seconds plus cleanup. Register the resource and prepare Owner
auth before container launch; never insert a slow native invocation into the
10-second permit phase or silently raise that budget. Cancellation and
pre-Create failures still owe provider and helper joins before occupancy release.

- **Exclusive lane and non-exposure:** Acquire exclusive credential use through
  the existing `sandboxd` enrollment lane; real storage is never mounted, inherited,
  or serialized into the Runner.
- **Owner refresh persistence:** Preserve the proven enrolled-object contract
  (or an explicitly versioned and verified enrollment contract) so successful
  rotation followed by a crash or write failure never silently restores an old
  credential or starts another execution.
- **Serialized refresh and fail-closed uncertainty:** Serialize refresh within
  a Run as well as across Runs. Refresh uncertainty blocks further authenticated
  work and retains evidence without unbounded refresh, inference replay, or
  credential rollback.
- **Teardown and non-recallable dispatch:** Close provider admission on
  cancellation, deadline, or Owner loss; discard local capabilities and join
  outstanding local operations during teardown. Already-transmitted provider
  requests cannot be recalled; container absence and durable cleanup obligations
  still govern publication and release.
- **Local revocation vs. live Runs:** Local generation revocation blocks future
  starts; it does not revoke provider tokens or automatically cancel a live Run.
  Preserve that distinction (stronger active-Run revocation needs its own
  specification and tests).
- **Restart isolation:** Restart cleans up old Runs and never resurrects an old
  auth channel; each new Run receives a fresh channel, and old references cannot
  authorize future work.

## Startup, artifacts and cleanup

All Codex Profile v4 static artifacts and their parent chains are root-controlled, without
symlinks or group/other write authority. Launcher/native executable FDs are
hashed and pinned; `sandboxd` cannot modify the installed inodes. Tool package
ownership therefore differs from mutable workspace/credential/provider roots,
which retain the dedicated service's ownership and private-directory rules.
No constructor downloads, installs, enrolls or changes permissions.

Inside the Runner's user namespace, host-root file UIDs may be unmapped. The
Profile v4 adapter therefore checks actual kernel readonly properties on each package
directory and opened file descriptor, alongside the same fixed path, closed
layout, hashes, modes and hardlink guards. This does not replace the host's
root-controlled installation or exact readonly mount admission. Legacy profiles
keep their original file-owner predicate. The
[October 5 readonly-control and Ready record](archive/implementation-history.md#canonical-ready-and-readonly-package-controls-passed--2026-10-05-19511954-utc)
provides synthetic offline `Seed` lifecycle, seven kernel readonly/submount
package-control, and pre-`RunStart` canonical `Ready` background (see also the
[archived verification log](archive/codex-profile-v4-verification-log.md) for
surrounding October 3–8 context); those synthetic offline controls do not by
themselves establish native tool execution or real-provider compatibility.

The Owner service (`OwnerService`) inside `sandboxd` borrows those FDs per Run. Startup requires the existing
root-controlled, non-delegated `hgw-sandboxd.service` cgroup, empty capabilities,
NoNewPrivs and exactly the current process, after the global process lock and
before stores or recovery. Serve and explicit enrollment share that ordering.
`-check` verifies inert configuration/artifacts and closes FDs without invoking
the service gate or reading credentials. These checks do not configure a host.

On teardown, provider admission closes and helper, callbacks, preparation and
readers join before container removal. Exact absence, or certain non-dispatch,
permits finalization of seed handles and the Owner borrow. A failed join or
finalization keeps its resource entry. Controller then checks the original held
health, durably retires any invalid generation, closes the held source and
releases occupancy/publication last. Lost retirement responses remain retryable;
resource-map deletion cannot erase credential taint. Owner loss requires startup
helper absence and the existing durable retirement/recovery, never auth replay.

<a id="remaining-acceptance"></a>

## Acceptance and scope

Current readiness, support limits, and the real-service credential-isolation
summary live in [implementation status](implementation-status.md#credential-isolation).
Fixed-deployment real-service results are recorded in
[bounded real-service acceptance (2026-10-19)](evidence/real-service-acceptance-2026-10-19.md)
and [patched-artifact verification (2026-10-21)](evidence/real-service-verification-2026-10-21.md);
neither authorizes production use or transfers acceptance automatically when
images, artifacts, or deployment inputs change. Earlier October 3–8 synthetic/VM
verification entries are preserved in the
[archived verification log](archive/codex-profile-v4-verification-log.md), and
September–October 2026 planning and offline compatibility probe records are
preserved in the [credential isolation plan](archive/credential-isolation-plan.md).
