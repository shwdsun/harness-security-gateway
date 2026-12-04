# Credential source lifecycle

This specification defines HSG's sandbox-store credential schema (v10/v11) and
Linux local held-file contract (`internal/credentialsource`). It is a
sandbox-store lifecycle extension—not a credential manager, daemon, or message
protocol—and records no file contents, token bytes, host paths, or provider
responses in database tables.

For current capability readiness, real-deployment evidence, and support limits,
see [implementation status](implementation-status.md). For the experimental
isolated-authentication execution contract (`credential-isolated-candidate`) that
selects `Owner`-only storage (`BorrowForOwner`) in opt-in builds, see
[Codex Profile v4](codex-profile-v4.md); default `mock-only` builds omit
fixed-config enrollment and native Codex execution (including
`cmd/credential-bootstrap` from `make build`), and earlier credential-exposed
profiles do not isolate tokens from task tools.

## Implemented boundary

Sandbox schema v10 adds five small relations in the existing database:

| Record | Meaning |
| --- | --- |
| Source ownership | A supplied canonical source digest permanently belongs to one logical slot within this database lineage |
| Generation | Immutable slot, positive generation, source digest, workspace, auth profile and exact disclosure/session scope |
| Revocation | One-way retirement of one generation; exact registration replay cannot reactivate it |
| Target binding | A new immutable TargetRevision selects one enrolled generation; historical targets are explicitly credential-free |
| Occupancy | At most one Run per canonical source and slot, and one source per Run |

Schema v11 adds four proof columns to the existing immutable generation row,
without changing migration 1–10 bytes. `RegisterCredentialEnrollment` commits
generation and proof together with source ownership; exact replay compares
both. Four NULLs preserve proofless history. `RegisterCredentialGeneration`
retains this synthetic form and cannot downgrade a proof-bearing record; the
proof-aware entrypoint cannot upgrade an existing proofless generation in place.
The same generation update/delete/replacement guards protect the proof.

These APIs accept a **trusted local enrollment result** (supplied by synthetic
tests or by `sandboxd -enroll-credential` in opt-in builds; see top-of-file
build scope). Equality of source digests remains a resolver assumption, not
proof that paths, hard links or bind aliases denote the same resource. The store rejects reassignment of the same supplied source identity
to another slot. It cannot detect two different identities invented for the
same physical source. Token hashing and path hashing alone are not acceptable
enrollment mechanisms. `GetCredentialEnrollment` reads the immutable pair even
if revoked, rejects absent proof and grants no current authority. Store reopen
rejects malformed generation/proof shapes; it does not infer missing proof.

Generations increase strictly within a slot. A new generation requires explicit
revocation of the previous generation and no remaining occupant. Changing
source, workspace, auth profile or exact scope requires a new generation and a
new target revision. Refreshing token bytes does not itself change a generation.
These guarantees assume a trusted host and a retained, non-rolled-back database
lineage. Deleting the database or restoring an older backup defeats its history.

`RegisterStart` acquires occupancy in the transaction that inserts the Run,
consumes any opaque session and acquires any workspace writer lock. Credential
occupancy also serializes read-only workspaces; it does not depend on writer
locking. A conflict rolls back the entire admission. Exact Run replay returns
the existing result even after revocation, without granting a new Create.

`BeginRuntimeIntent` requires matching, unrevoked occupancy before committing
Create authority. Revocation prevents later admission and new Create intents;
it does **not** invalidate provider tokens, erase a completed refresh, stop an
existing container, or retract an intent that committed first. A runtime result
may still bind to that granted intent after revocation so it can be cleaned up.
Provider revocation and cancellation require their own operational mechanisms.

Staging retains occupancy. Clearing an uncertain Create intent does not release
it. Process death or loss of an OS file lock is not proof that a runtime stopped.
Only the trusted `ConfirmRuntimeStopped` boundary releases occupancy, in the
same transaction as terminal/session publication, runtime-reference clearing,
writer unlock and candidate retirement. Direct legacy terminal publication is
rejected for credential-bound targets. Existing credential-free history keeps
its compatibility behavior. Database reopen checks for missing or mismatched
occupancy, and reconciliation includes any retained occupant. An accepted Run's
own pre-Create occupancy does not deadlock the global execution lane.

Under exclusive sandbox mutation ownership, `Controller.New` first calls
`RetireOccupiedCredentialGenerations`. One transaction revokes all generations
referenced by retained occupancy, preserving every Run and its cleanup authority.
An error prevents runtime reconciliation, inventory and worker startup. An old
accepted credential Run without a Create intent is staged as interrupted and
cleaned up; it cannot be reoffered as new work. Existing staged outcomes and
uncertain-Create boot fencing survive retirement. Cleanup uses only durable Run
and runtime identity; it never reopens a credential. Idle generations are not
retired. `Store.Open`, background reconciliation and shutdown do not perform
this startup transaction or interrupt fresh current-process acceptance.

For a fresh admitted Run, the controller reads only its unrevoked, occupied
generation/proof through `GetRunCredentialEnrollment`. It checks the frozen
Run/manifest workspace, auth profile, exact scope and copied local binding before
native Hold/VerifyProof. Only its execution owner may acquire; duplicate offers
do not reacquire. `RevokeRunCredential` derives retirement from the Run's retained
ownership, so rejected contenders cannot retire another Run's source. Before
Create/AttachStart and after runtime cleanup the controller revalidates the held
source. Observed failures retire the generation and retain occupancy through
cleanup. A failed revocation or staging write also keeps the volatile handle
fencing the execution lane.

After cleanup, the controller closes the held source before its centralized
ConfirmRuntimeStopped call. A close error stays latched and retains occupancy
until process restart recovery. A successful close removes the volatile entry;
the durable candidate/occupancy then cover publication failure or response loss
without reacquisition. Fault tests use synthetic handles/fake runtimes. The
[controller-owned native fixture](archive/codex-control-boundary.md#controller-owned-synthetic-v3-witness)
also observes this ordering with actual Docker and a synthetic enrolled file.

The close ordering above assumes a live `sandboxd` owner. SIGKILL releases its physical
lock before runtime cleanup. Recovery therefore depends on retained database
occupancy and one-way startup retirement, not on an OS lock surviving death.
The [2026-09-09 native restart witnesses](archive/codex-control-boundary.md#native-owner-crash-and-recovery-witnesses)
observe physical lock loss, unchanged durable ownership, failed recovery without
publication, then exact cleanup and release by a healthy replacement. Recovery
opens no execution credential handle and never resumes or recreates that work.

## Local held-file boundary

`internal/credentialsource.Hold(root, directory)` opens one existing local
`root/directory/auth.json` and retains its root, slot and file descriptors. It
offers `Validate`, `Close`, `CaptureProof`, `VerifyProof` and an opaque `Handoff`; no credential bytes,
raw filesystem identity, file descriptor or mount path is returned. The proof
adapter returns digests only. The handoff borrows the source for one Run/Create
and one independently attributed receiver observation; revoking it cannot
unlock the held source. The controller, tagged Docker consumer, and opt-in
[Codex Profile v4](codex-profile-v4.md) builds use this boundary.

The Linux primitive requires an unprivileged current-UID operator, root and
slot directories at exactly `0700`, and a regular `0600` single-link file.
Configured path components cannot be symlinks. Ancestors must belong to root
or the operator and cannot be group/other writable, except root-owned sticky
directories. Below the dedicated root, `openat2` forbids mount crossings,
including bind mounts. Unknown mechanisms or unsupported filesystems fail
closed. The allowed local filesystem families are ext-family, XFS, Btrfs,
tmpfs and overlay; overlay additionally assumes trusted local backing storage.

Choose an operator-owned state location whose entire ancestry meets those
rules, separate from collaboratively writable source trees and Run workspaces.
A private leaf directory does not repair a group-writable ancestor. Diagnose
such a rejection before enrollment; do not recursively change an existing
project's permissions or relax Hold. Root-owned sticky temporary directories
can host fresh private offline fixtures, but are not a persistent credential
deployment recommendation; provision a durable protected root before real
enrollment.

An `O_PATH` open checks the file type before the pinned regular object is
reopened through trusted procfs. No auth content is read, parsed or hashed.
Nonblocking advisory locks cover both the slot directory and the auth file.
The slot lock prevents another cooperating holder from simply locking a new
auth inode after file replacement. These locks do not stop an uncooperative
host writer or the provider CLI, and disappear on process death.

`Validate` compares newly resolved paths against the held device/inode/mount
identities, checks both views' metadata, and requires exactly one slot entry,
`auth.json`. In-place byte changes are allowed. An observed replacement,
metadata violation or extra entry permanently invalidates that handle;
restoring the old object cannot revive it. Invalidation retains the locks until
explicit `Close`. Validation, proof observation and Close are serialized within
a handle.

The separate proof adapter uses native-ext4 UUID/export handles from the held
objects, initially on Linux/amd64 only. It returns a source digest and immutable
root/slot/locator proof, or compares fresh observations against expected pins.
It rejects missing/unknown proof and unsupported mechanisms without fallback;
collection failure or mismatch latches invalidation while retaining locks.
Digest equality is an observation within the documented filesystem/host trust
assumptions, not enrollment, scope authorization or a runtime permit. See the
[enrollment contract](credential-source-enrollment.md) for the exact encoding.

These are observation and cooperative-exclusion guarantees under a trusted
host and stable mount namespace. They do not prevent root/slot replacement,
observe a change restored between checks, or close a future path-based mount's
check/use gap. Close is not runtime cleanup evidence and cannot release durable
Run occupancy. The descriptor identities are only live comparison keys: inode
and mount-ID reuse prevents treating their hash as a permanent SourceDigest.
No cross-restart enrollment, mount handoff or token-persistence attestation is
implemented by this primitive.

<a id="owner-only-content-access--2026-09-19"></a>

### Owner-only content access

The metadata operations above keep their no-content contract. The explicit
`HeldSource.BorrowForOwner` API creates a separate, non-serializable content
capability for trusted `Owner` code inside `sandboxd` after matching the local
binding and enrolled proof. Its exact Run/manifest/binding can be revalidated.
It is neither an enrollment nor a durable occupancy grant, and is selected only
by [Codex Profile v4](codex-profile-v4.md).

The held object permanently selects either mount use or `Owner` content use until
`HeldSource.Close`. Both `Handoff` and the direct `OpenContainerMount` observation
entrypoint participate. Borrow revocation cannot switch modes; copied `Owner`
capabilities share revocation, and only one `Owner` borrow can be constructed.
This prevents an `Owner`-only consumer from coexisting with a real-credential
mount capability on the same held source.

`OwnerAccess.Read` returns at most 64 KiB from the pinned file, with metadata/path
validation before and after. `Commit(expected, candidate)` compares current bytes
against the supplied baseline and reopens the pinned FD through trusted procfs
for write access, validating the opened identity. It writes, truncates, fsyncs,
reads back the entire candidate and revalidates the source. It creates no entry,
renames no file and preserves the enrolled inode. Content I/O and Close share
the held-source mutex. Byte limits do not make local filesystem calls time-bounded.

A failed content comparison, write, truncate, sync, readback or descriptor close
latches source invalidity while retaining the original locks. Partial writes are
never rolled back. A trusted parser can also explicitly invalidate the borrow.
The controller's `Validate`/retirement flow consumes that failure in opt-in
[Codex Profile v4](codex-profile-v4.md) builds; the storage API itself cannot
revoke a durable generation or release occupancy. Closing the borrow revokes
access only; closing HeldSource is still the controller's responsibility after
all Run resources have stopped.

`codexprovider.ParseOwnerAuth` and `ValidateOwnerAuthUpdate` validate the fixed
managed-ChatGPT storage shape, account/subject consistency and nondecreasing
refresh time. They permit unchanged token strings and expose only access/account
data to the `Owner` transport in `codexprovider`. Secret-bearing types reject JSON and use a
redacting formatter instead of exposing private fields. Returned explicit byte/string
copies remain secrets owned by the caller. JWT inspection checks storage
consistency only; it is not signature verification or authorization of Runner data.

These are concrete storage/parse guarantees, not evidence of OAuth completion,
freshness, power-loss atomicity or external-process cleanup. A native consumer
must separately prove its refresh result and stop every writer before Commit.
Its `Owner`-loss recovery must account for helpers absent from a replacement
`Owner`'s memory before releasing occupancy; see [Codex Profile v4](codex-profile-v4.md)
for the isolated-authentication lifecycle, teardown, and Owner-loss recovery rules.

## Test coverage and scope limits

Automated tests cover the sandbox-store, controller-lifecycle, held-file, and
proof boundaries within synthetic and owned-fixture limits:

- **Store lifecycle and schema v10/v11 tests:** Cover generation and revocation
  history, source ownership, immutable bindings, simultaneous read-only admissions,
  scope mismatches, SQL guards, SIGKILL/reopen, missing occupancy, and
  late-publication rollback. Schema v11 tests cover atomic generation/proof pair
  registration and reopen, exact replay, proofless-history preservation, SQL
  guards, rollback under late write failure, and preserving historical mock
  targets as credential-free alongside candidate digest checks.
- **Controller recovery and Run execution tests:** Using synthetic authority and
  fake runtimes, cover retaining the occupant across cleanup failure and store
  reopen, verifying original-result publication and release without a new Create;
  selective multi-generation retirement, late SQL rollback, commit-response loss
  and retry, retirement before runtime lookup, interrupted pre-Create Runs,
  same-boot pending intent with a late runtime, retained staged results, and
  unaffected idle/fresh and credential-free acceptance. Execution tests also cover
  exact ownership/proof reads, unadmitted and mismatched-occupancy revocation
  rejection, duplicate acquisition suppression, scope/generation checks,
  mid-Create replacement, failed cleanup/revocation/staging, sticky close failure,
  both sides of publication commit, closing once before publication, and recovery
  not reopening the source.
- **Held-file and proof tests:** Using synthetic local files, cover symlink and
  hardlink rejection, unsafe owners and modes, FIFO rejection, file/root/slot
  substitution, extra entries, stable in-place updates, retained locks after
  invalidation, failure cleanup, concurrent holders, cross-process contention,
  and lock loss after SIGKILL. A read-only check of an existing procfs mount
  exercises the no-cross-mount resolution flag (no bind mount was created for the
  test; kernel bind-crossing semantics are specified by
  [openat2](https://man7.org/linux/man-pages/man2/openat2.2.html)). Proof tests
  pin digest encoding, compare all pins, retain locks on mismatch, and exercise
  the native ext4 backend on owned synthetic descriptors (see the
  [enrollment contract](credential-source-enrollment.md) for native-test scope and
  its distinction from full `Hold` validation on an approved credential root).

**Trust assumptions and explicit non-claims:** Store and held-file invariants
assume a trusted host, stable mount namespace, and a retained, non-rolled-back
database lineage (deleting the database or restoring an older backup defeats
history). Automated tests use synthetic authority, synthetic local files, and
fake runtimes; they do not by themselves prove actual source enrollment, storage
continuity across host reboot, volume cloning, or power-loss atomicity,
uncooperative-writer exclusion, real OAuth refresh, provider token revocation,
runtime mount race resistance, or descendant quiescence.

See [implementation status](implementation-status.md) for current readiness and
dated real-service observations, and [implementation history](archive/implementation-history.md)
for September 2026 local bind/refresh/restart witness logs.
