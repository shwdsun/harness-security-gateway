# Current implementation status

Snapshot: **2026-12-04** (pre-alpha; source build floor Go 1.26.11+ / 1.27.4+ for
[`GO-2026-6859`](https://pkg.go.dev/vuln/GO-2026-6859), real-service evidence dated
2026-10-19/21). The local offline demonstration and simulated container workflow are
runnable today, while a supported real Discord-to-Codex installation is not ready;
see [core concepts](concepts.md) and [deployment paths](deployment.md).

## What you can run today

| Workflow | Prerequisites | What it demonstrates |
| --- | --- | --- |
| Offline security demonstration (`make demo-security`) | Go (1.26.11+ or 1.27.4+); no Docker or platform/provider credentials | Five specific authorization, crash-persistence, and duplicate-event properties using actual gateway code |
| [Local mock runbook](runbook.md) | Go, `jq`, a directly owned rootless Docker daemon, and a prepared image with a repository digest | Gateway-to-container execution with a simulated harness, durable task state, and cleanup |

The mock harness returns controlled test output rather than asking a model to work,
and both workflows are development examples with stated limits. Real Discord and Codex
execution requires explicit experimental builds and provisioning; no supported
production installer or approved Codex image is supplied.

## Implemented capabilities

| Area | Implemented behavior | Limit of the claim |
| --- | --- | --- |
| Authorization | Exact connector/sender/conversation/action rules; strict message decoding; immutable target reference on acceptance | A compromised connector can assert facts within its configured rules; trusted deployment identities still matter |
| Durable task state | Atomic acceptance, event deduplication, dispatch, and recorded outcomes | Duplicate suppression depends on receipt retention and the same non-rolled-back database lineage |
| Reply delivery | Destination derived from the task; durable delivery state and acknowledged chunk progress across restart | A crash or lost response between platform acceptance and local receipt storage may duplicate an unrecorded chunk |
| Execution lifecycle | One-task containers, workspace ownership, cancellation, and reconciliation of uncertain creation or cleanup | Automated tests use controlled runtimes; native observations apply only to their named environment and artifacts |
| Harness continuity | Bounded one-use private session references for targets supporting continuity | Current experimental Codex targets use a fresh harness session for each task |
| Credential lifecycle | Explicit enrollment, generation binding, source verification, retirement, and occupancy tracking | Lifecycle bookkeeping alone does not hide readable authentication from task tools |
| Discord connector | Exact platform identity normalization, durable polling cursor, reply splitting, and rate-limit pacing | One fresh real task and independent reply passed with Go 1.26.10 artifacts on October 21; general deployment support remains open |
| Experimental Codex isolation | Trusted authentication owner, task-scoped provider mediation, and disposable local client representation | Bounded real-service checks passed on October 19–21 for one fixed deployment (natural-renewal evidence is dated October 19); does not establish general support or universal secrecy |

See [architecture](architecture.md), [access control](access-control.md), and the
[Discord contract](discord-connector.md) for precise mechanisms; changed images or
deployment inputs require renewed boundary validation.

## Credential isolation

**Requirement & design:** Task-controlled tools must not recover reusable
model-provider credentials from files, environment, process state, protocol traffic,
logs, or retained sessions. The isolated-authentication candidate, **Codex Profile v4**
([codex-profile-v4.md](codex-profile-v4.md)), holds real credentials in trusted software
outside the Runner; automated tests and scoped experiments exercise its native client,
authentication substitution, renewal, cancellation, and owner recovery with controlled provider data.

**Current bounded real-service evidence:**

- **2026-10-21 (Go 1.26.10, 06:27 UTC):** Seven rebuilt project Go executables passed
  installed-hash checks, sampled live service-executable checks, a fresh task,
  independent Discord reply, containment, finite passive token scan, and cleanup after
  fixing [`GO-2026-6809`](https://pkg.go.dev/vuln/GO-2026-6809). This supersedes the
  separate 05:43 UTC Go 1.26.9 verification (which missed a security patch floor and was
  blocked by fresh main CI); the corrected artifacts passed their own new task, and
  neither October 21 task observed an access-token or source-content change
  ([2026-10-21 verification](evidence/real-service-verification-2026-10-21.md)).
- **2026-10-19 (Go 1.26.7):** One fixed private experimental deployment passed bounded
  acceptance for credential-isolated messaging (`M1` / `CRED-01`), combining a real
  authorized task, verified Discord reply, containment, cleanup, bounded passive
  real-token scans, qualified natural-renewal inference (an in-place access-token change
  under trusted-owner assumptions, not a captured upstream auth exchange), and unchanged
  synthetic mechanism and failure evidence ([2026-10-19 acceptance](evidence/real-service-acceptance-2026-10-19.md)).
- Earlier real Codex experiments exposed readable authentication to workspace tools; they
  showed useful execution under that weaker arrangement and do not satisfy credential isolation.

**Scope and limits:**

- Passive token scans found no exact matches in sampled live and retained surfaces, but
  did not intercept active protocol streams or scan every raw tool argument, response, or discarded diagnostic.
- Earlier synthetic mechanism and failure-path results retain their dates and assumptions;
  linked reports explain which unchanged sources and artifacts support their reuse.
- Acceptance applies strictly to the named profile, exact artifacts, and tested deployment
  under their trust assumptions; this does not approve new deployments, prove universal
  credential secrecy, or enable production use.

**Integrated acceptance criteria** (see [credential-isolated messaging criteria](milestones.md#credential-isolated-messaging)
and [identifier meanings](concepts.md#planning-test-and-design-identifiers) for `M1` goal vs. `CRED-01` test roles):

1. Useful Codex work and replies through the intended private Discord path.
2. Reusable credentials remaining inaccessible to task-controlled tools.
3. Required credential renewal and persistence through the trusted owner.
4. Correct cancellation, crash recovery, and final cleanup for the accepted artifacts and deployment.

## Dated evidence

| Date | Observation | Scope |
| --- | --- | --- |
| 2026-09-10 | Controlled real-provider task completed with a tool-written marker, local delivery, and independent cleanup checks | [Provider experiment](archive/codex-provider-canary.md#fifth-real-run--2026-09-10); earlier failures retained; reusable credentials exposed to the Runner |
| 2026-09-11 | One task through ordinary services completed using simulated message ingress | [Fixed startup experiment](archive/codex-daemon-startup.md#first-ordinary-service-run--2026-09-11); separate from a real Discord deployment |
| 2026-09-16 | Two sequential private Discord text tasks completed with replies and sequential container cleanup | [Implementation history](archive/implementation-history.md#current-planning-baseline--2026-09-17); earlier credential-exposed profile, one host, and bounded tasks; earlier failed repeat retained |
| 2026-10-07 | Isolated-profile real campaign stopped at credential-setup completion verification before a task or serving started; cleanup verified | [October 7 record](archive/implementation-history.md#real-campaign-stopped-at-enrollment-witness-m1-remains-open--2026-10-07); operations failure retained; no real task, provider, or renewal acceptance for the isolated candidate |
| 2026-10-08 | Source review repaired redirect credential exposure, partial-reply completion, Unicode splitting, and outbound pacing/counting defects; automated checks passed | [Regression tests](../internal/discordconnector/delivery_progress_test.go) and [response-boundary tests](../internal/discordconnector/response_boundaries_test.go); no new live-platform result |
| 2026-10-19 | Isolated-profile Go 1.26.7 deployment passed bounded acceptance (`M1` / `CRED-01`) | [Fixed-deployment acceptance](evidence/real-service-acceptance-2026-10-19.md); natural-renewal inference and bounded real-token scans, with earlier failures preserved |
| 2026-10-21, 05:43 UTC | Seven Go 1.26.9 project executables passed installed/live identity checks and a new real task | [Patched-artifact verification](evidence/real-service-verification-2026-10-21.md); no new refresh observed; unchanged third-party/C/image pins and prior native fault evidence retain their own scope; later flagged by `GO-2026-6809` |
| 2026-10-21, 06:27 UTC | Seven Go 1.26.10 project executables passed a separate new task after fixing `GO-2026-6809` | [Corrected-artifact verification](evidence/real-service-verification-2026-10-21.md); generation 3 and a new immutable target retain the prior Owner/database lineage; unchanged third-party/C/image pins keep prior scope; no new refresh observed |

The pre-alpha baseline was merged on October 8 as
[`0dadcfb`](https://github.com/shwdsun/harness-security-gateway/commit/0dadcfb716e8c17fdd5e59b670148dbcfa9d276e);
[CI for that commit](https://github.com/shwdsun/harness-security-gateway/actions/runs/37707842453)
passed normal and experimental component checks, mock-image builds, and reachable Go
vulnerability checks (skipped or excluded native/provider tests retain their stated
scope). Later October 19 and October 21 real-service reports record their own tested
commits; none of these baselines activates a production deployment.

## Remaining delivery work

- Establish supported installation, update, and recovery with predictable operator effort before a personal pilot release.
- Measure benefit and operating cost against simpler alternatives before expanding the product.

See the [delivery roadmap](milestones.md) for completion criteria; image and file
attachments, additional platforms, and general agent orchestration remain out of scope.
When accepted deployment inputs change, renew affected artifact, identity, filesystem,
and network observations while retaining unchanged mechanism evidence with its original
date and assumptions (see [content evolution and verification scope](content-evolution-and-verification.md)).

## Historical record

See [implementation history](archive/implementation-history.md) for preserved dated
entries, earlier failures, artifact scopes, and superseded readiness statements; this
page is the canonical current capability summary.
