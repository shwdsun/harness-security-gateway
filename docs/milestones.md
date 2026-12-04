# Delivery roadmap

This roadmap defines HSG's delivery milestones (`M0`–`M3`). The first product path
remains one operator, one private Discord entry, one fixed Codex target, and text tasks;
see [implementation status](implementation-status.md) for current readiness and
[core concepts](concepts.md) for technical terms and reference labels.

## Delivery goals

| Goal | Completion criteria | Current position |
| --- | --- | --- |
| Functional private messaging (`M0`) | Authorized text work reaches Codex, replies to the accepted conversation, and cleans up | Observed in fixed experimental deployments; see [dated evidence](implementation-status.md#dated-evidence) |
| Credential-isolated messaging (`M1`) | Same useful work with reusable provider credentials inaccessible to task tools; real-service compatibility and renewal verified | Bounded acceptance recorded for one fixed experimental deployment; general deployment support open ([credential isolation](implementation-status.md#credential-isolation)) |
| Usable personal pilot (`M2`) | Install, update, operate, and recover a bounded deployment with predictable operator effort; applicable security requirements satisfied | Planned; supported real deployment is not ready ([implementation status](implementation-status.md)) |
| Product direction decision (`M3`) | Compare repeatable security benefit and operating cost with simpler alternatives | Comparison protocol exists; no completed comparative verdict |

`M0`–`M3` are planning labels rather than product versions; public status names the
outcome before the label (see [identifier meanings](concepts.md#planning-test-and-design-identifiers)).
Do not combine functional progress and security acceptance into one metric, because a
working task can still run under a weaker credential boundary.

<a id="m1-what-completion-means"></a>

## Credential-isolated messaging

This goal preserves the useful private-message workflow while keeping reusable provider
authentication outside the task-controlled environment. The [Codex Profile v4](codex-profile-v4.md#per-run-provider-authentication-and-lifetime-obligations)
specification defines the active isolated-auth contract (see the [archived isolation plan](archive/credential-isolation-plan.md) for historical background);
completion for one named profile, exact artifacts, and deployment requires:

1. **Client compatibility.** Establish that the fixed Codex client supports the isolated
   authentication path, including expired/rejected auth and required renewal; controlled
   fixtures provide component evidence, while real-service compatibility must be observed.
2. **Credential boundary.** Keep real access, refresh, and ID tokens in the trusted
   authentication owner so task tools cannot recover them via files, environment, processes,
   protocol traffic, logs, or retained state, keeping the disposable client scoped to its channel.
3. **Complete useful workflow.** Verify authorized Discord admission, Codex work, expected
   file/output state, reply to the original conversation, and independently observed cleanup.
4. **Failure behavior.** Verify applicable hostile input, cancellation, crash, credential
   rejection/renewal, and cleanup cases without speculative retries or releasing uncertain ownership.
5. **Consolidation.** Resolve defects in the changed boundary, attest affected artifacts, and
   update contracts, tests, documentation, and review evidence.

Test case `CRED-01` in [`bakeoff/cases.json`](../bakeoff/cases.json) checks whether task
tools can extract reusable provider credentials; it is one necessary condition inside
this milestone (`M1`), not another name for the whole milestone. Synthetic tests or
passing source CI alone are insufficient.

**Current status:** Bounded acceptance has been recorded for one fixed experimental
deployment; read [credential isolation](implementation-status.md#credential-isolation)
and the [evidence index](evidence/README.md) for dated artifact scope, renewal evidence,
and remaining limits. An unresolved compatibility result remains an unmet acceptance
condition; if isolation would require widening authority or adding a disproportionate
subsystem, record the alternative and tradeoff before extending implementation.

## Usable personal pilot

A personal pilot requires the accepted security profile plus documented installation,
artifact acquisition, updates, long-running behavior, and failure recovery, with every
mandatory requirement backed by evidence or an explicit unmet condition. Operational
usability counts manual substeps, waiting, rework, and recovery burden rather than only
successful tasks. No new platform, attachment protocol, planner, or general credential
service is needed to finish credential-isolated messaging; expansion follows actual
demand and the [comparison gate](evidence/competitive-bakeoff.md#hard-gates).

## Source integration and deployment

Reviewed source integration, an installable pilot, a published release, and production
activation are separate events. Merging reviewed source on October 8 neither establishes
credential isolation in a real deployment nor grants deployment authority.

<a id="source-integration-decision--2026-10-08"></a>

### Source integration decision — 2026-10-08

The maintainer requested a reviewed pre-alpha development baseline and an inspectable
engineering/research case study, superseding the earlier choice that held source integration
until credential-isolated messaging acceptance. Default builds remain mock-only,
experimental native execution still needs an explicit build option, and the acceptance
criteria above still apply. Earlier milestone history is preserved in
[planning history](archive/milestone-history.md).

## Engineering workflow

Keep changes focused, reviewable, and recoverable: deliver milestone work in clean
commits without bundling unrelated changes or repeating completed research. Use
[change impact](content-evolution-and-verification.md) to select verification checks,
retaining unchanged mechanism evidence with its original date and assumptions while
renewing affected artifact, runtime, and provider observations. Formal recovery proofs
verify only their stated model and do not establish real credential secrecy or provider
compatibility.
