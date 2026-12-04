# Evidence and evaluation index

This directory holds **dated** empirical records, case-study traceability,
comparative evaluation criteria, and the package-level drift audit rather than
current product readiness. Return to the [Documentation guide](../README.md)
for active specifications and operational guides.

## Evidence and evaluation records

| Document | Summary |
| --- | --- |
| [Patched-artifact Discord-to-Codex verification (2026-10-21)](real-service-verification-2026-10-21.md) | Records seven Go 1.26.10 rebuilds (superseding the Go 1.26.9 run flagged by `GO-2026-6809`) passing a fresh real Discord-to-Codex task, independent reply verification, containment, cleanup, and a finite passive token scan on 2026-10-21 UTC with no newly observed credential refresh. |
| [Bounded Discord-to-Codex acceptance (2026-10-19)](real-service-acceptance-2026-10-19.md) | Records bounded 2026-10-19 UTC acceptance of Profile v4 (`M1`/`CRED-01`) for fixed Go 1.26.7 artifacts and one private experimental deployment, including a real Discord-to-Codex task, independent reply, containment, cleanup, finite passive token checks, and qualified natural-renewal inference. |
| [Engineering case study](engineering-case-study.md) | Maps HSG's authorization, durability, and recovery boundaries to exact Go code, tests, `make demo-security`, and the formal recovery pilot alongside AI-review accountability records. |
| [Security and operating-cost comparison protocol](competitive-bakeoff.md) | Defines the comparison test protocol linking first-principles constraints to canonical cases in [`bakeoff/cases.json`](../../bakeoff/cases.json), pre-lab structural tests, and candidate profiles, with no completed live comparison verdict yet. |
| [Drift ledger](drift-ledger.md) | Audits `internal/` Go packages against first principles (measured 2026-09-14 with the 2026-09-17 copied native-artifact correction, `orphan` resolutions, and tracked `F7` credential-isolation updates through 2026-10-01). |

## Scope note

Each evidence document applies strictly to its named source baseline, fixed
artifact hashes, configuration, and experimental environment. Dated
real-service passes and finite passive token scans do not establish general
deployment support, automatic transfer to changed artifacts, or universal
credential secrecy; canonical current readiness remains in
[Current implementation status](../implementation-status.md).
