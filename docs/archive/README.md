# Historical documentation archive

> **Preserved for historical provenance; not current instructions or capability claims.**
>
> For current readiness, support boundaries, and the active isolated Codex execution contract, read [Current implementation status](../implementation-status.md), [Codex Profile v4](../codex-profile-v4.md), and the [Documentation guide](../README.md).

## Chronological history

| Document | Scope and provenance |
| --- | --- |
| [Implementation history](implementation-history.md) | Chronological log of pre-alpha implementation work, dated verification runs, preserved failures, and October 2026 Connector fixes. |
| [Delivery planning history](milestone-history.md) | Earlier delivery milestones, September–October merge-gate decisions, and superseded scheduling choices preserved from [milestones.md](../milestones.md). |
| [Local checkpoint assessment (2026-09-10)](checkpoint-2026-09-10.md) | Consolidated assessment on 2026-09-10 recording early real-provider Run failures prior to later daemon-startup wiring, Discord runs, and Profile v4. |
| [Codex Profile v4 verification log (2026-10-03 to 2026-10-08)](codex-profile-v4-verification-log.md) | Preserved October 3–8, 2026 synthetic scope, VM runtime/kernel control, and pre-acceptance campaign logs extracted from [codex-profile-v4.md](../codex-profile-v4.md). |

## Superseded Codex profiles v1–v3

| Document | Scope and provenance |
| --- | --- |
| [Codex Profile v1](codex-profile-v1.md) | Sealed, blocked first Codex runtime contract (adapter `0.1.0-new-only`, contract ID `codex.chatgpt-personal-v1`) defining base CLI `0.151.0`, `new_only`, and policy projections. |
| [Codex Profile v2: private messaging behavior](codex-profile-v2.md) | Sealed, blocked Profile v2 (adapter `0.2.0-new-only`, config `MessagingConfig` / `project-codex-r2`) adding content-bound private-messaging `developer_instructions` mapping onto Profile v1. |
| [Codex Profile v3: fixed native tool package](codex-profile-v3.md) | Blocked Profile v3 (adapter `0.3.0-new-only`, profile `codex.chatgpt-personal-messaging-tools-v3` / `MessagingToolsConfig`) adding the six-file native Code Mode tool package under the earlier credential-exposed layout. |

## Early Codex canaries, preflight, and integration records

| Document | Scope and provenance |
| --- | --- |
| [Codex live-path implementation and acceptance plan](codex-live-path-plan.md) | 2026-09-10 delivery plan mapping the eight `codex-candidate` blockers and synthetic/canary staging toward live Codex execution. |
| [Codex exec integration fixture](codex-exec-integration.md) | Opt-in Linux `TestCodexExecIntegration` fixture testing native `codex exec` against a local synthetic HTTP/SSE responder (2026-09-08). |
| [Codex native network canary](codex-network-canary.md) | Opt-in Linux `TestCodexNetworkCanary` checking socket denial (`EPERM`/`EACCES`) under the pinned CLI's native sandbox helper. |
| [Offline Codex candidate preflight](codex-candidate-preflight.md) | Offline `hgwctl codex check` diagnostic (`codex-candidate/v1`) validating V1–V3 candidate structure and metadata while always exiting blocked. |
| [Fixed Codex target in sandboxd](codex-daemon-startup.md) | Opt-in `sandboxd/codex-v1` startup, explicit enrollment, and first ordinary-service Run record (2026-09-11) wiring Profile v3 into `sandboxd`. |
| [Runtime-owned provider canary](codex-provider-canary.md) | Opt-in `hsg-provider-canary/v1` local owner experiment recording the 2026-09-10 failed Runs and fifth controlled real-provider Run with auth exposed to the Runner. |
| [Pinned Codex provider operation inventory](codex-provider-operations.md) | 2026-09-09 offline HTTP/SSE operation inventory and synthetic controller lifecycle witness for the built-in ChatGPT branch of Codex CLI 0.151.0. |
| [Fixed provider channel and owner lifetime](codex-provider-transport.md) | Design and local acceptance record for the per-Run Unix socket, container loopback relay (`providerrelay`), and owner-side TLS termination boundary. |
| [Codex provider control and credential delivery](codex-control-boundary.md) | 2026-09-09/10 component record for synthetic provider-request enforcement, mounted credential handoff, and controller recovery before V4 auth isolation. |
| [Provider credential isolation: implementation plan](credential-isolation-plan.md) | September–October 2026 `CRED-01` implementation plan, offline compatibility/native-refresh probes, and owner-storage integration notes; active per-Run provider auth rules moved to [Codex Profile v4](../codex-profile-v4.md#per-run-provider-authentication-and-lifetime-obligations). |
