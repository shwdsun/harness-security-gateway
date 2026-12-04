# Codebase map

This guide maps HSG's trust domains and runtime lifecycle to exact directories and
binaries. See [Architecture](architecture.md) for boundary invariants,
[Current implementation status](implementation-status.md) for readiness limits, and
[CONTRIBUTING.md](../CONTRIBUTING.md) for build and test tiers.

## Architecture-to-code flow

```text
Messaging platform -> Connector -> agentd (Core) -> sandboxd (+ Owner) -> Runner -> Harness
```

1. **Connector** (`cmd/discord-connector`, `cmd/fake-connector`) polls or simulates
   platform ingress and sends normalized events over a dedicated `agentd` Unix socket.
2. **`agentd`** (`cmd/agentd`) checks Exact Binding Authorization (`agentpolicy`),
   persists the `Run` and outbox in Core SQLite (`corestore`), and dispatches work.
3. **`sandboxd`** (`cmd/sandboxd`) pins immutable targets (`targetregistry`), stages
   reconciliation state (`sandboxstore`), enforces rootless Docker boundaries
   (`dockerruntime`), and — in opt-in `codexintegration` builds — holds real provider
   credentials inside `Owner` (`codexprovider`, `credentialsource`).
4. **Runner -> Harness** (`cmd/mock-runner` by default; `cmd/codex-isolated-runner`
   in opt-in V4) receives one `HRP/1` `run.start` frame on stdin and returns bounded
   progress/terminal frames on stdout. Default builds are mock-only; no supported
   installer or approved production Codex target exists.

## Binaries (`cmd/`, 12 entrypoints)

### Default `make build` binaries (4)

| Binary | Role and build notes |
| --- | --- |
| `cmd/agentd` | Durable messaging control plane; owns Core SQLite DB and per-Connector Unix listeners |
| `cmd/sandboxd` | Execution service, target registry, reconciliation DB, and rootless Docker client; default build is mock-only (`codex_disabled.go`), while `linux && amd64 && codexintegration` (`codex_linux_amd64.go`) wires `-enroll-credential` and V4 `Owner` auth |
| `cmd/hgwctl` | Local offline operator CLI (`session scope` projection; `session status` and `session reset` under Core lock; offline V1–V3 candidate preflight) |
| `cmd/fake-connector` | Development HTTP/UDS ingress and reply fixture with no platform SDK or credential |

### Platform Connector and Runner/bootstrap entrypoints (6)

| Binary | Role and build notes |
| --- | --- |
| `cmd/discord-connector` | Private Discord REST-polling Connector (outbound-only, dedicated `agentd` Unix socket, `-check` support) |
| `cmd/mock-runner` | Deterministic `HRP/1` stdin/stdout conformance fixture (supports `-X main.fixedSessionPolicy=new_only`) |
| `cmd/codex-isolated-runner` | Fixed V4 `new_only` isolated Runner entrypoint (`linux && amd64 && codexintegration`; requires PID 1, EUID 1000) |
| `cmd/credential-bootstrap` | Blocked pre-HRP launch bootstrap candidate (`linux`, omitted from `make build`); V4 (`cmd/codex-isolated-runner`) and canary (`cmd/codex-provider-canary-runner`) containers invoke it at `/hsg-next` to read a one-use stdin permit before execing `/codex-tools-runner` (distinct from the blocked V3 `cmd/codex-tools-runner` entrypoint) |
| `cmd/codex-runner` | Disabled V1 conformance cut (`0.1.0-new-only`, model alias pinned at link time via `-ldflags -X`) |
| `cmd/codex-tools-runner` | Blocked V3 native tool-package candidate entrypoint (absent from default build; no shipped image) |

### Experimental canaries (2)

| Binary | Role and build notes |
| --- | --- |
| `cmd/codex-provider-canary` | Standalone local provider canary driver (`linux && amd64 && codexintegration`; `-execute-plan`, `-recover-plan`) |
| `cmd/codex-provider-canary-runner` | Fixed opt-in canary Runner successor (`linux && amd64 && codexintegration`), launched after `credential-bootstrap` |

## Internal packages (`internal/`, 39 packages)

### 1. Connectors and ingress (3)

| Package | Responsibility and build constraints |
| --- | --- |
| `discordconnector` | Discord REST polling, snowflake normalization, pre-Core filters, private cursor/delivery DB, token file loader |
| `connectorwire` | Closed `/v1` JSON DTOs for Connector-to-`agentd` ingest, claim, and completion |
| `connectorhttp` | Strict HTTP/1.1-over-Unix-socket client and handler (`connector_id` bound to socket) |

### 2. Core gateway — `agentd` (7)

| Package | Responsibility and build constraints |
| --- | --- |
| `agentconfig` | `agentd/v3` operator configuration loader and validation (no credentials) |
| `agentdaemon` | Single-worker polling supervisor driving `agentdispatch` reconciliation and dispatch |
| `agentpolicy` | Closed, immutable Exact Binding Authorization (`EBA`) decision table |
| `agentservice` | Connector-bound `connectorhttp.Service` handling ingest deduplication, claims, and completions |
| `agentdispatch` | Durable `Run` state machine advancing queued and running Runs against `sandboxd` |
| `corestore` | `agentd` business SQLite store with embedded `migrations/` SQL `001`–`007` (`linkcount_unix.go` / `linkcount_unsupported.go`) |
| `sessionauth` | Six-field Core authorization scope digest (`harness-gateway.session-scope/v1`) |

### 3. Execution boundary and containers — `sandboxd` (9)

| Package | Responsibility and build constraints |
| --- | --- |
| `executionwire` | Vendor-neutral `StartRun`/`CancelRun`/`GetRun` contract and `StartRunFingerprint` |
| `executionhttp` | Bounded HTTP/1.1-over-UDS client and server for `executionwire` |
| `targetmanifest` | Immutable `harness-target/v1` and `v2` manifests, `Definition`, and `runner_state` (`none` vs `persistent`) |
| `targetregistry` | Immutable in-memory registry of validated operator targets |
| `sandboxconfig` | `sandboxd/v2`, `sandboxd/v3`, `sandboxd/codex-v1`, and `sandboxd/codex-isolated-v2` loader, pins, and mock resolver |
| `sandboxservice` | Composes `targetregistry` and `sandboxstore` for admission, snapshots, cancellation, and `ResolvedAuthority` |
| `sandboxcontroller` | Single-worker lifecycle controller, pre-dispatch proof, recovery, and terminal staging (`credential_linux.go` / `_other.go`; `formalpilot` tests) |
| `sandboxstore` | `sandboxd` reconciliation SQLite store (schemas v1–v11: intents, staged outcomes, target/state owners, credential proofs) |
| `dockerruntime` | Rootless Docker CLI wrapper (`--pull=never`, container attestation); `linux && amd64 && codexintegration` files wire V4/V3/canary runtimes |

### 4. Runner protocol and harness adapters (5)

| Package | Responsibility and build constraints |
| --- | --- |
| `runnerwire` | Closed `HRP/1` stdin/stdout JSON Lines types, codec, and contiguous sequence decoder |
| `runnerbridge` | Synchronous `HRP/1` pipe bridge between `sandboxd` and an already-started Runner |
| `codexprofile` | Sealed local Codex policy contracts (v1–v4) and target manifest matchers |
| `codexadapter` | Translates one `new_only` `HRP/1` Run into a closed `codex exec` launch (`tools_package_readonly_linux.go` / `_other.go`; `provider_canary_linux.go` under `linux && codexintegration`) |
| `codexcandidate` | Offline, non-executable `codex-candidate/v1` preflight checker for `hgwctl codex check` |

### 5. Credential isolation and provider mediation (7)

| Package | Responsibility and build constraints |
| --- | --- |
| `credentialsource` | Slot bindings, Linux held-file locks, `BorrowForOwner`/`OwnerAccess`, `linux-ext4-source/v1` proofs, and seed `Handoff` (Linux/amd64 syscall ABI for proofs/mounts; `owner_other.go` fail-closed fallback) |
| `bootstrapgate` | Pre-HRP launch gate (`linux`) verifying mounted source before releasing a one-use permit |
| `codexprovider` | Provider policy/auth parsing; `Endpoint`, upstream/refresh, and `ownerStartup` (`linux`); `isolatedProvider` & native consumer (`linux && amd64`); `OwnerService` (`isolated_service_linux_amd64.go` under `linux && amd64 && codexintegration`); `synthetic.go` (`linux && codexintegration`); and `native_launcher/` C seccomp helper |
| `providerrelay` | Opaque, bounded loopback-to-Unix stream relay (`relay_linux.go`, Linux only) |
| `responsesgate` | Bounded synthetic Responses consumer bound per Run |
| `codexcanary` | Local canary configuration, continuation ledger, and execution driver (`linux && amd64 && codexintegration`) |
| `providerfixture` | Synthetic auth fixture data for opt-in integration tests only (`codexintegration`) |

### 6. Shared OS, security, and wire primitives (8)

| Package | Responsibility and build constraints |
| --- | --- |
| `localhttp` | Minimal HTTP-over-UDS transport and `SO_PEERCRED` check (`peercred_linux.go` / `_unsupported.go`) |
| `localidentity` | Closed numeric Linux `UID` representation for local socket trust boundaries |
| `privatefs` | Symlink-safe private directory preparation and mode validation |
| `processlock` | Persistent `flock` advisory file lock fencing single daemon instances (`linux`) |
| `hostepoch` | Linux `/proc/sys/kernel/random/boot_id` reader proving prior-boot requests cannot finish |
| `strictjson` | Bounded UTF-8 JSON decoder rejecting duplicate keys, unknown fields, and trailing bytes |
| `secureid` | Prefix-tagged opaque identifiers and capability tokens from `crypto/rand` |
| `logaudit` | Non-runtime static audit pinning allowed service log output surfaces |

## Supporting directories

- `demo/security/` — Offline Go witness running real wire decoding, `agentpolicy`, `agentservice`, and `corestore` crash/replay checks.
- `config/` — Example local configs (`agentd.example.json`, `sandboxd.example.json`, `sandboxd.v3-none.example.json`, and blocked/experimental Codex templates).
- `runners/mock/` — Deterministic `scratch`-based `Dockerfile` (`opaque-resume` default stage and `new-only` stage).
- `deploy/codex/` — Offline repeatable V3 bundle assembler (`build.py`, `inputs.lock.json`) and review-only systemd unit/sysusers/tmpfiles templates (not an installer).
- `bakeoff/` — Comparative security suite (`cases.json`, `result-template.md`, `fixtures/prepare.sh`).
- `formal/recovery/` — Opt-in Z3 (`4.16.0`) uncertain-create recovery model (`check.py`, `traces.json`, [README](../formal/recovery/README.md)).

## Suggested reading paths

1. **Trace an authorized Run:** `internal/connectorwire` -> `internal/agentpolicy` -> `internal/agentservice` -> `internal/agentdispatch` -> `internal/executionwire` -> `internal/sandboxservice` -> `internal/sandboxcontroller` (`execute.go`) -> `internal/runnerbridge` -> `cmd/mock-runner`.
2. **Understand crash recovery:** `internal/agentdaemon` & `internal/corestore/migrations/` -> `internal/sandboxcontroller` (`reconcile.go`, `predispatch.go`) -> `internal/sandboxstore` (`staged.go`, `migrate.go`) -> `internal/hostepoch` & [formal/recovery/README.md](../formal/recovery/README.md).
3. **Understand Codex Profile v4 credential isolation:** [Codex Profile v4](codex-profile-v4.md) -> `internal/codexprofile/isolated_v4.go` -> `internal/credentialsource` -> `cmd/sandboxd` (`enrollment.go`, `codex_linux_amd64.go`) -> `internal/dockerruntime/isolated_linux_amd64.go` -> `internal/codexprovider` (`isolated_linux_amd64.go`, `native_launcher/`) -> `cmd/credential-bootstrap` -> `cmd/codex-isolated-runner`.
4. **Run tests safely:** `Makefile` & `demo/security/main.go` -> [Local mock runbook](runbook.md) -> `.github/workflows/ci.yml` -> [change-impact verification scope](content-evolution-and-verification.md#change-impact-determines-verification).

## See also

- [CONTRIBUTING.md](../CONTRIBUTING.md) — prerequisites, verification tiers, PR security rules, and documentation workflow.
- [Architecture](architecture.md) — trust domains, persistence schemas, and protocol boundaries.
- [Documentation guide](README.md) — three-tier docs index and Single Source of Truth rules.
