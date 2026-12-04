# Contributing to Harness Security Gateway

Thanks for your interest in contributing. Harness Security Gateway (HSG) is a
minimal, security-first gateway that bridges private messaging identities to
locally approved coding-harness targets.

## Before you start

- **Pre-alpha status:** Default builds use the deterministic mock Runner (`cmd/mock-runner`).
  No supported production installer or approved production Codex target exists yet.
  See [Current implementation status](docs/implementation-status.md) for active readiness
  boundaries and [Core concepts](docs/concepts.md) for terms (`Binding`, `Run`,
  `TargetRevision`, `Runner`, `Owner`).
- **Frozen feature scope:** Product work is focused strictly on one single-operator
  private Discord connector routing text tasks to one immutable Codex target. Extra
  platforms, attachments, dynamic plugins/skills/MCP registries, and agent orchestrators
  remain out of scope. See [Product scope](docs/positioning.md).
- **The 8-question change test:** Before proposing a design change or widening Core
  behavior, answer all eight questions in the
  [change test](docs/design-principles.md#change-test). Unclear answers mean defer;
  caller-selected authority, arbitrary option maps, or undefined failure recovery mean
  reject.

## Prerequisites

- **Linux** is required for `make build` and `make test` (`cmd/agentd`, `cmd/sandboxd`,
  and `cmd/hgwctl` use Linux-only `internal/processlock`, `internal/hostepoch` reads
  Linux `/proc/sys/kernel/random/boot_id`, and runtime/provider packages include
  Linux-only files). `make demo-security` runs offline without `processlock`, and
  `codexintegration` specifically requires `linux/amd64`.
- **Go `1.26.10+`** (or **`1.27.3+`** if using Go 1.27), pinned in `go.mod` for the
  `GO-2026-6809` certificate-chain verification fix.
- **`jq`** for example configuration checks (`make config-check`), comparison-suite
  checks (`make bakeoff-check`), and local runbook scripts.
- **`python3`** for documentation checks (`make docs-check`), plus Python 3.11+ if
  running `deploy/codex/build.py` or `formal/recovery/check.py`.
- **Optional rootless Docker** (single-user socket at `unix:///run/user/<uid>/docker.sock`)
  to run the [Local mock runbook](docs/runbook.md) or build mock Runner images.

## Build and verification tiers

Pick checks proportional to the guarantees your change touches using the
[change-impact verification scope](docs/content-evolution-and-verification.md#change-impact-determines-verification).

### Standard checks

Run these for Go code changes:

```bash
make fmt          # format cmd/, demo/, and internal/ (CI checks gofmt -l cmd demo internal)
go mod verify     # verify module dependency checksums
make build        # build bin/agentd, bin/sandboxd, bin/hgwctl, and bin/fake-connector
make test         # run default mock-only unit/integration tests (go test ./...)
make test-race    # run Go race detector across default packages (go test -race ./...)
make vet          # run go vet ./...
```

CI runs `.github/scripts/run-go-tests.sh` (`go test -count=1 -p=1 ./...`),
`go test -race -count=1 -p=1 ./...`, `make docs-check`, `govulncheck ./...` and
`govulncheck -tags=codexintegration ./...`, and builds deterministic mock images
from `runners/mock/Dockerfile` with `--network=none --provenance=false`
(`make mock-image` and `make mock-new-only-image` build local `:dev` tags and
inspect `RepoDigests`). Note: on Linux distributions with a `0002` user-group
umask, run `chmod -R go-w deploy/codex` before `make test` so example template
permission checks match `0644` checkout modes.

### Deterministic witnesses and repository hygiene

```bash
make demo-security   # offline witness: policy, crash persistence, and replay using Core code
make config-check    # validate example JSON configs in config/
make bakeoff-check   # syntax-check bakeoff/fixtures/prepare.sh and validate bakeoff/cases.json
make docs-check      # verify links, anchors, stale backticks, active typos, index coverage, and leak hygiene
```

Run `make demo-security` whenever modifying admission, replay, outbox, or Core
persistence behavior.

### Opt-in Linux/amd64 `codexintegration` checks

Experimental Codex Profile v4 components and `Owner` isolation tests are excluded from
default `mock-only` builds. On Linux/amd64, run the same checks as CI:

```bash
go test -count=1 -p=1 -tags=codexintegration -skip='^TestCodexExecIntegration$' ./...
go test -race -count=1 -p=1 -tags=codexintegration ./internal/dockerruntime ./internal/codexprovider
go vet -tags=codexintegration ./...
```

The `-race` run targets `./internal/dockerruntime` and `./internal/codexprovider` to
match CI's race check on the experimental V4 runtime and provider packages.
`TestCodexExecIntegration` exercises a legacy native CLI/namespace harness and is
skipped in ordinary CI.

### Optional formal recovery pilot

Changes to uncertain-create recovery, cleanup staging, or sandbox schema transitions
should revisit the opt-in `formalpilot` recovery model and trace-replay suite described
in [formal/recovery/README.md](formal/recovery/README.md) (requires portable Z3 `4.16.0`).

## Security boundaries for pull requests

- **Untrusted input stays data-only:** Messages, repositories, model output, and Runner
  output must never select or widen host paths, images, commands, arguments, mounts,
  environment variables, credentials, plugins, skills, MCP servers, or runtime options.
- **Preserve trust-domain separation:** Keep `Connector`, `agentd`, `sandboxd`, `Runner`,
  and `Owner` in separate boundaries with dedicated `SO_PEERCRED` Unix sockets, distinct
  SQLite databases, and no ambient authority sharing.
- **Keep lifecycle behavior fail-closed:** Preserve atomic admission, bounded duplicate
  eviction, one-use session refs (never convert an invalid `session_ref` into a fresh
  session), read-only uncertain-create reconciliation (never issue a second speculative
  `Create`), and cleanup-gated terminal publication.
- **Preserve legacy compatibility hash-domain strings:** Do not rename frozen domain
  strings pinned by compatibility tests (`harnessgateway.local/...` in
  `internal/agentservice/compatibility_test.go` and
  `internal/agentdispatch/compatibility_test.go`, and persisted `harness-gateway.*`
  fingerprint/label domains).
- **Keep private state out of Git:** Never commit credentials, `.env` files,
  `config/*.local.json`, runtime SQLite databases, or private host transcripts.

## Documentation rules

Follow the three-tier layout and Single Source of Truth (SSOT) rules in
[docs/README.md](docs/README.md):

- `docs/`: active product overviews, design laws, architecture, wire/state specs, and guides.
- `docs/evidence/`: dated real-service reports, case study, bake-off rules, and drift ledger.
- `docs/archive/`: preserved historical logs and superseded Codex v1–v3 contracts.

When readiness or verified baselines change, update
[docs/implementation-status.md](docs/implementation-status.md) and add a new dated report
under `docs/evidence/` instead of duplicating status across specs or rewriting history.
Run `make docs-check` before submitting documentation changes.

## Where to go next

- [Codebase map](docs/codebase-map.md) — architecture-to-code guide across `cmd/`, `internal/`, and supporting directories.
- [SECURITY.md](SECURITY.md) — vulnerability disclosure policy (report security issues privately; never open public issues with vulnerability details).
- [AGENTS.md](AGENTS.md) — shared working contract for AI coding agents operating in this repository.
