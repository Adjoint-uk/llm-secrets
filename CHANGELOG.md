# Changelog

All notable changes to `llm-secrets` will be documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

On `main`, not yet released. The project is dormant (see the README), so no release date is set.

### Added

- **`llms proxy` — credential proxy, route mode** (#48, closes #46; ADR 0011). `llms proxy serve` listens on loopback; the agent calls `http://127.0.0.1:PORT/<service>/<path>` carrying only a macaroon, and the proxy verifies it against the request it is about to send (host from config, never the request), injects the real credential from the store (`bearer`, `basic` or a named header), forwards over HTTPS, and audits. Fails closed with generic responses; redirects are never followed; path/JSON ambiguity (including duplicate keys and method-override headers) is refused; request bodies are capped. `llms proxy check` validates the services file (`proxy.toml`). Adds `ureq` and `tiny_http`. See [docs/PROXY.md](docs/PROXY.md).
- **`macaroon mint` request-scope flags**: `--host`, `--method`, `--path`, `--body-eq`, `--body-glob`, `--body-key` mint the request-scoped caveats from #47 (only the proxy can satisfy them).
- **Profile inheritance — `extends`** (#20, ADR 0008 Phase 2). A profile can `extends = "parent"` to inherit its `secrets`, `env`, `ttl`, and `repo`/`branch`/`agent` caveats. Additive-only: `secrets` may narrow to a subset of the parent's, `ttl` may shorten but never lengthen, and `repo`/`branch`/`agent` may only be set by the child if the parent left them unset — never overridden. Cycles and unknown parents are rejected at load time.
- **`profiles.d/` per-machine overrides** (#21, ADR 0008 Phase 2). Any `*.toml` file dropped in `~/.config/llm-secrets/profiles.d/` is layered on top of `profiles.toml`: a profile name defined there fully replaces the same-named entry (or adds a new machine-local profile). Meant for per-machine config that isn't dotfile-synced. The same name in two different `profiles.d` files is rejected as ambiguous; `profiles.toml` itself is now optional if `profiles.d/` alone defines at least one profile.

### Changed

- **Releases publish to crates.io and GitHub Releases together.** The release workflow used to skip crates.io silently when `CARGO_REGISTRY_TOKEN` was missing, which is why crates.io stopped at 3.0.1 while GitHub has 3.1.0. It now fails before building if the token is missing or the tag doesn't match `Cargo.toml`, publishes to crates.io before creating the GitHub Release, and can be re-run after a partial failure. Release steps are in [CONTRIBUTING.md](CONTRIBUTING.md#releasing).

### Documentation

- **Cloud agents guide** ([docs/cloud-agents.md](docs/cloud-agents.md)). How to give an agent that runs in a vendor's cloud the use of a secret without handing it over: run the step on your machine, platform credential injection, CI secrets, or (experimental) `llms proxy` behind a tunnel.
- **The cloud-agent ADR is now ADR 0012** ([docs/adr/0012-cloud-agents-via-proxy.md](docs/adr/0012-cloud-agents-via-proxy.md), proposed). #52 had merged it as a second ADR 0011, proposing a new broker that duplicated the credential proxy. It now builds on the proxy: cloud agents reach `llms proxy` through a TLS tunnel, with the macaroon injected by the platform, and it lists the gaps to close (per-token revocation, tunnel headers, caller audit, token lifetime).
- **The project is marked dormant** in the README.

## [3.1.0] — 2026-07-22

**Strict-mode & hygiene.** Fail-closed options for both secret injection and audit logging, better profile diagnostics, and glob-based repo scoping.

### Added

- **Strict-mode leases** (#15). `exec --leased` (also `exec --profile … --leased` and `profile exec … --leased`) now requires a current lease for every injected secret and **fails closed** if none is held. An expired lease counts as no lease. The default `exec` path is unchanged — strict mode is opt-in.
- **`profile show` cross-checks the store** (#16). `profile show` now warns (yellow on a TTY, plain otherwise) when a profile references a secret that does not exist in the live store. It stays a warning, never an error, so `show` still works without a store.
- **Opt-in fail-closed audit** (#26, ADR 0010). Set `LLM_SECRETS_AUDIT_STRICT=1` to make a failed audit write on the secret-access path fail the operation closed. The default is unchanged (best-effort/fail-open, now with a stderr warning on failure).
- **Glob support in the `repo` caveat matcher** (#22, ADR 0008 Phase 2). `repo = "adjoint/*"` in a profile (or `RepoEq` on a minted macaroon) now matches any repo starting with `adjoint/`. Exact-match patterns (no `*`) are unchanged.
- **MSRV declared**: `rust-version = "1.85"` in `Cargo.toml`, matching the edition 2024 floor.

## [3.0.1] — 2026-04-10

### Fixed

- An expired session on the direct-CLI path is re-minted as a fresh 1h session, instead of failing with a confusing caveat error. Before, only a missing session was auto-minted.

## [3.0.0] — 2026-04-10

**XDG-compliant store location.** The default store directory moves from `~/.llm-secrets/` to `~/.local/share/llm-secrets/` (XDG_DATA_HOME). Config stays at `~/.config/llm-secrets/` (profiles.toml). Both paths are now XDG-compliant.

### Breaking changes

- **Default store path**: `~/.llm-secrets/` → `~/.local/share/llm-secrets/`. Existing installs at the old path are detected automatically via fallback and continue to work without any action. New installs create at the XDG path. To migrate: `mv ~/.llm-secrets ~/.local/share/llm-secrets`. `$LLM_SECRETS_DIR` still overrides everything.

### Changed

- **`store_dir()` resolution**: checks `$LLM_SECRETS_DIR` → XDG path → legacy `~/.llm-secrets/` fallback.
- **`llms init` message**: now explicitly says "copy [path] to a safe backup location" instead of the ambiguous "back up your identity file".
- Stale `v0.2` section comments cleaned up in `cli.rs`.

### Layout (v3.0)

```
~/.local/share/llm-secrets/   (XDG_DATA_HOME — the store)
  identity.txt                 age secret key
  store.age                    encrypted secret store
  root.key                     HMAC root for macaroon chain
  session.json                 current root macaroon
  audit.jsonl                  access log
  leases.json                  active leases

~/.config/llm-secrets/        (XDG_CONFIG_HOME — config)
  profiles.toml                profile recipes
```

## [2.2.1] — 2026-04-10

### Fixed

- `profile exec` and `profile mint` auto-mint a session like the other daily-use commands, instead of failing without an explicit `session-start`.

### Documentation

- `docs/USAGE.md` rewritten around the two main use cases.

## [2.2.0] — 2026-04-10

**Lazy auto-mint sessions.** Read operations (`peek`, `exec`, `lease`) no longer require an explicit `llms session-start` first. If no session exists on the direct-CLI path, a 1h session is silently auto-minted. Delegation commands (`macaroon mint`, `profile mint/exec`) still require an explicit session — that's the conscious "I'm delegating to an agent" gesture.

### Changed

- **`Macaroon::load_or_auto_mint()`**: new method used by `gate()` and MCP `peek_secret`. Auto-mints a 1h root macaroon when no session exists and no explicit macaroon is presented. Only fires on `NoSession`, not on corrupt sessions.
- **`session-start`**: still works, now optional for basic use. Use it for longer TTLs (e.g. `--ttl 8h` for a workday), explicit root-key rotation, or before delegation workflows.
- **`--help`**: daily workflow section updated — `session-start` moves from "required first step" to "optional power-user step".
- **`Error::NoSession` message**: shortened (only shown for delegation commands now).
- Stale `v0.3`/`v0.4` section comments cleaned up in `cli.rs`.

### Tests

- `no_active_session_error_is_friendly` → replaced by `peek_auto_mints_session_when_none_exists` (expects success, verifies `session.json` created).
- New: `macaroon_mint_still_requires_explicit_session` (verifies delegation path still demands a session).

## [2.1.2] — 2026-04-09

Help text overhaul. `llms --help` now reads as a real cheat-sheet rather than a clap dump. No behavioural changes; safe upgrade from 2.1.1.

### Changed

- **`llms --help`**: top-level `long_about` now opens with the workload-identity pitch in two paragraphs, then walks through the daily workflow, both delegation paths (manual macaroon mint and v2.1 profiles), and the inspect/audit/revoke triad. Ends with a pointer to `llms macaroon --help` and `llms profile --help`.
- **`llms macaroon --help`**: long_about explains macaroons as the headline primitive (HMAC-SHA256 chain, every caveat enforced, O(1) revocation) with four worked examples covering mint, multi-secret, inspect, and verify.
- **`llms profile --help`**: long_about lays out the two-layer model (config vs capability), shows the full `profiles.toml` schema, and explains when to use profiles vs manual macaroon mint.
- **`llms exec --help`**: long_about now shows both `--inject` and `--profile` forms side by side.

## [2.1.1] — 2026-04-09

Docs + help-text polish. No behavioural changes; safe upgrade from 2.1.0.

### Changed

- **README**: profile-first quickstart. The new `llms profile exec <name>` ergonomic is now the leading example, before the manual `macaroon mint` flow. Commands table grew sections for v2.0 macaroons and v2.1 profiles.
- **`llms --help`**: `macaroon` and `profile` subcommand descriptions tightened — no more `See docs/adr/...` tails in user-facing help. ADR references stay in code comments.
- **README status section** updated to v2.1.

## [2.1.0] — 2026-04-09

**TOML profiles — the recipe layer.** v2.1 adds named profiles that group secrets and env-var mappings into a reusable recipe, eliminating wrapper-script boilerplate when consuming secrets from many tools. Profiles are config (TOML, editable, dotfile-managed); the macaroon they produce is still the unforgeable, time-bounded token. **Two layers, two concerns** — see ADR 0008.

Purely additive. v2.0 users see no behavioural change. The macaroon code path is unchanged.

### Added

- `src/profile.rs` — `Profile` type, `load`, `list`, `validate`, `to_caveats`. ~310 LOC.
- `llms profile list` — list profiles defined in `profiles.toml`.
- `llms profile show <name>` — secrets, env mapping, ttl, caveats.
- `llms profile mint <name> [--ttl X]` — print `export LLM_SECRETS_MACAROON=...`.
- `llms profile exec <name> [--ttl X] -- <cmd>` — mint + exec with env vars injected.
- `llms exec --profile <name>` — alias for `profile exec`.
- `LLM_SECRETS_CONFIG_DIR` env var — overrides the profile config directory (default `$XDG_CONFIG_HOME/llm-secrets`). Mostly for tests; real users edit `~/.config/llm-secrets/profiles.toml`.
- `revoke-all --rotate` — actually re-encrypts the store under a fresh age key now (was `not implemented yet` in v2.0). New `store::rotate_age_key()`.
- Audit events: `profile.mint`, `profile.exec`.
- 15 new tests (profile unit + integration + rotate + friendly-error).

### Changed

- `Error::NoSession` message is now plain English with the suggested fix: *"no active session — run `llms session-start` (or `llms session-start --ttl 8h`)"*. The `gate()` no longer wraps it in `PolicyDenied` — `NoSession` bubbles up directly. (ADR 0008 open question 7.)
- `llms exec` no longer requires `--inject` when `--profile` is given. The two are mutually exclusive.

### Architectural notes

- The macaroon code (`src/macaroon.rs`, `Caveat` enum, signature chain, verification) is **completely unchanged**. v2.1 is one new module + CLI glue.
- The env mapping lives **only** in the TOML, never in a caveat. Cross-machine delegation (where the receiver lacks the toml) is a Phase 2 concern; if it ever becomes a real workflow we'd add an `EnvMap` caveat then.
- `profiles.toml` confers no authority. Stealing it gets you a list of secret names — no access. Macaroons remain the only bearer authority and are still short-lived and context-restricted.

### Tests

- Total: 52 (26 unit + 26 integration), up from 37 in v2.0.

## [2.0.0] — 2026-04-08

**One primitive: the session is a macaroon.** v2.0 collapses the two parallel identity concepts (Ed25519-signed sessions and HMAC-chained macaroons) into a single object. The dev's session is the **root macaroon**. A delegated agent token is a **child macaroon derived from that root**. There is no other identity object in the system.

This is a breaking change. v1.0/v1.1 session files do not parse. Adoption was essentially zero (we shipped v1.0 less than 24 hours ago) so the cost is small.

### The unified model

- `session.json` now contains a `Macaroon` (the dev's root). Its caveats describe the dev's current context: `WhoEq`, `RepoEq`, `BranchEq`, `AgentEq`, `ExpiresAt`. Same enum, same on-disk format as a delegated child token.
- `macaroon_root.key` → `root.key` (the HMAC root key for the only "root" in the system).
- A delegated token is `root.delegate(extras)` — the HMAC chain extends from the root's signature, the child carries all the root's caveats *plus* the new ones, and verification needs only the same root key.
- Every command that reads a secret value (`peek`, `exec --inject`, `lease`) goes through one gate that requires either the dev's root macaroon (loaded automatically from `session.json`) or an explicit `--macaroon` / `LLM_SECRETS_MACAROON`. **There is no ungated read path.**
- Caveats are evaluated against a fresh `Context` built from the environment on every operation. There is no stored claim set to drift from reality.

### Breaking changes

- `session.json` format changed (now a `Macaroon` JSON, not an Ed25519-signed claim envelope). v1.x users must `llms session-start` once after upgrading.
- `macaroon_root.key` renamed to `root.key`.
- `peek`, `exec --inject`, and `lease` now **require** an active session (or a presented macaroon) — the v1.0 "permissive when no policy file" path is gone.
- Audit event types: `peek` / `peek.macaroon` are now `peek` / `peek.delegated`. `exec.inject.macaroon` is now `exec.inject.delegated`. The suffix tells you whether the read used the dev's root or a delegated child.
- The `require_macaroon` config flag from v1.2 (never released) is gone — strict mode is now the only mode.

### Removed

- `src/identity.rs` (~320 LOC) — the entire `Session`/`Claims`/Ed25519-signing module. Folded into `macaroon.rs`.
- `src/config.rs` (~110 LOC) — the strict-mode flag. Strict is now the default and only mode.
- `ed25519-dalek` dependency, plus the transitive `curve25519-dalek` and `x25519-dalek` from the signing path. The only signature primitive in the system is HMAC-SHA256.
- Net: **~280 LOC removed** from the trust layer.

### Added

- ADR 0007 documents the merge: rationale, deletions, semantics, migration.
- Five new properties tested by the unified `hmac_chain_properties` test: tamper detection across substituted/dropped/reordered caveats, escalation prevention by removing caveats, and **delegation chain extension** (a child verifies through the same root key as its parent).
- `Context::current()` — gathers fresh claims from `git config`, `$PWD`, env vars on every read. One value type for both policy and macaroon evaluation.

### Migration

```bash
# After cargo install llm-secrets --version 2.0:
llms session-start --ttl 1h
# Your store, secrets, and audit log are unchanged. session.json was
# rewritten in the new format, root.key replaces macaroon_root.key, any
# v1.1 macaroons are gone (they would have been ephemeral anyway).
```

## [1.1.0] — 2026-04-08

The dev no longer grants the agent the session's full identity. They **delegate** a slice of it as an attenuated capability.

### Added

- **Macaroon-based capability delegation.** A new `llms macaroon` subcommand mints, inspects, and verifies bearer tokens that scope what their holder can do (`--secret`, `--ttl`, `--repo`, `--branch`, `--agent`, `--who`). The dev mints; the agent inherits the token via `--macaroon` or `LLM_SECRETS_MACAROON`. The token holder cannot escalate — every caveat is enforced by an HMAC-SHA256 chain.
- `peek`, `exec`, and `lease` grow a `--macaroon` flag (also honoured: `LLM_SECRETS_MACAROON` env var). When a macaroon is presented, it must verify *in addition to* the existing policy check — never instead of it.
- Macaroon usage is audited: `peek.macaroon` and `exec.inject.macaroon` events appear in the audit log alongside the existing event types.
- **`revoke-all` is now the macaroon killswitch too.** Deleting the per-session HMAC root key invalidates every derived macaroon in O(1).
- ADR 0006 documents the capability-delegation design, the wire format, the cryptographic construction, and what is *not* in v1.1 (stateful caveats, third-party caveats, agent-side attenuation — all deferred).
- 8 new tests (5 unit + 3 CLI integration), including HMAC chain tamper detection and the **escalation-prevention property** (the defining macaroon guarantee, regression-tested). Total: 44 tests.

### Changed

- `session-start` now generates a fresh per-session macaroon HMAC root key. Old sessions' macaroons no longer verify against the new session — restarting the session is itself a soft revocation.
- `revoke-all`'s output line now mentions the macaroon root key alongside leases and the session.

### Dependencies

- Added: `hmac = "0.12"`, `sha2 = "0.10"`, `subtle = "2"` — all from [RustCrypto](https://github.com/RustCrypto), all minimal, all justified for the HMAC-SHA256 chain construction. Constant-time signature comparison via `subtle::ConstantTimeEq` to avoid timing oracles.

### Notes for users

- v1.0 flows are completely unchanged. Macaroons are opt-in; without `--macaroon` or the env var, every command behaves exactly as before.
- The macaroon wire format is **experimental in v1.1**. We may break it in v1.2 if real-world usage exposes a problem. Treat tokens as ephemeral, not durable.

## [1.0.0] — 2026-04-07

The Rust rewrite is complete and the workload identity model is fully wired.

### Added

- **v0.2 — encrypted store.** `init`, `list`, `peek`, `set`, `delete`, `status`, `exec` against an age-encrypted JSON store. `set --stdin` for pipes. ADR 0003 documents the layout. Closes #1.
- **v0.3 — session identity, policy, agent detection.** `session-start` / `session-info` produce a tamper-evident, time-bounded, locally-signed claim file. `.llm-secrets-policy.yaml` is parsed from the git root and enforced on every read (`peek`, `exec`, `lease`). Allow-list semantics with optional list-valued and wildcard fields. Agent type is auto-detected from environment variables (claude-code, cursor, github-copilot, aider, continue, windsurf). ADR 0004. Closes #4, #5, #6.
- **v0.4 — leases, audit log, killswitch.** `lease` records a time-bounded, session-anchored grant. `leases` lists active. `audit` reads back the JSONL log of every secret access (`peek` and `exec --inject` audit best-effort whenever a session is active). `revoke-all` clears every lease and the active session. Closes #7, #8, #9.
- **v1.0 — MCP server, docs, release pipeline.**
  - `llms mcp` runs a hand-rolled JSON-RPC 2.0 server on stdio (no SDK dependency). Exposes `list_secrets`, `peek_secret`, `audit_recent`, `status`. **No tool returns plaintext.** ADR 0005. Closes #10.
  - `docs/USAGE.md` — full command walkthrough.
  - `docs/SECURITY-MODEL.md` — threat model and architectural guarantees.
  - `.github/workflows/release.yml` — multi-arch binary builds (Linux x86_64/aarch64, macOS x86_64/aarch64) on tag push, plus GitHub Release attachment and crates.io publish. Closes #12, #13.
- **Quality and contribution-readiness:** issue and PR templates, code of conduct, CI badges, CONTRIBUTING.md, SECURITY.md disclosure policy. CI runs fmt + clippy `-D warnings` + tests on Linux and macOS on every push and PR.
- **Tests**: 33 (18 unit + 15 CLI integration). Round-trip coverage for the encrypted store, session signing/verification, policy evaluation, lease grant/revoke, audit log read/write, and the MCP server end-to-end including the no-plaintext invariant.

### Removed

- The Python implementation (`src/llm_secrets/`, `pyproject.toml`, Python tests). The Rust rewrite is the only path forward.
- The blanket `#[allow(dead_code)]` on the `Error` enum (only the three v1.x reserved variants remain allowed).

### Architectural

- ADR 0001 — Rust rewrite rationale.
- ADR 0002 — architectural removal of the `get` command (no `Get` variant in the CLI enum, regression-tested).
- ADR 0003 — single-file age-encrypted store layout.
- ADR 0004 — local session identity with Ed25519 attestation.
- ADR 0005 — MCP server scope (subset of CLI, no plaintext-returning tools).

## [0.2.0] — 2026-03-22

### Changed

- Began the Rust rewrite. CLI surface scaffolded with `clap`; command bodies are stubs pending implementation.

## [0.1.1] — earlier

- Final Python release. SOPS wrapper. Superseded by the Rust rewrite.

[Unreleased]: https://github.com/adjoint-uk/llm-secrets/compare/v3.1.0...HEAD
[3.1.0]: https://github.com/adjoint-uk/llm-secrets/releases/tag/v3.1.0
[3.0.1]: https://github.com/adjoint-uk/llm-secrets/releases/tag/v3.0.1
[3.0.0]: https://github.com/adjoint-uk/llm-secrets/releases/tag/v3.0.0
[2.2.1]: https://github.com/adjoint-uk/llm-secrets/releases/tag/v2.2.1
[2.2.0]: https://github.com/adjoint-uk/llm-secrets/releases/tag/v2.2.0
[2.1.2]: https://github.com/adjoint-uk/llm-secrets/releases/tag/v2.1.2
[2.1.1]: https://github.com/adjoint-uk/llm-secrets/releases/tag/v2.1.1
[2.1.0]: https://github.com/adjoint-uk/llm-secrets/releases/tag/v2.1.0
[2.0.0]: https://github.com/adjoint-uk/llm-secrets/releases/tag/v2.0.0
[1.1.0]: https://github.com/adjoint-uk/llm-secrets/releases/tag/v1.1.0
[1.0.0]: https://github.com/adjoint-uk/llm-secrets/releases/tag/v1.0.0
[0.2.0]: https://github.com/adjoint-uk/llm-secrets/releases/tag/v0.2.0
[0.1.1]: https://github.com/adjoint-uk/llm-secrets/releases/tag/v0.1.1
