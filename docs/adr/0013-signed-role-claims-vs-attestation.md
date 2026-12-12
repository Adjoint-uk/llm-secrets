# ADR 0013 — Signed role claims for agents: what `llms` can and cannot replace

- **Status**: Proposed (design note; no code)
- **Date**: 2026-12-12
- **Builds on**: ADR 0004 (session identity), ADR 0006 (macaroons), ADR 0011 (credential proxy), ADR 0012 (cloud agents)
- **Context elsewhere**: on 11 Dec 2026 the Adjoint estate moved to OpenBao, with workload identity from tsidp or
  SPIRE and an injecting egress proxy, and `llms` was shelved. That plan lives in the private infra repo
  (`docs/openbao-migration.md`); its owner asked for "no bespoke tools".

## The question

Could a lighter scheme do zero-trust agent identity without SPIRE, an OpenBao login and a proxy? `llms` would
wrap the agent's command (`llms exec --role deployer -- …`) and attach **signed role claims**, and services
would trust the claims because they are signed.

Short answer: **a signature proves who signed a claim, not that the claim is true.** What SPIRE's
"authentication" step really does is *attestation*: something the agent cannot control observes the agent and
vouches for it. Signing can carry an attestation. It cannot replace one. So the useful question is who
observes the agent, and there are three possible answers.

| Who signs | What the signer knows about the caller | Worth to a verifier |
|---|---|---|
| A key the agent can read (same Unix user, an env var, a file in `$HOME`) | Whatever the caller says | **None.** The agent can mint any role. This is ADR 0004's "honest accounting", not security. |
| A separate local service that sees the caller through the kernel | uid, gid, pid, binary, cgroup or systemd unit | **Real, but only as strong as the Unix-user boundary.** This is what a SPIRE agent's `unix` attestor does. |
| The platform that started the session (Anthropic, GitHub Actions, Kubernetes) | Which session, environment, repo and user, because it created them | **Strong for "which session"**, and nothing on the host to run. This is vendor OIDC / workload identity federation. |

Wrapping a command adds nothing a verifier can rely on. The agent can always call the signer itself, or run the
wrapper with different arguments. Whatever identity the signer gives out must come from what it *observes*,
never from what the caller *asks for*. `--role` can only be a request, checked against policy.

## How the lightweight local version would work

The release thread sketched this, and the sketch holds up with the fixes noted.

1. **Signer runs as its own user.** `llms agent` is a daemon under a dedicated `llms` Unix user, with its
   signing key readable only by that user. Agents run as other users and cannot read the key.
2. **The caller is identified by the kernel.** Agents connect over a Unix socket. The daemon reads
   `SO_PEERCRED` (uid, gid, pid). It should use `SO_PEERPIDFD` (Linux 6.5+) or a pidfd, to avoid pid-reuse
   races. It then reads `/proc/<pid>/exe` (hash optional) and `/proc/<pid>/cgroup` to get the systemd unit or
   container.
3. **Policy maps observed facts to a role.** A profile rule such as `uid=claude-ci, unit=claude-runner.service
   → role=deployer` decides the role. A requested `--role` is honoured only if the rule allows it.
4. **It issues a short-lived JWT.** ES256, 5–10 minute lifetime, `aud` set to one verifier, `sub` as a SPIFFE-
   or WIMSE-style URI (`spiffe://adjoint.uk/host/hetzner04/role/deployer`), plus `jti` for the audit log.
5. **Verifiers check it offline.** OpenBao's stock JWT auth method takes `jwt_validation_pubkeys` or a
   `jwks_url`, with `bound_issuer`, `bound_audiences` and `bound_claims`, and maps the role to an OpenBao
   policy. OPA can verify the same JWT with `io.jwt.decode_verify`.
6. **Keys are bootstrapped by hand, one per host.** `llms agent init` generates the host key. The owner
   registers its public key with each verifier. That manual step stands in for SPIRE's *node* attestation.
   Rotation means generating a new key and registering it again.

### Weaknesses that remain

- **The boundary is the Unix user, not the process.** Anything running as the same uid as an allowed workload
  can `ptrace` it, inject into it, or simply be it. Rules that match on a binary path are weak unless the
  workloads run as different users. Distinct roles therefore need distinct uids. That is the real cost on a
  dev box where everything runs as one person.
- **A JWT in the environment is a bearer token.** If `llms` injects it into the child's environment, every tool,
  MCP server and prompt-injected command in that session can read it and send it anywhere until it expires.
  Short lifetimes and narrow `aud` limit the damage. Proof-of-possession (WIMSE Workload Proof Tokens, DPoP)
  or a proxy that holds the token fix it. That is why "drop the proxy" and "agents never see credentials" pull
  in opposite directions.
- **Nobody attests the host key.** A stolen host key can mint every role on that host until the owner
  notices. SPIRE's node attestation (join token, `x509pop`, TPM) and its short-lived SVID rotation are aimed
  at exactly this.
- **It is security-critical code to maintain:** a socket server, peer-credential parsing on each OS, a policy
  matcher, JWT issuing, JWKS publishing and key rotation.

### Compared with SPIRE

| | `llms agent` sketch | SPIRE (server + agent) |
|---|---|---|
| Workload attestation | `SO_PEERCRED` + `/proc` (uid, binary, unit) | Same, in the `unix`, `systemd`, `k8s` and `docker` attestors |
| Node attestation | Manual public-key registration | Join token, `x509pop`, TPM, k8s PSAT, cloud instance identity |
| Key custody | Long-lived per-host key | Short-lived SVIDs from a central CA, rotated automatically |
| Formats | JWT | JWT-SVID and X.509-SVID (mTLS), OIDC discovery provider for OpenBao |
| What it removes | The SPIRE server, plus its k3s footprint | Nothing |
| Code we own | All of it | None (stock) |

On two hosts the sketch is workable. Still, it is a SPIRE agent re-implemented, with weaker key handling, and
it is exactly the bespoke tooling the 11 Dec decision ruled out.

## Survey: standards and prior art (December 2026)

**Workload identity**

- **SPIFFE / SPIRE.** The open standard for attested, short-lived workload identity. JWT-SVIDs are what
  OpenBao's JWT auth consumes through SPIRE's OIDC discovery provider. A single server and agent is small to
  run, but it is still a CA to look after.
- **IETF WIMSE** (Workload Identity in Multi-System Environments). Its architecture draft (-08, July 2026),
  workload credentials draft and Workload Proof Token draft (-02, Aug 2026) generalise SPIFFE-style identity
  and add **proof of possession**, so a stolen token alone is useless. `draft-ietf-wimse-workload-identity-practices`
  covers federation from platform-issued tokens. Anthropic's own agent tokens already use `wimse://` subjects.

**Delegation and call chains**

- **OAuth 2.0 Token Exchange (RFC 8693)** and its `act` (actor) claim are the standard way to record "agent X
  acting for user Y", nested as deep as the chain goes. tsidp has an experimental STS, and Anthropic's session
  token carries an `act` chain.
- **Transaction Tokens** (`draft-ietf-oauth-transaction-tokens`, plus `draft-oauth-transaction-tokens-for-agents`)
  replace a forwarded access token with a short-lived token scoped to one call chain inside a trust domain.
- **`draft-klrc-aiagent-auth`** (March 2026; authors from Defakto, AWS, Zscaler and Ping) proposes no new
  protocol. It maps agents onto WIMSE/SPIFFE identifiers, OAuth, token exchange and transaction tokens. It
  calls static API keys an antipattern, and it treats attestation as an input it leaves undefined.

**Attenuable capability tokens**

- **Macaroons** are what `llms` has today (ADR 0006). Holders can attenuate them offline, but HMAC means only
  the issuer can verify them, which is why verification lives inside `llms proxy`.
- **Biscuit** is the public-key successor. It is Ed25519-signed, holders attenuate it offline, any party with
  the root public key can verify it, it uses a Datalog policy language, and its *third-party blocks* let
  another issuer (an IdP, say) vouch for a caveat. It is the right shape for "narrow a slice of authority",
  but it is about authorisation, not identity, and OpenBao and OPA do not accept it natively.

**Platform-issued agent identity (vendor OIDC)**

This is the "vendor OIDC" item in DESIGN.md and the gap ADR 0012 was waiting on. It now exists in two forms.

- **Claude Code self-hosted environments** (public beta, Team and Enterprise plans). Every session gets
  `CLAUDE_CODE_SESSION_ACCESS_TOKEN`, an ES256 JWT signed by Anthropic with a public JWKS
  (`https://api.anthropic.com/v1/code/.well-known/jwks.json`). It carries `iss: ccr`, `aud` containing the
  environment's `ccpool_…` id, `ccr:session_id`, and an RFC 8693 `act` chain naming the creating user, runner
  and environment. Lifetime is 4 hours, refreshed in place, with no revocation. Anthropic's docs say plainly
  that it proves the session, **not which process in it** presents the token: it is a bearer token in an env var.
  Anthropic-hosted cloud sessions get a differently prefixed token, and the docs do not offer it for
  third-party verification.
- **Claude Tag federated access** (public beta). Issuer `https://identity.anthropic.com/agents` with OIDC
  discovery, 10-minute tokens, and `sub = wimse://identity.anthropic.com/org/<org>/agent/<agent>`. An
  **Agent Proxy** exchanges the token for cloud credentials and holds them, so they never reach Claude's
  sandbox. That is the same shape as the estate's planned proxy.
- Also in this family: **GitHub Actions OIDC**, Kubernetes projected service-account tokens, and **Tailscale
  workload identity federation** (inbound only). **tsidp** (experimental, pre-1.0) issues OIDC tokens on
  tailnet identity, but its docs still don't say whether tagged workloads can get tokens.

**Local peer credentials**

`SO_PEERCRED`, `SO_PEERPIDFD`, macOS `LOCAL_PEERCRED` / `getpeereid` and Windows named-pipe client identity
are the kernel primitives every local attestor uses, SPIRE's included. They are sound, but only at
Unix-user granularity.

## What fits a lightweight `llms`

- **As an issuer that replaces SPIRE:** poor fit. It re-implements a SPIRE agent with weaker key handling.
- **As a consumer and attenuator of standard identity:** good fit. Verify a platform or SPIFFE JWT, then mint
  narrower, request-scoped tokens (secret, host, method, path, expiry), which neither OpenBao nor tsidp does.
  This is the "delegate a slice" idea from the README, rooted in an identity a third party can check.
- **As a fallback issuer for a single developer with no infrastructure:** acceptable, if it is labelled
  honestly as uid-level attestation.

## Recommendation

1. **For the Adjoint estate, don't build the `llms` issuer to replace SPIRE.** Keep phase 1 as planned: try
   tsidp first, and fall back to SPIRE only if per-process identity is needed.
2. **Try letting the platform be the attester for Claude Code sessions.** If self-hosted environments are
   available on the plan, running the runner on hetzner04 gives each session an Anthropic-signed JWT. OpenBao's
   JWT auth can trust it directly, with `jwks_url` set to Anthropic's JWKS, `bound_issuer: ccr`, the
   `ccpool_…` id in `bound_audiences`, and `bound_claims` on `ccr:role` and `/act/sub`. That gives
   per-session identity with no SPIRE and no `llms`. Non-Claude workloads (the CI runner, scheduled jobs)
   still need tsidp or SPIRE.
3. **Keep the proxy.** The proxy is not authentication overhead. It is what keeps a bearer credential out of
   a session where any tool can read the environment. Anthropic's Agent Proxy makes the same choice.
4. **If `llms` is revived, realign it as follows:**
   - (a) Make a verified external JWT (SPIFFE, Claude session, GitHub OIDC) the **root** for minting, in
     place of the local session file. This closes ADR 0012's "what a remote proxy cannot check" gap.
   - (b) Move from HMAC macaroons to **Biscuit**, so verifiers other than `llms` can check tokens offline.
   - (c) Offer `llms agent` (the daemon above) only as a fallback issuer for setups with no infrastructure.
   - (d) Emit `wimse://` or `spiffe://` subjects and RFC 8693 `act` chains, so tokens drop straight into
     OpenBao and OPA.

## Open questions

- Is Claude Code's self-hosted environments feature available on Adjoint's plan? Recommendation 2 depends on it.
- Can tsidp issue tokens to tagged workloads? The infra plan already lists this as the first test of phase 1.
- Is a per-uid split of agent workloads on hetzner04 acceptable? Every local attestor, SPIRE included, needs it
  for per-role identity.

## References

- SPIFFE / SPIRE: https://spiffe.io/docs/latest/
- WIMSE architecture: https://datatracker.ietf.org/doc/draft-ietf-wimse-arch/
- WIMSE Workload Proof Token: https://datatracker.ietf.org/doc/draft-ietf-wimse-wpt/
- WIMSE workload identity practices: https://datatracker.ietf.org/doc/draft-ietf-wimse-workload-identity-practices/
- RFC 8693, OAuth 2.0 Token Exchange: https://www.rfc-editor.org/rfc/rfc8693
- Transaction Tokens for Agents: https://datatracker.ietf.org/doc/html/draft-oauth-transaction-tokens-for-agents-06
- AI Agent Authentication and Authorization: https://www.ietf.org/archive/id/draft-klrc-aiagent-auth-00.html
- Biscuit: https://www.biscuitsec.org/
- Claude Code session identity: https://code.claude.com/docs/en/self-hosted-environments-identity
- Claude Tag identity token: https://claude.com/docs/claude-tag/admins/federated-access/token-reference
- tsidp: https://tailscale.com/docs/features/tsidp
