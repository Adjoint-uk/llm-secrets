# ADR 0013 — Signed role claims for agents: what `llms` can and cannot replace

- **Status**: Proposed (design note; no code). Revised 12 Dec after owner review: keep SPIRE/tsidp; Claude session token optional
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

## End to end: from agent to credential

Whatever issues the identity, the chain is the same:

1. **Identity.** Something the agent cannot control vouches for it with a short-lived signed ID. SPIRE does this
   by Unix user, systemd unit or pod, tsidp by tailnet node or tag, and Anthropic by session.
2. **Role.** OpenBao (JWT auth role) or OPA maps the ID to a role, for example "unit `claude-ops` on hetzner04
   gets `cloudflare-read`".
3. **Permissions.** An OpenBao policy decides which keys the role may fetch. OPA decides which requests it may
   make (host, path, method).
4. **Credentials through the proxy.** The agent calls the API with no key. The proxy identifies the caller,
   asks OPA, fetches the key from OpenBao and adds it to the request. With SPIRE, the agent talks mTLS to Envoy
   with its X.509-SVID, so the proxy knows the caller on every request and the agent holds no key at all.

**Per-agent identity requires per-agent separation.** Nothing can tell apart two agents that run as the same
Unix user in the same session: not SPIRE, not `llms`, not Anthropic. One identity per agent therefore means
one Unix user, systemd unit or container per agent, and SPIRE then gives each its own SPIFFE ID. The Anthropic
session token identifies a session, but its role comes from the environment, so every session in an
environment shares one role. Claude Tag is the one Anthropic product with a real per-agent ID (one per Slack
channel).

## Recommendation

**Keep the planned stack, and give each agent its own Unix user, unit or container.** SPIRE (or tsidp, if it
can issue tokens to tagged workloads) provides identity, OpenBao and OPA turn it into permissions, and the proxy
injects keys. The owner reviewed the alternatives on 12 Dec and found the gain from the others small.

1. **Don't build the `llms` issuer.** It would re-implement a SPIRE agent with weaker key handling.
2. **Treat the Anthropic session token as an optional, later extra.** It adds two things SPIRE cannot see
   (which session, and who started it) and saves SPIRE for Claude sessions only. It needs sessions to run on a
   self-hosted runner, and everything else still needs SPIRE or tsidp. It is only another OpenBao JWT mount,
   so it can be added at any time without changing the rest. The steps are kept below for that day.
3. **Keep the proxy (phase 2).** It is what keeps credentials out of the agent.
4. **If `llms` is revived, realign it:**
   - (a) Make a verified external JWT (a SPIFFE SVID, the Claude session token, GitHub OIDC) the **root** for
     minting, in place of the local session file. This closes ADR 0012's "what a remote proxy cannot check"
     gap.
   - (b) Move from HMAC macaroons to **Biscuit**, so verifiers other than `llms` can check tokens offline.
   - (c) Offer `llms agent` (the daemon above) only as a fallback issuer for setups with no infrastructure.
   - (d) Emit `wimse://` or `spiffe://` subjects and RFC 8693 `act` chains, so tokens drop straight into
     OpenBao and OPA.

## Optional: the Claude session token

### Trade-off

The token is verifiable only for sessions in a **self-hosted** environment, which run on our hardware.
Sessions on Anthropic-hosted cloud environments get a different token (`sk-ant-si-`) that Anthropic does not
document for third-party verification. So this route means "Claude Code sessions run on hetzner04", not "no
infrastructure of our own". If Anthropic later publishes keys for hosted sessions, the OpenBao side below
stays the same apart from the key URL and the audience.

### Trying it

A trial on one environment, read-only. The OpenBao and host steps are live changes, so each one needs the
owner's go-ahead in the infra repo, as its CLAUDE.md requires.

#### 1. Account checks (owner, on claude.ai)

- [ ] The organization is on a **Team or Enterprise** plan and you hold the **Owner** role. Self-hosted
      environments are a public beta limited to those plans.
- [ ] On the **Cloud environments** admin page (<https://claude.ai/admin-settings/cloud-environments>), turn on
      **Allow self-hosted environments**. The **New** button doesn't appear until it is on.
- [ ] The **GitHub connector** is on for the organization, and your own GitHub is connected, so sessions can
      pick repositories.
- [ ] Create one environment per trust level. For the trial, that is a single `hetzner04-agents-read`
      environment. Copy its **environment key** (shown once, valid 365 days) and note its `ccpool_…` id.

#### 2. Runner on hetzner04 (owner's go-ahead)

- Claude Code **v2.1.224 or later** and git 2.24 or later. Check with `claude self-hosted-runner --help`.
- Run it as a **dedicated Unix user** (say `claude-runner`), not as the owner, with its own base directory
  that is not under anyone's home. Store the key at a path only that user can read, and pass it with
  `--environment-secret-file`.
- Outbound HTTPS to `api.anthropic.com`, `claude.ai` and GitHub, plus OpenBao's tailnet address.
- Run it under systemd with `Restart=always`, since the runner exits after it has served a session.
- Start a test session at claude.ai/code in the new environment. In the session, run
  `"$CLAUDE_RUNNER_CLAUDE_BIN" self-hosted-runner decode-token` and record `act.sub` (your `user:…` id) and
  `ccr:pool_id`. The binding below needs both.

#### 3. OpenBao JWT auth mount (owner's go-ahead)

Use a **separate mount**, because a JWT mount accepts only one key source (`oidc_discovery_url`, `jwks_url` or
`jwt_validation_pubkeys`), and tsidp or SPIRE will need their own. Anthropic's issuer is the bare string
`ccr`, with no discovery document, so use `jwks_url` with `bound_issuer`:

```sh
bao auth enable -path=claude-session jwt
bao write auth/claude-session/config \
    jwks_url="https://api.anthropic.com/v1/code/.well-known/jwks.json" \
    bound_issuer="ccr"
```

#### 4. Map claims to roles

**The environment is the role.** `aud` holds the environment's `ccpool_…` id, so each OpenBao role binds to one
environment, and you choose a trust level by picking an environment when you start a session. Then narrow by
who created the session:

| Check | Claim | Bound to |
|---|---|---|
| This environment only (rejects every other organization) | `aud` | the `ccpool_…` id (`bound_audiences`) |
| A session token, not a runner or work-order token | `ccr:role` | `session_worker` |
| Started by the owner | `/act/sub` (JSON pointer) | `user:<owner's id>` |
| Or: started by a Claude Tag channel agent (optional, a separate role) | `/act/sub` | `agent:<id>` |

```sh
bao write auth/claude-session/role/agents-read - <<'JSON'
{
  "role_type": "jwt",
  "bound_audiences": ["ccpool_..."],
  "bound_claims": { "ccr:role": "session_worker", "/act/sub": "user:..." },
  "user_claim": "sub",
  "claim_mappings": { "ccr:session_id": "session_id", "jti": "jti", "/act/sub": "creator" },
  "token_policies": ["agents-read-only"],
  "token_no_default_policy": true,
  "token_ttl": "15m",
  "token_max_ttl": "1h",
  "token_bound_cidrs": ["<hetzner04 tailnet address>/32"]
}
JSON
```

- `user_claim: sub` makes each session (`ccr:session:<id>`) its own OpenBao entity alias, and
  `claim_mappings` puts the session id, the `jti` and the creator into the audit log.
- `agents-read-only` is the read-only half of the `agents-read` split that the migration plan already lists as
  open. Don't hand a session a write-capable token on this route.
- A Claude Tag role, if wanted, is a second role on the same mount, bound to `agent:` subjects.

#### 5. Log in from a session

```sh
jwt="${CLAUDE_CODE_SESSION_ACCESS_TOKEN#sk-ant-cc-}"   # strip the prefix first
bao write -field=token auth/claude-session/login role=agents-read jwt="$jwt"
```

Then test that it fails when it should: a token from a different environment, a missing prefix strip, and a
login from another host (blocked by `token_bound_cidrs`).

#### Limits to accept for the trial

- The session JWT lives for up to 8 hours and cannot be revoked. A leaked one can log in until it expires,
  from hetzner04 only, because of the CIDR binding. Revoking the environment key stops new sessions, not
  existing tokens.
- Anything running in the session can read both tokens. Keep the policy read-only until phase 2's proxy does
  the login instead of the session.
- The feature is beta. Claim names may change, so pin only the claims listed above.

## Open questions

- Can tsidp issue tokens to tagged workloads? That decides tsidp or SPIRE for non-Claude workloads.
- Can the proxy (phase 2) log in to OpenBao on a session's behalf with the session JWT, so that the OpenBao
  token never enters the session?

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
- Self-hosted environments quickstart: https://code.claude.com/docs/en/self-hosted-environments-quickstart
- OpenBao JWT auth API: https://openbao.org/docs/api/auth/jwt/
