# ADR 0012 — Cloud agents reach `llms proxy` through a tunnel

- **Status**: Proposed
- **Date**: 2026-12-04
- **Builds on**: ADR 0011 (credential proxy), ADR 0002 (no `get`), ADR 0010 (fail-closed audit)
- **Replaces**: the draft merged by mistake as `0011-cloud-agent-broker.md` in #52. It
  was written against a checkout from before #48/#50, so it proposed a new `llms serve`
  broker that duplicated the credential proxy ADR 0011 had already accepted, and it
  reused the number 0011.

## Context

Cloud agents run in a vendor's container: Claude Code on the web, Codex cloud
tasks, Cursor background agents, the GitHub Copilot coding agent. The store,
the root key and the audit log stay on the developer's machine, so a macaroon
copied into the container has nothing to unlock
([cloud-agents.md](../cloud-agents.md) covers the workarounds available today).

ADR 0011's credential proxy already has the right shape for this. The agent
holds only a macaroon, the proxy checks it against the request it is about to
send and swaps in the real credential, and no endpoint ever returns a secret,
so ADR 0002 holds. Two things stop a cloud agent from using it:

1. **It listens on loopback only.** A cloud container cannot reach
   `127.0.0.1` on the developer's machine. `--allow-non-loopback` exists, but
   the proxy has no TLS, and ADR 0011 deliberately keeps it that way.
2. **Its trust assumptions are local.** Tokens are minted for minutes,
   revocation is `revoke-all`, and the audit log has no notion of a remote
   caller.

Platforms are meanwhile adding their own credential injection. Claude Code
cloud environments can save a "network secret" for a host; the environment's
egress proxy adds it to requests as `Authorization: Bearer …`, and the
container never sees it. The proxy already accepts the macaroon as
`Authorization: Bearer <macaroon>`, so the two fit together with no format
change.

## Decision (proposed)

**Do not add a network server to `llms`.** Keep `llms proxy` bound to loopback
and reach it from the cloud through a tunnel that terminates TLS, such as
Cloudflare Tunnel or Tailscale Funnel, running on the machine that holds the
store:

```
cloud container                       tunnel (TLS)       developer's machine                 upstream
───────────────                       ────────────       ───────────────────                 ────────
curl https://llms.example/github/…  ──▶  cloudflared  ──▶  llms proxy (127.0.0.1:8787)  ──▶  api.github.com
  Authorization: Bearer <macaroon>                        verify, audit, inject real token
  (added by the platform, never
   seen by the container)
```

- **The platform injects the macaroon, not the API key.** Save the macaroon as
  the platform's network secret for the tunnel's host. The container then
  holds no credential material at all: the platform adds the macaroon on the
  way to the proxy, and the proxy adds the real token on the way upstream. If
  the stored value leaks, it is a narrow, expiring token that works only
  through this proxy.
- **The tunnel owns TLS and exposure.** The proxy stays as ADR 0011 left it:
  loopback, no TLS server, no new listener. Turning the tunnel off takes the
  proxy off the internet. The tunnel can also put its own access policy and
  rate limits in front.
- **Narrow tokens, as for local use.** `--secret`, `--host`, `--method`,
  `--path` and the body caveats apply unchanged. The proxy already drops
  `Forwarded`, `Via` and `X-Forwarded-*` request headers, so the tunnel's
  standard forwarding headers never reach the upstream.

This works with the code as it is today, so it can be documented and tried
before any of the gaps below are closed.

## Gaps to close before recommending it

1. **Per-token revocation.** A token stored on a platform has to live for
   hours or days, not minutes, and `revoke-all` is too blunt for that.
   Add `llms revoke <token-id>`: an append-only deny-list, checked by the
   proxy on every request. This needs a per-token id first: `delegate()`
   keeps the root's `id`, so every token minted in a session shares one. A
   random `token_id` caveat added at mint time gives each token its own,
   without changing the wire format, and puts it in the audit log.
2. **Token lifetime is capped by the session.** A delegated macaroon carries
   the root session's expiry, so the developer must start a session as long
   as the longest remote token. Consider a separate long-lived root for proxy
   tokens, so a short interactive session does not cut off a cloud agent and
   a laptop `revoke-all` can stay independent of a server's.
3. **Tunnel-specific headers.** Tunnels add headers of their own (for example
   Cloudflare's `Cf-Connecting-Ip` and `Cf-Ray`), and the proxy forwards those
   upstream today. Add a configurable list of extra request headers to drop.
4. **Audit the caller.** `proxy.request` events record nothing about who
   called. Record the tunnel's client-address header, marked as untrusted, so
   forensics can tell callers apart.
5. **Rate limiting.** The proxy is a blocking, single-purpose server. Lean on
   the tunnel's rate limiting first; add a per-token request budget if needed.

## What a remote proxy cannot check

ADR 0011 already notes that `repo`, `branch`, `agent` and `who` caveats are
evaluated against the proxy's own environment, not the caller's. For a remote
caller that is a hard limit: nothing the proxy observes ties a request to one
cloud session. Binding a token to a session needs a third-party caveat
discharged by the vendor's identity token. That is the "vendor OIDC" item in
DESIGN.md, still waiting on a vendor to publish an issuer for agent sessions.
Until then, a remote token's limits are its expiry, its secret, its request
caveats, and the platform keeping the macaroon out of the container.

## Alternatives considered

- **A new `llms serve` broker** (the replaced draft). Rejected: it duplicates
  ADR 0011's proxy.
- **TLS and authentication inside `llms proxy`.** Rejected for now: it would
  put a public-facing server in a single static binary. A tunnel does this
  better and can be switched off.
- **Remote fetch into `exec --inject`.** Rejected: an endpoint that returns a
  secret is a network `get` the agent can call directly.
- **Platform injection of the real token** (no `llms` involved). Acceptable,
  and documented in cloud-agents.md, but it gives up expiry, narrowing, audit
  and revocation.

## Plan, if accepted

1. Docs: a tunnel recipe in [cloud-agents.md](../cloud-agents.md), marked
   experimental.
2. `llms revoke <id>` and the proxy deny-list.
3. Configurable extra request headers to drop.
4. Caller hints in the audit log.
5. A separate long-lived root for proxy tokens, if gap 2 bites in practice.
