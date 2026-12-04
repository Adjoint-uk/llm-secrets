# Cloud agents

How to give an AI agent that runs in a vendor's cloud the use of a secret
without handing it the secret. Examples of such agents: Claude Code on the
web, Codex cloud tasks, Cursor background agents, the GitHub Copilot coding
agent.

This page covers what works **today**. Options 1–3 need nothing from `llms`
beyond what you already use. Option 4 uses the credential proxy
([`llms proxy`](PROXY.md)) from the cloud, and is experimental; the design and
its open gaps are [ADR 0012](adr/0012-cloud-agents-via-proxy.md) (proposed).

## Why `llms` can't simply run in the container

Everything `llms` needs to grant access lives on your machine:

- the encrypted store (`~/.local/share/llm-secrets/`);
- the root key that verifies every macaroon;
- the audit log.

A cloud agent's container has none of these. A macaroon is a narrowed
*permission*, not the secret, so a macaroon copied into the container has
nothing to unlock. And copying the store and its key into the container would
let the agent decrypt everything, which is the opposite of the point.

So for a cloud agent, the question becomes: **where does the privileged step
run, and who holds the secret while it does?** Four answers follow.

## Option 1: run the step on your machine (plain `llms`)

Some platforms let a cloud session run commands on a computer you own. For
example, Claude Code's Remote Control lets a cloud session work in a folder
you share from the Claude desktop app. The agent's commands then run on your
machine, where `llms` works exactly as it does locally:

```bash
# ~/.config/llm-secrets/profiles.toml on your machine
[cloudflare]
secrets = ["cloudflare_api_token"]
ttl     = "10m"

[cloudflare.env]
CLOUDFLARE_API_TOKEN = "cloudflare_api_token"
```

```bash
# What the agent runs, on your machine:
llms profile exec cloudflare -- wrangler pages deploy site --project-name my-site
```

You keep everything: the store never leaves your machine, the token is
injected only into `wrangler`'s environment, every use is in your audit log,
and `llms revoke-all` stops it at once.

**Use it when** the platform offers it and your machine (or a server you
control, if the platform supports serving from one) is online for the
agent's run.

## Option 2: platform credential injection

Some platforms can add a credential to the agent's outgoing requests
themselves, so the container never sees it. In Claude Code cloud
environments these are called **network secrets**:

- You save a secret for one host (e.g. `api.cloudflare.com`) in a secure form
  or in the environment's settings. You type it in; the agent never sees it.
- The environment's network proxy adds it as a request header (for example
  `Authorization: Bearer …`) to HTTPS requests to that host.
- It is stored on the environment, so every session that uses the environment
  can use it, including other people's sessions if the environment is shared.

This honours the rule `llms` is built on: the agent uses the credential, but
it can never print it. What you give up compared with `llms`:

| | `llms` | Platform injection |
|---|---|---|
| Expiry | Minutes, per grant | None, until you delete it |
| Narrowing | Per secret, repo, branch, agent | Per host only |
| Audit | Every access, in your log | Whatever the platform shows |
| Revocation | `revoke-all`, instant | Delete it by hand |
| Where it's stored | Your machine | The platform |

So make the token itself carry the limits the platform can't:

- **Least privilege at the issuer.** Create a token that can do only this job
  (for Cloudflare: Pages Edit on the account, DNS Edit on one zone), not your
  general-purpose key.
- **An expiry at the issuer.** Most providers let a token expire. Use it.
- **A dedicated token per platform**, so you can revoke one without breaking
  the others.
- **Keep the original in `llms`.** Store the token in `llms` too
  (`llms set cloudflare_api_token`), so your own machine keeps using it
  through `llms` and the copy on the platform is the only one outside it.

**Use it when** the agent needs to call an HTTPS API directly and you accept
a static, narrowly scoped token living on the platform.

## Option 3: move the privileged step into CI

Let the agent do the unprivileged part (write the code, open a pull request)
and let a workflow do the privileged part (deploy, publish) with CI secrets.
In GitHub Actions, secrets are write-only: workflows can use them, but no one,
including the agent, can read them back.

```yaml
# .github/workflows/deploy.yml (sketch)
on:
  push:
    branches: [main]
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: cloudflare/wrangler-action@v3
        with:
          apiToken: ${{ secrets.CLOUDFLARE_API_TOKEN }}
          accountId: ${{ secrets.CLOUDFLARE_ACCOUNT_ID }}
          command: pages deploy site --project-name my-site
```

The human review of the pull request becomes the approval for the privileged
step. **Use it when** the privileged step is repeatable (deploys, releases)
rather than exploratory.

## Option 4 (experimental): `llms proxy` behind a tunnel

The credential proxy ([PROXY.md](PROXY.md), ADR 0011) already keeps the
secret out of the agent: the agent sends a macaroon, and the proxy checks it,
swaps in the real credential and forwards the request. It listens on loopback
only, so a cloud agent reaches it through a tunnel that terminates TLS on
your machine (or on a server holding your store).

```bash
# On the machine with your store. proxy.toml declares the services (see PROXY.md).
llms session-start --ttl 24h        # remote tokens can't outlive the session
llms proxy serve                    # 127.0.0.1:8787, loopback only

# In another terminal: publish it over HTTPS. A quick, throwaway Cloudflare tunnel:
cloudflared tunnel --url http://127.0.0.1:8787
# prints https://<random>.trycloudflare.com. Use a named tunnel for a stable hostname.

# Mint a narrow token for the cloud agent.
llms macaroon mint --secret github_token --ttl 8h \
    --method GET --path '/repos/adjoint-uk/*'
```

Then, in the cloud agent's environment, save that macaroon as the platform's
credential for the tunnel's host. In Claude Code cloud environments that is a
network secret for `<random>.trycloudflare.com`, sent as a Bearer token. The
agent calls the proxy with no credential of its own:

```bash
curl https://<random>.trycloudflare.com/github/repos/adjoint-uk/llm-secrets
```

The platform adds the macaroon on the way to the proxy, and the proxy adds
the real token on the way to GitHub. The container never holds either.

**Why it's experimental** ([ADR 0012](adr/0012-cloud-agents-via-proxy.md)
lists the gaps):

- A token stored on a platform lives for hours, and today the only way to
  revoke one early is `revoke-all`, which cancels every token.
- Tokens can't outlive the `llms` session they were minted in.
- Tunnel-specific headers (e.g. `Cf-Connecting-Ip`) are passed to the
  upstream, and the audit log doesn't record who called.
- `agent`, `repo` and `branch` caveats are checked against the proxy's
  environment, not the caller's, so they don't bind a token to one cloud
  session. Rely on `--secret`, expiry and the request caveats.
- Your proxy is now reachable from the internet, guarded only by the
  macaroon. Stop the tunnel when you're done, and use the tunnel's own access
  rules where it has them.
- It only helps for tools whose requests you can point at the proxy URL.

## What not to do

- **Don't put the secret in a plain environment variable on the cloud
  environment.** Every process in the container can read it, the agent can
  print it into its transcript, and it lives as long as you leave it there.
  That is exactly what `llms` exists to prevent.
- **Don't paste secrets into the chat.** Transcripts are stored by the
  provider.
- **Don't export a macaroon into the container and expect it to work.** With
  no store and no root key there, it unlocks nothing.
- **Don't build a "send a macaroon, get the secret back" endpoint.** The agent
  can call it directly and print the answer; it is a network `get`. A remote
  design has to *use* the secret on the agent's behalf instead of returning
  it, which is what `llms proxy` does (option 4).

## Choosing

| Situation | Use |
|---|---|
| The platform can run commands on your machine | Option 1, plain `llms` |
| The agent must call an HTTPS API itself | Option 2, with a narrow, expiring token |
| The step is a deploy or release | Option 3, CI secrets behind a pull request |
| You want `llms`' narrowing and audit from the cloud | Option 4, experimental |

## Coming next

[ADR 0012](adr/0012-cloud-agents-via-proxy.md) proposes closing option 4's
gaps: per-token revocation (`llms revoke <id>`), dropping tunnel-specific
headers, recording the caller in the audit log, and tokens that can outlive an
interactive session. With those, option 4 becomes the recommended way to give
cloud agents expiry, narrowing, audit and revocation.
