# llm-secrets home page

The landing page for llm-secrets, served at **https://llms.adjoint.uk**.

It is a single self-contained static file: `index.html` with all CSS and JS
inline, no build step and no external requests (the CSP in `_headers` enforces
that). Edit it directly; a feature PR updates the page in the same change.

## Hosting: Cloudflare Pages

The page is served from the Cloudflare Pages project `llms` (a Direct Upload
project, not Git-connected). It replaces the old GitHub Pages site on the
`gh-pages` branch, which pointed at `secrets.adjoint.uk`.

`.github/workflows/site.yml` uploads `site/` (minus this README) on every push
to `main` that touches `site/`, and can be run by hand from the Actions tab
(**Website → Run workflow**). It needs two repository secrets:
`CLOUDFLARE_API_TOKEN` (a token with *Cloudflare Pages: Edit*) and
`CLOUDFLARE_ACCOUNT_ID`.

The custom domain `llms.adjoint.uk` is attached to the project, with a proxied
CNAME to `llms.pages.dev` on the adjoint.uk zone.

To deploy by hand: `npx wrangler pages deploy site --project-name=llms --branch=main`
with `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` set.

This follows the same pattern as cross-control (`cross-control.adjoint.uk`):
one product, one `<product>.adjoint.uk` subdomain, one `site/` folder.
