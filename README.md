# MailCheckr

**Can someone send email pretending to be your business?** MailCheckr checks a domain's email-authentication DNS records, scores how well it is protected against spoofing (0–100 and a letter grade), and explains every problem in plain English, with a **copy-paste DNS record** for each fix.

It is written for a small-business owner, not a DNS engineer. The raw records are still there, behind a "Technical details" toggle.

![Results for a domain with weak protection: grade D, a list of fixes with copy-paste DNS records, and a score breakdown](docs/screenshots/results-light.png)

<details>
<summary>More screenshots: dark mode and mobile</summary>

![Results in dark mode](docs/screenshots/results-dark.png)
![Mobile view in dark mode, grade F](docs/screenshots/mobile-dark.png)

</details>

## Why this matters

Email spoofing, where someone sends mail that looks like it came from your domain, is behind a large share of phishing, invoice fraud and business email compromise. The defenses (SPF, DKIM and DMARC) have been standard for years, but they live in DNS, use dense syntax, and fail silently. Most small businesses have them missing, half set up, or stuck in "monitor only" mode, and existing checkers mostly answer with jargon and raw records.

MailCheckr is a product exercise in turning a technical security check into something a non-expert can act on in five minutes:

- **One number and a letter**, with a breakdown that shows exactly where every point came from.
- **Plain-English findings**, ordered by what to fix first: what we found, why it matters, and what to do.
- **The exact record to paste** (Host, Type, Value) with copy buttons. Where you already have a record, the fix rewrites it and keeps your existing settings.
- **A safe rollout path** for DMARC (none → quarantine → reject), so following the advice never blocks your own email.
- **Honesty about limits.** For example, DKIM "not found" can mean you use a selector we didn't guess.

The product thinking is written up in [docs/PRD.md](docs/PRD.md), and the security design in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## What it checks

| Check | What we look at |
|---|---|
| **MX** | Present? A null MX (`0 .`) for domains that receive no email? Provider detection (Google Workspace, Microsoft 365, Zoho, Fastmail, Proton, iCloud) for tailored fixes. |
| **SPF** | Exactly one `v=spf1` record. The `all` qualifier (`-all` good, `~all` OK, `?all`/`+all`/missing bad). Recursive `include`/`redirect` lookup count against the limit of 10. Void lookups (more than 2 fails). Deprecated `ptr`. Syntax errors. Include loops. Capped depth and total queries. |
| **DMARC** | Exactly one record at `_dmarc`. `p`, `sp`, `pct`, `rua`, `adkim`/`aspf`. Where you are on the none → quarantine → reject path. |
| **DKIM** | Probes 24 common selectors plus any selector you enter. Key type, RSA key length (under 1024 weak, 2048+ good), revoked keys (empty `p=`), test mode. |
| **Extras** (lower weight) | MTA-STS and TLS-RPT records, BIMI, and DNSSEC (the resolver's AD flag). |

If a domain sends no email, MailCheckr recognizes it and recommends the three-record lockdown: null MX, `v=spf1 -all` and DMARC `p=reject`.

**Scoring:** SPF 30 · DMARC 35 · DKIM 20 · MX 5 · Extras 10. Grades: A 90+, B 80+, C 65+, D 50+, F below 50. The score is capped at 64 without an enforced DMARC policy, and at 49 if SPF ends in `+all`. The full rubric is in [docs/PRD.md](docs/PRD.md#scoring-rubric).

## How it works

MailCheckr is a **fully static site**: there is no server code at all.

```
Visitor's browser
  │  1. validate the domain (strict, see below)
  │  2. query public DNS records directly:
  ├──────────────► https://cloudflare-dns.com/dns-query   (the ONLY place lookups go)
  │  3. parse → score → plain-English findings, all locally
  ▼
Results rendered with textContent only

Cloudflare Workers static assets: serves index.html, JS, CSS and _headers. No Worker script runs.
```

- **The checker logic is pure TypeScript** (`src/core/`) and runs in the browser. Lookups use Cloudflare's public DNS-over-HTTPS JSON API, which allows browser requests (CORS).
- **MailCheckr's own site never receives the domain.** It only serves static files, and the domain is never put in the page URL.
- **It never fetches the domain being checked,** or any URL built from user input. Every lookup is a DoH query to one fixed endpoint, with the name passed only as a query parameter.
- **Every explanation is a deterministic template:** no AI, no third-party calls.

## Security and privacy

- **Strict domain validation:** punycode for IDN; rejects IPs in every spelling, `localhost`, single labels and reserved suffixes (`.local`, `.internal`, `.arpa`, …).
- **One fixed upstream:**
  - per-check caps on queries (≤ 50) and SPF recursion (depth 10, ≤ 18 include fetches)
  - a 3 s timeout on every lookup and an 8 s deadline overall
  - redirects are never followed
- **Strict CSP:** no inline scripts. `script-src` allows only our bundle and the optional Web Analytics beacon, and `connect-src` allows only Cloudflare DoH and the analytics endpoint. The site also sets HSTS, `nosniff`, `Referrer-Policy: no-referrer`, a restrictive `Permissions-Policy` and `frame-ancestors 'none'`.
- **DNS values are untrusted:** they are rendered only as text, and ESLint bans HTML sinks.
- **No server, so nothing to log or store.** Observability is disabled in `wrangler.jsonc`. Cloudflare DoH does see the names looked up and the visitor's IP, as any DNS resolver does, and this is disclosed. See [docs/PRIVACY.md](docs/PRIVACY.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Local development

Requirements: Node 20 or later (the repo pins 22 in `.nvmrc`).

```bash
npm install
npm run dev          # http://localhost:5173, with real lookups to Cloudflare DoH
npm run preview:cf   # build + `wrangler dev`: serves dist/ exactly as Cloudflare will, with _headers applied
```

Optional build-time settings go in `.env.local` (git-ignored; see `.env.example`). All of them are public by design, because they end up in the browser bundle.

## Tests

```bash
npm run lint        # ESLint (also bans innerHTML-style sinks)
npm run typecheck   # tsc
npm test            # Vitest, offline, using recorded-shape DoH JSON fixtures
npm run test:e2e    # Playwright smoke tests (chromium, --trace off)
npm run check       # lint + typecheck + unit tests
```

- **Unit tests never touch the network.** Fixtures in `tests/fixtures/doh/` are hand-curated in the exact `application/dns-json` shape Cloudflare returns. They cover a well-configured domain, a typical weak small-business setup, a broken one, SPF over the lookup limit, a parked domain, edge cases and hostile TXT content.
- **The e2e tests run the real checker in the browser** and answer its Cloudflare DoH requests from the same fixtures. They also assert that nothing else is contacted, and cover the case where Cloudflare DNS is blocked.
- **The first Playwright run needs a browser:** `npx playwright install chromium`.
- **To regenerate the README screenshots:** `SCREENSHOTS=1 npx playwright test screenshots --trace off`.

## Deploying to Cloudflare (free tier)

MailCheckr deploys exactly like a plain static site: Cloudflare Workers with static assets and no Worker script. `wrangler.jsonc` holds the whole configuration. There are no bindings or secrets, and nothing to rate-limit, because all the work happens in visitors' browsers.

### 1. Deploy

```bash
npx wrangler login      # once, opens your browser
npm run deploy          # builds, then `wrangler deploy`
```

The first deploy creates a Worker called `mailcheckr`. Wrangler prints its URL, `https://mailcheckr.<your-subdomain>.workers.dev`. Open it and check `example.com`: you should get **A, 96**, because it's a locked-down domain that sends no email.

To deploy on every push instead, use **Workers & Pages → mailcheckr → Settings → Build → Connect** (Workers Builds), with build command `npm run build` and deploy command `npx wrangler deploy`.

### 2. Custom subdomain

**Workers & Pages → mailcheckr → Settings → Domains & Routes → Add → Custom domain**, for example `mailcheckr.<your-portfolio-domain>`. The domain must be on Cloudflare, and DNS and the certificate are set up automatically. The domain is not hard-coded anywhere. Optionally, set `VITE_SITE_URL` in `.env.local` before deploying, for a canonical link.

### 3. Optional: visit counts (Cloudflare Web Analytics)

1. **Analytics & Logs → Web Analytics → Add a site**, then choose the **manual JavaScript snippet**. Do not turn on automatic injection, because that beacon ignores Global Privacy Control.
2. Copy only the `token` value from the snippet's `data-cf-beacon` attribute.
3. Put `VITE_CF_BEACON_TOKEN=<token>` in `.env.local` (or in the Workers Builds build variables), then redeploy.

MailCheckr loads the beacon only when the token is set and the visitor sends no GPC/DNT signal. The tool page shows no analytics UI.

### 4. Check the live site

```bash
curl -sI https://mailcheckr.<your-portfolio-domain>/ | grep -iE "content-security|strict-transport|referrer"
```

Then open the browser console on the live site and run a check. There should be no Content Security Policy errors, and the only outside requests should go to `cloudflare-dns.com` (plus `cloudflareinsights.com` if analytics is on).

### Build-time settings

| Name | Purpose |
|---|---|
| `VITE_CF_BEACON_TOKEN` | Web Analytics beacon token. Empty ships no beacon |
| `VITE_SITE_URL` | Optional canonical URL |
| `VITE_SOURCE_URL` | Optional footer "Source" link |

All three are public (they end up in the JavaScript bundle). There are no secrets. `.env*` files are git-ignored, and only `.env.example` is committed.

## Fitting into a portfolio site

Each page has empty `#site-header` and `#site-footer` slots (`data-slot="portfolio-header"` / `"portfolio-footer"`) for a shared header and footer. The tool's own bar and footer are self-contained, so it also works on its own. Brand colors are CSS variables in `src/styles.css`:
- **Light:** white and cobalt `#006FB9`, with `#0096C7` for large text and accents only.
- **Dark:** black and greys with terminal green `#4AF626`.

## Project layout

```
src/core/        pure checker logic: domain validation, SPF/DMARC/DKIM/MX/extras, scoring, findings, report
src/dns/doh.ts   DoH client: fixed upstream, query budget, timeouts, concurrency limit
src/ui/          browser checker, DOM rendering (text nodes only), theme, copy, analytics beacon
public/_headers  security headers
wrangler.jsonc   Workers static-assets config (no Worker script, observability off)
tests/           unit and e2e tests, DoH fixtures
docs/            PRD, threat model, privacy, screenshots
```
