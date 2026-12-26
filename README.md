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

```
Browser (static Vite + TypeScript, no framework)
   │  GET /api/check?domain=example.com[&selector=s1]
   ▼
Cloudflare Pages Function ──────────► https://cloudflare-dns.com/dns-query   (the ONLY upstream)
   │  validate → rate-limit → look up (≤50 queries, 3 s timeouts, 8 s deadline)
   │  → parse → score → templated findings
   ▼
JSON report (no-store) → rendered with textContent only

Optional:
  POST /api/explain  Turnstile + rate limit → Workers AI (public records + findings only) → plain text
  POST /api/event    4 allowlisted events → Workers Analytics Engine (owner-only)
```

- **The checker logic is pure TypeScript** (`src/core/`), shared by the browser (for identical domain validation) and the Function.
- **It never fetches the domain being checked**, or any URL built from user input. Every lookup is a DoH JSON query to one fixed endpoint.
- **It works fully without AI.** All explanations are deterministic templates. AI is an opt-in extra behind a button.

## Security and privacy

- **Strict domain validation** is the same on client and server: punycode for IDN; rejects IPs in every spelling, `localhost`, single labels and reserved suffixes (`.local`, `.internal`, `.arpa`, …).
- **One fixed upstream.** There are per-request caps on queries and SPF recursion, and a timeout on every call.
- **Rate limits** come from a Cloudflare WAF rule (recommended), plus layered in-code limits.
- **Turnstile** guards the AI endpoint.
- **A strict CSP** allows no inline scripts and only Turnstile and the analytics beacon as third parties. The site also sets HSTS, `nosniff`, `Referrer-Policy: no-referrer`, a restrictive `Permissions-Policy` and `frame-ancestors 'none'`.
- **DNS values are untrusted.** They are rendered only as text, and sent to the AI only as escaped JSON data, with instructions to treat them as data.
- **Looked-up domains are never logged or stored**, results are not cached, and the domain is never put in the page URL. See [docs/PRIVACY.md](docs/PRIVACY.md).

## Local development

Requirements: Node 20 or later (the repo pins 22 in `.nvmrc`).

```bash
npm install
npm run dev          # front end only, at http://localhost:5173 (no API)
npm run dev:full     # build + `wrangler pages dev dist`: front end and Functions at http://localhost:8788
```

`dev:full` performs real lookups through Cloudflare DoH. To try the optional features locally:

```bash
cp .dev.vars.example .dev.vars      # server-side secrets for wrangler (git-ignored)
cp .env.example .env.local          # build-time VITE_* settings (git-ignored)
```

Cloudflare publishes Turnstile test keys that always pass: site key `1x00000000000000000000AA`, secret `1x0000000000000000000000000000000AA`. To use Workers AI locally, run `npx wrangler pages dev dist --ai=AI`. This uses your Cloudflare account and is billed as normal Workers AI usage.

> `wrangler pages dev` prints request URLs, including `?domain=`, to your own terminal. That is local only, but worth knowing.

## Tests

```bash
npm run lint        # ESLint (also bans innerHTML-style sinks)
npm run typecheck   # tsc for the browser code and, separately, for the Functions (Workers types)
npm test            # Vitest: unit + Function tests, offline, using recorded-shape DoH JSON fixtures
npm run test:e2e    # Playwright smoke test (chromium, --trace off), API mocked from fixtures
npm run check       # lint + typecheck + unit tests
```

- **No test touches the network.** Fixtures in `tests/fixtures/doh/` are hand-curated in the exact `application/dns-json` shape Cloudflare returns, covering a well-configured domain, a typical weak small-business setup, a broken one, SPF over the lookup limit, a parked domain, edge cases and hostile TXT content.
- **The first Playwright run needs a browser:** `npx playwright install chromium`.
- **To regenerate the README screenshots:** `SCREENSHOTS=1 npx playwright test screenshots --trace off`.

## Deploying to Cloudflare (free tier)

MailCheckr is a Cloudflare Pages project with Pages Functions. Everything below fits the free plan, and every optional feature can be skipped.

### 1. Create the Pages project

1. Cloudflare dashboard → **Workers & Pages** → **Create** → **Pages** → **Connect to Git**, and pick this repository.
2. Build settings:
   - Framework preset: **None**
   - Build command: `npm run build`
   - Build output directory: `dist`
   - Node version: picked up from `.nvmrc` (22)
3. Deploy. The checker works at this point with no bindings or variables.

`wrangler.toml` declares `pages_build_output_dir` and holds commented-out binding examples. Bindings can be set there or in the dashboard.

### 2. Custom subdomain

**Pages project → Custom domains → Set up a domain**, for example `mailcheckr.<your-portfolio-domain>`. The domain is not hard-coded anywhere. Set the `VITE_SITE_URL` build variable if you want a canonical link.

### 3. Rate limiting (recommended)

Pages Functions cannot use the Workers rate-limiting binding today, so the main per-IP control is a **WAF rate-limiting rule**, which is included in the free plan:

**Your zone → Security → WAF → Rate limiting rules → Create rule**

- If incoming requests match: *URI Path* starts with `/api/`
- With the same characteristics: *IP*
- When rate exceeds: e.g. 20 requests per 10 seconds
- Then: *Block* for 10 seconds

The code adds defense in depth:
- **In memory, always on.** A per-isolate limit: 20 checks, 3 AI explanations and 60 events per minute.
- **KV, optional.** A shared counter, if you bind a KV namespace as `RL_KV`.
- **Rate-limiting binding.** Used if you ever bind `RATE_LIMITER`, for example when deploying as a Worker.

KV's free tier allows 1,000 writes a day, so KV-backed limiting suits low-traffic deployments.

### 4. Keep request logging off

The domain being checked is part of the `/api/check` URL. Leave **Workers Logs / Logpush** switched off for this project, and only use `wrangler pages deployment tail` for debugging, knowing it shows request URLs. This is what lets [docs/PRIVACY.md](docs/PRIVACY.md) promise that looked-up domains are never logged.

### 5. Optional: "Explain in more detail" (Workers AI + Turnstile)

1. **Turnstile:** dashboard → **Turnstile** → **Add widget**, with your subdomain as the hostname and mode *Managed*. Copy the site key and the secret key.
2. **Pages project → Settings → Bindings → Add → Workers AI**, variable name `AI`.
3. **Pages project → Settings → Variables and secrets:**
   - `TURNSTILE_SECRET_KEY` (Secret)
   - `AI_MODEL` (optional, plain text; default `@cf/meta/llama-3.1-8b-instruct`)
4. Build variable `VITE_TURNSTILE_SITE_KEY` = the site key. Redeploy so the button appears.

### 6. Optional: owner-only analytics

1. **Visit counts:** dashboard → **Analytics & Logs → Web Analytics → Add a site**. Choose the **manual JavaScript snippet** (not automatic injection, which would ignore Global Privacy Control), copy the `token` value from the snippet, and set the build variable `VITE_CF_BEACON_TOKEN`. MailCheckr injects the beacon only when this is set and the visitor sends no GPC/DNT signal.
2. **Events:** **Pages project → Settings → Bindings → Add → Analytics Engine**, variable name `ANALYTICS`, dataset `mailcheckr_events`. Set the build variable `VITE_ENABLE_EVENTS=true`.
3. **Reading the events:** create an API token with only **Account Analytics: Read**, put it and your account ID in `.env.local` (see `.env.example`), and run `npm run analytics:report -- --days=30`.

The tool page shows no analytics UI.

### Environment variables and bindings

| Name | Where | Kind | Purpose |
|---|---|---|---|
| `VITE_TURNSTILE_SITE_KEY` | Pages build variables | public | Turnstile site key; empty hides the AI button |
| `VITE_CF_BEACON_TOKEN` | Pages build variables | public | Web Analytics beacon token; empty ships no beacon |
| `VITE_ENABLE_EVENTS` | Pages build variables | public | `true` sends the four allowlisted events |
| `VITE_SITE_URL` | Pages build variables | public | Optional canonical URL |
| `VITE_SOURCE_URL` | Pages build variables | public | Optional footer "Source" link |
| `TURNSTILE_SECRET_KEY` | Pages secrets / `.dev.vars` | secret | Verifies Turnstile tokens |
| `RL_SALT` | Pages secrets / `.dev.vars` | secret | Salt for hashing client IPs in rate-limit keys |
| `AI_MODEL` | Pages variables / `.dev.vars` | plain | Workers AI model id (optional) |
| `AI` | Pages binding | Workers AI | Enables `/api/explain` |
| `ANALYTICS` | Pages binding | Analytics Engine | Enables `/api/event` writes |
| `RL_KV` | Pages binding | KV namespace | Optional shared rate-limit store |
| `RATE_LIMITER` | Worker binding | Rate limiting | Used if present (not available to Pages Functions today) |
| `CF_ACCOUNT_ID` | `.env.local` | local only | For `scripts/analytics-report.mjs` |
| `CF_API_TOKEN_ANALYTICS_READ` | `.env.local` | local only, secret | Read-only token for the report |
| `AE_DATASET` | `.env.local` | local only | Dataset name (default `mailcheckr_events`) |

`.dev.vars` and `.env*` are git-ignored. Only the `.example` versions are committed.

## Fitting into a portfolio site

Each page has empty `#site-header` and `#site-footer` slots (`data-slot="portfolio-header"` / `"portfolio-footer"`) for a shared header and footer. The tool's own bar and footer are self-contained, so it also works on its own. Brand colors are CSS variables in `src/styles.css`:
- **Light:** white and cobalt `#006FB9`, with `#0096C7` for large text and accents only.
- **Dark:** black and greys with terminal green `#4AF626`.

## Project layout

```
src/core/        pure checker logic: domain validation, SPF/DMARC/DKIM/MX/extras, scoring, findings, report
src/dns/doh.ts   DoH client: fixed upstream, query budget, timeouts, concurrency limit
src/ui/          DOM rendering (text nodes only), theme, copy, Turnstile, analytics
functions/api/   check.ts, explain.ts, event.ts (Pages Functions)
functions/_lib/  env types, rate limiting, Turnstile, response helpers
public/_headers  security headers
tests/           unit, Function and e2e tests, DoH fixtures
scripts/         analytics-report.mjs
docs/            PRD, threat model, privacy, screenshots
```
