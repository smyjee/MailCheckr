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

MailCheckr is a Cloudflare Pages project with Pages Functions. The core checker needs no bindings, variables or secrets. Every optional feature can be added later.

> **Where settings live.** This repo contains a `wrangler.toml`, which Cloudflare treats as the source of truth for the Pages project: fields defined in it show as read-only in the dashboard. So:
> - **Bindings** (Workers AI, Analytics Engine, KV) are switched on by uncommenting them in `wrangler.toml`, then committing.
> - **Secrets and plain-text variables**, including the build-time `VITE_*` values, are set in the dashboard under **Settings → Variables and Secrets**. Dashboard variables are available both to the build and to the Functions.
> - **`VITE_*` values are baked into the page at build time**, so changing one needs a new deployment. Never put a secret in a `VITE_*` variable: they end up in the browser bundle.

### 1. Create the Pages project

1. Go to **Cloudflare dashboard → Workers & Pages → Create application → Pages → Connect to Git**.
   - Cloudflare now leads with Workers. If you only see a Workers screen, look for the Pages option.
2. Authorize the Cloudflare GitHub app for this repository only, then select it.
3. Use these build settings:

   | Setting | Value |
   |---|---|
   | Project name | `mailcheckr` (matches `name` in `wrangler.toml`) |
   | Production branch | `main` |
   | Framework preset | None |
   | Build command | `npm run build` |
   | Build output directory | `dist` |
   | Root directory | *(empty)* |

   The build uses Node 22 from `.nvmrc` and installs from `package-lock.json`. The `functions/` folder is detected automatically.
4. Click **Save and Deploy**, then open the `*.pages.dev` URL and check `example.com`. You should get **A, 96**: it's a locked-down domain that sends no email. To confirm the security headers:
   ```bash
   curl -sI https://<your-project>.pages.dev/ | grep -iE "content-security|strict-transport|referrer"
   ```

### 2. Custom subdomain

1. Go to **Pages project → Custom domains → Set up a custom domain**, for example `mailcheckr.<your-portfolio-domain>`.
   - If that domain's DNS is on Cloudflare, the record is created for you.
   - Otherwise, add a CNAME pointing to `<your-project>.pages.dev` at your DNS host.
2. Optional: set the `VITE_SITE_URL` variable (plain text) to the full URL, for a canonical link. Then redeploy: **Deployments → latest → ⋯ → Retry deployment**.

The domain is not hard-coded anywhere.

### 3. Keep request logging off

The domain being checked is part of the `/api/check` URL. In the project settings:
- Make sure **Workers Logs / Observability is not enabled**.
- Make sure there are **no Logpush jobs**.
- Only use `wrangler pages deployment tail` for debugging, knowing it shows request URLs.

This is what lets [docs/PRIVACY.md](docs/PRIVACY.md) promise that looked-up domains are never logged.

### 4. Rate limiting (strongly recommended)

Pages Functions cannot use the Workers rate-limiting binding, so the main per-IP control is a **WAF rate-limiting rule**, which is included in the free plan.

1. Open **the zone for your custom domain → Security → WAF → Rate limiting rules → Create rule**.
2. Configure it:
   - **Expression:** `(http.host eq "mailcheckr.<your-portfolio-domain>" and starts_with(http.request.uri.path, "/api/"))`
   - **Characteristics:** IP
   - **Rate:** 20 requests per **10 seconds** (the free plan allows one rule with a 10-second period)
   - **Action:** Block, for 10 seconds
3. Add a salt for the in-code limiter's IP hashing:
   - Run `openssl rand -hex 32`.
   - Go to **Settings → Variables and Secrets → Add**, name it `RL_SALT` and choose type **Secret**.
   - Set it for Production, and Preview if you use previews. Then redeploy.

The WAF protects only the custom domain; `*.pages.dev` is not behind it. The code adds defense in depth there and everywhere else:
- **In memory, always on.** A per-isolate limit: 20 checks, 3 AI explanations and 60 events per minute.
- **KV, optional.** A shared counter if `RL_KV` is bound (step 7).
- **Rate-limiting binding.** Used if `RATE_LIMITER` is ever bound, for example when deploying as a Worker.

### 5. Optional: "Explain in more detail" (Workers AI + Turnstile)

1. **Turnstile:**
   - Go to **dashboard → Turnstile → Add widget**.
   - Add your custom subdomain as a hostname, plus `<your-project>.pages.dev` if you want it to work there.
   - Choose mode **Managed**, then copy the **site key** and the **secret key**.
2. **Workers AI binding:** in `wrangler.toml`, uncomment the AI block:
   ```toml
   [ai]
   binding = "AI"
   ```
   Commit and merge the change.
3. In **Settings → Variables and Secrets**, add:

   | Name | Type | Value |
   |---|---|---|
   | `TURNSTILE_SECRET_KEY` | Secret | the Turnstile secret key |
   | `VITE_TURNSTILE_SITE_KEY` | Plain text | the Turnstile site key (public by design) |
   | `AI_MODEL` | Plain text, optional | a Workers AI model id; default `@cf/meta/llama-3.1-8b-instruct` |

4. Redeploy. The button appears under the results.

The endpoint stays off unless both `AI` and `TURNSTILE_SECRET_KEY` are present. On the free plan, Workers AI has a daily allowance. Once it's used up, requests fail and the page keeps showing the built-in explanations.

### 6. Optional: owner-only analytics

1. **Visit counts:**
   - Go to **Analytics & Logs → Web Analytics → Add a site** and enter your subdomain.
   - Choose the **manual JavaScript snippet**. Do **not** turn on automatic injection, because that beacon ignores Global Privacy Control.
   - From the snippet, copy only the `token` value inside `data-cf-beacon`.
   - Set it as the plain-text variable `VITE_CF_BEACON_TOKEN`.

   MailCheckr injects the beacon only when this is set and the visitor sends no GPC/DNT signal.
2. **Events:**
   - In `wrangler.toml`, uncomment:
     ```toml
     [[analytics_engine_datasets]]
     binding = "ANALYTICS"
     dataset = "mailcheckr_events"
     ```
     The dataset is created on the first write.
   - Set the plain-text variable `VITE_ENABLE_EVENTS` = `true`.
   - Commit, merge and redeploy.
3. **Reading the events:**
   - Go to **My Profile → API Tokens → Create Token → Custom token**.
   - Give it only the permission **Account → Account Analytics → Read**, scoped to your account.
   - Copy your **Account ID** from the dashboard sidebar, then run:
     ```bash
     cp .env.example .env.local    # fill in CF_ACCOUNT_ID and CF_API_TOKEN_ANALYTICS_READ
     npm run analytics:report -- --days=7
     ```

The tool page shows no analytics UI.

### 7. Optional: KV for shared rate-limit counters

1. Go to **Storage & Databases → KV → Create namespace**, for example `mailcheckr-ratelimit`, and copy its ID.
2. Uncomment the `[[kv_namespaces]]` block in `wrangler.toml`, fill in the `id`, then commit and merge.

KV's free tier allows 1,000 writes a day, so with the WAF rule in place this is usually unnecessary.

### Production, Preview and final checks

- **Variables are set separately for Production and Preview.** Every branch push gets a preview URL, so set the variables for Preview too if you want features to work there. Turnstile also needs the preview hostname on the widget.
- **Bindings in `wrangler.toml` apply to both** unless you add `[env.preview]` / `[env.production]` sections. If you do, restate every binding in each section, because bindings do not inherit.
- **If Variables and Secrets is read-only** in your dashboard, define the plain-text values under `[vars]` in `wrangler.toml` instead, and set the `VITE_*` values as build variables.
- **After adding Turnstile or the beacon,** open the browser console on the live site and confirm there are no Content Security Policy violations.
- **With GPC switched on** (Brave, or Firefox's setting), confirm that no request goes to `cloudflareinsights.com`.

### Environment variables and bindings

| Name | Where to set it | Kind | Purpose |
|---|---|---|---|
| `VITE_TURNSTILE_SITE_KEY` | Dashboard variables (build) | public | Turnstile site key; empty hides the AI button |
| `VITE_CF_BEACON_TOKEN` | Dashboard variables (build) | public | Web Analytics beacon token; empty ships no beacon |
| `VITE_ENABLE_EVENTS` | Dashboard variables (build) | public | `true` sends the four allowlisted events |
| `VITE_SITE_URL` | Dashboard variables (build) | public | Optional canonical URL |
| `VITE_SOURCE_URL` | Dashboard variables (build) | public | Optional footer "Source" link |
| `TURNSTILE_SECRET_KEY` | Dashboard secrets · `.dev.vars` locally | secret | Verifies Turnstile tokens |
| `RL_SALT` | Dashboard secrets · `.dev.vars` locally | secret | Salt for hashing client IPs in rate-limit keys |
| `AI_MODEL` | Dashboard variables · `.dev.vars` locally | plain | Workers AI model id (optional) |
| `AI` | `wrangler.toml` `[ai]` | Workers AI binding | Enables `/api/explain` |
| `ANALYTICS` | `wrangler.toml` `[[analytics_engine_datasets]]` | Analytics Engine binding | Enables `/api/event` writes |
| `RL_KV` | `wrangler.toml` `[[kv_namespaces]]` | KV binding | Optional shared rate-limit store |
| `RATE_LIMITER` | Worker config only | Rate-limiting binding | Used if present; not available to Pages Functions |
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
