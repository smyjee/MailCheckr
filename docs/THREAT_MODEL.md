# MailCheckr threat model (STRIDE-lite)

**Architecture:** a fully static site served by Cloudflare Workers static assets. No Worker script runs. The checker runs in the visitor's browser and queries one fixed upstream, Cloudflare DNS-over-HTTPS (`cloudflare-dns.com`).

**Scope:** the static front end, its security headers, and the browser-side checker. **Out of scope:** Cloudflare platform security, the owner's Cloudflare account security, and the visitor's own device and extensions.

## Assets

| Asset | Why it matters |
|---|---|
| Visitors' lookup history (which domains someone checked) | Can reveal business relationships, targets or investigations: privacy-sensitive |
| Visitors' browsers and our origin | DNS records are attacker-controlled. Rendering them unsafely would let any domain owner run script on our origin |
| Report integrity | A wrong grade or a malicious "fix" record could harm a user's email setup |
| The owner's Cloudflare quota | Only static-asset requests, which are free and unmetered on Workers static assets |

## Trust boundaries

1. **User → checker:** the typed domain and selector are untrusted.
2. **Cloudflare DoH → checker:** DNS answers are untrusted content, since anyone can publish any TXT record.
3. **Page → third parties:** only Cloudflare DoH, plus the optional Web Analytics beacon, are reachable (enforced by the CSP).

## What going static removed

v1 had a server Function, an AI endpoint and an events endpoint. v1.1 has none, which removes these threat classes entirely:
- **Server-side SSRF.** There is no server that could be steered to fetch anything.
- **Server abuse and DoS** against our compute, and the need for rate limiting. Each visitor's lookups run in their own browser, from their own IP.
- **Server logs or caches** that could capture domains.
- **Prompt injection into an AI model,** and AI cost abuse.
- **Event-endpoint spoofing** or data minimization failures.

## Threats and mitigations

| # | Threat | STRIDE | Mitigation | Verified by |
|---|---|---|---|---|
| **Requests to unexpected places (client-side SSRF)** ||||
| S1 | User input (an IP, `localhost`, an internal name or a URL) causes the page to contact an unexpected host | Info disclosure / Tampering | The checker never connects to the checked domain. Every lookup is a GET to the fixed DoH endpoint, with the name only in the `name` query parameter. Strict validation rejects IPs in every spelling (`127.1`, `0x7f.1`, `2130706433`, IPv6), single labels, ports and reserved suffixes before any lookup. | `tests/unit/domain.test.ts` › *rejects IP addresses in every spelling*, *rejects localhost, single labels and reserved suffixes*, *rejects ports, paths with credentials and odd characters* · `tests/e2e/smoke.spec.ts` › *checks a domain…* (an invalid input makes no lookups) |
| S2 | Attacker-controlled SPF `include:`/`redirect=` targets steer requests elsewhere | Tampering | Include targets are looked up only through the same DoH client. A second name check refuses anything that is not a plain DNS name (markup, macros, spaces) before it is sent. | `tests/unit/doh.test.ts` › *refuses to send malformed names upstream*, *only ever calls the fixed Cloudflare DoH endpoint…* · `tests/unit/findings.test.ts` › *keeps hostile TXT content as inert data* |
| S3 | Code or a dependency sends data to another host | Info disclosure | The CSP `connect-src` allows only `'self'`, `https://cloudflare-dns.com` and `https://cloudflareinsights.com`. The e2e test asserts that no other origin is contacted during a check. | `tests/unit/headers.test.ts` › *has a strict CSP…* · `tests/e2e/smoke.spec.ts` › *checks a domain, shows fixes…* (`otherRequests` is empty) |
| S4 | Upstream responds with a redirect | Tampering | `redirect: 'manual'`: a 3xx is treated as a failure and never followed. | `tests/unit/doh.test.ts` › *never follows redirects from the upstream* |
| S5 | MTA-STS policy files or BIMI logos fetched from the checked domain | Info disclosure | Deliberately not implemented. Only DNS records are checked, and the UI and PRD say so. | `src/core/extras.ts` (header comment) · `docs/PRD.md` › Non-goals |
| **Resource exhaustion** ||||
| A1 | A hostile domain's records trigger unbounded lookups in the visitor's browser (SPF include bombs, loops, deep chains) | Denial of service | Budget of 50 DoH queries per check. SPF depth cap of 10, at most 18 include/redirect fetches, loop detection, memoization of repeated questions. | `tests/unit/doh.test.ts` › *enforces the per-request query budget*, *memoizes identical questions…* · `tests/unit/spf.test.ts` › *caps nesting depth*, *detects include loops…*, *detects more than 10 lookups… and stops resolving*, *degrades gracefully when the query budget runs out* |
| A2 | A slow or hanging upstream freezes the check | Denial of service | 3 s timeout per query (an explicit timer race), 8 s overall deadline, at most 6 queries in flight, 64 KB response cap. | `tests/unit/doh.test.ts` › *times out slow upstream calls*, *limits concurrency*, *treats non-200, invalid JSON and oversized bodies as errors* |
| A3 | Cloudflare DNS is blocked (extension, corporate filter, outage), so the tool shows a misleading F | Tampering (integrity) | If every lookup fails, the checker shows a clear "could not reach Cloudflare DNS" error instead of a grade. Partial failures are flagged as incomplete. | `tests/unit/checker.test.ts` › *reports when Cloudflare DNS cannot be reached at all…* · `tests/e2e/smoke.spec.ts` › *explains clearly when Cloudflare DNS is blocked* |
| **Injection via DNS values** ||||
| I1 | TXT/MX content with HTML or script (`<script>`, `<img onerror>`, `"><svg onload>`) rendered in the page | Tampering / Elevation (XSS) | The UI builds DOM only through `el()`/text nodes. ESLint bans `innerHTML`, `outerHTML`, `insertAdjacentHTML` and `document.write`, and `el()` refuses `on*` attributes. A strict CSP (`script-src 'self'` plus the beacon only, no `unsafe-inline`) is the backstop. | `tests/e2e/smoke.spec.ts` › *renders hostile DNS values as inert text* · `tests/unit/headers.test.ts` › *UI code never uses HTML sinks*, *has a strict CSP…*, *pages contain no inline scripts or inline event handlers* · `eslint.config.js` |
| I2 | Malformed records corrupt parsing and produce a dangerous "fix" | Tampering | Parsers validate every tag and value. Invalid `rua` addresses are dropped, not echoed into suggested records. Suggested records are built from parsed, validated terms. | `tests/unit/dmarc.test.ts` › *flags a hostile rua as invalid…*, *rejects invalid values* · `tests/unit/spf.test.ts` › *flags ptr, macros and syntax errors* · `tests/unit/dkim.test.ts` › *reads PKCS#1 and rejects garbage* |
| I3 | Clickjacking or framing the tool | Tampering | `frame-ancestors 'none'`, `X-Frame-Options: DENY` and `frame-src 'none'`. | `tests/unit/headers.test.ts` › *has a strict CSP…* · `public/_headers` |
| I4 | A DNS answer forged in transit | Tampering | Lookups use HTTPS to Cloudflare DoH, which validates DNSSEC where the zone is signed. The report shows whether answers were validated. HSTS is set on our origin. | `tests/unit/doh.test.ts` › *parses answers… and reports the AD flag* · `tests/unit/headers.test.ts` › *sets HSTS…* |
| **Privacy** ||||
| V1 | Looked-up domains end up on MailCheckr's servers or in logs | Info disclosure | There is no server code. The domain is never sent to our origin (lookups go to Cloudflare DoH) and never put in the page URL. Observability is disabled in `wrangler.jsonc`. The checker never logs. | `tests/unit/headers.test.ts` › *deploys as static assets only, with request logging off* · `tests/unit/checker.test.ts` › *never logs the domain* · `tests/e2e/smoke.spec.ts` › *checks a domain…* (the page URL never contains the domain) |
| V2 | Cloudflare DoH learns which domains a visitor checks, along with their IP | Info disclosure | Accepted and disclosed in `docs/PRIVACY.md` and on `/privacy.html`. It is inherent to looking up DNS from the browser, and the same as the visitor's own DNS traffic. | `docs/PRIVACY.md` · `privacy.html` |
| V3 | Analytics capture domains or identities | Info disclosure | Only the optional, cookieless Web Analytics beacon. It loads only with a build-time token and no GPC/DNT, and it never sees the domain because the domain is never in the URL. `Referrer-Policy: no-referrer`. | `src/ui/analytics.ts` · `tests/unit/headers.test.ts` › *sets HSTS, nosniff, referrer and permissions policies* |
| V4 | Secrets committed to the repo | Info disclosure | There are no secrets. Build settings are public by design, and `.env*` is git-ignored, with only `.env.example` committed. | `.gitignore` · `.env.example` |
| **Repudiation** ||||
| R1 | Disputes about what the tool reported | Repudiation | Accepted. Nothing is stored. The report shows a timestamp and the raw records, so users can keep their own copy. | `src/ui/render.ts` (Technical details) |

## Residual risks and assumptions

- **Cloudflare is trusted** as the DNS resolver and as the host. A malicious resolver could return false answers. DNSSEC validation (where zones are signed) limits this.
- **A visitor's own extensions** can read or alter the page. That is outside our control.
- **The CSP allows the Web Analytics beacon,** a Cloudflare-operated script. Compromise of it is a supply-chain risk we accept, and it loads only when configured.
- **DKIM detection is heuristic.** "Not found" is presented honestly and scored with partial credit.
