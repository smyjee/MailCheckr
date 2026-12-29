# MailCheckr: product requirements

**Status:** v1.1, fully static · **Owner:** product (security) · **Last updated:** December 2026

## 1. Problem

Email spoofing is cheap and effective. Anyone can send a message with your domain in the From line, and unless your domain publishes SPF, DKIM and DMARC records, and publishes them correctly, receiving mail servers have no reliable way to reject it. Spoofed mail drives phishing, fake invoices and payment-redirection fraud against a business's own customers and staff.

The protections are free, but small businesses rarely get them right:

- **The records live in DNS,** which most owners never touch, often managed by whoever set up the website years ago.
- **The syntax is dense and unforgiving.** One stray space, a second SPF record or an eleventh DNS lookup silently breaks everything.
- **The safest end state (DMARC `p=reject`) can block your own email** if you jump to it too fast, so people stop at `p=none` (monitor only) and stay there.
- **Existing checkers are built for DNS engineers.** They print raw records and RFC error codes, and leave the owner to work out what to type into their DNS dashboard.

The gap is not information but **actionability**.

## 2. Users

| Persona | Situation | What they need |
|---|---|---|
| **Small-business owner** (primary) | Runs a 2–50 person company on Google Workspace or Microsoft 365. Heard about "DMARC" from their bank, insurer, or a Gmail/Yahoo sender-requirements email. Not technical. | "Am I OK? If not, what exactly do I paste, and where?" |
| **Office manager / generalist IT** | Has DNS access and follows instructions well, but isn't an email specialist. | Copy-paste records, a safe order to apply them, confidence that nothing breaks. |
| **Freelancer or agency helping a client** | Sets up domains for several clients. | A shareable, plain-English report to justify the work, and quick verification afterwards. |
| **Security-curious engineer** (secondary) | Wants the raw details. | Technical details: raw records, SPF include tree, lookup counts, DKIM selectors tried. |

## 3. Goals and non-goals

### Goals
1. **Answer "how protected am I?" in under 10 seconds** with a score, a grade and one plain sentence.
2. **For every problem, give the exact DNS record to add or replace** (Host, Type, Value) with copy buttons, preserving the user's existing settings where possible.
3. **Make the score transparent.** Every point is explained in a breakdown, and the rubric is public (below).
4. **Guide a safe rollout** (DMARC none → quarantine → reject), so following the advice never blocks legitimate email.
5. **Be private and safe by design:**
   - no server of our own: the check runs in the visitor's browser
   - no accounts, no storage of looked-up domains, no cookies
   - only one fixed upstream (Cloudflare DNS-over-HTTPS)
   - nothing fetched from the checked domain
6. **Explain everything with deterministic templates,** with no AI and no third-party calls beyond DNS.
7. **Deploy as simply as a static site:** free on Cloudflare Workers static assets, with no bindings, secrets or server code.

### Non-goals (v1)
- Sending test emails or analysing message headers.
- Fetching anything from the checked domain: the MTA-STS policy file, BIMI logos, websites. These are deliberately out of scope for SSRF safety, and the tool says so where relevant.
- Parsing DMARC aggregate reports, or monitoring over time (no accounts, no storage).
- Editing DNS on the user's behalf through registrar APIs.
- Checking blocklists, deliverability or sending reputation.
- Organizational-domain DMARC fallback via the Public Suffix List (roadmap).
- AI-written explanations and server-side event analytics. Both were in v1 and removed in v1.1 to keep the tool fully static (see Decision log).

## 4. User stories

| # | As a… | I want to… | So that… | Acceptance |
|---|---|---|---|---|
| 1 | business owner | type my domain (or paste my email or website address) and get a grade | I know quickly whether I have a problem | Accepts `you@biz.com` and `https://biz.com/x`; shows grade, score and summary; results heading is focused and announced |
| 2 | business owner | see problems ordered by importance in plain English | I fix the most important thing first | Findings sorted Fix now → Improve → Optional → Good; each has what / why / what to do |
| 3 | office manager | copy the exact record to paste into my DNS dashboard | I don't make typos | Host, Type and Value each have a copy button. Replacement records keep existing tags. Full name shown where the host is relative |
| 4 | business owner on `p=none` | know the next safe step | I can enforce without blocking my own mail | The `p=none` finding offers the `p=quarantine` record and explains the path to `reject` |
| 5 | owner with several SPF records | get one merged record | SPF stops being broken | Combined record without `+all`; told to delete the others |
| 6 | owner of an unused domain | lock it down | spammers can't abuse it | Non-sending domains are recognized; the three-record recipe is offered; DKIM and inbound extras are marked "not needed" |
| 7 | user with a custom DKIM selector | enter it | the check finds my key | The optional selector field is probed first; "not found" is reported honestly |
| 8 | engineer | see raw records and the SPF include tree | I can verify the tool's reasoning | "Technical details" toggle with raw lookups, SPF tree, lookup and void counts, selectors tried |
| 9 | privacy-conscious visitor | know what happens to my lookup | I trust the tool | Privacy note under the form; a privacy page; no cookies; GPC/DNT honored |
| 10 | keyboard / screen-reader user | use the whole tool | I'm not excluded | Native controls, visible focus, skip link, `role=status` live region, labelled tables, AA contrast in both themes |

## 5. Success metrics

The tool collects no product events: with no server, there is nowhere private to send them. The only telemetry is optional, cookieless visit counts from Cloudflare Web Analytics. So most metrics are measured through moderated tests and owner spot checks, not analytics. That is a deliberate privacy trade-off (see Decision log).

| Metric | How it is measured | Target (first 3 months) |
|---|---|---|
| **Reach** | Monthly visits (Web Analytics) | Tracked, no target |
| **Actionability** (north star) | In moderated tests: share of non-technical users who copy and apply at least one fix | ≥ 4 of 5 participants |
| **Comprehension** | In moderated tests: users can say in their own words why their worst finding matters | ≥ 4 of 5 participants |
| **Reliability** | Spot checks: checks returning a complete (not partial) result | ≥ 98% |
| **Speed** | Time from clicking "Check" to results, on a typical connection | ≤ 3 s at the median |
| **Guardrail: cost** | Stays on the Cloudflare free tier with zero server code | 100% |

**Qualitative:** five non-technical users can fix their worst finding without help, in a moderated test.

## 6. Scoring rubric

The implementation is `src/core/score.ts`, and `tests/unit/score.test.ts` pins it. The two must change together.

| Area | Max | How points are earned |
|---|---:|---|
| **SPF** | 30 | No record, multiple records, or `+all` → 0. Record exists but receivers treat it as broken (syntax error, >10 lookups, >2 void lookups, loop) → 5. Otherwise: valid record **10** + ending **15** for `-all` / **12** for `~all` / **3** for `?all` or no `all` + **3** with no void lookups (1 with 1–2) + **2** without deprecated `ptr`. |
| **DMARC** | 35 | No record, multiple records, or lookup failure → 0. Policy **8** for `none`, **20** for `quarantine`, **28** for `reject`. Below `pct=100`, enforcement scales: 8 + (policy − 8) × pct/100. Then **+4** with a `rua` report address, **+3** unless `sp` is weaker than `p`, **−5** if the record has errors. |
| **DKIM** | 20 | Best usable key: **20** for RSA ≥ 2048 or Ed25519, **12** for RSA 1024–2047, **4** for RSA < 1024. **−2** in test mode (`t=y`). Nothing found or only revoked keys → **5** (benefit of the doubt, since selectors cannot be listed). A non-sending domain → **20** (not needed). |
| **MX** | 5 | Valid MX or a correct null MX → **5**. No MX → **3** if non-sending, **2** otherwise. Invalid or unreadable → 0. |
| **MTA-STS** | 3 | DNS record present and valid (or domain receives no mail). |
| **TLS-RPT** | 2 | Record present and valid (or domain receives no mail). |
| **BIMI** | 2 | Record present and valid (or domain sends no mail). |
| **DNSSEC** | 3 | The resolver returned validated answers (AD flag). |
| **Total** | **100** | |

**Caps** keep the grade honest about spoofability:
- **No enforced DMARC** (policy `none`, no record, more than one record, or `pct=0`): the score is capped at **64**, so grade D at best, because anyone can still spoof the domain.
- **SPF `+all`:** the score is capped at **49** (F), because the whole internet is authorized to send as you.

**Grades:** A ≥ 90 · B ≥ 80 · C ≥ 65 · D ≥ 50 · F < 50.

**A domain is treated as non-sending** when it has a null MX, or no MX and an SPF record of exactly `v=spf1 -all`.

**Design rationale:**
- **DMARC carries the most weight** because it is the only control that tells receivers to act on failures.
- **`~all` loses just 3 points** because with DMARC enforcement it is a widely recommended, safe setting.
- **DKIM "not found" earns 5 points,** not 0, because absence of evidence isn't evidence of absence.

## 7. Requirements summary

- **Functional:** the browser validates the domain, queries Cloudflare DoH, and builds the report locally (score, grade, summary, cap, breakdown, findings, details). It shows a clear error if Cloudflare DNS is unreachable, instead of a misleading F.
- **Security:**
  - strict domain validation, and one fixed upstream reached only through `connect-src`
  - query budget (≤ 50 per check), SPF caps (depth 10, ≤ 18 include fetches), timeouts (3 s per query, 8 s overall)
  - a strict CSP, and text-only rendering

  See [THREAT_MODEL.md](THREAT_MODEL.md).
- **Privacy:** the domain never reaches MailCheckr's site, and is never stored or put in the URL. Cloudflare DoH sees the lookup and the visitor's IP, which is disclosed. Analytics is cookieless, with GPC/DNT honored. See [PRIVACY.md](PRIVACY.md).
- **Accessibility:** WCAG 2.2 AA contrast in light and dark themes, full keyboard use, a live status region.

## 8. Roadmap

| Horizon | Item |
|---|---|
| Next | Organizational-domain DMARC fallback (Public Suffix List) for subdomains |
| Next | "Re-check" button and a diff view ("you fixed 3 of 5") |
| Next | More provider-specific guides (GoDaddy, Cloudflare, Squarespace DNS dashboards) |
| Later | Printable / shareable report generated in the browser, with no server storage |
| Later | DMARC external-destination verification (`_report._dmarc` authorization records) |
| Later | SPF flattening suggestions with an estimate of lookups saved |
| Later | Localization (plain-language templates in more languages) |
| Exploring | Optional MTA-STS policy validation through a hardened, allowlisted fetcher, only if the SSRF risk can be fully contained |
| Exploring | Opt-in AI explanations through a small Worker, only if the deployment and privacy cost is worth it |

## 9. Decision log

| Date | Decision | Why |
|---|---|---|
| Dec 2026 | **v1.1: move lookups into the browser and deploy as a static site.** Removed the server Function, AI explanations (Workers AI + Turnstile), allowlisted event analytics and rate limiting. | Cloudflare DoH allows browser requests, so a server added cost without value. With no server, MailCheckr's site never sees the domain, which is a stronger privacy story. There is nothing to rate-limit or log, and deploying matches the owner's other tools (one command, no bindings or secrets). The trade-offs: Cloudflare DoH now sees the visitor's IP alongside the lookup (disclosed), product events are gone, and so is the optional AI layer. |
