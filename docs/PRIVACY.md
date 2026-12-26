# MailCheckr privacy

MailCheckr is designed to know as little as possible. No accounts, no cookies, no tracking, and the domains you check are never kept. The same information is shown to visitors at `/privacy.html`.

## What happens when you check a domain

- **Where lookups go.** Our server, a Cloudflare Pages Function, looks up the domain's public DNS records through **Cloudflare's DNS-over-HTTPS** service (`https://cloudflare-dns.com/dns-query`). That is the only service a check talks to. MailCheckr never connects to the domain you are checking, or to any address built from what you type.
- **Never logged or stored.** Our code does not write the domain or its records to logs, databases or storage of any kind. The result is computed, sent to your browser, and discarded.
- **How the domain travels.** It goes to our own API in the request URL (`/api/check?domain=…`). The site is deployed with Cloudflare's optional request logging (Workers Logs and Logpush) switched off, so the host keeps no request log of it either.
- **No edge caching.** API responses carry `Cache-Control: no-store`. Like every DNS resolver, Cloudflare's resolver caches DNS answers for as long as each record's TTL says, usually minutes. That cache holds public DNS data, not who asked for it.
- **Not in the page address.** The domain never appears in the page URL, so it does not end up in your browser history, in bookmarks or in web analytics. `Referrer-Policy: no-referrer` is set as well.

## "Explain in more detail" (optional, opt-in)

This only runs if you press the button. When you do:

- **A human check runs first.** Cloudflare **Turnstile** checks that you are a person. Our server verifies the token with Cloudflare and does not send your IP address with it.
- **Only public data goes to the AI.** Our server re-checks the domain and sends **Cloudflare Workers AI** two things:
  - the domain's **public DNS records** (the same ones anyone can look up)
  - **our findings** about them
- **Nothing about you is sent:** no IP address, browser details or other identifiers.
- **Nothing is kept.** We do not store the request or the response.

## Visit counts and events (owner-only)

The site owner can switch these on. If they are on:

- **Cookieless visit counts.** **Cloudflare Web Analytics** counts page visits without cookies, local storage or fingerprinting.
- **Four anonymous events.** Our `/api/event` endpoint accepts exactly these, and rejects anything else:

  | Event | Extra value |
  |---|---|
  | `check_run` | none |
  | `grade_bucket` | the grade letter, A–F |
  | `record_copied` | the record type, TXT, MX or CNAME |
  | `ai_explain_used` | none |

- **No domain-related data.** Events never include the domain, its records, or anything derived from them that could identify a domain. They also include no IP address, user agent or identifier. They are stored in Cloudflare Workers Analytics Engine, which keeps data for up to 90 days.
- **Privacy signals win.** If your browser sends **Global Privacy Control** (`Sec-GPC: 1`) or **Do Not Track**, the analytics beacon is not loaded and no events are sent. The server also ignores events carrying those headers.
- **Only the owner sees the numbers,** using a read-only API token. There are no profiles, no advertising and no sharing.

## Abuse protection

- **Per-visitor rate limits.** Requests are rate-limited to stop abuse.
- **Limits Cloudflare applies at its edge.** These are handled by Cloudflare's standard WAF features.
- **Limits in our own code.** Where our code stores a counter, the key is a one-way, salted hash of your IP address, never the IP itself, and it expires within a minute.

## Stored on your device

- **Your light/dark choice.** If you pick a theme, it is saved in your browser's local storage under `mailcheckr-theme`. It never leaves your device.
- **Nothing else.** No cookies are set.

## Third parties

| Service | When | What it receives |
|---|---|---|
| Cloudflare (hosting, Pages Functions) | Every visit | Standard HTTP requests, needed to serve the site |
| Cloudflare DNS-over-HTTPS | Every check | The DNS names being looked up (sent from our server, not your browser) |
| Cloudflare Turnstile | Only if you press "Explain in more detail" | The challenge, run in your browser |
| Cloudflare Workers AI | Only if you press "Explain in more detail" | Public DNS records and our findings |
| Cloudflare Web Analytics | Only if enabled by the owner, and you send no GPC/DNT | Cookieless page-view data |

There are no other third parties: no ad networks, fonts, CDNs or social widgets.
