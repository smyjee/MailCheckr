# MailCheckr privacy

MailCheckr is designed to know nothing about you. It has **no server of its own**: the check runs in your browser. There are no accounts, no cookies and no tracking, and the domains you check are never sent to MailCheckr. The same information is shown to visitors at `/privacy.html`.

## What happens when you check a domain

- **The check runs in your browser.** Your browser looks up the domain's public DNS records directly through **Cloudflare's DNS-over-HTTPS** service (`https://cloudflare-dns.com/dns-query`), then scores and explains them locally. That is the only service a check talks to. Nothing connects to the domain you are checking, or to any address built from what you type.
- **What Cloudflare's DNS service sees.** Because the lookups go straight from your browser, it receives **the DNS names being looked up and your IP address**, as with any DNS lookup your device makes. Cloudflare publishes a privacy policy for its public DNS resolver.
- **What MailCheckr's own site sees.** It only serves static files (HTML, JavaScript, CSS). The domain is **never sent to it**, never put in the page address, and never written down anywhere. Request logging (observability) is switched off for the site.
- **Results stay on your screen** and are gone when you leave or reload the page.
- **Caching.** Like every DNS resolver, Cloudflare's resolver caches public DNS answers for as long as each record's TTL says, usually minutes. MailCheckr itself caches nothing.

## Visit counts (optional, owner-only)

The site owner can switch this on. If it is on:

- **Cookieless visit counts.** **Cloudflare Web Analytics** counts page visits without cookies, local storage or fingerprinting.
- **It never sees the domain you check,** because the domain is never in the page address. `Referrer-Policy: no-referrer` is set as well.
- **Privacy signals win.** If your browser sends **Global Privacy Control** or **Do Not Track**, the analytics script is not loaded at all.
- **Only the owner sees the numbers.** There are no profiles, no advertising and no sharing.

There are no product events, no AI features and no other telemetry.

## Stored on your device

- **Your light/dark choice.** If you pick a theme, it is saved in your browser's local storage under `mailcheckr-theme`. It never leaves your device.
- **Nothing else.** No cookies are set.

## Third parties

| Service | When | What it receives |
|---|---|---|
| Cloudflare (hosting static files) | Every visit | Standard HTTP requests for the page and its files. Never the domain you check |
| Cloudflare DNS-over-HTTPS | Every check | The DNS names being looked up, and your IP address (sent from your browser) |
| Cloudflare Web Analytics | Only if enabled by the owner, and you send no GPC/DNT | Cookieless page-view data |

There are no other third parties: no ad networks, fonts, CDNs or social widgets.
