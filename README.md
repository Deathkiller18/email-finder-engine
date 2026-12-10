# In-House Email Discovery & Verification Engine

Zero third-party API keys required. Built using Node.js native modules (`node:sqlite`, `node:dns/promises`, `node:net`, `node:http`, `node:crypto`).

## What It Implements

1. **Pattern Inference & Guessing (`src/discovery/patterns.mjs`)**
   - Learns company email formats (`{first}.{last}`, `{f}{last}`, `{first}`, etc.) from previously verified contacts or public OSINT discoveries.
   - Generates 18 weighted corporate email permutations ordered by company pattern + empirical priors.
2. **DNS MX + Catch-All + SMTP Verifier (`src/verification/smtpVerifier.mjs`)**
   - Resolves MX records, SPF, DMARC, and fingerprints mail providers (`google_workspace`, `microsoft_365`, `proofpoint`, `mimecast`, `zoho`, etc.).
   - Probes a randomized local-part to detect catch-all domains before checking candidate `RCPT TO` responses.
   - Distinguishes hard bounces (`550 5.1.1`), policy blocks (`550 5.7.1`), temporary greylisting (`450`/`451` retry), and unreachable/blocked Port 25 networks.
3. **Public OSINT (`src/discovery/osint.mjs`)**
   - Bounded company website crawl (`/`, `/about`, `/team`, `/leadership`, `/contact`, `/press`) to extract employee emails and learn company patterns.
   - Public GitHub Commit Events lookup to recover both corporate emails and personal (`free_domain: true`) emails.
4. **Work vs Personal Classification (`src/domain/emailClassify.mjs`)**
   - Classifies `free_domain: true/false`, disposable domains, role emails (`info@`, `support@`), and computes `email_md5` / `email_sha256`.
   - Implements Apollo-style workspace delivery settings (`preferred_email_type`, `deliver_personal_as_secondary`) and masked Net New (`email_not_unlocked@domain.com`) vs Revealed (`contact_emails[]`) records.
5. **LinkedIn Profile Link Flow & Domain Resolver (`src/discovery/linkedin.mjs`, `src/discovery/domainResolver.mjs`)**
   - Parses `/in/...` and `/pub/...` URLs, extracts public profile JSON-LD / `<title>` / OpenGraph metadata (without bypassing LinkedIn authwalls), or accepts pasted profile text / the built-in 1-click Chrome bookmarklet.
   - Resolves company names to MX-verified domains via local SQLite cache, Wikidata `P856` official website lookup, and DNS-checked domain guesses, then immediately runs the email discovery waterfall (`POST /api/v1/discover/from-linkedin`).
6. **Apollo-Aligned REST API & Web UI (`src/server.mjs`, `public/index.html`)**

## Run Locally

```bash
node --version   # Requires Node.js >= 22.12.0 (uses built-in node:sqlite)
npm test
npm start        # Opens http://127.0.0.1:4310
npm run merge-duplicates             # dry run: duplicate people rows left by older versions
npm run merge-duplicates -- --apply  # back up data/engine.db, then merge them
```

> **Note on Port 25:** Many residential ISPs and cloud VMs block outbound TCP port 25 by default. When Port 25 is blocked, DNS MX + SPF/DMARC + pattern inference + OSINT still execute normally, and emails are honestly marked `extrapolated` with `smtp_unreachable` metadata rather than falsely marked `verified`. Run on a VPS with outbound Port 25 and valid rDNS (`PTR`) for live SMTP verification.

## Configuration (environment variables)

| Variable | Purpose |
| --- | --- |
| `SMTP_HELO_DOMAIN`, `SMTP_MAIL_FROM` | HELO name and envelope sender used for RCPT probing. Use a domain you control (matching PTR/SPF); the `verify.local` default is rejected by many MTAs. |
| `SMTP_RELAY_URL`, `SMTP_RELAY_TOKEN` | Remote SMTP worker. On the worker itself `SMTP_RELAY_TOKEN` is **required**: `/api/v1/worker/smtp-probe` stays disabled (503) without it. |
| `REACHER_API_URL`, `REACHER_SECRET` | Optional self-hosted Reacher backend. |
| `GITHUB_TOKEN` | Optional; raises GitHub API limits from 60/hour (search 10/minute) to 5,000/hour. |
| `ALLOWED_HOSTS`, `ALLOWED_ORIGINS` | Comma-separated extra `Host` headers (e.g. behind a reverse proxy) and browser origins (e.g. a pinned `chrome-extension://<id>`) allowed to call the API. |

## Security model

- The API only answers its own loopback origin (and the Chrome extension); cross-site requests, non-JSON request bodies and DNS-rebinding `Host` headers are rejected, so a web page you visit cannot drive the engine.
- Server-side secrets (`REACHER_SECRET`, `SMTP_RELAY_TOKEN`) are only sent to the URLs configured in the environment, never to a URL supplied in a request.
- Outbound fetches for crawling/OSINT refuse private, loopback and link-local addresses (including cloud metadata IPs) and cap decompressed response size.
- Only syntactically valid addresses at the probed domain ever reach an SMTP `RCPT TO`; line breaks in SMTP arguments are rejected.
