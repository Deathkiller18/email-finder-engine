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
```

> **Note on Port 25:** Many residential ISPs and cloud VMs block outbound TCP port 25 by default. When Port 25 is blocked, DNS MX + SPF/DMARC + pattern inference + OSINT still execute normally, and emails are honestly marked `extrapolated` with `smtp_unreachable` metadata rather than falsely marked `verified`. Run on a VPS with outbound Port 25 and valid rDNS (`PTR`) for live SMTP verification.
