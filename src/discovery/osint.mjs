import { classifyEmail, normalizeDomain, normalizePersonName } from "../domain/emailClassify.mjs";

const COMPANY_OSINT_PATHS = [
  "/",
  "/about",
  "/about-us",
  "/team",
  "/leadership",
  "/company",
  "/contact",
  "/contact-us",
  "/press",
];

const ASSET_EXTENSION_RE = /\.(?:png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|css|js|map)$/i;
const EMAIL_RE = /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24}\b/g;
const MAILTO_RE = /mailto:([^"'?\s<>]+)/gi;

/**
 * Strip HTML tags safely to extract readable nearby context text.
 * @param {string} htmlFragment
 * @returns {string}
 */
function stripHtml(htmlFragment) {
  return String(htmlFragment ?? "")
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Extract valid non-asset emails from an HTML document alongside nearby text context.
 * @param {string} html
 * @param {string} sourceUrl
 */
export function extractEmailsFromHtml(html, sourceUrl) {
  const text = String(html ?? "");
  const found = new Map();

  const recordMatch = (rawEmail, index) => {
    if (ASSET_EXTENSION_RE.test(rawEmail)) return;
    const parsed = classifyEmail(rawEmail);
    if (!parsed || parsed.is_disposable) return;
    if (found.has(parsed.email)) return;

    const start = Math.max(0, index - 160);
    const end = Math.min(text.length, index + rawEmail.length + 160);
    const context = stripHtml(text.slice(start, end));
    found.set(parsed.email, {
      ...parsed,
      sourceUrl,
      context,
    });
  };

  for (const match of text.matchAll(MAILTO_RE)) {
    recordMatch(match[1], match.index ?? 0);
  }
  for (const match of text.matchAll(EMAIL_RE)) {
    recordMatch(match[0], match.index ?? 0);
  }

  return [...found.values()];
}

/**
 * Check if a person's normalized name tokens match a candidate email local-part or nearby HTML context.
 * @param {{ firstName?: string, lastName?: string, fullName?: string }} person
 * @param {{ localPart: string, context?: string }} emailRecord
 */
export function doesEmailMatchPerson(person, emailRecord) {
  const n = normalizePersonName(person);
  if (!n.first && !n.last) return false;
  const local = emailRecord.localPart.toLowerCase();
  const ctx = (emailRecord.context ?? "").toLowerCase();

  if (n.first && n.last) {
    const exactFormats = [
      `${n.first}.${n.last}`,
      `${n.first}${n.last}`,
      `${n.first}_${n.last}`,
      `${n.first}-${n.last}`,
      `${n.f}${n.last}`,
      `${n.f}.${n.last}`,
      `${n.last}.${n.first}`,
      `${n.first}${n.l}`,
      `${n.first}.${n.l}`,
    ];
    if (exactFormats.includes(local)) return true;
    if (ctx.includes(n.first) && ctx.includes(n.last) && (local.includes(n.first) || local.includes(n.last))) {
      return true;
    }
  } else if (n.first && local === n.first && ctx.includes(n.first)) {
    return true;
  }
  return false;
}

/**
 * Fetch bounded public pages on a company's domain to harvest visible work emails
 * (helpful for both finding direct emails and learning the company's email format).
 *
 * @param {string} rawDomain
 * @param {{ fetchFn?: typeof fetch, paths?: string[], timeoutMs?: number, maxBytes?: number }} [options]
 */
export async function crawlCompanyWebsite(rawDomain, options = {}) {
  const domain = normalizeDomain(rawDomain);
  const fetchFn = options.fetchFn ?? fetch;
  const paths = options.paths ?? COMPANY_OSINT_PATHS;
  const timeoutMs = options.timeoutMs ?? 4500;
  const maxBytes = options.maxBytes ?? 600_000;

  if (!domain) {
    return {
      domain: "",
      crawledUrls: [],
      companyEmails: [],
      roleEmails: [],
      externalEmails: [],
      errors: ["invalid_domain"],
    };
  }

  const crawledUrls = [];
  const companyEmails = new Map();
  const roleEmails = new Map();
  const externalEmails = new Map();
  const errors = [];

  const pathList = [...new Set([...(options.extraPaths ?? []), ...paths])];
  let activeHost = domain;

  const tryFetch = async (url) =>
    fetchFn(url, {
      method: "GET",
      redirect: "follow",
      headers: {
        "User-Agent":
          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        Accept: "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.5",
      },
      signal: AbortSignal.timeout(timeoutMs),
    });

  for (const path of pathList) {
    let url = `https://${activeHost}${path}`;
    try {
      let response = await tryFetch(url);
      if (!response.ok && !activeHost.startsWith("www.")) {
        const wwwUrl = `https://www.${domain}${path}`;
        const wwwRes = await tryFetch(wwwUrl).catch(() => null);
        if (wwwRes?.ok) {
          activeHost = `www.${domain}`;
          url = wwwUrl;
          response = wwwRes;
        }
      }
      if (!response.ok) continue;
      const contentType = (response.headers.get("content-type") ?? "text/html").toLowerCase();
      if (!contentType.includes("text/") && !contentType.includes("json") && !contentType.includes("xml")) {
        continue;
      }

      const rawText = (await response.text()).slice(0, maxBytes);
      crawledUrls.push(response.url || url);
      const records = extractEmailsFromHtml(rawText, response.url || url);
      for (const rec of records) {
        if (rec.is_role) {
          if (!roleEmails.has(rec.email)) roleEmails.set(rec.email, rec);
        } else if (rec.domain === domain || rec.domain.endsWith(`.${domain}`)) {
          if (!companyEmails.has(rec.email)) companyEmails.set(rec.email, rec);
        } else {
          if (!externalEmails.has(rec.email)) externalEmails.set(rec.email, rec);
        }
      }
    } catch (err) {
      if (!activeHost.startsWith("www.")) {
        try {
          const wwwUrl = `https://www.${domain}${path}`;
          const wwwRes = await tryFetch(wwwUrl);
          activeHost = `www.${domain}`;
          if (wwwRes.ok) {
            const rawText = (await wwwRes.text()).slice(0, maxBytes);
            crawledUrls.push(wwwRes.url || wwwUrl);
            for (const rec of extractEmailsFromHtml(rawText, wwwRes.url || wwwUrl)) {
              if (rec.is_role) {
                if (!roleEmails.has(rec.email)) roleEmails.set(rec.email, rec);
              } else if (rec.domain === domain || rec.domain.endsWith(`.${domain}`)) {
                if (!companyEmails.has(rec.email)) companyEmails.set(rec.email, rec);
              } else {
                if (!externalEmails.has(rec.email)) externalEmails.set(rec.email, rec);
              }
            }
          }
          continue;
        } catch {
          // Fall through to record original error.
        }
      }
      errors.push(`${url}: ${err?.name === "TimeoutError" ? "timeout" : err?.message || "fetch_error"}`);
    }
  }

  return {
    domain,
    crawledUrls,
    companyEmails: [...companyEmails.values()],
    roleEmails: [...roleEmails.values()],
    externalEmails: [...externalEmails.values()],
    errors,
  };
}

/**
 * Discover public commit author emails from GitHub's unauthenticated public Events API.
 * Separates corporate work emails from personal (`free_domain: true`) emails while ignoring
 * GitHub noreply addresses.
 *
 * @param {{ githubUsername: string, targetDomain?: string }} input
 * @param {{ fetchFn?: typeof fetch, timeoutMs?: number }} [options]
 */
export async function discoverGitHubEmails({ githubUsername, targetDomain = "" }, options = {}) {
  const username = String(githubUsername ?? "").trim().replace(/^@/, "");
  const fetchFn = options.fetchFn ?? fetch;
  const timeoutMs = options.timeoutMs ?? 5000;
  const cleanTargetDomain = normalizeDomain(targetDomain);

  if (!username) {
    return { username: "", emails: [], workEmails: [], personalEmails: [], error: "missing_username" };
  }

  const url = `https://api.github.com/users/${encodeURIComponent(username)}/events/public?per_page=30`;
  try {
    const response = await fetchFn(url, {
      method: "GET",
      headers: {
        "User-Agent": "EmailFinderEngine-OSINT/1.0",
        Accept: "application/vnd.github+json",
      },
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (!response.ok) {
      return {
        username,
        emails: [],
        workEmails: [],
        personalEmails: [],
        error: `github_http_${response.status}`,
      };
    }

    const events = await response.json();
    const discovered = new Map();

    if (Array.isArray(events)) {
      for (const evt of events) {
        const commits = evt?.payload?.commits;
        if (!Array.isArray(commits)) continue;
        for (const commit of commits) {
          const rawEmail = commit?.author?.email;
          if (!rawEmail) continue;
          const lower = String(rawEmail).trim().toLowerCase();
          if (lower.endsWith("@users.noreply.github.com")) continue;
          const parsed = classifyEmail(lower);
          if (!parsed || parsed.is_disposable || parsed.is_role) continue;
          if (!discovered.has(parsed.email)) {
            discovered.set(parsed.email, {
              ...parsed,
              authorName: commit?.author?.name ?? null,
              repoName: evt?.repo?.name ?? null,
              matchesTargetDomain: Boolean(cleanTargetDomain && parsed.domain === cleanTargetDomain),
              source: "github_public_commit",
            });
          }
        }
      }
    }

    const all = [...discovered.values()];
    return {
      username,
      emails: all,
      workEmails: all.filter((e) => !e.free_domain),
      personalEmails: all.filter((e) => e.free_domain),
      error: null,
    };
  } catch (err) {
    return {
      username,
      emails: [],
      workEmails: [],
      personalEmails: [],
      error: err?.message || "github_fetch_failed",
    };
  }
}
