import {
  ROLE_LOCAL_PARTS,
  classifyEmail,
  cleanNameToken,
  normalizeDomain,
  normalizePersonName,
} from "../domain/emailClassify.mjs";
import { cancelResponseBody, safeFetch } from "../net/safeFetch.mjs";
import { localPartMatchesPerson } from "./patterns.mjs";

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
  "/.well-known/security.txt",
  "/security.txt",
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
  const fetchFn = options.fetchFn ?? safeFetch;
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
      maxBytes,
      headers: {
        "User-Agent":
          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        Accept: "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.5",
      },
      signal: AbortSignal.timeout(timeoutMs),
    });

  const ingestResponse = async (response, fallbackUrl) => {
    if (!response) return;
    if (!response.ok) {
      await cancelResponseBody(response);
      return;
    }
    const contentType = (response.headers.get("content-type") ?? "text/html").toLowerCase();
    if (!contentType.includes("text/") && !contentType.includes("json") && !contentType.includes("xml")) {
      await cancelResponseBody(response);
      return;
    }
    const finalUrl = response.url || fallbackUrl;
    const rawText = (await response.text()).slice(0, maxBytes);
    crawledUrls.push(finalUrl);
    for (const rec of extractEmailsFromHtml(rawText, finalUrl)) {
      if (rec.is_role) {
        if (!roleEmails.has(rec.email)) roleEmails.set(rec.email, rec);
      } else if (rec.domain === domain || rec.domain.endsWith(`.${domain}`)) {
        if (!companyEmails.has(rec.email)) companyEmails.set(rec.email, rec);
      } else {
        if (!externalEmails.has(rec.email)) externalEmails.set(rec.email, rec);
      }
    }
  };

  // Probe the first path sequentially to settle apex vs `www.` host, then crawl remaining paths concurrently.
  const [firstPath, ...restPaths] = pathList;
  if (firstPath !== undefined) {
    const firstUrl = `https://${activeHost}${firstPath}`;
    try {
      let res = await tryFetch(firstUrl);
      if (!res.ok && !activeHost.startsWith("www.")) {
        const wwwUrl = `https://www.${domain}${firstPath}`;
        const wwwRes = await tryFetch(wwwUrl).catch(() => null);
        if (wwwRes?.ok) {
          await cancelResponseBody(res);
          activeHost = `www.${domain}`;
          res = wwwRes;
        } else {
          await cancelResponseBody(wwwRes);
        }
      }
      await ingestResponse(res, firstUrl);
    } catch (err) {
      if (!activeHost.startsWith("www.")) {
        try {
          const wwwUrl = `https://www.${domain}${firstPath}`;
          const wwwRes = await tryFetch(wwwUrl);
          activeHost = `www.${domain}`;
          await ingestResponse(wwwRes, wwwUrl);
        } catch {
          errors.push(`${firstUrl}: ${err?.name === "TimeoutError" ? "timeout" : err?.message || "fetch_error"}`);
        }
      } else {
        errors.push(`${firstUrl}: ${err?.name === "TimeoutError" ? "timeout" : err?.message || "fetch_error"}`);
      }
    }
  }

  await Promise.allSettled(
    restPaths.map(async (path) => {
      const url = `https://${activeHost}${path}`;
      try {
        let res = await tryFetch(url);
        if (!res.ok && !activeHost.startsWith("www.")) {
          const wwwUrl = `https://www.${domain}${path}`;
          const wwwRes = await tryFetch(wwwUrl).catch(() => null);
          if (wwwRes?.ok) {
            await cancelResponseBody(res);
            activeHost = `www.${domain}`;
            res = wwwRes;
          } else {
            await cancelResponseBody(wwwRes);
          }
        }
        await ingestResponse(res, url);
      } catch (err) {
        errors.push(`${url}: ${err?.name === "TimeoutError" ? "timeout" : err?.message || "fetch_error"}`);
      }
    }),
  );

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
 * Extract structured personal pattern samples from arbitrary sibling `@domain` emails
 * discovered on public pages (`ada.lovelace@`, `a_lovelace@`). Rejects separator-free
 * locals (`info@`, `team42@`) and role words (`press.team@`) so role mailboxes never
 * poison the company's pattern model.
 * @param {Array<{ localPart: string, email: string, is_role?: boolean }>} companyEmails
 */
export function extractStructuredSiblingSamples(companyEmails) {
  const samples = [];
  for (const rec of companyEmails ?? []) {
    if (!rec || rec.is_role) continue;
    const local = String(rec.localPart ?? rec.email?.split("@")[0] ?? "").toLowerCase();
    const parts = local.split(/[._-]+/).filter(Boolean);
    if (parts.length < 2 || parts.length > 3) continue;
    if (!parts.every((p) => /^[a-z]+$/.test(p))) continue;
    if (parts.some((p) => ROLE_LOCAL_PARTS.has(p))) continue;
    samples.push({
      firstName: parts[0],
      lastName: parts[parts.length - 1],
      email: rec.email,
      verified: true,
    });
  }
  return samples;
}

const GITHUB_API = "https://api.github.com";

/**
 * Standard GitHub REST headers. `GITHUB_TOKEN` (or `options.githubToken`) lifts the unauthenticated
 * limit of 60 requests/hour (search: 10/minute) to 5,000/hour.
 */
function githubRequestHeaders(options = {}) {
  const token = String(options.githubToken ?? process.env.GITHUB_TOKEN ?? "").trim();
  return {
    "User-Agent": "EmailFinderEngine-OSINT/1.0",
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
  };
}

function githubErrorCode(response) {
  const remaining = response?.headers?.get?.("x-ratelimit-remaining");
  if ((response?.status === 403 || response?.status === 429) && remaining === "0") return "github_rate_limited";
  return `github_http_${response?.status}`;
}

function nameTokens(text) {
  return String(text ?? "")
    .split(/[\s._\-+,]+/)
    .map((token) => cleanNameToken(token))
    .filter(Boolean);
}

/**
 * Decide whether a commit (author name + email) plausibly belongs to `person`. A push can contain
 * colleagues' commits, so an author name that clearly names someone else is rejected outright.
 * Without a known target person nothing can be filtered (legacy behaviour).
 * @param {{ firstName?: string, lastName?: string, fullName?: string } | null} person
 * @param {string} authorName
 * @param {string} email
 */
export function commitLikelyAuthoredBy(person, authorName, email) {
  const n = normalizePersonName(person ?? {});
  if (!n.first && !n.last) return true;

  const tokens = nameTokens(authorName);
  const hasToken = (t) => Boolean(t) && tokens.includes(t);
  if (tokens.length >= 2) {
    const hasFirst = hasToken(n.first) || hasToken(n.f);
    const hasLast = !n.last || hasToken(n.last) || hasToken(n.l);
    return (hasToken(n.first) || hasToken(n.last)) && hasFirst && hasLast;
  }
  if (tokens.length === 1 && (tokens[0] === n.first || tokens[0] === n.last)) return true;

  // Missing or handle-like author name: fall back to the address itself.
  const local = String(email ?? "").split("@")[0].toLowerCase();
  if (localPartMatchesPerson(person, local)) return true;
  const localTokens = nameTokens(local);
  return (n.first.length >= 3 && localTokens.includes(n.first)) || (n.last.length >= 3 && localTokens.includes(n.last));
}

/**
 * Discover commit author emails for a GitHub account from its public activity.
 *
 * Since 2025-10-07 GitHub.com's Events API no longer embeds commits in `PushEvent` payloads, so the
 * repositories the account pushed to are looked up through the commits API (`?author=<login>`), which
 * only returns commits GitHub attributes to that account. Legacy payloads that still carry `commits`
 * are filtered by author so colleagues' addresses are never attributed to the person.
 * Separates corporate work emails from personal (`free_domain: true`) emails and ignores noreply addresses.
 *
 * @param {{ githubUsername: string, targetDomain?: string, person?: { firstName?: string, lastName?: string, fullName?: string } | null }} input
 * @param {{ fetchFn?: typeof fetch, timeoutMs?: number, githubToken?: string, maxGitHubRepos?: number }} [options]
 */
export async function discoverGitHubEmails({ githubUsername, targetDomain = "", person = null }, options = {}) {
  const username = String(githubUsername ?? "").trim().replace(/^@/, "");
  const fetchFn = options.fetchFn ?? safeFetch;
  const timeoutMs = options.timeoutMs ?? 5000;
  const cleanTargetDomain = normalizeDomain(targetDomain);
  const headers = githubRequestHeaders(options);

  if (!username) {
    return { username: "", emails: [], workEmails: [], personalEmails: [], error: "missing_username" };
  }

  const url = `${GITHUB_API}/users/${encodeURIComponent(username)}/events/public?per_page=30`;
  try {
    const response = await fetchFn(url, {
      method: "GET",
      headers,
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (!response.ok) {
      const error = githubErrorCode(response);
      await cancelResponseBody(response);
      return { username, emails: [], workEmails: [], personalEmails: [], error };
    }

    const events = await response.json();
    const discovered = new Map();
    const addEmail = (rawEmail, meta) => {
      const lower = String(rawEmail ?? "").trim().toLowerCase();
      if (!lower || lower.endsWith("@users.noreply.github.com")) return;
      const parsed = classifyEmail(lower);
      if (!parsed || parsed.is_disposable || parsed.is_role) return;
      const existing = discovered.get(parsed.email);
      if (existing) {
        if (meta.authorConfirmed) existing.authorConfirmed = true;
        return;
      }
      discovered.set(parsed.email, {
        ...parsed,
        authorName: meta.authorName || null,
        repoName: meta.repoName ?? null,
        matchesTargetDomain: Boolean(cleanTargetDomain && parsed.domain === cleanTargetDomain),
        authorConfirmed: Boolean(meta.authorConfirmed),
        source: "github_public_commit",
      });
    };

    const pushedRepos = [];
    for (const evt of Array.isArray(events) ? events : []) {
      const commits = evt?.payload?.commits;
      if (Array.isArray(commits)) {
        for (const commit of commits) {
          const authorName = commit?.author?.name ?? "";
          const email = commit?.author?.email;
          if (!email || !commitLikelyAuthoredBy(person, authorName, email)) continue;
          addEmail(email, { authorName, repoName: evt?.repo?.name, authorConfirmed: false });
        }
      } else if (evt?.type === "PushEvent" && typeof evt?.repo?.name === "string" && !pushedRepos.includes(evt.repo.name)) {
        pushedRepos.push(evt.repo.name);
      }
    }

    let error = null;
    for (const repoName of pushedRepos.slice(0, options.maxGitHubRepos ?? 3)) {
      const repoPath = repoName.split("/").map(encodeURIComponent).join("/");
      const commitsUrl = `${GITHUB_API}/repos/${repoPath}/commits?author=${encodeURIComponent(username)}&per_page=20`;
      try {
        const commitsRes = await fetchFn(commitsUrl, {
          method: "GET",
          headers,
          signal: AbortSignal.timeout(timeoutMs),
        });
        if (!commitsRes.ok) {
          const code = githubErrorCode(commitsRes);
          await cancelResponseBody(commitsRes);
          if (code === "github_rate_limited") {
            error = code;
            break;
          }
          continue;
        }
        const list = await commitsRes.json();
        for (const item of Array.isArray(list) ? list : []) {
          if (String(item?.author?.login ?? "").toLowerCase() !== username.toLowerCase()) continue;
          addEmail(item?.commit?.author?.email, {
            authorName: item?.commit?.author?.name ?? null,
            repoName,
            authorConfirmed: true,
          });
        }
      } catch {
        // One repository failing (timeout, deleted, private) must not sink the whole lookup.
      }
    }

    const all = [...discovered.values()];
    return {
      username,
      emails: all,
      workEmails: all.filter((e) => !e.free_domain),
      personalEmails: all.filter((e) => e.free_domain),
      error,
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

/**
 * Keyless GitHub user search fallback when no explicit `githubUsername` is provided.
 * Only accepts a profile when the normalized name matches AND either the public email
 * matches `targetDomain`, `company` matches `companyName`/`domain`, or there is a unique
 * high-confidence profile hit.
 */
export async function searchGitHubUserByName(
  { fullName, companyName = "", targetDomain = "" },
  options = {},
) {
  const normTarget = normalizePersonName({ fullName });
  if (!normTarget.first || !normTarget.last) {
    return { username: null, emails: [], workEmails: [], personalEmails: [], error: "incomplete_name" };
  }
  const fetchFn = options.fetchFn ?? safeFetch;
  const timeoutMs = options.timeoutMs ?? 4500;
  const cleanDomain = normalizeDomain(targetDomain);
  const githubHeaders = githubRequestHeaders(options);

  const orgStems = new Set();
  const cleanCompanyName = String(companyName ?? "").trim().toLowerCase();
  if (cleanCompanyName.length >= 3) orgStems.add(cleanCompanyName);
  const companyWords = cleanCompanyName.split(/[^a-z0-9]+/).filter((w) => w && !["inc", "llc", "ltd", "corp", "co", "limited", "services", "technologies"].includes(w));
  if (companyWords.length >= 2) {
    const acronym = companyWords.map((w) => w[0]).join("");
    if (acronym.length >= 2) orgStems.add(acronym);
  }
  const allWords = cleanCompanyName.split(/[^a-z0-9]+/).filter(Boolean);
  if (allWords.length >= 2) {
    const fullAcronym = allWords.map((w) => w[0]).join("");
    if (fullAcronym.length >= 2) orgStems.add(fullAcronym);
  }
  const domainLabel = cleanDomain.split(".")[0] || "";
  if (domainLabel.length >= 2) orgStems.add(domainLabel);

  const matchesAnyOrgStem = (text) => {
    const hay = String(text ?? "").toLowerCase();
    if (!hay) return false;
    for (const stem of orgStems) {
      if (stem.length <= 4) {
        const escaped = stem.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        if (new RegExp(`(?:^|[^a-z0-9])${escaped}(?:[^a-z0-9]|$)`, "i").test(hay)) return true;
      } else if (hay.includes(stem)) {
        return true;
      }
    }
    return false;
  };

  try {
    const query = `${normTarget.displayFirst} ${normTarget.displayLast} type:user`;
    const searchUrl = `${GITHUB_API}/search/users?q=${encodeURIComponent(query)}&per_page=5`;
    const searchRes = await fetchFn(searchUrl, {
      headers: githubHeaders,
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!searchRes.ok) {
      const error = githubErrorCode(searchRes);
      await cancelResponseBody(searchRes);
      return { username: null, emails: [], workEmails: [], personalEmails: [], error };
    }
    const searchJson = await searchRes.json();
    const logins = (searchJson?.items ?? []).slice(0, 3).map((i) => i?.login).filter(Boolean);
    if (logins.length === 0) {
      return { username: null, emails: [], workEmails: [], personalEmails: [], error: "no_github_match" };
    }

    for (const login of logins) {
      const userRes = await fetchFn(`${GITHUB_API}/users/${encodeURIComponent(login)}`, {
        headers: githubHeaders,
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!userRes.ok) {
        await cancelResponseBody(userRes);
        continue;
      }
      const profile = await userRes.json();
      const profName = normalizePersonName({ fullName: profile?.name || "" });
      if (profName.first !== normTarget.first || profName.last !== normTarget.last) continue;

      const profEmail = classifyEmail(profile?.email || "");
      const profCompany = String(profile?.company ?? "").toLowerCase();
      const profBio = String(profile?.bio ?? "").toLowerCase();
      const profBlog = String(profile?.blog ?? "").toLowerCase();
      const orgMatches =
        (cleanDomain && profEmail?.domain === cleanDomain) ||
        (cleanDomain && profBlog.includes(cleanDomain)) ||
        matchesAnyOrgStem(`${profCompany} ${profBio}`);

      // Accept if org matches OR it's a unique single search result for exact full name.
      if (!orgMatches && (searchJson.total_count ?? logins.length) > 1) {
        continue;
      }

      const commitData = await discoverGitHubEmails(
        { githubUsername: login, targetDomain: cleanDomain, person: { fullName } },
        options,
      );
      const merged = new Map();
      if (profEmail && !profEmail.is_disposable && !profEmail.is_role && !profEmail.email.endsWith("@users.noreply.github.com")) {
        merged.set(profEmail.email, {
          ...profEmail,
          matchesTargetDomain: Boolean(cleanDomain && profEmail.domain === cleanDomain),
          // The public profile email belongs to the account whose name was just matched.
          authorConfirmed: true,
          source: "github_profile_email",
        });
      }
      for (const c of commitData.emails) {
        if (!merged.has(c.email)) merged.set(c.email, c);
      }

      const all = [...merged.values()];
      // Without explicit org corroboration, only trust if commit emails actually match target domain!
      if (!orgMatches && !all.some((e) => e.matchesTargetDomain)) {
        continue;
      }

      return {
        username: login,
        emails: all,
        workEmails: all.filter((e) => !e.free_domain),
        personalEmails: all.filter((e) => e.free_domain),
        error: null,
      };
    }

    return { username: null, emails: [], workEmails: [], personalEmails: [], error: "no_verified_github_match" };
  } catch (err) {
    return { username: null, emails: [], workEmails: [], personalEmails: [], error: err?.message || "github_search_failed" };
  }
}
