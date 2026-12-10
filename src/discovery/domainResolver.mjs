import { normalizeDomain } from "../domain/emailClassify.mjs";
import { cancelResponseBody, safeFetch } from "../net/safeFetch.mjs";
import { inspectDomainDns } from "../verification/smtpVerifier.mjs";

const STRIP_SUFFIX_RE =
  /\b(inc\.?|incorporated|llc|l\.l\.c\.?|ltd\.?|limited|corp\.?|corporation|co\.?|plc|gmbh|pvt\.?|private|holdings?|group|north\s+america|india|global|international|technologies|technology|solutions|systems)\b/gi;

/**
 * Generate bounded candidate domains from a company name when no explicit domain is supplied.
 * @param {string} companyName
 * @returns {string[]}
 */
export function generateCompanyDomainCandidates(companyName) {
  const raw = String(companyName ?? "").trim();
  if (!raw) return [];

  const cleanFull = raw
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9\s]/g, " ")
    .replace(/\s+/g, "")
    .trim();

  const stripped = raw
    .replace(STRIP_SUFFIX_RE, " ")
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9\s]/g, " ")
    .replace(/\s+/g, "")
    .trim();

  const firstWord = raw
    .replace(STRIP_SUFFIX_RE, " ")
    .trim()
    .split(/\s+/)[0]
    ?.toLowerCase()
    .replace(/[^a-z0-9]/g, "");

  const stems = [...new Set([stripped, cleanFull, firstWord].filter((s) => s && s.length >= 2))];
  const candidates = [];
  for (const stem of stems) {
    candidates.push(`${stem}.com`);
  }
  if (stems[0]) {
    candidates.push(`${stems[0]}.io`, `${stems[0]}.ai`);
  }
  return [...new Set(candidates)].slice(0, 5);
}

/**
 * Query Wikidata's free public Entity Search + P856 Official Website claim (no API key required).
 * @param {string} companyName
 * @param {{ fetchFn?: typeof fetch, timeoutMs?: number }} [options]
 */
async function lookupWikidataWebsite(companyName, options = {}) {
  const fetchFn = options.fetchFn ?? safeFetch;
  const timeoutMs = options.timeoutMs ?? 3500;
  try {
    const searchUrl =
      `https://www.wikidata.org/w/api.php?action=wbsearchentities` +
      `&search=${encodeURIComponent(companyName)}&language=en&format=json&limit=3`;
    const searchRes = await fetchFn(searchUrl, {
      headers: { "User-Agent": "EmailFinderEngine/1.0 (+local-research)" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!searchRes.ok) {
      await cancelResponseBody(searchRes);
      return null;
    }
    const searchJson = await searchRes.json();
    const ids = (searchJson?.search ?? []).map((item) => item?.id).filter(Boolean);
    if (ids.length === 0) return null;

    const entityUrl =
      `https://www.wikidata.org/w/api.php?action=wbgetentities` +
      `&ids=${encodeURIComponent(ids.join("|"))}&props=claims&format=json`;
    const entityRes = await fetchFn(entityUrl, {
      headers: { "User-Agent": "EmailFinderEngine/1.0 (+local-research)" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!entityRes.ok) {
      await cancelResponseBody(entityRes);
      return null;
    }
    const entityJson = await entityRes.json();

    for (const id of ids) {
      const p856 = entityJson?.entities?.[id]?.claims?.P856;
      const rawWebsite = p856?.[0]?.mainsnak?.datavalue?.value;
      const normalized = normalizeDomain(rawWebsite);
      if (normalized) return normalized;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Words of a company name without legal/generic suffixes, diacritics or punctuation
 * (`"Stripe, Inc."` -> `["stripe"]`).
 * @param {string} name
 * @returns {string[]}
 */
export function companyNameTokens(name) {
  return String(name ?? "")
    .replace(STRIP_SUFFIX_RE, " ")
    .normalize("NFKD")
    .replace(/\p{M}/gu, "")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

function escapeLikePattern(value) {
  return String(value).replace(/[\\%_]/g, (ch) => `\\${ch}`);
}

/**
 * Look up a company's domain among organizations already stored locally.
 * - exact: same name once suffixes/punctuation are dropped (`"Stripe, Inc."` == `"Stripe"`).
 * - fuzzy: same first word and every word of one name present as a whole word in the other
 *   (`"Stripe"` ~ `"Stripe Payments"`), accepted only when it points at a single domain.
 * Substrings never match (`"Meta"` is not `"Metabase"`), and LIKE wildcards in input are inert.
 */
function findCachedCompanyDomain(db, companyName) {
  const queryTokens = companyNameTokens(companyName);
  const queryKey = queryTokens.join("");
  if (queryKey.length < 2) return null;

  const rows = db
    .prepare(`
      SELECT name, domain FROM organizations
      WHERE name LIKE ? ESCAPE '\\'
      ORDER BY updated_at DESC
      LIMIT 200
    `)
    .all(`%${escapeLikePattern(queryTokens[0])}%`);

  const exact = rows.find((row) => companyNameTokens(row.name).join("") === queryKey);
  if (exact) return { domain: exact.domain, source: "local_db", confidence: "high" };

  if (queryKey.length < 3) return null;
  const fuzzyDomains = new Set();
  for (const row of rows) {
    const rowTokens = companyNameTokens(row.name);
    if (rowTokens.length === 0 || rowTokens[0] !== queryTokens[0]) continue;
    const queryInRow = queryTokens.every((t) => rowTokens.includes(t));
    const rowInQuery = rowTokens.every((t) => queryTokens.includes(t));
    if (queryInRow || rowInQuery) fuzzyDomains.add(row.domain);
  }
  if (fuzzyDomains.size === 1) {
    return { domain: [...fuzzyDomains][0], source: "local_db_fuzzy", confidence: "low" };
  }
  return null;
}

/**
 * Resolve a company domain from explicit input, local SQLite cache, Wikidata P856,
 * or MX-verified domain guesses derived from company name.
 */
export async function resolveCompanyDomain(db, { domain = "", companyName = "" }, options = {}) {
  const explicit = normalizeDomain(domain);
  if (explicit) {
    return { domain: explicit, source: "explicit", confidence: "high", candidatesChecked: [] };
  }

  const cleanName = String(companyName ?? "").trim();
  if (!cleanName) {
    return { domain: "", source: "unresolved", confidence: null, candidatesChecked: [] };
  }

  // 1. Check local SQLite organizations cache first.
  const cached = findCachedCompanyDomain(db, cleanName);
  if (cached) {
    return { ...cached, candidatesChecked: [] };
  }

  // 2. Try Wikidata P856 Official Website lookup (zero API key).
  if (options.enableExternalDomainLookup !== false) {
    const wikiDomain = await lookupWikidataWebsite(cleanName, options);
    if (wikiDomain) {
      const dnsCheck = await inspectDomainDns(wikiDomain, options);
      if (dnsCheck.hasMx) {
        return { domain: wikiDomain, source: "wikidata_p856", confidence: "medium", candidatesChecked: [wikiDomain] };
      }
    }
  }

  // 3. Probe normalized domain guesses via DNS MX.
  const guesses = generateCompanyDomainCandidates(cleanName);
  const checked = [];
  for (const candidate of guesses) {
    checked.push(candidate);
    const dnsCheck = await inspectDomainDns(candidate, options);
    if (dnsCheck.hasMx) {
      return { domain: candidate, source: "mx_domain_guess", confidence: "low", candidatesChecked: checked };
    }
  }

  return { domain: "", source: "unresolved", confidence: null, candidatesChecked: checked };
}
