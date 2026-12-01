import { normalizeDomain } from "../domain/emailClassify.mjs";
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
  const fetchFn = options.fetchFn ?? fetch;
  const timeoutMs = options.timeoutMs ?? 3500;
  try {
    const searchUrl =
      `https://www.wikidata.org/w/api.php?action=wbsearchentities` +
      `&search=${encodeURIComponent(companyName)}&language=en&format=json&limit=3`;
    const searchRes = await fetchFn(searchUrl, {
      headers: { "User-Agent": "EmailFinderEngine/1.0 (+local-research)" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!searchRes.ok) return null;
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
    if (!entityRes.ok) return null;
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
 * Resolve a company domain from explicit input, local SQLite cache, Wikidata P856,
 * or MX-verified domain guesses derived from company name.
 */
export async function resolveCompanyDomain(db, { domain = "", companyName = "" }, options = {}) {
  const explicit = normalizeDomain(domain);
  if (explicit) {
    return { domain: explicit, source: "explicit", candidatesChecked: [] };
  }

  const cleanName = String(companyName ?? "").trim();
  if (!cleanName) {
    return { domain: "", source: "unresolved", candidatesChecked: [] };
  }

  // 1. Check local SQLite organizations cache first.
  const exactOrg = db
    .prepare("SELECT domain FROM organizations WHERE LOWER(name) = LOWER(?) LIMIT 1")
    .get(cleanName);
  if (exactOrg?.domain) {
    return { domain: exactOrg.domain, source: "local_db", candidatesChecked: [] };
  }

  const fuzzyOrg = db
    .prepare("SELECT domain FROM organizations WHERE LOWER(name) LIKE LOWER(?) LIMIT 1")
    .get(`%${cleanName}%`);
  if (fuzzyOrg?.domain) {
    return { domain: fuzzyOrg.domain, source: "local_db_fuzzy", candidatesChecked: [] };
  }

  // 2. Try Wikidata P856 Official Website lookup (zero API key).
  if (options.enableExternalDomainLookup !== false) {
    const wikiDomain = await lookupWikidataWebsite(cleanName, options);
    if (wikiDomain) {
      const dnsCheck = await inspectDomainDns(wikiDomain, options);
      if (dnsCheck.hasMx) {
        return { domain: wikiDomain, source: "wikidata_p856", candidatesChecked: [wikiDomain] };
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
      return { domain: candidate, source: "mx_domain_guess", candidatesChecked: checked };
    }
  }

  return { domain: "", source: "unresolved", candidatesChecked: checked };
}
