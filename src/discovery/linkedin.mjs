import { normalizePersonName } from "../domain/emailClassify.mjs";
import { cancelResponseBody, safeFetch } from "../net/safeFetch.mjs";

const LINKEDIN_HOSTS = new Set(["linkedin.com", "www.linkedin.com"]);
const SLUG_ID_SEGMENT_RE = /^(?:[0-9a-f]{6,}|[0-9]{4,}|[a-z0-9]{8,12})$/i;
const NAME_WITH_TRAILING_DIGITS_RE = /^([a-z]{3,})\d{1,5}$/i;

/**
 * Check if a slug segment looks like LinkedIn's trailing disambiguation ID (contains digits & hex/alnum).
 * Words followed by a short birth-year/number suffix (e.g. `patel810`) are treated as names, not random IDs.
 * @param {string} segment
 */
function isTrailingHashToken(segment) {
  if (!segment) return false;
  if (/^\d+$/.test(segment)) return true;
  if (NAME_WITH_TRAILING_DIGITS_RE.test(segment)) return false;
  if (/[0-9]/.test(segment) && SLUG_ID_SEGMENT_RE.test(segment)) return true;
  if (/^[a-z]{1,2}\d+[a-z0-9]*$/i.test(segment)) return true;
  return false;
}

/**
 * Convert a readable LinkedIn profile slug segment list into capitalized name parts.
 * @param {string} slug
 */
export function nameFromLinkedInSlug(slug) {
  const parts = String(slug ?? "")
    .split("-")
    .map((s) => s.trim())
    .filter(Boolean);

  while (parts.length > 1 && isTrailingHashToken(parts[parts.length - 1])) {
    parts.pop();
  }
  // Drop common trailing 2-letter country codes if a trailing hash already appeared or 3+ parts exist.
  if (parts.length >= 3 && /^[a-z]{2}$/i.test(parts[parts.length - 1])) {
    parts.pop();
  }
  // Strip trailing numeric suffixes attached to readable name tokens (e.g. patel810 -> patel, ishaangupta1201 -> ishaangupta).
  for (let i = 0; i < parts.length; i += 1) {
    const stripped = /^([a-z]{2,})\d+$/i.exec(parts[i]);
    if (stripped) {
      parts[i] = stripped[1];
    }
  }

  const capitalize = (w) => (w ? w[0].toUpperCase() + w.slice(1).toLowerCase() : "");
  if (parts.length === 0) {
    return { firstName: "", lastName: "", fullName: "" };
  }
  if (parts.length === 1) {
    const first = capitalize(parts[0]);
    return { firstName: first, lastName: "", fullName: first };
  }
  const first = capitalize(parts[0]);
  const last = parts.slice(1).map(capitalize).join(" ");
  return {
    firstName: first,
    lastName: last,
    fullName: `${first} ${last}`.trim(),
  };
}

/**
 * Parse and validate a LinkedIn person profile URL.
 * Supports `/in/<slug>` and legacy `/pub/<slug>/...` URLs across `*.linkedin.com`.
 * @param {string} rawUrl
 */
export function parseLinkedInProfileUrl(rawUrl) {
  const trimmed = String(rawUrl ?? "").trim();
  if (!trimmed) return null;

  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed;
  try {
    parsed = new URL(withScheme);
  } catch {
    return null;
  }

  const host = parsed.hostname.toLowerCase();
  const isLinkedIn = LINKEDIN_HOSTS.has(host) || host.endsWith(".linkedin.com");
  if (!isLinkedIn) return null;

  const segments = parsed.pathname.split("/").filter(Boolean);
  let slug = "";
  let kind = "";
  if (segments[0] === "in" && segments[1]) {
    kind = "in";
    slug = decodeURIComponent(segments[1]);
  } else if (segments[0] === "pub" && segments[1]) {
    kind = "pub";
    slug = decodeURIComponent(segments[1]);
  } else {
    return null;
  }

  const canonicalUrl = `https://www.linkedin.com/${kind}/${encodeURIComponent(slug)}`;
  const slugName = nameFromLinkedInSlug(slug);

  return {
    canonicalUrl,
    slug,
    kind,
    ...slugName,
  };
}

/**
 * Decode common HTML entities in titles/meta tags.
 * @param {string} text
 */
function decodeHtmlEntities(text) {
  return String(text ?? "")
    .replaceAll("&amp;", "&")
    .replaceAll("&quot;", '"')
    .replaceAll("&#39;", "'")
    .replaceAll("&#x27;", "'")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Parse `<meta property="..." content="...">` or `<meta name="..." content="...">` values.
 * @param {string} html
 * @param {string} key
 */
function extractMetaContent(html, key) {
  const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const patterns = [
    new RegExp(`<meta[^>]+(?:property|name)=["']${escaped}["'][^>]+content=["']([^"']+)["']`, "i"),
    new RegExp(`<meta[^>]+content=["']([^"']+)["'][^>]+(?:property|name)=["']${escaped}["']`, "i"),
  ];
  for (const re of patterns) {
    const match = re.exec(html);
    if (match?.[1]) return decodeHtmlEntities(match[1]);
  }
  return "";
}

/**
 * Split `"Role at Company"` or `"Role @Company"` into `{ title, companyName }`.
 * @param {string} text
 */
function parseTitleAndCompany(text) {
  const match = /^(.+?)\s+(?:\bat\s+|@\s*)(.+)$/i.exec(String(text ?? "").trim());
  if (!match) return null;
  return { title: match[1].trim(), companyName: match[2].trim() };
}

/**
 * Parse a LinkedIn title headline string such as:
 * - "Jane Doe - VP Engineering - Stripe | LinkedIn"
 * - "Jane Doe - VP Engineering at Stripe | LinkedIn"
 * - "Jane Doe | LinkedIn"
 * @param {string} rawTitle
 */
export function parseLinkedInHeadlineString(rawTitle) {
  const cleaned = decodeHtmlEntities(rawTitle)
    .replace(/\s*\|\s*LinkedIn\s*$/i, "")
    .trim();
  if (!cleaned || /^(sign in|log in|join linkedin|security verification)/i.test(cleaned)) {
    return { fullName: "", title: "", companyName: "" };
  }

  const parts = cleaned.split(/\s+[-–—]\s+/).map((s) => s.trim()).filter(Boolean);
  const fullName = parts[0] ?? "";
  let title = "";
  let companyName = "";

  if (parts.length >= 3) {
    title = parts[1];
    companyName = parts.slice(2).join(" - ");
  } else if (parts.length === 2) {
    const rolePart = parts[1];
    const parsedRole = parseTitleAndCompany(rolePart);
    if (parsedRole) {
      title = parsedRole.title;
      companyName = parsedRole.companyName;
    } else {
      title = rolePart;
    }
  }

  return { fullName, title, companyName };
}

/**
 * Parse public LinkedIn profile HTML (JSON-LD Person + OpenGraph + `<title>`).
 * Detects LinkedIn authwall / login gates without bypassing them.
 * @param {string} html
 * @param {string} [finalUrl]
 */
export function parseLinkedInProfileHtml(html, finalUrl = "") {
  const text = String(html ?? "");
  const lowerUrl = String(finalUrl ?? "").toLowerCase();
  const titleTagMatch = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(text);
  const pageTitle = titleTagMatch ? decodeHtmlEntities(titleTagMatch[1]) : "";

  const isAuthWall =
    lowerUrl.includes("/authwall") ||
    lowerUrl.includes("/uas/login") ||
    lowerUrl.includes("/checkpoint/") ||
    /^(sign in|log in|join linkedin|security verification)/i.test(pageTitle) ||
    text.includes("authwall-join-form");

  if (isAuthWall) {
    return { isAuthWall: true, fullName: "", title: "", companyName: "", location: "" };
  }

  let fullName = "";
  let title = "";
  let companyName = "";
  let location = "";

  // 1. Inspect JSON-LD Person schema when present on public profile pages.
  const jsonLdRe = /<script[^>]+type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
  for (const match of text.matchAll(jsonLdRe)) {
    try {
      const payload = JSON.parse(match[1]);
      const items = Array.isArray(payload)
        ? payload
        : Array.isArray(payload?.["@graph"])
          ? payload["@graph"]
          : [payload];
      for (const item of items) {
        if (item?.["@type"] !== "Person") continue;
        if (item.name) fullName = decodeHtmlEntities(item.name);
        if (Array.isArray(item.jobTitle) && item.jobTitle[0]) {
          title = decodeHtmlEntities(item.jobTitle[0]);
        } else if (typeof item.jobTitle === "string") {
          title = decodeHtmlEntities(item.jobTitle);
        }
        const worksFor = Array.isArray(item.worksFor) ? item.worksFor[0] : item.worksFor;
        if (worksFor?.name) {
          companyName = decodeHtmlEntities(worksFor.name);
        }
        if (item.address?.addressLocality) {
          location = decodeHtmlEntities(
            [item.address.addressLocality, item.address.addressCountry].filter(Boolean).join(", "),
          );
        }
      }
    } catch {
      // Ignore malformed JSON-LD blocks.
    }
  }

  // 2. Fallback to OpenGraph / `<title>` metadata.
  const ogTitle = extractMetaContent(text, "og:title") || pageTitle;
  if (ogTitle) {
    const parsedTitle = parseLinkedInHeadlineString(ogTitle);
    if (!fullName && parsedTitle.fullName) fullName = parsedTitle.fullName;
    if (!title && parsedTitle.title) title = parsedTitle.title;
    if (!companyName && parsedTitle.companyName) companyName = parsedTitle.companyName;
  }

  const ogDesc = extractMetaContent(text, "og:description") || extractMetaContent(text, "description");
  if (ogDesc && (!title || !companyName)) {
    const expMatch = /(?:Experience|Title)\s*:\s*([^·|]+?)(?:\s+(?:at|@)\s+([^·|]+))?(?:[·|]|$)/i.exec(ogDesc);
    if (expMatch) {
      if (!title && expMatch[1]) title = expMatch[1].trim();
      if (!companyName && expMatch[2]) companyName = expMatch[2].trim();
    }
  }

  return {
    isAuthWall: false,
    fullName,
    title,
    companyName,
    location,
  };
}

const HEADLINE_HINT_RE =
  /(?:\||\b(?:at|intern|engineer|developer|manager|director|lead|founder|ceo|cto|cfo|vp|president|analyst|consultant|architect|specialist|student|recruiter|head)\b|@)/i;

/**
 * Parse pasted LinkedIn profile snippet text (when LinkedIn blocks unauthenticated server fetch).
 * Distinguishes `"Name\nTitle at Company"` from headline-only pastes like `"Design Intern at SiFive | MTECH..."`.
 * @param {string} profileText
 */
export function parseLinkedInSnippetText(profileText) {
  const lines = String(profileText ?? "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  if (lines.length === 0) {
    return { fullName: "", title: "", companyName: "" };
  }

  const parseHeadlineOnly = (line) => {
    const primarySegment = line.split("|")[0].trim();
    const parsedRole = parseTitleAndCompany(primarySegment);
    if (parsedRole) {
      return {
        fullName: "",
        title: parsedRole.title,
        companyName: parsedRole.companyName,
      };
    }
    return { fullName: "", title: primarySegment, companyName: "" };
  };

  if (lines.length === 1) {
    const line = lines[0];
    // "Name - Title - Company" or "Name - Title at Company" has an explicit separator before the headline.
    if (/\s+[-–—]\s+/.test(line)) {
      return parseLinkedInHeadlineString(line);
    }
    // Otherwise, if the line contains role/company hints or pipe segments, treat it as a headline, not a name!
    if (HEADLINE_HINT_RE.test(line)) {
      return parseHeadlineOnly(line);
    }
    return { fullName: line, title: "", companyName: "" };
  }

  const firstLine = lines[0];
  const secondLine = lines[1];
  if (HEADLINE_HINT_RE.test(firstLine) && !/\s+[-–—]\s+/.test(firstLine)) {
    return parseHeadlineOnly(firstLine);
  }

  const parsedSecond = parseTitleAndCompany(secondLine.split("|")[0].trim());
  if (parsedSecond) {
    return {
      fullName: firstLine,
      title: parsedSecond.title,
      companyName: parsedSecond.companyName,
    };
  }
  return {
    fullName: firstLine,
    title: secondLine,
    companyName: lines[2] ?? "",
  };
}

/**
 * Extract person & company hints from a LinkedIn profile link cleanly without bypassing
 * authwalls or anti-bot gates.
 */
export async function extractLinkedInProfile(
  { linkedinUrl, profileText = "", fullName = "", title = "", companyName = "" },
  options = {},
) {
  const parsedUrl = parseLinkedInProfileUrl(linkedinUrl);
  if (!parsedUrl) {
    throw Object.assign(
      new Error("A valid LinkedIn profile URL (e.g. https://www.linkedin.com/in/...) is required"),
      { statusCode: 400 },
    );
  }

  const fetchFn = options.fetchFn ?? safeFetch;
  const timeoutMs = options.timeoutMs ?? 4500;
  let fetchStatus = "skipped";
  let blockedReason = null;
  let htmlData = { fullName: "", title: "", companyName: "", location: "" };

  const snippetData = profileText ? parseLinkedInSnippetText(profileText) : {};
  const explicitTitle = String(title).trim();
  const atCompanyFromTitle = !companyName && explicitTitle ? parseTitleAndCompany(explicitTitle.split("|")[0]) : null;
  const cleanTitleInput = atCompanyFromTitle ? atCompanyFromTitle.title : explicitTitle;
  const derivedCompanyInput = String(companyName).trim() || (atCompanyFromTitle ? atCompanyFromTitle.companyName : "");

  const alreadyHasProfileHints =
    (Boolean(String(fullName).trim()) || Boolean(snippetData.fullName)) &&
    (Boolean(derivedCompanyInput) || Boolean(snippetData.companyName));

  if (options.enableLinkedInFetch !== false && !alreadyHasProfileHints) {
    let response = null;
    try {
      response = await fetchFn(parsedUrl.canonicalUrl, {
        method: "GET",
        redirect: "follow",
        headers: {
          "User-Agent": "Mozilla/5.0 (compatible; EmailFinderEngine/1.0)",
          Accept: "text/html,application/xhtml+xml",
          "Accept-Language": "en-US,en;q=0.9",
        },
        signal: AbortSignal.timeout(timeoutMs),
      });

      if (response.status === 999 || response.status === 401 || response.status === 403 || response.status === 429) {
        await cancelResponseBody(response);
        fetchStatus = "authwall_or_blocked";
        blockedReason = `linkedin_http_${response.status}`;
      } else if (!response.ok) {
        await cancelResponseBody(response);
        fetchStatus = "fetch_failed";
        blockedReason = `linkedin_http_${response.status}`;
      } else {
        const html = (await response.text()).slice(0, 400_000);
        const parsedHtml = parseLinkedInProfileHtml(html, response.url || parsedUrl.canonicalUrl);
        if (parsedHtml.isAuthWall) {
          fetchStatus = "authwall_or_blocked";
          blockedReason = "linkedin_authwall";
        } else {
          fetchStatus = "public_metadata_extracted";
          htmlData = parsedHtml;
        }
      }
    } catch (err) {
      await cancelResponseBody(response);
      fetchStatus = "fetch_failed";
      blockedReason = err?.name === "TimeoutError" ? "linkedin_timeout" : err?.message || "linkedin_fetch_error";
    }
  }

  const resolvedFullName =
    String(fullName).trim() ||
    snippetData.fullName ||
    htmlData.fullName ||
    parsedUrl.fullName;
  const norm = normalizePersonName({ fullName: resolvedFullName });

  return {
    canonicalUrl: parsedUrl.canonicalUrl,
    slug: parsedUrl.slug,
    fetchStatus,
    blockedReason,
    firstName: norm.displayFirst || parsedUrl.firstName,
    lastName: norm.displayLast || parsedUrl.lastName,
    fullName: resolvedFullName || parsedUrl.fullName,
    title: cleanTitleInput || snippetData.title || htmlData.title || "",
    companyName: derivedCompanyInput || snippetData.companyName || htmlData.companyName || "",
    location: htmlData.location || "",
  };
}
