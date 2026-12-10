import { createHash } from "node:crypto";

/**
 * Consumer/free webmail providers mapped to `free_domain: true` (personal email).
 * Corporate custom domains hosted on Google Workspace or M365 are NOT in this list.
 */
export const FREE_EMAIL_DOMAINS = new Set([
  "gmail.com",
  "googlemail.com",
  "yahoo.com",
  "yahoo.co.in",
  "yahoo.co.uk",
  "ymail.com",
  "rocketmail.com",
  "outlook.com",
  "hotmail.com",
  "hotmail.co.uk",
  "live.com",
  "msn.com",
  "icloud.com",
  "me.com",
  "mac.com",
  "proton.me",
  "protonmail.com",
  "pm.me",
  "aol.com",
  "zohomail.com",
  "zohomail.in",
  "gmx.com",
  "gmx.net",
  "mail.com",
  "yandex.com",
  "yandex.ru",
  "rediffmail.com",
  "fastmail.com",
  "tutanota.com",
  "tuta.io",
  "hey.com",
  "duck.com",
]);

export const DISPOSABLE_EMAIL_DOMAINS = new Set([
  "mailinator.com",
  "yopmail.com",
  "yopmail.fr",
  "yopmail.net",
  "guerrillamail.com",
  "guerrillamailblock.com",
  "tempmail.com",
  "temp-mail.org",
  "10minutemail.com",
  "trashmail.com",
  "trashmail.net",
  "sharklasers.com",
  "throwawaymail.com",
  "maildrop.cc",
  "getnada.com",
  "dispostable.com",
  "mintemail.com",
  "mohmal.com",
  "fakeinbox.com",
  "emailondeck.com",
  "pokemail.net",
  "spam4.me",
  "mailnesia.com",
]);

export const ROLE_LOCAL_PARTS = new Set([
  "info",
  "support",
  "help",
  "helpdesk",
  "sales",
  "contact",
  "contactus",
  "hello",
  "hi",
  "team",
  "careers",
  "jobs",
  "hr",
  "recruiting",
  "talent",
  "admin",
  "admins",
  "administrator",
  "administrators",
  "webmaster",
  "postmaster",
  "hostmaster",
  "abuse",
  "security",
  "privacy",
  "legal",
  "compliance",
  "billing",
  "accounts",
  "accounting",
  "finance",
  "payments",
  "payroll",
  "press",
  "media",
  "pr",
  "marketing",
  "advertising",
  "noreply",
  "no-reply",
  "donotreply",
  "do-not-reply",
  "mailer-daemon",
  "notifications",
  "alerts",
  "feedback",
  "office",
  "enquiries",
  "inquiries",
  "inquiry",
  "customercare",
  "customerservice",
  "customersupport",
  "events",
  "general",
  "news",
  "newsletter",
  "operations",
  "ops",
  "orders",
  "partners",
  "procurement",
  "purchasing",
  "service",
  "services",
  "shipping",
  "shop",
  "store",
  "sysadmin",
  "techsupport",
]);

const HONORIFICS = new Set(["mr", "mrs", "ms", "miss", "mx", "dr", "prof", "sir", "madam"]);
const SUFFIXES = new Set(["jr", "sr", "ii", "iii", "iv", "phd", "md", "mba", "esq"]);

/**
 * Normalize a raw domain or website URL to a lowercase bare hostname.
 * @param {string} input
 * @returns {string}
 */
export function normalizeDomain(input) {
  if (typeof input !== "string") return "";
  let value = input.trim().toLowerCase();
  if (!value) return "";
  if (value.includes("@")) {
    value = value.split("@").pop() ?? "";
  }
  if (/^[a-z][a-z0-9+.-]*:\/\//.test(value)) {
    try {
      value = new URL(value).hostname.toLowerCase();
    } catch {
      return "";
    }
  } else {
    value = value.split("/")[0].split("?")[0].split("#")[0];
  }
  value = value.replace(/:\d+$/, "").replace(/^www\./, "");
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(value)) {
    return "";
  }
  return value;
}

/**
 * Compute MD5 and SHA-256 hashes of a normalized email address.
 * @param {string} email
 * @returns {{ email_md5: string, email_sha256: string }}
 */
export function hashEmail(email) {
  const normalized = String(email).trim().toLowerCase();
  return {
    email_md5: createHash("md5").update(normalized).digest("hex"),
    email_sha256: createHash("sha256").update(normalized).digest("hex"),
  };
}

/**
 * Classify an email address as business, personal (free_domain), disposable, or role.
 * @param {string} email
 */
export function classifyEmail(email) {
  const trimmed = String(email ?? "").trim().toLowerCase();
  const atIdx = trimmed.lastIndexOf("@");
  if (atIdx <= 0 || atIdx === trimmed.length - 1) {
    return null;
  }
  const localPart = trimmed.slice(0, atIdx);
  const domain = normalizeDomain(trimmed.slice(atIdx + 1));
  if (!domain || !/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+$/i.test(localPart)) {
    return null;
  }

  const isDisposable = DISPOSABLE_EMAIL_DOMAINS.has(domain);
  const isFree = FREE_EMAIL_DOMAINS.has(domain);
  const isRole = ROLE_LOCAL_PARTS.has(localPart);
  const hashes = hashEmail(`${localPart}@${domain}`);

  return {
    email: `${localPart}@${domain}`,
    localPart,
    domain,
    free_domain: isFree,
    is_disposable: isDisposable,
    is_role: isRole,
    domain_type: isDisposable ? "disposable" : isFree ? "personal" : "business",
    ...hashes,
  };
}

const TRANSLIT_MAP = {
  ß: "ss",
  æ: "ae",
  ø: "o",
  œ: "oe",
  đ: "d",
  ł: "l",
  þ: "th",
  ı: "i",
};

/**
 * Transliterate diacritics and keep only ASCII alphanumeric characters.
 * @param {string} token
 * @returns {string}
 */
export function cleanNameToken(token) {
  return String(token ?? "")
    .toLowerCase()
    .replace(/[ßæøœđłþı]/g, (ch) => TRANSLIT_MAP[ch] ?? ch)
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[^a-z0-9]/g, "");
}

/**
 * Parse and normalize first, middle, and last name tokens for email pattern generation.
 * @param {{ firstName?: string, lastName?: string, fullName?: string }} input
 */
export function normalizePersonName({ firstName = "", lastName = "", fullName = "" }) {
  let firstRaw = String(firstName ?? "").trim();
  let lastRaw = String(lastName ?? "").trim();
  let middleRaw = "";

  if ((!firstRaw || !lastRaw) && fullName) {
    const cleanedFull = String(fullName).replace(/\([^)]*\)/g, " ").trim();
    const tokens = cleanedFull
      .split(/\s+/)
      .filter(Boolean);
    while (tokens.length > 1 && HONORIFICS.has(cleanNameToken(tokens[0]))) {
      tokens.shift();
    }
    while (tokens.length > 1 && SUFFIXES.has(cleanNameToken(tokens[tokens.length - 1]))) {
      tokens.pop();
    }
    if (!firstRaw && tokens.length >= 1) {
      firstRaw = tokens[0];
    }
    if (!lastRaw && tokens.length >= 2) {
      if (tokens.length >= 3) {
        middleRaw = tokens.slice(1, -1).join("");
      }
      lastRaw = tokens[tokens.length - 1];
    }
  }

  const first = cleanNameToken(firstRaw);
  const last = cleanNameToken(lastRaw);
  const middle = cleanNameToken(middleRaw);

  return {
    first,
    last,
    middle,
    f: first.slice(0, 1),
    l: last.slice(0, 1),
    m: middle.slice(0, 1),
    displayFirst: firstRaw || first,
    displayLast: lastRaw || last,
    displayFull: String(fullName || `${firstRaw} ${lastRaw}`).replace(/\([^)]*\)/g, " ").replace(/\s+/g, " ").trim(),
  };
}

/**
 * Mask last name for unrevealed Net New records (e.g. "Jaspreet S------").
 * @param {string} firstName
 * @param {string} lastName
 * @returns {string}
 */
export function maskLastName(lastName) {
  const clean = String(lastName ?? "").trim();
  if (!clean) return "";
  if (clean.length === 1) return clean;
  return `${clean[0]}${"-".repeat(Math.min(6, clean.length - 1))}`;
}
