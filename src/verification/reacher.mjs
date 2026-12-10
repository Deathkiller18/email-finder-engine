import { classifyEmail, hashEmail, normalizeDomain } from "../domain/emailClassify.mjs";
import { cancelResponseBody, safeFetch } from "../net/safeFetch.mjs";

const MAIL_PROVIDERS = [
  "gmail.com",
  "yahoo.com",
  "outlook.com",
  "hotmail.com",
  "protonmail.com",
  "icloud.com",
  "yandex.com",
];

const SKIP_CATCHALL_DOMAINS = new Set([
  "gmail.com",
  "hotmail.com",
  "hotmail.fr",
  "hotmail.nl",
  "yahoo.com",
  "yahoo.fr",
]);

const SKIP_CATCHALL_MX_SUFFIXES = [".antispamcloud.com"];

const YAHOO_SIGNUP_URL =
  "https://login.yahoo.com/account/create?lang=en-US&src=ym&done=https%3A%2F%2Fmail.yahoo.com%2F&specId=yidregsimplified";
const YAHOO_VALIDATE_URL =
  "https://login.yahoo.com/account/create/validate?lang=en-US&src=ym&done=https%3A%2F%2Fmail.yahoo.com%2F&specId=yidregsimplified&validateField=userId";
const BROWSER_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36";

function levenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

/**
 * Port of Reacher `core/src/syntax/mod.rs` typo domain suggestion.
 * Suggests a corrected provider when Levenshtein distance < 3 and domain is not already exact.
 */
export function suggestSimilarMailProvider(localPart, domain) {
  if (!localPart || !domain) return null;
  const clean = domain.toLowerCase();
  if (MAIL_PROVIDERS.includes(clean)) return null;
  for (const candidate of MAIL_PROVIDERS) {
    const dist = levenshtein(clean, candidate);
    if (dist > 0 && dist < 3) {
      return `${localPart}@${candidate}`;
    }
  }
  return null;
}

/**
 * Port of Reacher `core/src/syntax/normalize.rs` (canonicalizes Gmail/Googlemail dots & +tags).
 */
export function normalizeReacherEmail(localPart, domain) {
  if (!localPart || !domain) return null;
  const lowerDomain = domain.toLowerCase();
  const lowerLocal = localPart.toLowerCase();
  if (lowerDomain !== "gmail.com" && lowerDomain !== "googlemail.com") {
    return `${lowerLocal}@${lowerDomain}`;
  }
  const baseUser = lowerLocal.split("+")[0].replace(/\./g, "");
  return `${baseUser}@gmail.com`;
}

/**
 * Reacher-aligned email provider classification from MX hostnames (`core/src/mx/mod.rs`).
 */
export function isHotmailB2C(mxHost) {
  const host = String(mxHost ?? "").toLowerCase().replace(/\.$/, "");
  if (host.endsWith(".olc.protection.outlook.com")) return true;
  if (!host.endsWith(".mx.microsoft")) return false;
  const label = host.slice(0, -".mx.microsoft".length).split(".")[0] ?? "";
  const [brand, ...tldParts] = label.split("-");
  if (!["hotmail", "outlook", "live", "msn", "windowslive"].includes(brand)) return false;
  return tldParts.length > 0 && tldParts.every((p) => p.length >= 2 && p.length <= 3 && /^[a-z]+$/.test(p));
}

export function isHotmailB2B(mxHost) {
  const host = String(mxHost ?? "").toLowerCase().replace(/\.$/, "");
  return (host.endsWith(".protection.outlook.com") || host.endsWith(".mx.microsoft")) && !isHotmailB2C(host);
}

/**
 * Check Reacher `core/src/rules.json` rules (`SkipCatchAll`, `SmtpTimeout45s`).
 */
export function hasReacherRule(domain, mxHosts = [], rule) {
  const cleanDomain = normalizeDomain(domain);
  if (rule === "SkipCatchAll" && SKIP_CATCHALL_DOMAINS.has(cleanDomain)) {
    return true;
  }
  for (const r of mxHosts) {
    const host = String(r?.exchange ?? r ?? "").toLowerCase().replace(/\.$/, "");
    if (!host) continue;
    if (rule === "SkipCatchAll" && SKIP_CATCHALL_MX_SUFFIXES.some((suf) => `.${host}`.endsWith(suf))) {
      return true;
    }
    if (
      rule === "SmtpTimeout45s" &&
      (host.endsWith(".antispamcloud.com") ||
        [
          "futuresinitiative.org",
          "mail.digimarcon.com",
          "mail.glasasoftball.org",
          "nosotrosorg.com",
        ].includes(host))
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Build OneDrive personal SharePoint URL corresponding to a Microsoft 365 corporate email.
 * Port of Reacher `core/src/smtp/outlook/microsoft365.rs`.
 */
export function getOneDriveProbeUrl(emailAddress) {
  const lower = String(emailAddress ?? "").trim().toLowerCase();
  const atIdx = lower.indexOf("@");
  if (atIdx <= 0) return null;
  const username = lower.slice(0, atIdx);
  const domain = lower.slice(atIdx + 1);
  const tenant = domain.split(".")[0];
  if (!tenant || !username) return null;
  return `https://${tenant}-my.sharepoint.com/personal/${username.replaceAll(".", "_")}_${domain.replaceAll(".", "_")}/_layouts/15/onedrive.aspx`;
}

/**
 * Passive Port-25-free Microsoft 365 existence check via SharePoint/OneDrive HTTP 403 signal.
 * Per Reacher `microsoft365.rs`: HTTP 403 strongly indicates the tenant mailbox exists;
 * other statuses/errors return `exists: null` (never a false negative).
 *
 * @param {string} rawEmail
 * @param {{ fetchFn?: typeof fetch, timeoutMs?: number }} [options]
 * @returns {Promise<{ exists: true | null, statusCode: number | null, url: string | null }>}
 */
export async function checkMicrosoft365Api(rawEmail, options = {}) {
  const parsed = classifyEmail(rawEmail);
  if (!parsed || parsed.free_domain || parsed.is_disposable) {
    return { exists: null, statusCode: null, url: null };
  }
  const url = getOneDriveProbeUrl(parsed.email);
  if (!url) return { exists: null, statusCode: null, url: null };

  const fetchFn = options.fetchFn ?? safeFetch;
  const timeoutMs = options.timeoutMs ?? 3500;
  let res = null;
  try {
    res = await fetchFn(url, {
      method: "HEAD",
      redirect: "manual",
      headers: { "User-Agent": "EmailFinderEngine/1.0" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (res.status === 403) {
      return { exists: true, statusCode: 403, url };
    }
    return { exists: null, statusCode: res.status, url };
  } catch {
    return { exists: null, statusCode: null, url };
  } finally {
    await cancelResponseBody(res);
  }
}

/**
 * Probe top candidate emails concurrently against Microsoft 365 OneDrive (Port-25-free).
 */
export async function findMicrosoft365Match(candidateEmails, options = {}) {
  const limit = options.maxM365Candidates ?? 6;
  const targets = candidateEmails.slice(0, limit);
  const outcomes = new Map();
  const results = await Promise.all(
    targets.map(async (email) => ({
      email,
      res: await checkMicrosoft365Api(email, options),
    })),
  );
  let matchedEmail = null;
  for (const { email, res } of results) {
    outcomes.set(email, res.exists === true);
    if (res.exists === true && !matchedEmail) {
      matchedEmail = email;
    }
  }
  return { matchedEmail, probedCount: targets.length, outcomes };
}

function extractHiddenInput(html, name) {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const tagMatch = new RegExp(`<input[^>]*\\bname="${escaped}"[^>]*>`, "i").exec(html);
  if (!tagMatch) return null;
  const valMatch = /\bvalue="([^"]*)"/i.exec(tagMatch[0]);
  return valMatch ? valMatch[1] : null;
}

function extractYahooCookies(headers) {
  const rawList =
    typeof headers?.getSetCookie === "function"
      ? headers.getSetCookie()
      : headers?.get?.("set-cookie")
        ? [headers.get("set-cookie")]
        : [];
  const pairs = rawList
    .map((v) => String(v).split(";")[0].trim())
    .filter(Boolean);
  const hasSession = pairs.some((p) => p.split("=")[0] === "AS");
  return hasSession ? pairs.join("; ") : null;
}

/**
 * Port of Reacher `core/src/smtp/yahoo/api.rs` HTTP validation endpoint.
 * Stops immediately as unknown (`exists: null`) if Yahoo issues a challenge redirect or rate limit.
 *
 * @param {string} rawEmail
 * @param {{ fetchFn?: typeof fetch, timeoutMs?: number }} [options]
 * @returns {Promise<{ exists: boolean | null, reason: string }>}
 */
export async function checkYahooApi(rawEmail, options = {}) {
  const parsed = classifyEmail(rawEmail);
  if (!parsed) return { exists: null, reason: "invalid_syntax" };

  const fetchFn = options.fetchFn ?? safeFetch;
  const timeoutMs = options.timeoutMs ?? 4500;
  try {
    const pageRes = await fetchFn(YAHOO_SIGNUP_URL, {
      method: "GET",
      headers: { "User-Agent": BROWSER_UA },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!pageRes.ok) {
      await cancelResponseBody(pageRes);
      return { exists: null, reason: `yahoo_http_${pageRes.status}` };
    }
    const cookieHeader = extractYahooCookies(pageRes.headers);
    if (!cookieHeader) {
      await cancelResponseBody(pageRes);
      return { exists: null, reason: "yahoo_no_session_cookie" };
    }
    const html = await pageRes.text();
    const sessionIndex = extractHiddenInput(html, "sessionIndex");
    const acrumb = extractHiddenInput(html, "acrumb");
    const crumb = extractHiddenInput(html, "crumb") ?? "";
    if (!sessionIndex || !acrumb) {
      return { exists: null, reason: "yahoo_missing_form_tokens" };
    }

    const form = new URLSearchParams({
      acrumb,
      crumb,
      sessionIndex,
      specId: "yidregsimplified",
      userId: parsed.localPart,
      yidDomain: parsed.domain === "ymail.com" || parsed.domain === "rocketmail.com" ? parsed.domain : "yahoo.com",
    });

    const valRes = await fetchFn(YAHOO_VALIDATE_URL, {
      method: "POST",
      headers: {
        Origin: "https://login.yahoo.com",
        Referer: YAHOO_SIGNUP_URL,
        "X-Requested-With": "XMLHttpRequest",
        "User-Agent": BROWSER_UA,
        Accept: "*/*",
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: cookieHeader,
      },
      body: form.toString(),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!valRes.ok) {
      await cancelResponseBody(valRes);
      return { exists: null, reason: `yahoo_validate_http_${valRes.status}` };
    }
    const data = await valRes.json();
    if (data?.redirect) {
      return { exists: null, reason: `yahoo_challenge_redirect` };
    }
    const errId = data?.fields?.userId?.error?.id ?? null;
    if (!errId) {
      return { exists: false, reason: "username_available" };
    }
    if (errId === "IDENTIFIER_EXISTS" || errId === "IDENTIFIER_NOT_AVAILABLE") {
      return { exists: true, reason: errId };
    }
    return { exists: null, reason: `yahoo_rule:${errId}` };
  } catch (err) {
    return { exists: null, reason: err?.message || "yahoo_request_failed" };
  }
}

/**
 * Port of Reacher `core/src/lib.rs` `calculate_reachable` semantics.
 * @returns {"safe" | "risky" | "invalid" | "unknown"}
 */
export function calculateReacherReachability({
  validSyntax = true,
  acceptsMail = true,
  isDisposable = false,
  isRoleAccount = false,
  smtpReachable = false,
  isDeliverable = false,
  isCatchAll = false,
  hasFullInbox = false,
  isDisabled = false,
  providerConfirmed = false,
  providerRejected = false,
  smtpInconclusive = false,
}) {
  if (!validSyntax || !acceptsMail) return "invalid";
  if (isDisposable) return "invalid";
  if (isDisabled || providerRejected) return "invalid";

  if (smtpReachable) {
    if (isRoleAccount || isCatchAll || hasFullInbox) return "risky";
    if (isDeliverable || providerConfirmed) return "safe";
    // Policy/IP blocks, greylisting and unexplained replies say nothing about the mailbox itself.
    if (smtpInconclusive) return "unknown";
    return "invalid";
  }

  if (providerConfirmed) {
    return isRoleAccount ? "risky" : "safe";
  }

  return "unknown";
}

/**
 * Check whether an optional external Reacher HTTP server (`/v1/version` -> `/v0/version`) is live.
 */
export async function checkReacherBackendHealth(options = {}) {
  const reacherUrl = String(options.reacherUrl ?? process.env.REACHER_API_URL ?? "")
    .trim()
    .replace(/\/$/, "");
  if (!reacherUrl) {
    return { configured: false, reachable: false, reacherUrl: null, version: null, mode: "reacher_native" };
  }
  const secret = String(options.reacherSecret ?? process.env.REACHER_SECRET ?? "").trim();
  const fetchFn = options.fetchFn ?? safeFetch;
  const timeoutMs = options.timeoutMs ?? 3000;
  const headers = secret ? { "x-reacher-secret": secret, Authorization: secret } : {};

  for (const path of ["/v1/version", "/v0/version", "/"]) {
    try {
      const res = await fetchFn(`${reacherUrl}${path}`, {
        headers,
        signal: AbortSignal.timeout(timeoutMs),
        // Operator-configured service (often a local Docker container), so private addresses are allowed.
        allowPrivateNetwork: true,
      });
      if (res.ok) {
        let version = null;
        try {
          const json = await res.json();
          version = json?.version ?? null;
        } catch {
          version = null;
        }
        return { configured: true, reachable: true, reacherUrl, version, mode: "reacher_remote" };
      }
      await cancelResponseBody(res);
    } catch {
      // Try fallback endpoint.
    }
  }
  return { configured: true, reachable: false, reacherUrl, version: null, mode: "reacher_native_fallback" };
}

/**
 * Call an external Reacher HTTP backend (`POST /v1/check_email`, fallback `POST /v0/check_email`).
 * @returns {Promise<{ ok: true, data: any, endpoint: string } | { ok: false, error: string }>}
 */
export async function queryReacherBackend(toEmail, options = {}) {
  const reacherUrl = String(options.reacherUrl ?? process.env.REACHER_API_URL ?? "")
    .trim()
    .replace(/\/$/, "");
  if (!reacherUrl) {
    return { ok: false, error: "reacher_url_not_configured" };
  }

  const secret = String(options.reacherSecret ?? process.env.REACHER_SECRET ?? "").trim();
  const fetchFn = options.fetchFn ?? safeFetch;
  const timeoutMs = Math.max(options.timeoutMs ?? 8000, 8000);
  const payload = {
    to_email: toEmail,
    ...(options.mailFrom ? { from_email: options.mailFrom } : {}),
    ...(options.heloDomain ? { hello_name: options.heloDomain } : {}),
    ...(typeof options.smtpPort === "number" ? { smtp_port: options.smtpPort } : {}),
  };

  let lastError = "reacher_unreachable";
  for (const path of ["/v1/check_email", "/v0/check_email"]) {
    try {
      const res = await fetchFn(`${reacherUrl}${path}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(secret ? { "x-reacher-secret": secret, Authorization: secret } : {}),
        },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(timeoutMs),
        allowPrivateNetwork: true,
      });
      if (res.status === 404) {
        await cancelResponseBody(res);
        lastError = `reacher_http_404_${path}`;
        continue;
      }
      if (!res.ok) {
        await cancelResponseBody(res);
        lastError = `reacher_http_${res.status}`;
        continue;
      }
      const data = await res.json();
      if (data && typeof data.is_reachable === "string") {
        return { ok: true, data, endpoint: `${reacherUrl}${path}` };
      }
      lastError = "reacher_invalid_payload";
    } catch (err) {
      lastError = err?.message || "reacher_request_failed";
    }
  }
  return { ok: false, error: lastError };
}

/**
 * Construct a Gravatar profile URL if existence is confirmed (Reacher `MiscDetails.gravatar_url`).
 */
export function buildGravatarUrl(email, hit) {
  if (hit !== true) return null;
  const { email_md5 } = hashEmail(email);
  return `https://www.gravatar.com/avatar/${email_md5}?d=404`;
}
