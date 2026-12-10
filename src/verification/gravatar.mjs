import { hashEmail } from "../domain/emailClassify.mjs";
import { cancelResponseBody, safeFetch } from "../net/safeFetch.mjs";

/**
 * Port-25-free Gravatar existence probe.
 * Many professionals link their real work or personal email to Gravatar (used by GitHub,
 * WordPress, Stack Overflow, etc.). `GET .../avatar/<md5>?d=404&s=80` returns 200 if registered.
 * Network errors return `null` (unknown) — never a false negative.
 *
 * @param {string} rawEmail
 * @param {{ fetchFn?: typeof fetch, timeoutMs?: number }} [options]
 * @returns {Promise<boolean | null>}
 */
export async function hasGravatar(rawEmail, options = {}) {
  const email = String(rawEmail ?? "").trim().toLowerCase();
  if (!email || !email.includes("@")) return null;

  const fetchFn = options.fetchFn ?? safeFetch;
  const timeoutMs = options.timeoutMs ?? 3500;
  const { email_md5 } = hashEmail(email);
  const url = `https://www.gravatar.com/avatar/${email_md5}?d=404&s=80`;

  let res = null;
  try {
    res = await fetchFn(url, {
      method: "GET",
      headers: { "User-Agent": "EmailFinderEngine/1.0" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (res.status === 200) return true;
    if (res.status === 404) return false;
    return null;
  } catch {
    return null;
  } finally {
    await cancelResponseBody(res);
  }
}

/**
 * Probe top candidate emails concurrently for a Gravatar match without Port 25.
 * Returns the first matching candidate plus a map of all probed outcomes.
 *
 * @param {string[]} candidateEmails
 * @param {{ fetchFn?: typeof fetch, timeoutMs?: number, maxGravatarCandidates?: number }} [options]
 */
export async function findGravatarMatch(candidateEmails, options = {}) {
  const limit = options.maxGravatarCandidates ?? 8;
  const targets = candidateEmails.slice(0, limit);
  const outcomes = new Map();

  const results = await Promise.all(
    targets.map(async (email) => ({
      email,
      hit: await hasGravatar(email, options),
    })),
  );

  let matchedEmail = null;
  for (const { email, hit } of results) {
    outcomes.set(email, hit);
    if (hit === true && !matchedEmail) {
      matchedEmail = email;
    }
  }

  return {
    matchedEmail,
    probedCount: targets.length,
    outcomes,
  };
}
