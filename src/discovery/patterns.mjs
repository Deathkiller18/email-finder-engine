import { classifyEmail, normalizeDomain, normalizePersonName } from "../domain/emailClassify.mjs";

/**
 * Ordered catalog of corporate email local-part patterns with empirical priors.
 * Priors sum to ~1.0 across typical B2B corporate conventions.
 */
export const EMAIL_PATTERNS = [
  { id: "{first}.{last}", weight: 0.35, render: (n) => (n.first && n.last ? `${n.first}.${n.last}` : null) },
  { id: "{first}", weight: 0.14, render: (n) => (n.first ? `${n.first}` : null) },
  { id: "{f}{last}", weight: 0.14, render: (n) => (n.f && n.last ? `${n.f}${n.last}` : null) },
  { id: "{first}{last}", weight: 0.10, render: (n) => (n.first && n.last ? `${n.first}${n.last}` : null) },
  { id: "{f}.{last}", weight: 0.08, render: (n) => (n.f && n.last ? `${n.f}.${n.last}` : null) },
  { id: "{first}_{last}", weight: 0.05, render: (n) => (n.first && n.last ? `${n.first}_${n.last}` : null) },
  { id: "{first}{l}", weight: 0.04, render: (n) => (n.first && n.l ? `${n.first}${n.l}` : null) },
  { id: "{first}.{l}", weight: 0.03, render: (n) => (n.first && n.l ? `${n.first}.${n.l}` : null) },
  { id: "{last}.{first}", weight: 0.02, render: (n) => (n.first && n.last ? `${n.last}.${n.first}` : null) },
  { id: "{last}{f}", weight: 0.015, render: (n) => (n.f && n.last ? `${n.last}${n.f}` : null) },
  { id: "{f}_{last}", weight: 0.01, render: (n) => (n.f && n.last ? `${n.f}_${n.last}` : null) },
  { id: "{first}-{last}", weight: 0.01, render: (n) => (n.first && n.last ? `${n.first}-${n.last}` : null) },
  { id: "{last}", weight: 0.008, render: (n) => (n.last ? `${n.last}` : null) },
  { id: "{f}{l}", weight: 0.004, render: (n) => (n.f && n.l ? `${n.f}${n.l}` : null) },
  { id: "{last}.{f}", weight: 0.003, render: (n) => (n.f && n.last ? `${n.last}.${n.f}` : null) },
  { id: "{first}.{m}.{last}", weight: 0.003, render: (n) => (n.first && n.m && n.last ? `${n.first}.${n.m}.${n.last}` : null) },
  { id: "{l}{first}", weight: 0.002, render: (n) => (n.first && n.l ? `${n.l}${n.first}` : null) },
  { id: "{first}_{l}", weight: 0.002, render: (n) => (n.first && n.l ? `${n.first}_${n.l}` : null) },
];

/**
 * Identify which pattern template produced a known corporate email for a person.
 * Returns all matching pattern IDs (useful when e.g. 1-letter first names collide).
 * @param {{ firstName?: string, lastName?: string, fullName?: string, email: string }} sample
 * @returns {string[]}
 */
export function matchEmailPatterns(sample) {
  const parsed = classifyEmail(sample.email);
  if (!parsed || parsed.free_domain || parsed.is_role) return [];
  const name = normalizePersonName(sample);
  if (!name.first && !name.last) return [];

  let matches = [];
  for (const pattern of EMAIL_PATTERNS) {
    const local = pattern.render(name);
    if (local && local === parsed.localPart) {
      matches.push(pattern.id);
    }
  }
  // A one-letter "first"/"last" name is really an initial (e.g. siblings like `j.smith@` scraped
  // without a full name): prefer the initial-based pattern instead of tying with the full-name one.
  if (name.first.length === 1) matches = preferInitialPatterns(matches, "{first}");
  if (name.last.length === 1) matches = preferInitialPatterns(matches, "{last}");
  return matches;
}

function preferInitialPatterns(matches, fullNameToken) {
  const initialOnly = matches.filter((id) => !id.includes(fullNameToken));
  return initialOnly.length > 0 ? initialOnly : matches;
}

/**
 * True when `localPart` is exactly one of the catalogued renderings of the person's name
 * (`jane.doe`, `jdoe`, `jane`, ...).
 * @param {{ firstName?: string, lastName?: string, fullName?: string }} person
 * @param {string} localPart
 */
export function localPartMatchesPerson(person, localPart) {
  const local = String(localPart ?? "").trim().toLowerCase();
  if (!local) return false;
  const name = normalizePersonName(person ?? {});
  if (!name.first && !name.last) return false;
  return EMAIL_PATTERNS.some((pattern) => pattern.render(name) === local);
}

/**
 * Infer the dominant email pattern of a company from known employee emails at its domain.
 * Verified samples count 2x compared to unverified samples.
 * @param {Array<{ firstName?: string, lastName?: string, fullName?: string, email: string, verified?: boolean }>} samples
 * @returns {{ pattern: string | null, confidence: number, sampleCount: number, distribution: Record<string, number> }}
 */
export function inferCompanyPattern(samples) {
  const scores = new Map();
  let matchedSamples = 0;

  for (const sample of samples) {
    const matched = matchEmailPatterns(sample);
    if (matched.length === 0) continue;
    matchedSamples += 1;
    const sampleWeight = sample.verified ? 2 : 1;
    // Split weight if a short/ambiguous name matches multiple patterns (e.g. first == f).
    const perMatchWeight = sampleWeight / matched.length;
    for (const patternId of matched) {
      scores.set(patternId, (scores.get(patternId) ?? 0) + perMatchWeight);
    }
  }

  if (matchedSamples === 0) {
    return { pattern: null, confidence: 0, sampleCount: 0, distribution: {} };
  }

  const totalScore = [...scores.values()].reduce((acc, val) => acc + val, 0);
  const ranked = [...scores.entries()].sort((a, b) => b[1] - a[1]);
  const [bestPattern, bestScore] = ranked[0];
  const purity = totalScore > 0 ? bestScore / totalScore : 0;
  // Scale confidence by both purity and sample count (1 sample -> capped at 0.78; >=3 -> up to 0.96).
  const countFactor = Math.min(1, 0.55 + matchedSamples * 0.15);
  const confidence = Number((purity * countFactor).toFixed(2));

  const distribution = {};
  for (const [id, score] of ranked) {
    distribution[id] = Number((score / totalScore).toFixed(3));
  }

  return {
    pattern: bestPattern,
    confidence,
    sampleCount: matchedSamples,
    distribution,
  };
}

/**
 * Generate deduplicated candidate corporate email permutations ordered by likelihood.
 * If the company already has a known pattern, that pattern is ranked first.
 * @param {{ firstName?: string, lastName?: string, fullName?: string, domain: string, knownPattern?: string | null, patternConfidence?: number, maxCandidates?: number }} input
 */
export function generateEmailCandidates({
  firstName = "",
  lastName = "",
  fullName = "",
  domain,
  knownPattern = null,
  patternConfidence = 0,
  maxCandidates = 18,
}) {
  const cleanDomain = normalizeDomain(domain);
  if (!cleanDomain) return [];

  const name = normalizePersonName({ firstName, lastName, fullName });
  if (!name.first && !name.last) return [];

  const seen = new Set();
  const candidates = [];

  const addCandidate = (patternId, priorWeight, isKnownPatternMatch) => {
    const def = EMAIL_PATTERNS.find((p) => p.id === patternId);
    if (!def) return;
    const local = def.render(name);
    if (!local) return;
    const email = `${local}@${cleanDomain}`;
    if (seen.has(email)) return;
    seen.add(email);
    candidates.push({
      email,
      pattern: patternId,
      priorWeight,
      isKnownPatternMatch,
    });
  };

  if (knownPattern) {
    addCandidate(knownPattern, Math.max(0.5, patternConfidence || 0.75), true);
  }

  for (const pattern of EMAIL_PATTERNS) {
    addCandidate(pattern.id, pattern.weight, pattern.id === knownPattern);
    if (candidates.length >= maxCandidates) break;
  }

  return candidates.slice(0, maxCandidates);
}

/**
 * Compute an honest Apollo-style `extrapolated_email_confidence` (0.05..0.99)
 * from verification outcome, catch-all status, pattern confidence, and OSINT corroboration.
 */
export function computeEmailConfidence({
  smtpOutcome,
  isCatchAll,
  hasMx,
  isKnownPatternMatch = false,
  patternConfidence = 0,
  priorWeight = 0.1,
  osintMatch = false,
}) {
  if (!hasMx) return 0.05;

  if (osintMatch) {
    if (smtpOutcome === "accepted" && isCatchAll === false) return 0.99;
    if (smtpOutcome === "rejected_user_unknown") return 0.15;
    return 0.9;
  }

  if (smtpOutcome === "accepted" && isCatchAll === false) {
    return isKnownPatternMatch ? 0.98 : 0.95;
  }

  if (smtpOutcome === "rejected_user_unknown") {
    return 0.05;
  }

  // Catch-all or SMTP unreachable/blocked: rely on inferred company pattern + priors.
  let base = isKnownPatternMatch
    ? 0.56 + Math.min(0.28, (patternConfidence || 0.5) * 0.3)
    : 0.25 + Math.min(0.35, priorWeight * 0.95);

  if (isCatchAll === true && smtpOutcome === "accepted") {
    base += 0.06;
  }
  if (smtpOutcome === "port_blocked_or_unreachable") {
    base = Math.min(base, 0.78);
  }

  return Number(Math.max(0.05, Math.min(0.89, base)).toFixed(2));
}
