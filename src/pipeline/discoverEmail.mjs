import { newObjectId, runInTransaction } from "../db.mjs";
import { classifyEmail, maskLastName, normalizeDomain, normalizePersonName } from "../domain/emailClassify.mjs";
import { resolveCompanyDomain } from "../discovery/domainResolver.mjs";
import { extractLinkedInProfile } from "../discovery/linkedin.mjs";
import {
  computeEmailConfidence,
  generateEmailCandidates,
  inferCompanyPattern,
  localPartMatchesPerson,
} from "../discovery/patterns.mjs";
import {
  crawlCompanyWebsite,
  discoverGitHubEmails,
  doesEmailMatchPerson,
  extractStructuredSiblingSamples,
  searchGitHubUserByName,
} from "../discovery/osint.mjs";
import { findGravatarMatch } from "../verification/gravatar.mjs";
import {
  buildGravatarUrl,
  calculateReacherReachability,
  findMicrosoft365Match,
  queryReacherBackend,
} from "../verification/reacher.mjs";
import { assessEmailSignals } from "../verification/score.mjs";
import { CONCLUSIVE_SMTP_OUTCOMES, inspectDomainDns, probeDomainSmtp } from "../verification/smtpVerifier.mjs";

const DNS_CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const dbDnsDetailsCache = new WeakMap();

/**
 * Renumber a person's `contact_emails.position` so the strongest, freshest address comes first:
 * business before personal, then verified > extrapolated > unavailable, then most recently verified/added.
 * @param {import("node:sqlite").DatabaseSync} db
 * @param {string} personId
 */
export function reorderContactEmails(db, personId) {
  const rows = db
    .prepare(`
      SELECT id FROM contact_emails
      WHERE person_id = ?
      ORDER BY free_domain ASC,
        CASE email_status WHEN 'verified' THEN 0 WHEN 'extrapolated' THEN 1 ELSE 2 END ASC,
        COALESCE(last_verified_at, created_at) DESC,
        position ASC
    `)
    .all(personId);
  const update = db.prepare("UPDATE contact_emails SET position = ? WHERE id = ?");
  rows.forEach((row, idx) => update.run(idx, row.id));
}

/**
 * DNS facts persisted on the organization row, used when the in-memory cache is cold (e.g. after a restart).
 */
function dnsDetailsFromOrgRow(org) {
  const mxRecords = JSON.parse(org.mx_hosts_json || "[]");
  return {
    domain: org.domain,
    hasMx: mxRecords.length > 0,
    mxRecords,
    mxProvider: org.mx_provider,
    hasSpf: Boolean(org.has_spf),
    hasDmarc: Boolean(org.has_dmarc),
    dmarcPolicy: org.dmarc_policy ?? null,
    mxResolversOk: org.mx_resolvers_ok ?? (mxRecords.length > 0 ? 1 : 0),
    mxAgreement: Boolean(org.mx_agreement),
    isNullMx: Boolean(org.is_null_mx),
    mxUnknown: false,
  };
}

/**
 * Find a person already stored for this organization: same LinkedIn profile, or same name without a
 * conflicting LinkedIn profile.
 */
function findExistingPerson(db, organizationId, { linkedinUrl, firstName, lastName }) {
  if (linkedinUrl) {
    const byUrl = db
      .prepare("SELECT * FROM people WHERE organization_id = ? AND linkedin_url = ? ORDER BY created_at ASC LIMIT 1")
      .get(organizationId, linkedinUrl);
    if (byUrl) return byUrl;
  }
  if (!firstName) return null;
  const sameName = db
    .prepare(`
      SELECT * FROM people
      WHERE organization_id = ? AND first_name = ? COLLATE NOCASE AND last_name = ? COLLATE NOCASE
      ORDER BY created_at ASC
    `)
    .all(organizationId, firstName, lastName ?? "");
  return sameName.find((p) => !linkedinUrl || !p.linkedin_url || p.linkedin_url === linkedinUrl) ?? null;
}

function setCachedDnsDetails(db, domain, dnsInfo) {
  let map = dbDnsDetailsCache.get(db);
  if (!map) {
    map = new Map();
    dbDnsDetailsCache.set(db, map);
  }
  map.set(domain, dnsInfo);
}

function getCachedDnsDetails(db, domain) {
  return dbDnsDetailsCache.get(db)?.get(domain) ?? null;
}

/**
 * Load current workspace team settings.
 * @param {import("node:sqlite").DatabaseSync} db
 */
export function getTeamSettings(db) {
  const row = db.prepare("SELECT * FROM team_settings WHERE id = 'default'").get();
  return {
    id: row.id,
    preferred_email_type: row.preferred_email_type,
    deliver_personal_as_secondary: Boolean(row.deliver_personal_as_secondary),
    catchall_protection_enabled: Boolean(row.catchall_protection_enabled),
    include_catchall_emails: Boolean(row.include_catchall_emails),
    updated_at: row.updated_at,
  };
}

/**
 * Ensure an organization row exists for the given domain and refresh DNS MX if stale.
 */
export async function ensureOrganization(db, { domain, companyName = "", industries = [], keywords = [], location = null }, options = {}) {
  const cleanDomain = normalizeDomain(domain);
  if (!cleanDomain) {
    throw Object.assign(new Error("A valid company domain or website URL is required"), { statusCode: 400 });
  }
  const now = new Date().toISOString();
  let org = db.prepare("SELECT * FROM organizations WHERE domain = ?").get(cleanDomain);

  if (!org) {
    const id = newObjectId();
    const displayName = companyName.trim() || cleanDomain;
    db.prepare(`
      INSERT INTO organizations (
        id, name, domain, primary_domain, website_url, industries_json, keywords_json,
        location, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      id,
      displayName,
      cleanDomain,
      cleanDomain,
      `https://${cleanDomain}`,
      JSON.stringify(industries),
      JSON.stringify(keywords),
      location,
      now,
      now,
    );
    org = db.prepare("SELECT * FROM organizations WHERE id = ?").get(id);
  }

  const lastChecked = org.last_mx_checked_at ? Date.parse(org.last_mx_checked_at) : 0;
  const stale = !lastChecked || Date.now() - lastChecked > DNS_CACHE_TTL_MS || options.forceDnsRefresh;

  let dnsDetails = stale ? null : getCachedDnsDetails(db, cleanDomain);
  if (stale) {
    const fresh = await inspectDomainDns(cleanDomain, options);
    if (fresh.mxUnknown) {
      // Transient DNS failure: never persist it as "no MX" (that would read as a hard "unavailable"
      // for 24h, even after a restart). Serve the last known MX hosts if any, and leave the row stale
      // so the next request retries the lookup.
      const known = dnsDetailsFromOrgRow(org);
      dnsDetails = known.mxRecords.length > 0 ? { ...known, servedStaleAfterDnsError: true } : fresh;
    } else {
      db.prepare(`
        UPDATE organizations
        SET mx_hosts_json = ?, mx_provider = ?, has_spf = ?, has_dmarc = ?, dmarc_policy = ?,
            mx_agreement = ?, mx_resolvers_ok = ?, is_null_mx = ?, last_mx_checked_at = ?, updated_at = ?
        WHERE id = ?
      `).run(
        JSON.stringify(fresh.mxRecords),
        fresh.mxProvider,
        fresh.hasSpf ? 1 : 0,
        fresh.hasDmarc ? 1 : 0,
        fresh.dmarcPolicy || null,
        fresh.mxAgreement ? 1 : 0,
        Number(fresh.mxResolversOk ?? 0),
        fresh.isNullMx ? 1 : 0,
        now,
        now,
        org.id,
      );
      setCachedDnsDetails(db, cleanDomain, fresh);
      dnsDetails = fresh;
      org = db.prepare("SELECT * FROM organizations WHERE id = ?").get(org.id);
    }
  } else if (!dnsDetails) {
    dnsDetails = dnsDetailsFromOrgRow(org);
  }

  return { ...org, _dnsDetails: dnsDetails };
}

const OBSERVED_PATTERN_SOURCES = new Set([
  "company_website_osint",
  "github_public_commit",
  "github_profile",
  "github_profile_email",
  "gravatar_verified",
  "microsoft365_onedrive",
  "pattern_smtp",
  "csv_import_observed",
]);

/**
 * Recompute and persist a company's inferred email pattern from known corporate emails in DB + OSINT.
 */
export function refreshCompanyPattern(db, organizationId, extraSamples = []) {
  const rows = db.prepare(`
    SELECT p.first_name, p.last_name, p.full_name, ce.email, ce.email_status, ce.source
    FROM contact_emails ce
    JOIN people p ON p.id = ce.person_id
    WHERE p.organization_id = ? AND ce.free_domain = 0 AND ce.email_status != 'unavailable'
  `).all(organizationId);

  // Never let our own unverified blind `pattern_guess` rows teach a company pattern.
  const usableRows = rows.filter((r) => r.email_status === "verified" || (r.source && r.source !== "pattern_guess"));
  const hasOnlyBlindGuesses = rows.length > 0 && usableRows.length === 0;

  const dbSamples = usableRows.map((r) => ({
    firstName: r.first_name,
    lastName: r.last_name,
    fullName: r.full_name,
    email: r.email,
    verified: r.email_status === "verified" || r.source === "csv_import_observed",
    observed: r.email_status === "verified" || OBSERVED_PATTERN_SOURCES.has(r.source),
  }));
  const normalizedExtra = extraSamples.map((s) => ({
    ...s,
    observed: Boolean(s.observed || s.verified),
  }));

  const observedSamples = [...dbSamples, ...normalizedExtra].filter((s) => s.observed);
  const allSamples = [...dbSamples, ...normalizedExtra];

  const observedInferred = observedSamples.length > 0 ? inferCompanyPattern(observedSamples) : { pattern: null };
  const inferred = observedInferred.pattern ? observedInferred : inferCompanyPattern(allSamples);
  const hasObserved = Boolean(observedInferred.pattern);

  if (inferred.pattern) {
    db.prepare(`
      UPDATE organizations
      SET inferred_pattern = ?, pattern_confidence = ?, updated_at = ?
      WHERE id = ?
    `).run(inferred.pattern, inferred.confidence, new Date().toISOString(), organizationId);
    return { ...inferred, observed: hasObserved, imported: false };
  }

  const org = db
    .prepare("SELECT inferred_pattern, pattern_confidence FROM organizations WHERE id = ?")
    .get(organizationId);
  if (org?.inferred_pattern) {
    if (hasOnlyBlindGuesses && Number(org.pattern_confidence) <= 0.71) {
      db.prepare("UPDATE organizations SET inferred_pattern = NULL, pattern_confidence = 0 WHERE id = ?").run(
        organizationId,
      );
      return { pattern: null, confidence: 0, sampleCount: 0, observed: false, imported: false, distribution: {} };
    }
    return {
      pattern: org.inferred_pattern,
      confidence: Number(org.pattern_confidence) || 0.75,
      sampleCount: 0,
      observed: false,
      imported: true,
      distribution: {},
    };
  }

  return { ...inferred, observed: false, imported: false };
}

/**
 * Format a DB person + contact_emails rows into an Apollo-aligned contact/person record.
 */
export function serializePersonRecord(db, personRow, orgRow, teamSettings) {
  const emailRows = db
    .prepare("SELECT * FROM contact_emails WHERE person_id = ? ORDER BY position ASC, created_at ASC")
    .all(personRow.id);

  // Apply team delivery preference: filter personal secondary emails if disabled.
  const visibleEmails = emailRows.filter((e) => {
    if (!e.free_domain) return true;
    if (teamSettings.preferred_email_type === "personal_email" || teamSettings.preferred_email_type === "any") {
      return true;
    }
    return teamSettings.deliver_personal_as_secondary;
  });

  // Sort primary email order according to preferred_email_type.
  const orderedEmails = [...visibleEmails].sort((a, b) => {
    if (teamSettings.preferred_email_type === "personal_email") {
      if (a.free_domain !== b.free_domain) return a.free_domain ? -1 : 1;
    } else if (teamSettings.preferred_email_type === "business_email") {
      if (a.free_domain !== b.free_domain) return a.free_domain ? 1 : -1;
    }
    return a.position - b.position;
  });

  const primary = orderedEmails[0] ?? null;
  const revealed = Boolean(personRow.prospected_for_team);

  const base = {
    id: personRow.id,
    first_name: personRow.first_name,
    last_name: revealed ? personRow.last_name : maskLastName(personRow.last_name),
    name: revealed
      ? personRow.full_name
      : `${personRow.first_name} ${maskLastName(personRow.last_name)}`.trim(),
    title: personRow.title,
    seniority: personRow.seniority,
    organization_id: orgRow?.id ?? null,
    organization_name: orgRow?.name ?? null,
    location: personRow.location,
    linkedin_url: personRow.linkedin_url,
    github_username: personRow.github_username,
    revealed_for_current_team: revealed,
    recommendations_score: personRow.recommendations_score,
    email_status: primary ? primary.email_status : "unavailable",
    email_true_status: primary ? primary.email_true_status : "Unavailable",
    extrapolated_email_confidence: primary?.extrapolated_email_confidence ?? null,
    email_domain_catchall: primary ? Boolean(primary.email_domain_catchall) : Boolean(orgRow?.email_domain_catchall),
    email_domain_catchall_verdict: primary?.email_domain_catchall_verdict ?? orgRow?.email_domain_catchall_verdict ?? "unknown",
    account: orgRow
      ? {
        id: orgRow.id,
        name: orgRow.name,
        domain: orgRow.domain,
        primary_domain: orgRow.primary_domain,
        mx_provider: orgRow.mx_provider,
        inferred_pattern: orgRow.inferred_pattern,
        pattern_confidence: orgRow.pattern_confidence,
        industries: JSON.parse(orgRow.industries_json || "[]"),
        keywords: JSON.parse(orgRow.keywords_json || "[]"),
        estimated_num_employees: orgRow.estimated_num_employees,
      }
      : null,
  };

  if (!revealed) {
    return {
      ...base,
      email: primary ? "email_not_unlocked@domain.com" : null,
      email_needs_tickling: primary ? Boolean(primary.email_needs_tickling) : false,
    };
  }

  return {
    ...base,
    email: primary ? primary.email : null,
    free_domain: primary ? Boolean(primary.free_domain) : false,
    primary_email_source: primary ? primary.source : null,
    secondary_email: orderedEmails[1]?.email ?? null,
    secondary_email_source: orderedEmails[1]?.source ?? null,
    tertiary_email: orderedEmails[2]?.email ?? null,
    tertiary_email_source: orderedEmails[2]?.source ?? null,
    email_needs_tickling: primary ? Boolean(primary.email_needs_tickling) : false,
    email_status_unavailable_reason: primary?.email_status_unavailable_reason ?? null,
    email_last_verified_at: primary?.last_verified_at ?? null,
    email_eligibility: orderedEmails.map((e) => ({
      email: e.email,
      eligibility: e.eligibility,
    })),
    contact_emails: orderedEmails.map((e, idx) => ({
      email_md5: e.email_md5,
      email_sha256: e.email_sha256,
      extrapolated_email_confidence: e.extrapolated_email_confidence,
      position: idx,
      email: e.email,
      email_status: e.email_status,
      free_domain: Boolean(e.free_domain),
      domain_type: e.domain_type,
      source: e.source,
      third_party_vendor_name: e.third_party_vendor_name,
      email_true_status: e.email_true_status,
      vendor_validation_statuses: JSON.parse(e.vendor_validation_statuses_json || "[]"),
      email_needs_tickling: Boolean(e.email_needs_tickling),
      email_status_unavailable_reason: e.email_status_unavailable_reason,
      email_domain_catchall: Boolean(e.email_domain_catchall),
      email_domain_catchall_verdict: e.email_domain_catchall_verdict,
    })),
  };
}

/**
 * Run the full in-house waterfall discovery + verification pipeline for a person at a company.
 * No third-party paid API keys required.
 */
export async function discoverAndVerifyPerson(db, input, options = {}) {
  const nameInfo = normalizePersonName({
    firstName: input.firstName ?? input.first_name ?? "",
    lastName: input.lastName ?? input.last_name ?? "",
    fullName: input.fullName ?? input.name ?? "",
  });

  if (!nameInfo.displayFirst) {
    throw Object.assign(new Error("Person first name or full name is required"), { statusCode: 400 });
  }

  const org = await ensureOrganization(
    db,
    {
      domain: input.domain ?? input.website_url ?? input.companyDomain ?? "",
      companyName: input.companyName ?? input.organization_name ?? "",
      industries: input.industries ?? [],
      keywords: input.keywords ?? [],
      location: input.companyLocation ?? null,
    },
    options,
  );

  const dnsDetails = org._dnsDetails ?? {};
  const mxRecords = JSON.parse(org.mx_hosts_json || "[]");
  const hasMx = mxRecords.length > 0;
  const trace = {
    domain: org.domain,
    mxProvider: org.mx_provider,
    mxRecords,
    hasSpf: Boolean(org.has_spf),
    hasDmarc: Boolean(org.has_dmarc),
    isNullMx: Boolean(dnsDetails.isNullMx),
    dohResolversOk: dnsDetails.mxResolversOk ?? (hasMx ? 1 : 0),
    mxAgreement: Boolean(dnsDetails.mxAgreement),
    mxUnknown: Boolean(dnsDetails.mxUnknown),
    dmarcPolicy: dnsDetails.dmarcPolicy ?? null,
    osintWebsite: null,
    osintGitHub: null,
    inferredPattern: null,
    candidatesGenerated: [],
    gravatarProbe: null,
    microsoft365Probe: null,
    smtpProbe: null,
    reacher: null,
    assessment: null,
  };

  // Stage 1: Website OSINT crawl (optional) to uncover real emails + company pattern from siblings.
  const osintExtraSamples = [];
  const osintPersonalEmails = [];
  let osintWorkEmailMatch = null;

  if (input.enableWebsiteOsint) {
    let extraPaths = [];
    const rawSite = String(input.domain ?? input.website_url ?? "").trim();
    if (/^https?:\/\//i.test(rawSite)) {
      try {
        const u = new URL(rawSite);
        if (u.pathname && u.pathname !== "/") extraPaths = [u.pathname];
      } catch {
        // Ignore invalid URL strings.
      }
    }
    const crawl = await crawlCompanyWebsite(org.domain, { ...options, extraPaths });
    const siblingSamples = extractStructuredSiblingSamples(crawl.companyEmails);

    trace.osintWebsite = {
      crawledUrls: crawl.crawledUrls,
      companyEmailsCount: crawl.companyEmails.length,
      siblingSamplesCount: siblingSamples.length,
      roleEmailsCount: crawl.roleEmails.length,
      externalEmailsCount: crawl.externalEmails.length,
      errors: crawl.errors,
    };

    for (const rec of crawl.companyEmails) {
      if (doesEmailMatchPerson(nameInfo, rec)) {
        osintWorkEmailMatch = rec;
        osintExtraSamples.push({
          firstName: nameInfo.first,
          lastName: nameInfo.last,
          email: rec.email,
          verified: true,
          observed: true,
        });
      }
    }
    for (const sib of siblingSamples) {
      if (!osintWorkEmailMatch || sib.email !== osintWorkEmailMatch.email) {
        osintExtraSamples.push({ ...sib, observed: true });
      }
    }
    for (const rec of crawl.externalEmails) {
      if (rec.free_domain && doesEmailMatchPerson(nameInfo, rec)) {
        osintPersonalEmails.push({ ...rec, source: "company_website_osint" });
      }
    }
  }

  // Stage 2: Public GitHub OSINT (explicit username or keyless user search) for work + personal emails.
  let githubUsername = String(input.githubUsername ?? input.github_username ?? "").trim();
  if (input.enableGitHubOsint) {
    const searchedByName = !githubUsername;
    const targetPerson = { firstName: nameInfo.displayFirst, lastName: nameInfo.displayLast };
    const gh = githubUsername
      ? await discoverGitHubEmails({ githubUsername, targetDomain: org.domain, person: targetPerson }, options)
      : await searchGitHubUserByName(
          { fullName: nameInfo.displayFull, companyName: org.name, targetDomain: org.domain },
          options,
        );
    if (!githubUsername && gh.username) {
      githubUsername = gh.username;
    }
    trace.osintGitHub = {
      username: gh.username,
      searchedByName,
      workFound: gh.workEmails.length,
      personalFound: gh.personalEmails.length,
      error: gh.error,
    };

    for (const rec of gh.workEmails) {
      if (rec.domain !== org.domain) continue;
      // Only an address GitHub attributes to this account, or one built from this person's own name,
      // may become their ground-truth work email (never a colleague's address from the same repo).
      if (!rec.authorConfirmed && !localPartMatchesPerson(targetPerson, rec.localPart)) continue;
      if (!osintWorkEmailMatch) {
        osintWorkEmailMatch = rec;
      }
      osintExtraSamples.push({
        firstName: nameInfo.first,
        lastName: nameInfo.last,
        email: rec.email,
        verified: true,
        observed: true,
      });
    }
    for (const rec of gh.personalEmails) {
      osintPersonalEmails.push(rec);
    }
  }

  // Stage 3: Infer company email pattern from DB + OSINT discoveries.
  const patternInfo = refreshCompanyPattern(db, org.id, osintExtraSamples);
  trace.inferredPattern = patternInfo;

  // Stage 4: Generate weighted candidate work emails.
  const generated = generateEmailCandidates({
    firstName: nameInfo.first,
    lastName: nameInfo.last,
    fullName: nameInfo.displayFull,
    domain: org.domain,
    knownPattern: patternInfo.pattern,
    patternConfidence: patternInfo.confidence,
    maxCandidates: input.maxCandidates ?? 16,
  });

  // Put OSINT exact match first if it exists and wasn't already at index 0.
  const orderedCandidates = [];
  const seen = new Set();
  if (osintWorkEmailMatch) {
    seen.add(osintWorkEmailMatch.email);
    orderedCandidates.push({
      email: osintWorkEmailMatch.email,
      pattern: "osint_exact",
      priorWeight: 0.95,
      isKnownPatternMatch: true,
      osintMatch: true,
      osintSource: osintWorkEmailMatch.source ?? "company_website_osint",
    });
  }
  for (const c of generated) {
    if (!seen.has(c.email)) {
      seen.add(c.email);
      orderedCandidates.push({ ...c, osintMatch: false, osintSource: null });
    }
  }
  trace.candidatesGenerated = orderedCandidates.map((c) => ({ email: c.email, pattern: c.pattern }));

  // Stage 5: DNS MX + Catch-All + SMTP + concurrent Gravatar & Microsoft 365 SharePoint 403 probing.
  const maxSmtpProbe = Math.min(orderedCandidates.length, input.maxSmtpCandidates ?? 16);
  const smtpTargets = orderedCandidates.slice(0, maxSmtpProbe).map((c) => c.email);
  const gravatarTargets = orderedCandidates
    .slice(0, Math.min(orderedCandidates.length, input.maxGravatarCandidates ?? options.maxGravatarCandidates ?? 8))
    .map((c) => c.email);
  const m365Targets = orderedCandidates
    .slice(0, Math.min(orderedCandidates.length, options.maxM365Candidates ?? 6))
    .map((c) => c.email);

  let smtpResult = {
    smtpReachable: false,
    port25Blocked: false,
    mxHost: mxRecords[0]?.exchange ?? null,
    isCatchAll: null,
    catchAllVerdict: hasMx ? "smtp_skipped" : "no_mx",
    results: [],
    error: hasMx ? "smtp_skipped" : "no_mx",
  };
  let gravatarResult = {
    matchedEmail: null,
    probedCount: 0,
    outcomes: new Map(),
  };
  let m365Result = {
    matchedEmail: null,
    probedCount: 0,
    outcomes: new Map(),
  };

  const smtpPromise =
    hasMx && input.enableSmtp !== false && smtpTargets.length > 0
      ? probeDomainSmtp(org.domain, smtpTargets, {
          ...options,
          mxRecords,
        })
      : Promise.resolve(smtpResult);

  const gravatarPromise =
    hasMx && input.enableGravatar !== false && gravatarTargets.length > 0
      ? findGravatarMatch(gravatarTargets, { ...options, maxGravatarCandidates: gravatarTargets.length })
      : Promise.resolve(gravatarResult);

  const m365Promise =
    hasMx &&
    org.mx_provider === "microsoft_365" &&
    !options.skipHttpProviders &&
    input.enableMicrosoft365 !== false &&
    m365Targets.length > 0
      ? findMicrosoft365Match(m365Targets, options)
      : Promise.resolve(m365Result);

  [smtpResult, gravatarResult, m365Result] = await Promise.all([smtpPromise, gravatarPromise, m365Promise]);

  // Optional remote Reacher HTTP fallback if local Port 25 is blocked/unreachable and REACHER_API_URL / reacherUrl is set.
  let reacherMode = "reacher_native";
  const reacherUrl = String(options.reacherUrl ?? process.env.REACHER_API_URL ?? "").trim();
  if (
    reacherUrl &&
    !options.disableReacherBackend &&
    hasMx &&
    input.enableSmtp !== false &&
    !smtpResult.smtpReachable &&
    smtpTargets.length > 0
  ) {
    const remoteTargets = smtpTargets.slice(0, Math.min(3, smtpTargets.length));
    const remoteProbes = await Promise.all(
      remoteTargets.map(async (candEmail) => ({
        candEmail,
        res: await queryReacherBackend(candEmail, options),
      })),
    );
    const validRemotes = remoteProbes.filter((p) => p.res.ok);
    if (validRemotes.length > 0) {
      reacherMode = "reacher_remote";
      const mappedResults = [];
      let anyReachable = false;
      let anyCatchAll = false;
      for (const { candEmail, res } of validRemotes) {
        const rr = res.data;
        const rSmtp = rr.smtp ?? {};
        if (rSmtp.can_connect_smtp) anyReachable = true;
        if (rSmtp.is_catch_all) anyCatchAll = true;
        const outcome = rSmtp.is_disabled
          ? "disabled_account"
          : rSmtp.has_full_inbox
            ? "full_inbox"
            : rSmtp.can_connect_smtp
              ? rSmtp.is_deliverable
                ? "accepted"
                : "rejected_user_unknown"
              : "port_blocked_or_unreachable";
        mappedResults.push({
          email: candEmail,
          outcome,
          smtpCode: null,
          message: `Reacher (${rr.is_reachable})`,
          isDisabled: Boolean(rSmtp.is_disabled),
          hasFullInbox: Boolean(rSmtp.has_full_inbox),
        });
      }
      if (anyReachable) {
        smtpResult = {
          smtpReachable: true,
          port25Blocked: false,
          mxHost: smtpResult.mxHost,
          isCatchAll: anyCatchAll ? true : false,
          catchAllVerdict: anyCatchAll ? "catch_all" : "allow",
          results: mappedResults,
          viaReacher: validRemotes[0].res.endpoint,
          error: null,
        };
      }
    }
  }

  if (hasMx && input.enableSmtp !== false && smtpTargets.length > 0) {
    db.prepare(`
      UPDATE organizations
      SET email_domain_catchall = ?, email_domain_catchall_verdict = ?, smtp_reachable = ?, updated_at = ?
      WHERE id = ?
    `).run(
      smtpResult.isCatchAll === null ? null : smtpResult.isCatchAll ? 1 : 0,
      smtpResult.catchAllVerdict,
      smtpResult.smtpReachable ? 1 : 0,
      new Date().toISOString(),
      org.id,
    );
  }
  trace.smtpProbe = smtpResult;
  trace.gravatarProbe = {
    probedCount: gravatarResult.probedCount,
    matchedEmail: gravatarResult.matchedEmail,
  };
  trace.microsoft365Probe = {
    probedCount: m365Result.probedCount,
    matchedEmail: m365Result.matchedEmail,
  };

  // Map probe, Gravatar & Microsoft 365 outcomes back to candidates and score via multi-signal consensus.
  const probeByEmail = new Map(smtpResult.results.map((r) => [r.email, r]));
  const timestamp = new Date().toISOString();
  const topCandidateEmail = orderedCandidates[0]?.email ?? null;
  const allSmtpBounced = Boolean(
    smtpResult.smtpReachable &&
    smtpResult.isCatchAll === false &&
    smtpResult.results.length > 0 &&
    smtpResult.results.every((r) => r.outcome === "rejected_user_unknown"),
  );

  const buildCandidateAssessment = (cand, smtpOutcome, gravatarHit, microsoft365Verified, isDisabled, hasFullInbox) => {
    const parsed = classifyEmail(cand.email);
    return assessEmailSignals({
      mxExists: hasMx,
      nullMx: Boolean(trace.isNullMx),
      mxResolversOk: trace.dohResolversOk,
      mxAgreement: trace.mxAgreement,
      mxUnknown: trace.mxUnknown,
      mxProvider: org.mx_provider,
      spfPresent: Boolean(org.has_spf),
      dmarcPresent: Boolean(org.has_dmarc),
      dmarcPolicy: trace.dmarcPolicy,
      disposable: Boolean(parsed?.is_disposable),
      freeProvider: Boolean(parsed?.free_domain),
      roleAccount: Boolean(parsed?.is_role),
      disabledAccount: isDisabled,
      fullInbox: hasFullInbox,
      groundtruthExact: Boolean(cand.osintMatch && smtpOutcome !== "rejected_user_unknown" && !isDisabled),
      smtpVerified: Boolean(smtpOutcome === "accepted" && smtpResult.isCatchAll === false),
      smtpReachable: Boolean(smtpResult.smtpReachable),
      port25Blocked: Boolean(smtpResult.port25Blocked),
      catchAll: smtpResult.isCatchAll === true,
      allSmtpBounced,
      gravatarHit,
      microsoft365Verified,
      observedPattern: Boolean(patternInfo.observed && cand.isKnownPatternMatch && !cand.osintMatch),
      learnedPatternMatch: Boolean(
        !patternInfo.observed && patternInfo.pattern && cand.isKnownPatternMatch && !cand.osintMatch,
      ),
      commonPattern: Boolean(
        cand.pattern === "{first}.{last}" ||
        cand.pattern === "{first}" ||
        cand.email === topCandidateEmail ||
        (cand.priorWeight ?? 0) >= 0.14,
      ),
    });
  };

  const scoredCandidates = orderedCandidates.map((cand) => {
    const probe = probeByEmail.get(cand.email);
    const smtpOutcome = probe?.outcome ?? (hasMx ? "not_probed" : "no_mx");
    const isDisabled = Boolean(probe?.isDisabled || smtpOutcome === "disabled_account");
    const hasFullInbox = Boolean(probe?.hasFullInbox || smtpOutcome === "full_inbox");
    const validSmtpOrBlocked = smtpOutcome !== "rejected_user_unknown" && !isDisabled;
    const gravatarHit = gravatarResult.outcomes.get(cand.email) === true && validSmtpOrBlocked;
    const microsoft365Verified = m365Result.outcomes.get(cand.email) === true && validSmtpOrBlocked;

    let confidence = computeEmailConfidence({
      smtpOutcome,
      isCatchAll: smtpResult.isCatchAll,
      hasMx,
      isKnownPatternMatch: cand.isKnownPatternMatch,
      patternConfidence: patternInfo.confidence,
      priorWeight: cand.priorWeight,
      osintMatch: cand.osintMatch,
    });
    if (smtpResult.smtpReachable && smtpOutcome === "not_probed") {
      confidence = 0.01;
    }
    if (gravatarHit) {
      confidence = smtpResult.isCatchAll ? Math.max(confidence, 0.54) : Math.max(confidence, 0.88);
    }
    if (microsoft365Verified) {
      confidence = smtpResult.isCatchAll ? Math.max(confidence, 0.54) : Math.max(confidence, 0.91);
    }
    if (isDisabled) {
      confidence = 0.05;
    } else if (hasFullInbox) {
      confidence = Math.max(confidence, 0.68);
    }

    const assessment = buildCandidateAssessment(
      cand,
      smtpOutcome,
      gravatarHit,
      microsoft365Verified,
      isDisabled,
      hasFullInbox,
    );
    const parsed = classifyEmail(cand.email);
    const reacherReachable = calculateReacherReachability({
      validSyntax: Boolean(parsed),
      acceptsMail: hasMx && !trace.isNullMx,
      isDisposable: Boolean(parsed?.is_disposable),
      isRoleAccount: Boolean(parsed?.is_role),
      smtpReachable: Boolean(smtpResult.smtpReachable),
      isDeliverable: smtpOutcome === "accepted" || hasFullInbox,
      isCatchAll: smtpResult.isCatchAll === true,
      hasFullInbox,
      isDisabled,
      providerConfirmed:
        Boolean(cand.osintMatch && validSmtpOrBlocked) || gravatarHit || microsoft365Verified,
      providerRejected: false,
      smtpInconclusive: Boolean(smtpResult.smtpReachable && !CONCLUSIVE_SMTP_OUTCOMES.has(smtpOutcome)),
    });

    return {
      ...cand,
      probe,
      smtpOutcome,
      gravatarHit,
      microsoft365Verified,
      isDisabled,
      hasFullInbox,
      reacherReachable,
      assessment,
      confidence,
    };
  });

  scoredCandidates.sort((a, b) => b.confidence - a.confidence);
  const bestWork = scoredCandidates[0] ?? null;
  const bestWorkAssessment = bestWork?.assessment ?? null;
  trace.assessment = bestWorkAssessment;
  trace.reacher = bestWork
    ? {
        mode: reacherMode,
        is_reachable: bestWork.reacherReachable,
        is_null_mx: Boolean(trace.isNullMx),
        gravatar_url: buildGravatarUrl(bestWork.email, bestWork.gravatarHit),
        is_disabled: bestWork.isDisabled,
        has_full_inbox: bestWork.hasFullInbox,
        microsoft365_verified: bestWork.microsoft365Verified,
      }
    : null;

  // Stage 6: Persist person & discovered emails to SQLite in one transaction. Re-discovering the same
  // person at the same organization updates their record instead of creating a duplicate.
  const displayFirst = nameInfo.displayFirst || nameInfo.first;
  const displayLast = nameInfo.displayLast || nameInfo.last;
  const displayFull = nameInfo.displayFull || `${displayFirst} ${displayLast}`.trim();
  const linkedinUrl = input.linkedinUrl || null;

  let verifiedCount = 0;
  let guessedCount = 0;
  let bouncedCount = 0;
  let unavailableCount = 0;
  let workEmail = null;

  if (bestWork && bestWorkAssessment) {
    const parsed = classifyEmail(bestWork.email);
    const validations = [
      {
        raw_status: hasMx ? `mx_ok:${org.mx_provider}` : trace.mxUnknown ? "dns_lookup_error" : "no_mx",
        third_party_validator_name: "dns_mx_probe",
        timestamp,
      },
    ];
    if (trace.mxAgreement) {
      validations.push({
        raw_status: `doh_agreement:${trace.dohResolversOk}_resolvers`,
        third_party_validator_name: "dual_doh_probe",
        timestamp,
      });
    }
    if (bestWork.osintMatch) {
      validations.push({
        raw_status: `osint_match:${bestWork.osintSource}`,
        third_party_validator_name: bestWork.osintSource,
        timestamp,
      });
    }
    if (bestWork.gravatarHit) {
      validations.push({
        raw_status: "gravatar_exists",
        third_party_validator_name: "gravatar_probe",
        timestamp,
      });
    }
    if (bestWork.microsoft365Verified) {
      validations.push({
        raw_status: "m365_onedrive_http_403",
        third_party_validator_name: "reacher_microsoft365_http",
        timestamp,
      });
    }
    if (patternInfo.observed && bestWork.isKnownPatternMatch && !bestWork.osintMatch) {
      validations.push({
        raw_status: `observed_pattern:${patternInfo.pattern}`,
        third_party_validator_name: "pattern_engine",
        timestamp,
      });
    }
    if (bestWork.probe) {
      validations.push({
        raw_status: `${bestWork.smtpOutcome}${bestWork.probe.smtpCode ? `:${bestWork.probe.smtpCode}` : ""}`,
        third_party_validator_name: smtpResult.viaReacher ? "reacher_backend" : "smtp_rcpt_probe",
        timestamp,
      });
    } else {
      validations.push({
        raw_status: `pattern_guess:${bestWork.pattern}`,
        third_party_validator_name: "pattern_engine",
        timestamp,
      });
    }

    const emailStatus = bestWorkAssessment.email_status;
    const emailTrueStatus = bestWorkAssessment.email_true_status;
    let unavailableReason = null;
    let needsTickling = emailStatus === "extrapolated" ? 1 : 0;

    if (emailStatus === "verified") {
      verifiedCount += 1;
      needsTickling = 0;
    } else if (emailStatus === "unavailable") {
      unavailableCount += 1;
      needsTickling = 0;
      if (trace.isNullMx) {
        unavailableReason = "null_mx_record";
      } else if (!hasMx) {
        unavailableReason = "no_mx_records";
      } else if (bestWork.isDisabled) {
        unavailableReason = "mailbox_disabled";
      } else if (allSmtpBounced) {
        unavailableReason = "all_probed_candidates_bounced_550";
        bouncedCount += smtpResult.results.length;
      } else {
        unavailableReason = bestWorkAssessment.reasons[0] ?? "unavailable";
      }
    } else {
      guessedCount += 1;
      if (bestWork.hasFullInbox) {
        unavailableReason = "full_inbox";
      } else if (!hasMx && trace.mxUnknown) {
        unavailableReason = "dns_lookup_error";
      } else if (smtpResult.isCatchAll) {
        unavailableReason = "catch_all_domain";
      } else if (!smtpResult.smtpReachable && input.enableSmtp !== false) {
        unavailableReason = `smtp_unreachable:${smtpResult.error}`;
      }
    }

    const emailSource = bestWork.osintMatch
      ? bestWork.osintSource
      : bestWork.microsoft365Verified
        ? "microsoft365_onedrive"
        : bestWork.gravatarHit
          ? "gravatar_verified"
          : emailStatus === "verified"
            ? "pattern_smtp"
            : "pattern_guess";

    workEmail = { parsed, emailStatus, emailTrueStatus, unavailableReason, needsTickling, validations, emailSource };
  }

  // Addresses this run just saw bounce (550 user unknown) or reported disabled at the mail server.
  const freshlyRejectedEmails = scoredCandidates
    .filter((c) => c.smtpOutcome === "rejected_user_unknown" || c.isDisabled)
    .map((c) => c.email);

  const verifyJobId = newObjectId();
  const personId = runInTransaction(db, () => {
    const existing = findExistingPerson(db, org.id, { linkedinUrl, firstName: displayFirst, lastName: displayLast });
    let id;
    if (existing) {
      id = existing.id;
      db.prepare(`
        UPDATE people
        SET first_name = ?, last_name = ?, full_name = ?,
            title = COALESCE(?, title), seniority = COALESCE(?, seniority), location = COALESCE(?, location),
            linkedin_url = COALESCE(?, linkedin_url), github_username = COALESCE(?, github_username),
            prospected_for_team = MAX(prospected_for_team, ?),
            recommendations_score = COALESCE(?, recommendations_score), updated_at = ?
        WHERE id = ?
      `).run(
        displayFirst,
        displayLast,
        displayFull,
        input.title || null,
        input.seniority || null,
        input.location || null,
        linkedinUrl,
        githubUsername || null,
        input.prospectedForTeam === false ? 0 : 1,
        input.recommendationsScore ?? null,
        timestamp,
        id,
      );
      // A fresh run supersedes this engine's earlier *unverified* guesses. Earlier verified results stay
      // (e.g. verified while Port 25 was open) unless this run just saw that exact mailbox bounce or report
      // disabled. Imported (CSV) and OSINT-observed addresses are always kept.
      db.prepare(`
        DELETE FROM contact_emails
        WHERE person_id = ? AND third_party_vendor_name = 'in_house_engine' AND email_status != 'verified'
      `).run(id);
      const dropRejected = db.prepare(
        "DELETE FROM contact_emails WHERE person_id = ? AND email = ? AND third_party_vendor_name = 'in_house_engine'",
      );
      for (const email of freshlyRejectedEmails) dropRejected.run(id, email);
    } else {
      id = newObjectId();
      db.prepare(`
        INSERT INTO people (
          id, organization_id, first_name, last_name, full_name, title, seniority,
          location, linkedin_url, github_username, prospected_for_team,
          recommendations_score, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        id,
        org.id,
        displayFirst,
        displayLast,
        displayFull,
        input.title ?? null,
        input.seniority ?? null,
        input.location ?? null,
        linkedinUrl,
        githubUsername || null,
        input.prospectedForTeam === false ? 0 : 1,
        input.recommendationsScore ?? 75,
        timestamp,
        timestamp,
      );
    }

    let positionIdx = Number(
      db.prepare("SELECT COALESCE(MAX(position), -1) + 1 AS next FROM contact_emails WHERE person_id = ?").get(id).next,
    );

    if (workEmail) {
      db.prepare(`
        INSERT INTO contact_emails (
          id, person_id, email, email_md5, email_sha256, position, free_domain, domain_type,
          email_status, email_true_status, extrapolated_email_confidence,
          email_domain_catchall, email_domain_catchall_verdict, source, third_party_vendor_name,
          email_needs_tickling, email_status_unavailable_reason, eligibility,
          vendor_validation_statuses_json, last_verified_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, 0, 'business', ?, ?, ?, ?, ?, ?, ?, ?, ?, 'eligible', ?, ?, ?)
        ON CONFLICT(person_id, email) DO NOTHING
      `).run(
        newObjectId(),
        id,
        workEmail.parsed.email,
        workEmail.parsed.email_md5,
        workEmail.parsed.email_sha256,
        positionIdx++,
        workEmail.emailStatus,
        workEmail.emailTrueStatus,
        bestWorkAssessment.extrapolated_email_confidence,
        smtpResult.isCatchAll ? 1 : 0,
        smtpResult.catchAllVerdict,
        workEmail.emailSource,
        "in_house_engine",
        workEmail.needsTickling,
        workEmail.unavailableReason,
        JSON.stringify(workEmail.validations),
        workEmail.emailStatus === "verified" ? timestamp : null,
        timestamp,
      );

      if (workEmail.emailStatus === "verified" && !bestWork.osintMatch) {
        refreshCompanyPattern(db, org.id);
      }
    }

    // Persist any discovered personal (`free_domain: true`) emails as secondary contacts.
    for (const personal of osintPersonalEmails) {
      const validations = [
        {
          raw_status: `osint_match:${personal.source}`,
          third_party_validator_name: personal.source,
          timestamp,
        },
      ];
      db.prepare(`
        INSERT OR IGNORE INTO contact_emails (
          id, person_id, email, email_md5, email_sha256, position, free_domain, domain_type,
          email_status, email_true_status, extrapolated_email_confidence,
          email_domain_catchall, email_domain_catchall_verdict, source, third_party_vendor_name,
          email_needs_tickling, email_status_unavailable_reason, eligibility,
          vendor_validation_statuses_json, last_verified_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, 1, 'personal', 'verified', 'Verified', NULL, 0, 'allow', ?, 'in_house_osint', 0, NULL, 'eligible', ?, ?, ?)
      `).run(
        newObjectId(),
        id,
        personal.email,
        personal.email_md5,
        personal.email_sha256,
        positionIdx++,
        personal.source,
        JSON.stringify(validations),
        timestamp,
        timestamp,
      );
    }

    // Record verification job in `email_verify_requests` just like Apollo's enrichment logs.
    db.prepare(`
      INSERT INTO email_verify_requests (
        id, name, status, type, num_contacts, num_verified, num_guessed, num_bounced,
        num_unavailable, smtp_blocked_count, details_json, created_at, completed_at
      ) VALUES (?, ?, ?, 'Searcher Emails', 1, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      verifyJobId,
      `${displayFull} @ ${org.domain}`,
      smtpResult.smtpReachable ? "auto_tickling_completed" : "pattern_extrapolated",
      verifiedCount,
      guessedCount,
      bouncedCount,
      unavailableCount,
      !smtpResult.smtpReachable && hasMx ? 1 : 0,
      JSON.stringify({ domain: org.domain, pattern: patternInfo.pattern, smtpReachable: smtpResult.smtpReachable }),
      timestamp,
      timestamp,
    );

    reorderContactEmails(db, id);
    return id;
  });

  const savedPerson = db.prepare("SELECT * FROM people WHERE id = ?").get(personId);
  const refreshedOrg = db.prepare("SELECT * FROM organizations WHERE id = ?").get(org.id);
  const teamSettings = getTeamSettings(db);

  return {
    contact: serializePersonRecord(db, savedPerson, refreshedOrg, teamSettings),
    trace,
    reacher: trace.reacher,
    assessment: bestWorkAssessment,
    scoredCandidates: scoredCandidates.map((c) => ({
      email: c.email,
      pattern: c.pattern,
      smtpOutcome: c.smtpOutcome,
      smtpCode: c.probe?.smtpCode ?? null,
      gravatarHit: c.gravatarHit,
      microsoft365Verified: c.microsoft365Verified,
      reacherReachable: c.reacherReachable,
      confidence: c.confidence,
      confidence_pct: c.assessment.confidence_pct,
      tier: c.assessment.tier,
      reasons: c.assessment.reasons,
    })),
    verifyJobId,
  };
}

/**
 * Extract profile info from a LinkedIn URL, resolve company domain if needed,
 * and immediately run the email discovery & verification waterfall.
 */
export async function discoverFromLinkedInProfile(db, input, options = {}) {
  const companyOrDomain = String(input.companyOrDomain ?? "").trim();
  const explicitDomain =
    input.domain || (!companyOrDomain.includes(" ") && companyOrDomain.includes(".") ? companyOrDomain : "");
  const explicitCompanyName =
    input.companyName || (explicitDomain ? "" : companyOrDomain);

  const profile = await extractLinkedInProfile(
    {
      linkedinUrl: input.linkedinUrl,
      profileText: input.profileText ?? "",
      fullName: input.fullName ?? "",
      title: input.title ?? "",
      companyName: explicitCompanyName,
    },
    options,
  );

  const domainResolution = await resolveCompanyDomain(
    db,
    {
      domain: explicitDomain,
      companyName: profile.companyName,
    },
    options,
  );

  if (!profile.firstName || !domainResolution.domain) {
    return {
      needsInput: true,
      reason: !domainResolution.domain ? "company_domain_required" : "person_name_required",
      linkedinProfile: profile,
      domainResolution,
    };
  }

  const discovery = await discoverAndVerifyPerson(
    db,
    {
      ...input,
      firstName: profile.firstName,
      lastName: profile.lastName,
      fullName: profile.fullName,
      title: profile.title,
      location: profile.location || input.location || null,
      companyName: profile.companyName,
      domain: domainResolution.domain,
      linkedinUrl: profile.canonicalUrl,
    },
    options,
  );

  return {
    needsInput: false,
    linkedinProfile: profile,
    domainResolution,
    ...discovery,
  };
}
