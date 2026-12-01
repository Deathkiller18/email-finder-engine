import { newObjectId } from "../db.mjs";
import { classifyEmail, maskLastName, normalizeDomain, normalizePersonName } from "../domain/emailClassify.mjs";
import { resolveCompanyDomain } from "../discovery/domainResolver.mjs";
import { extractLinkedInProfile } from "../discovery/linkedin.mjs";
import { computeEmailConfidence, generateEmailCandidates, inferCompanyPattern } from "../discovery/patterns.mjs";
import { crawlCompanyWebsite, discoverGitHubEmails, doesEmailMatchPerson } from "../discovery/osint.mjs";
import { inspectDomainDns, probeDomainSmtp } from "../verification/smtpVerifier.mjs";

const DNS_CACHE_TTL_MS = 24 * 60 * 60 * 1000;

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

  if (stale) {
    const dnsInfo = await inspectDomainDns(cleanDomain, options);
    db.prepare(`
      UPDATE organizations
      SET mx_hosts_json = ?, mx_provider = ?, has_spf = ?, has_dmarc = ?,
          last_mx_checked_at = ?, updated_at = ?
      WHERE id = ?
    `).run(
      JSON.stringify(dnsInfo.mxRecords),
      dnsInfo.mxProvider,
      dnsInfo.hasSpf ? 1 : 0,
      dnsInfo.hasDmarc ? 1 : 0,
      now,
      now,
      org.id,
    );
    org = db.prepare("SELECT * FROM organizations WHERE id = ?").get(org.id);
  }

  return org;
}

/**
 * Recompute and persist a company's inferred email pattern from known corporate emails in DB + OSINT.
 */
export function refreshCompanyPattern(db, organizationId, extraSamples = []) {
  const rows = db.prepare(`
    SELECT p.first_name, p.last_name, p.full_name, ce.email, ce.email_status
    FROM contact_emails ce
    JOIN people p ON p.id = ce.person_id
    WHERE p.organization_id = ? AND ce.free_domain = 0 AND ce.email_status != 'unavailable'
  `).all(organizationId);

  const samples = [
    ...rows.map((r) => ({
      firstName: r.first_name,
      lastName: r.last_name,
      fullName: r.full_name,
      email: r.email,
      verified: r.email_status === "verified",
    })),
    ...extraSamples,
  ];

  const inferred = inferCompanyPattern(samples);
  if (inferred.pattern) {
    db.prepare(`
      UPDATE organizations
      SET inferred_pattern = ?, pattern_confidence = ?, updated_at = ?
      WHERE id = ?
    `).run(inferred.pattern, inferred.confidence, new Date().toISOString(), organizationId);
  }
  return inferred;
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

  const mxRecords = JSON.parse(org.mx_hosts_json || "[]");
  const hasMx = mxRecords.length > 0;
  const trace = {
    domain: org.domain,
    mxProvider: org.mx_provider,
    mxRecords,
    hasSpf: Boolean(org.has_spf),
    hasDmarc: Boolean(org.has_dmarc),
    osintWebsite: null,
    osintGitHub: null,
    inferredPattern: null,
    candidatesGenerated: [],
    smtpProbe: null,
  };

  // Stage 1: Website OSINT crawl (optional) to uncover real emails + company pattern.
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
    trace.osintWebsite = {
      crawledUrls: crawl.crawledUrls,
      companyEmailsCount: crawl.companyEmails.length,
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
          verified: false,
        });
      }
    }
    for (const rec of crawl.externalEmails) {
      if (rec.free_domain && doesEmailMatchPerson(nameInfo, rec)) {
        osintPersonalEmails.push({ ...rec, source: "company_website_osint" });
      }
    }
  }

  // Stage 2: Public GitHub OSINT (optional) for work + personal (`free_domain: true`) emails.
  const githubUsername = String(input.githubUsername ?? input.github_username ?? "").trim();
  if (input.enableGitHubOsint && githubUsername) {
    const gh = await discoverGitHubEmails(
      { githubUsername, targetDomain: org.domain },
      options,
    );
    trace.osintGitHub = {
      username: gh.username,
      workFound: gh.workEmails.length,
      personalFound: gh.personalEmails.length,
      error: gh.error,
    };

    for (const rec of gh.workEmails) {
      if (!osintWorkEmailMatch && rec.domain === org.domain) {
        osintWorkEmailMatch = rec;
      }
      if (rec.domain === org.domain) {
        osintExtraSamples.push({
          firstName: nameInfo.first,
          lastName: nameInfo.last,
          email: rec.email,
          verified: false,
        });
      }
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

  // Stage 5: DNS MX + Catch-All + SMTP RCPT TO verification on top candidates.
  const maxSmtpProbe = Math.min(orderedCandidates.length, input.maxSmtpCandidates ?? 16);
  const smtpTargets = orderedCandidates.slice(0, maxSmtpProbe).map((c) => c.email);
  let smtpResult = {
    smtpReachable: false,
    mxHost: mxRecords[0]?.exchange ?? null,
    isCatchAll: null,
    catchAllVerdict: hasMx ? "smtp_skipped" : "no_mx",
    results: [],
    error: hasMx ? "smtp_skipped" : "no_mx",
  };

  if (hasMx && input.enableSmtp !== false && smtpTargets.length > 0) {
    smtpResult = await probeDomainSmtp(org.domain, smtpTargets, {
      ...options,
      mxRecords,
    });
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

  // Map probe outcomes back to candidates and pick the strongest work email.
  const probeByEmail = new Map(smtpResult.results.map((r) => [r.email, r]));
  const timestamp = new Date().toISOString();
  const scoredCandidates = orderedCandidates.map((cand) => {
    const probe = probeByEmail.get(cand.email);
    const smtpOutcome = probe?.outcome ?? (hasMx ? "not_probed" : "no_mx");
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
    return { ...cand, probe, smtpOutcome, confidence };
  });

  scoredCandidates.sort((a, b) => b.confidence - a.confidence);
  const bestWork = scoredCandidates[0] ?? null;

  // Stage 6: Persist person & discovered emails to SQLite.
  const personId = newObjectId();
  const displayFirst = nameInfo.displayFirst || nameInfo.first;
  const displayLast = nameInfo.displayLast || nameInfo.last;
  const displayFull = nameInfo.displayFull || `${displayFirst} ${displayLast}`.trim();

  db.prepare(`
    INSERT INTO people (
      id, organization_id, first_name, last_name, full_name, title, seniority,
      location, linkedin_url, github_username, prospected_for_team,
      recommendations_score, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    personId,
    org.id,
    displayFirst,
    displayLast,
    displayFull,
    input.title ?? null,
    input.seniority ?? null,
    input.location ?? null,
    input.linkedinUrl ?? null,
    githubUsername || null,
    input.prospectedForTeam === false ? 0 : 1,
    input.recommendationsScore ?? 75,
    timestamp,
    timestamp,
  );

  let verifiedCount = 0;
  let guessedCount = 0;
  let bouncedCount = 0;
  let unavailableCount = 0;
  let positionIdx = 0;

  if (bestWork) {
    const parsed = classifyEmail(bestWork.email);
    const validations = [
      {
        raw_status: hasMx ? `mx_ok:${org.mx_provider}` : "no_mx",
        third_party_validator_name: "dns_mx_probe",
        timestamp,
      },
    ];
    if (bestWork.osintMatch) {
      validations.push({
        raw_status: `osint_match:${bestWork.osintSource}`,
        third_party_validator_name: bestWork.osintSource,
        timestamp,
      });
    }
    if (bestWork.probe) {
      validations.push({
        raw_status: `${bestWork.smtpOutcome}${bestWork.probe.smtpCode ? `:${bestWork.probe.smtpCode}` : ""}`,
        third_party_validator_name: "smtp_rcpt_probe",
        timestamp,
      });
    } else {
      validations.push({
        raw_status: `pattern_guess:${bestWork.pattern}`,
        third_party_validator_name: "pattern_engine",
        timestamp,
      });
    }

    let emailStatus = "extrapolated";
    let emailTrueStatus = "Extrapolated";
    let unavailableReason = null;
    let needsTickling = 1;

    if (!hasMx) {
      emailStatus = "unavailable";
      emailTrueStatus = "Unavailable";
      unavailableReason = "no_mx_records";
      unavailableCount += 1;
      needsTickling = 0;
    } else if (bestWork.smtpOutcome === "accepted" && smtpResult.isCatchAll === false) {
      emailStatus = "verified";
      emailTrueStatus = "Verified";
      verifiedCount += 1;
      needsTickling = 0;
    } else if (bestWork.osintMatch && bestWork.smtpOutcome !== "rejected_user_unknown") {
      emailStatus = bestWork.smtpOutcome === "accepted" || !smtpResult.smtpReachable ? "verified" : "extrapolated";
      emailTrueStatus = emailStatus === "verified" ? "Verified" : "Extrapolated";
      if (emailStatus === "verified") verifiedCount += 1;
      else guessedCount += 1;
    } else if (
      smtpResult.smtpReachable &&
      smtpResult.isCatchAll === false &&
      smtpResult.results.length > 0 &&
      smtpResult.results.every((r) => r.outcome === "rejected_user_unknown")
    ) {
      emailStatus = "unavailable";
      emailTrueStatus = "Unavailable";
      unavailableReason = "all_probed_candidates_bounced_550";
      bouncedCount += smtpResult.results.length;
      unavailableCount += 1;
      needsTickling = 0;
    } else {
      emailStatus = "extrapolated";
      emailTrueStatus = "Extrapolated";
      guessedCount += 1;
      if (!smtpResult.smtpReachable && input.enableSmtp !== false) {
        unavailableReason = `smtp_unreachable:${smtpResult.error}`;
      } else if (smtpResult.isCatchAll) {
        unavailableReason = "catch_all_domain";
      }
    }

    db.prepare(`
      INSERT INTO contact_emails (
        id, person_id, email, email_md5, email_sha256, position, free_domain, domain_type,
        email_status, email_true_status, extrapolated_email_confidence,
        email_domain_catchall, email_domain_catchall_verdict, source, third_party_vendor_name,
        email_needs_tickling, email_status_unavailable_reason, eligibility,
        vendor_validation_statuses_json, last_verified_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, 0, 'business', ?, ?, ?, ?, ?, ?, ?, ?, ?, 'eligible', ?, ?, ?)
    `).run(
      newObjectId(),
      personId,
      parsed.email,
      parsed.email_md5,
      parsed.email_sha256,
      positionIdx++,
      emailStatus,
      emailTrueStatus,
      emailStatus === "verified" ? null : bestWork.confidence,
      smtpResult.isCatchAll ? 1 : 0,
      smtpResult.catchAllVerdict,
      bestWork.osintMatch
        ? bestWork.osintSource
        : emailStatus === "verified"
          ? "pattern_smtp"
          : "pattern_guess",
      "in_house_engine",
      needsTickling,
      unavailableReason,
      JSON.stringify(validations),
      emailStatus === "verified" ? timestamp : null,
      timestamp,
    );

    if (emailStatus === "verified" && !bestWork.osintMatch) {
      refreshCompanyPattern(db, org.id);
    }
  }

  // Persist any discovered personal (`free_domain: true`) emails as secondary contacts!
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
      personId,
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
  const verifyJobId = newObjectId();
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

  const savedPerson = db.prepare("SELECT * FROM people WHERE id = ?").get(personId);
  const refreshedOrg = db.prepare("SELECT * FROM organizations WHERE id = ?").get(org.id);
  const teamSettings = getTeamSettings(db);

  return {
    contact: serializePersonRecord(db, savedPerson, refreshedOrg, teamSettings),
    trace,
    scoredCandidates: scoredCandidates.map((c) => ({
      email: c.email,
      pattern: c.pattern,
      smtpOutcome: c.smtpOutcome,
      smtpCode: c.probe?.smtpCode ?? null,
      confidence: c.confidence,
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
