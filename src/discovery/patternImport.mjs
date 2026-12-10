import { newObjectId } from "../db.mjs";
import { classifyEmail, normalizeDomain, normalizePersonName } from "../domain/emailClassify.mjs";
import { EMAIL_PATTERNS } from "./patterns.mjs";
import { refreshCompanyPattern } from "../pipeline/discoverEmail.mjs";

const VALID_PATTERN_IDS = new Set(EMAIL_PATTERNS.map((p) => p.id));

const PATTERN_ALIASES = new Map([
  ["first.last", "{first}.{last}"],
  ["firstname.lastname", "{first}.{last}"],
  ["first_last", "{first}_{last}"],
  ["firstname_lastname", "{first}_{last}"],
  ["first-last", "{first}-{last}"],
  ["firstname-lastname", "{first}-{last}"],
  ["firstlast", "{first}{last}"],
  ["firstnamelastname", "{first}{last}"],
  ["flast", "{f}{last}"],
  ["f.last", "{f}.{last}"],
  ["f_last", "{f}_{last}"],
  ["firstl", "{first}{l}"],
  ["first.l", "{first}.{l}"],
  ["first_l", "{first}_{l}"],
  ["first", "{first}"],
  ["firstname", "{first}"],
  ["last", "{last}"],
  ["lastname", "{last}"],
  ["last.first", "{last}.{first}"],
  ["lastf", "{last}{f}"],
  ["last.f", "{last}.{f}"],
  ["fl", "{f}{l}"],
  ["lfirst", "{l}{first}"],
  ["first.m.last", "{first}.{m}.{last}"],
]);

/**
 * Normalize a user-supplied pattern string (e.g. `first.last` or `{first}.{last}`)
 * to one of EMAIL_PATTERNS' canonical IDs, or return null if unrecognized.
 * @param {string} rawFormat
 * @returns {string | null}
 */
export function normalizePatternFormat(rawFormat) {
  const s = String(rawFormat ?? "").trim().toLowerCase();
  if (!s) return null;
  if (VALID_PATTERN_IDS.has(s)) return s;
  return PATTERN_ALIASES.get(s) ?? null;
}

function parseCsvLine(line) {
  const cells = [];
  let cur = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        cur += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === "," && !inQuotes) {
      cells.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  cells.push(cur.trim());
  return cells;
}

/**
 * Parse CSV text containing either `domain,format` rules or `email,first_name,last_name` / `email,name` contacts.
 * Compatible with OpenLeads' `commons/formats.csv` (`domain,format,people,sources,updated`).
 * @param {string} csvText
 */
export function parsePatternImportCsv(csvText) {
  const lines = String(csvText ?? "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"));

  if (lines.length === 0) return [];

  const firstCells = parseCsvLine(lines[0]).map((c) => c.toLowerCase().replace(/[^a-z0-9_]/g, ""));
  const hasHeader =
    firstCells.includes("domain") ||
    firstCells.includes("format") ||
    firstCells.includes("pattern") ||
    firstCells.includes("email");

  let colMap = null;
  let startIdx = 0;
  if (hasHeader) {
    colMap = new Map(firstCells.map((name, idx) => [name, idx]));
    startIdx = 1;
  }

  const getCell = (cells, ...keys) => {
    if (!colMap) return "";
    for (const k of keys) {
      const idx = colMap.get(k);
      if (idx !== undefined && cells[idx] !== undefined) return cells[idx];
    }
    return "";
  };

  const hasEmailCol = Boolean(
    colMap && (colMap.has("email") || colMap.has("work_email") || colMap.has("emailaddress")),
  );

  const entries = [];
  for (let i = startIdx; i < lines.length; i++) {
    const cells = parseCsvLine(lines[i]);
    if (cells.length === 0) continue;

    if (colMap && !(cells[0]?.includes("@") && !hasEmailCol)) {
      const email = getCell(cells, "email", "work_email", "emailaddress");
      const domain = getCell(cells, "domain", "company_domain", "website");
      const format = getCell(cells, "format", "pattern", "email_pattern");
      const firstName = getCell(cells, "firstname", "first_name", "first");
      const lastName = getCell(cells, "lastname", "last_name", "last");
      const fullName = getCell(cells, "name", "fullname", "full_name", "person");
      const companyName = getCell(cells, "company", "company_name", "organization");
      const confidence = getCell(cells, "confidence", "pattern_confidence");
      const verifiedRaw = getCell(cells, "verified");
      entries.push({
        line: i + 1,
        email,
        domain,
        format,
        firstName,
        lastName,
        fullName,
        companyName,
        confidence: confidence ? Number(confidence) : undefined,
        verified: verifiedRaw ? !["0", "false", "no"].includes(verifiedRaw.toLowerCase()) : true,
      });
    } else if (cells[0]?.includes("@")) {
      const email = cells[0];
      const hasSeparateLast = cells.length >= 3 && !cells[2].includes("@");
      entries.push({
        line: i + 1,
        email,
        firstName: hasSeparateLast ? cells[1] : "",
        lastName: hasSeparateLast ? cells[2] : "",
        fullName: hasSeparateLast ? "" : (cells[1] ?? ""),
        companyName: cells[3] ?? "",
        verified: true,
      });
    } else {
      entries.push({
        line: i + 1,
        domain: cells[0] ?? "",
        format: cells[1] ?? "",
        confidence: cells[2] && !Number.isNaN(Number(cells[2])) ? Number(cells[2]) : undefined,
      });
    }
  }
  return entries;
}

function getOrCreateOrgSkeleton(db, cleanDomain, companyName = "") {
  let org = db.prepare("SELECT * FROM organizations WHERE domain = ?").get(cleanDomain);
  if (org) return org;

  const now = new Date().toISOString();
  const id = newObjectId();
  db.prepare(`
    INSERT INTO organizations (
      id, name, domain, primary_domain, website_url, industries_json, keywords_json,
      location, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, '[]', '[]', NULL, ?, ?)
  `).run(id, companyName.trim() || cleanDomain, cleanDomain, cleanDomain, `https://${cleanDomain}`, now, now);
  return db.prepare("SELECT * FROM organizations WHERE id = ?").get(id);
}

/**
 * Bulk-import company email format rules or verified/observed contact pairs into SQLite.
 * Does not require third-party API keys or trigger live DNS/SMTP network traffic.
 *
 * @param {import("node:sqlite").DatabaseSync} db
 * @param {{ csv?: string, entries?: Array<Record<string, any>> }} payload
 */
export function importCompanyPatterns(db, payload = {}) {
  const rawEntries = [
    ...(Array.isArray(payload.entries) ? payload.entries : []),
    ...(payload.csv ? parsePatternImportCsv(payload.csv) : []),
  ];

  let importedFormats = 0;
  let importedContacts = 0;
  const skipped = [];
  const touchedOrgIds = new Set();
  const formatOnlyOrgIds = new Set();

  for (let idx = 0; idx < rawEntries.length; idx++) {
    const entry = rawEntries[idx] ?? {};
    const label = entry.line ? `line ${entry.line}` : `entry ${idx + 1}`;
    const rawEmail = String(entry.email ?? "").trim();

    if (rawEmail) {
      const parsed = classifyEmail(rawEmail);
      if (!parsed || parsed.free_domain || parsed.is_disposable || parsed.is_role) {
        skipped.push({ item: rawEmail, reason: `ignored_non_corporate_email (${label})` });
        continue;
      }
      const nameInfo = normalizePersonName({
        firstName: entry.firstName ?? entry.first_name ?? "",
        lastName: entry.lastName ?? entry.last_name ?? "",
        fullName: entry.fullName ?? entry.name ?? "",
      });
      if (!nameInfo.displayFirst) {
        skipped.push({ item: rawEmail, reason: `missing_person_name (${label})` });
        continue;
      }

      const org = getOrCreateOrgSkeleton(db, parsed.domain, entry.companyName ?? entry.company_name ?? "");
      const existingEmail = db.prepare("SELECT id FROM contact_emails WHERE email = ?").get(parsed.email);
      if (existingEmail) {
        touchedOrgIds.add(org.id);
        continue;
      }

      const now = new Date().toISOString();
      const personId = newObjectId();
      const displayFirst = nameInfo.displayFirst || nameInfo.first;
      const displayLast = nameInfo.displayLast || nameInfo.last;
      const displayFull = nameInfo.displayFull || `${displayFirst} ${displayLast}`.trim();

      db.prepare(`
        INSERT INTO people (
          id, organization_id, first_name, last_name, full_name, title,
          prospected_for_team, recommendations_score, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, NULL, 1, 75, ?, ?)
      `).run(personId, org.id, displayFirst, displayLast, displayFull, now, now);

      const isVerified = entry.verified !== false;
      const validations = [
        {
          raw_status: "csv_import_observed",
          third_party_validator_name: "csv_import",
          timestamp: now,
        },
      ];
      db.prepare(`
        INSERT INTO contact_emails (
          id, person_id, email, email_md5, email_sha256, position, free_domain, domain_type,
          email_status, email_true_status, extrapolated_email_confidence,
          email_domain_catchall, email_domain_catchall_verdict, source, third_party_vendor_name,
          email_needs_tickling, email_status_unavailable_reason, eligibility,
          vendor_validation_statuses_json, last_verified_at, created_at
        ) VALUES (?, ?, ?, ?, ?, 0, 0, 'business', ?, ?, ?, 0, 'unknown', ?, 'csv_import', 0, NULL, 'eligible', ?, ?, ?)
      `).run(
        newObjectId(),
        personId,
        parsed.email,
        parsed.email_md5,
        parsed.email_sha256,
        isVerified ? "verified" : "extrapolated",
        isVerified ? "Verified" : "Extrapolated",
        isVerified ? null : 0.78,
        isVerified ? "csv_import_observed" : "csv_import",
        JSON.stringify(validations),
        isVerified ? now : null,
        now,
      );

      importedContacts += 1;
      touchedOrgIds.add(org.id);
      continue;
    }

    const cleanDomain = normalizeDomain(entry.domain ?? "");
    const normalizedFormat = normalizePatternFormat(entry.format ?? entry.pattern ?? "");
    if (!cleanDomain || !normalizedFormat) {
      skipped.push({
        item: `${entry.domain ?? ""}:${entry.format ?? entry.pattern ?? ""}`,
        reason: `invalid_domain_or_pattern (${label})`,
      });
      continue;
    }

    const org = getOrCreateOrgSkeleton(db, cleanDomain, entry.companyName ?? "");
    const conf =
      typeof entry.confidence === "number" && !Number.isNaN(entry.confidence) && entry.confidence > 0 && entry.confidence <= 1
        ? Number(entry.confidence.toFixed(2))
        : 0.75;

    db.prepare(`
      UPDATE organizations
      SET inferred_pattern = ?, pattern_confidence = ?, updated_at = ?
      WHERE id = ?
    `).run(normalizedFormat, Math.max(org.pattern_confidence || 0, conf), new Date().toISOString(), org.id);

    importedFormats += 1;
    formatOnlyOrgIds.add(org.id);
  }

  const organizationsUpdated = [];
  for (const orgId of touchedOrgIds) {
    const info = refreshCompanyPattern(db, orgId);
    const org = db
      .prepare("SELECT domain, inferred_pattern, pattern_confidence FROM organizations WHERE id = ?")
      .get(orgId);
    if (org) {
      organizationsUpdated.push({
        domain: org.domain,
        inferred_pattern: org.inferred_pattern,
        pattern_confidence: org.pattern_confidence,
        observed: Boolean(info.observed),
      });
    }
  }
  for (const orgId of formatOnlyOrgIds) {
    if (touchedOrgIds.has(orgId)) continue;
    const org = db
      .prepare("SELECT domain, inferred_pattern, pattern_confidence FROM organizations WHERE id = ?")
      .get(orgId);
    if (org) {
      organizationsUpdated.push({
        domain: org.domain,
        inferred_pattern: org.inferred_pattern,
        pattern_confidence: org.pattern_confidence,
        observed: false,
      });
    }
  }

  return {
    ok: true,
    importedFormats,
    importedContacts,
    skippedCount: skipped.length,
    skipped: skipped.slice(0, 20),
    organizationsUpdated,
  };
}
