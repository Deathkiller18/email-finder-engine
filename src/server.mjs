import http from "node:http";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { newObjectId, openDatabase } from "./db.mjs";
import { crawlCompanyWebsite } from "./discovery/osint.mjs";
import { inferCompanyPattern } from "./discovery/patterns.mjs";
import { normalizeDomain } from "./domain/emailClassify.mjs";
import {
  discoverAndVerifyPerson,
  discoverFromLinkedInProfile,
  ensureOrganization,
  getTeamSettings,
  refreshCompanyPattern,
  serializePersonRecord,
} from "./pipeline/discoverEmail.mjs";
import {
  checkPort25Connectivity,
  inspectDomainDns,
  probeDomainSmtp,
  verifySingleEmail,
} from "./verification/smtpVerifier.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = resolve(__dirname, "..", "public");

/**
 * Send JSON HTTP response.
 */
function sendJson(res, status, data) {
  const payload = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(payload);
}

/**
 * Read bounded JSON request body.
 */
async function readJsonBody(req, maxBytes = 1_000_000) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) {
      throw Object.assign(new Error("Request body too large"), { statusCode: 413 });
    }
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch {
    throw Object.assign(new Error("Invalid JSON body"), { statusCode: 400 });
  }
}

/**
 * Query people + primary email metadata for Apollo-style search & metadata faceting.
 */
function queryPeopleRecords(db, filters = {}) {
  const teamSettings = getTeamSettings(db);
  const peopleRows = db.prepare("SELECT * FROM people ORDER BY recommendations_score DESC, created_at DESC").all();
  const orgRows = db.prepare("SELECT * FROM organizations").all();
  const orgById = new Map(orgRows.map((o) => [o.id, o]));

  const records = peopleRows.map((p) => {
    const org = p.organization_id ? orgById.get(p.organization_id) : null;
    return serializePersonRecord(db, p, org, teamSettings);
  });

  const statusFilter = Array.isArray(filters.contact_email_status_v2)
    ? new Set(filters.contact_email_status_v2.map((s) => String(s).toLowerCase()))
    : null;
  const prospectedFilter = Array.isArray(filters.prospected_by_current_team)
    ? new Set(filters.prospected_by_current_team.map((s) => String(s).toLowerCase()))
    : null;
  const domainFilter = filters.domain ? normalizeDomain(filters.domain) : "";
  const queryText = String(filters.q_keywords ?? "").trim().toLowerCase();

  return records.filter((rec) => {
    if (!teamSettings.include_catchall_emails && rec.email_domain_catchall) {
      return false;
    }
    if (statusFilter && statusFilter.size > 0) {
      const normalizedStatus = rec.email_status === "extrapolated" ? "unverified" : rec.email_status;
      if (!statusFilter.has(rec.email_status) && !statusFilter.has(normalizedStatus)) {
        return false;
      }
    }
    if (prospectedFilter && prospectedFilter.size > 0) {
      const flag = rec.revealed_for_current_team ? "yes" : "no";
      if (!prospectedFilter.has(flag)) return false;
    }
    if (domainFilter && rec.account?.domain !== domainFilter) {
      return false;
    }
    if (queryText) {
      const haystack = `${rec.name} ${rec.title ?? ""} ${rec.account?.name ?? ""} ${rec.account?.domain ?? ""} ${rec.email ?? ""}`.toLowerCase();
      if (!haystack.includes(queryText)) return false;
    }
    return true;
  });
}

/**
 * Extract per-request SMTP / relay overrides cleanly without duplicating conditionals across endpoints.
 */
function buildSmtpOverrides(body, runtimeOptions) {
  return {
    ...runtimeOptions,
    ...(typeof body.smtpPort === "number" ? { smtpPort: body.smtpPort } : {}),
    ...(body.mxHostOverride ? { mxHostOverride: body.mxHostOverride } : {}),
    ...(typeof body.smtpRelayUrl === "string" ? { smtpRelayUrl: body.smtpRelayUrl } : {}),
    ...(typeof body.smtpRelayToken === "string" ? { smtpRelayToken: body.smtpRelayToken } : {}),
  };
}

/**
 * Create the HTTP request handler + server for the Email Finder Engine.
 * @param {{ db?: import("node:sqlite").DatabaseSync, dbPath?: string, runtimeOptions?: object }} [config]
 */
export function createApp(config = {}) {
  const db = config.db ?? openDatabase(config.dbPath);
  const runtimeOptions = config.runtimeOptions ?? {};

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || "/", "http://localhost");
      const method = (req.method || "GET").toUpperCase();
      const pathname = url.pathname;

      if (method === "GET" && (pathname === "/" || pathname === "/index.html")) {
        const html = await readFile(resolve(PUBLIC_DIR, "index.html"), "utf8");
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(html);
        return;
      }

      if (method === "GET" && pathname === "/favicon.ico") {
        res.writeHead(204);
        res.end();
        return;
      }

      if (method === "GET" && pathname === "/health") {
        sendJson(res, 200, { ok: true, engine: "in-house-zero-api-key" });
        return;
      }

      if (method === "GET" && pathname === "/api/v1/teams/current") {
        sendJson(res, 200, { team: getTeamSettings(db) });
        return;
      }

      if (method === "PATCH" && pathname === "/api/v1/teams/current") {
        const body = await readJsonBody(req);
        const current = getTeamSettings(db);
        const preferred =
          body.preferred_email_type && ["business_email", "personal_email", "any"].includes(body.preferred_email_type)
            ? body.preferred_email_type
            : current.preferred_email_type;
        const deliverPersonal =
          typeof body.deliver_personal_as_secondary === "boolean"
            ? body.deliver_personal_as_secondary
            : current.deliver_personal_as_secondary;
        const catchallProtection =
          typeof body.catchall_protection_enabled === "boolean"
            ? body.catchall_protection_enabled
            : current.catchall_protection_enabled;
        const includeCatchall =
          typeof body.include_catchall_emails === "boolean"
            ? body.include_catchall_emails
            : current.include_catchall_emails;

        db.prepare(`
          UPDATE team_settings
          SET preferred_email_type = ?, deliver_personal_as_secondary = ?,
              catchall_protection_enabled = ?, include_catchall_emails = ?, updated_at = ?
          WHERE id = 'default'
        `).run(
          preferred,
          deliverPersonal ? 1 : 0,
          catchallProtection ? 1 : 0,
          includeCatchall ? 1 : 0,
          new Date().toISOString(),
        );
        sendJson(res, 200, { team: getTeamSettings(db) });
        return;
      }

      if (method === "GET" && pathname === "/api/v1/network/smtp-status") {
        const relayUrl = String(url.searchParams.get("relayUrl") ?? process.env.SMTP_RELAY_URL ?? "").trim();
        const probe = await checkPort25Connectivity(runtimeOptions);
        sendJson(res, 200, {
          ...probe,
          relayConfigured: Boolean(relayUrl),
          relayUrl: relayUrl || null,
        });
        return;
      }

      if (method === "POST" && pathname === "/api/v1/worker/smtp-probe") {
        const requiredToken = process.env.SMTP_RELAY_TOKEN;
        if (requiredToken && req.headers["x-worker-token"] !== requiredToken) {
          sendJson(res, 401, { error: "Unauthorized worker token" });
          return;
        }
        const body = await readJsonBody(req);
        const domain = normalizeDomain(body.domain || "");
        if (!domain || !Array.isArray(body.candidateEmails) || body.candidateEmails.length === 0) {
          sendJson(res, 400, { error: "domain and non-empty candidateEmails array are required" });
          return;
        }
        const mxRecords =
          Array.isArray(body.mxRecords) && body.mxRecords.length > 0
            ? body.mxRecords
            : (await inspectDomainDns(domain, runtimeOptions)).mxRecords;
        const result = await probeDomainSmtp(domain, body.candidateEmails, {
          ...runtimeOptions,
          mxRecords,
          heloDomain: body.heloDomain,
          mailFrom: body.mailFrom,
          checkCatchAll: body.checkCatchAll !== false,
          disableRelay: true,
        });
        sendJson(res, 200, result);
        return;
      }

      if (method === "POST" && pathname === "/api/v1/discover/email") {
        const body = await readJsonBody(req);
        const result = await discoverAndVerifyPerson(db, body, buildSmtpOverrides(body, runtimeOptions));
        sendJson(res, 200, result);
        return;
      }

      if (method === "POST" && pathname === "/api/v1/discover/from-linkedin") {
        const body = await readJsonBody(req);
        const result = await discoverFromLinkedInProfile(db, body, buildSmtpOverrides(body, runtimeOptions));
        sendJson(res, 200, result);
        return;
      }

      if (method === "POST" && pathname === "/api/v1/verify/email") {
        const body = await readJsonBody(req);
        if (!body.email) {
          sendJson(res, 400, { error: "email is required" });
          return;
        }
        const verification = await verifySingleEmail(body.email, {
          ...buildSmtpOverrides(body, runtimeOptions),
          skipSmtp: body.enableSmtp === false,
        });
        sendJson(res, 200, { verification });
        return;
      }

      if (method === "GET" && pathname === "/api/v1/organizations") {
        const orgs = db.prepare("SELECT * FROM organizations ORDER BY updated_at DESC").all().map((o) => ({
          id: o.id,
          name: o.name,
          domain: o.domain,
          mx_provider: o.mx_provider,
          mx_hosts: JSON.parse(o.mx_hosts_json || "[]"),
          has_spf: Boolean(o.has_spf),
          has_dmarc: Boolean(o.has_dmarc),
          inferred_pattern: o.inferred_pattern,
          pattern_confidence: o.pattern_confidence,
          email_domain_catchall: o.email_domain_catchall === null ? null : Boolean(o.email_domain_catchall),
          email_domain_catchall_verdict: o.email_domain_catchall_verdict,
          smtp_reachable: o.smtp_reachable === null ? null : Boolean(o.smtp_reachable),
          last_mx_checked_at: o.last_mx_checked_at,
        }));
        sendJson(res, 200, { organizations: orgs });
        return;
      }

      if (method === "POST" && pathname === "/api/v1/organizations/crawl") {
        const body = await readJsonBody(req);
        const org = await ensureOrganization(
          db,
          { domain: body.domain, companyName: body.companyName || "" },
          runtimeOptions,
        );
        const crawl = await crawlCompanyWebsite(org.domain, runtimeOptions);
        const extraSamples = crawl.companyEmails.map((rec) => {
          const [p1, p2] = rec.localPart.split(/[._-]/);
          return {
            firstName: p1 || "",
            lastName: p2 || "",
            email: rec.email,
            verified: false,
          };
        });
        const patternInfo = extraSamples.length > 0
          ? refreshCompanyPattern(db, org.id, extraSamples)
          : inferCompanyPattern([]);
        sendJson(res, 200, {
          organization_id: org.id,
          domain: org.domain,
          mx_provider: org.mx_provider,
          inferred_pattern: patternInfo,
          crawl,
        });
        return;
      }

      if (method === "POST" && pathname === "/api/v1/mixed_people/search") {
        const body = await readJsonBody(req);
        const matched = queryPeopleRecords(db, body);
        const page = Math.max(1, Number(body.page || 1));
        const perPage = Math.max(1, Math.min(100, Number(body.per_page || 25)));
        const start = (page - 1) * perPage;
        const slice = matched.slice(start, start + perPage);

        sendJson(res, 200, {
          pagination: {
            page,
            per_page: perPage,
            total_entries: matched.length,
            total_pages: Math.max(1, Math.ceil(matched.length / perPage)),
          },
          people: slice.filter((r) => !r.revealed_for_current_team),
          contacts: slice.filter((r) => r.revealed_for_current_team),
          records: slice,
        });
        return;
      }

      if (method === "POST" && pathname === "/api/v1/mixed_people/search_metadata_mode") {
        const body = await readJsonBody(req);
        const matched = queryPeopleRecords(db, body);
        const statusCounts = { verified: 0, extrapolated: 0, unavailable: 0 };
        let savedCount = 0;
        let netNewCount = 0;

        for (const r of matched) {
          statusCounts[r.email_status] = (statusCounts[r.email_status] ?? 0) + 1;
          if (r.revealed_for_current_team) savedCount += 1;
          else netNewCount += 1;
        }

        sendJson(res, 200, {
          pipeline_total: matched.length,
          faceting: {
            prospected_by_current_team_facets: { yes: savedCount, no: netNewCount },
            contact_email_status_v2_facets: {
              verified: statusCounts.verified,
              unverified: statusCounts.extrapolated,
              unavailable: statusCounts.unavailable,
            },
          },
        });
        return;
      }

      const contactGetMatch = /^\/api\/v1\/contacts\/([a-zA-Z0-9_-]+)$/.exec(pathname);
      if (method === "GET" && contactGetMatch) {
        const person = db.prepare("SELECT * FROM people WHERE id = ?").get(contactGetMatch[1]);
        if (!person) {
          sendJson(res, 404, { error: "Contact not found" });
          return;
        }
        const org = person.organization_id
          ? db.prepare("SELECT * FROM organizations WHERE id = ?").get(person.organization_id)
          : null;
        sendJson(res, 200, { contact: serializePersonRecord(db, person, org, getTeamSettings(db)) });
        return;
      }

      const revealMatch = /^\/api\/v1\/people\/([a-zA-Z0-9_-]+)\/reveal$/.exec(pathname);
      if (method === "POST" && revealMatch) {
        const person = db.prepare("SELECT * FROM people WHERE id = ?").get(revealMatch[1]);
        if (!person) {
          sendJson(res, 404, { error: "Person not found" });
          return;
        }
        db.prepare("UPDATE people SET prospected_for_team = 1, updated_at = ? WHERE id = ?").run(
          new Date().toISOString(),
          person.id,
        );
        const updated = db.prepare("SELECT * FROM people WHERE id = ?").get(person.id);
        const org = updated.organization_id
          ? db.prepare("SELECT * FROM organizations WHERE id = ?").get(updated.organization_id)
          : null;
        sendJson(res, 200, { contact: serializePersonRecord(db, updated, org, getTeamSettings(db)) });
        return;
      }

      if (method === "POST" && pathname === "/api/v1/email_verify_requests/search") {
        const rows = db
          .prepare("SELECT * FROM email_verify_requests ORDER BY created_at DESC LIMIT 50")
          .all()
          .map((r) => ({
            ...r,
            details: JSON.parse(r.details_json || "{}"),
          }));
        sendJson(res, 200, { email_verify_requests: rows });
        return;
      }

      if (method === "POST" && pathname === "/api/v1/recommendation_configs/search") {
        const configs = db.prepare("SELECT * FROM recommendation_configs ORDER BY created_at DESC").all().map((c) => ({
          id: c.id,
          name: c.name,
          modality: c.modality,
          weights: JSON.parse(c.weights_json || "{}"),
          created_at: c.created_at,
        }));
        sendJson(res, 200, { recommendation_configs: configs });
        return;
      }

      if (method === "POST" && pathname === "/api/v1/recommendations/load_scores") {
        const body = await readJsonBody(req);
        const configId = body.recommendation_config_id;
        const cfg = db.prepare("SELECT * FROM recommendation_configs WHERE id = ?").get(configId);
        if (!cfg) {
          sendJson(res, 404, { error: "Score not found" });
          return;
        }
        const weights = JSON.parse(cfg.weights_json || "{}");
        const accountIds = Array.isArray(body.account_ids) ? body.account_ids : [];
        const scores = accountIds.map((id) => {
          const org = db.prepare("SELECT * FROM organizations WHERE id = ?").get(id);
          const hasPattern = Boolean(org?.inferred_pattern);
          const hasMx = org && JSON.parse(org.mx_hosts_json || "[]").length > 0;
          const total = (hasPattern ? 35 : 15) + (hasMx ? 30 : 0) + (org?.has_dmarc ? 15 : 5);
          return {
            account_id: id,
            recommendation_config_id: cfg.id,
            score: total,
            subscores: weights,
          };
        });
        sendJson(res, 200, { scores });
        return;
      }

      sendJson(res, 404, { error: `Route not found: ${method} ${pathname}` });
    } catch (err) {
      sendJson(res, err?.statusCode || 500, { error: err?.message || "Internal server error" });
    }
  });

  server.on("close", () => {
    if (!config.keepDbOpen) {
      try {
        db.close();
      } catch {
        // Ignore already-closed database.
      }
    }
  });

  return { server, db };
}

const isEntrypoint = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isEntrypoint) {
  const port = Number(process.env.PORT || 4310);
  const { server } = createApp();
  server.listen(port, "127.0.0.1", () => {
    console.log(`Email Finder Engine running at http://127.0.0.1:${port}`);
  });
}
