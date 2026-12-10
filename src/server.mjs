import { createHash, timingSafeEqual } from "node:crypto";
import http from "node:http";
import net from "node:net";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { newObjectId, openDatabase } from "./db.mjs";
import { crawlCompanyWebsite, extractStructuredSiblingSamples } from "./discovery/osint.mjs";
import { importCompanyPatterns } from "./discovery/patternImport.mjs";
import { inferCompanyPattern } from "./discovery/patterns.mjs";
import { classifyEmail, normalizeDomain } from "./domain/emailClassify.mjs";
import {
  discoverAndVerifyPerson,
  discoverFromLinkedInProfile,
  ensureOrganization,
  getTeamSettings,
  refreshCompanyPattern,
  serializePersonRecord,
} from "./pipeline/discoverEmail.mjs";
import { checkReacherBackendHealth } from "./verification/reacher.mjs";
import {
  checkPort25Connectivity,
  inspectDomainDns,
  probeDomainSmtp,
  verifyBulkEmails,
  verifySingleEmail,
} from "./verification/smtpVerifier.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = resolve(__dirname, "..", "public");

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
};
const LOOPBACK_HOSTNAMES = new Set(["127.0.0.1", "localhost", "[::1]"]);
const JSON_CONTENT_TYPE_RE = /^application\/(?:[\w.+-]+\+)?json(?:\s*;|$)/i;
const HOSTNAME_RE = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i;
const WORKER_ROUTE = "/api/v1/worker/smtp-probe";
const MAX_WORKER_CANDIDATES = 25;
const MAX_WORKER_MX_RECORDS = 5;

/**
 * Send JSON HTTP response.
 */
function sendJson(res, status, data) {
  const payload = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(payload);
}

/**
 * Read bounded JSON request body. Non-empty bodies must be sent as `application/json`, which a
 * cross-site HTML form or `no-cors` fetch cannot do without a CORS preflight.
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
  if (!JSON_CONTENT_TYPE_RE.test(String(req.headers["content-type"] ?? ""))) {
    throw Object.assign(new Error("Content-Type must be application/json"), { statusCode: 415 });
  }
  try {
    return JSON.parse(raw);
  } catch {
    throw Object.assign(new Error("Invalid JSON body"), { statusCode: 400 });
  }
}

function splitList(value) {
  return String(value ?? "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}

/**
 * Hosts/origins allowed to talk to this local API besides its own loopback origin.
 * `ALLOWED_HOSTS` (e.g. a reverse-proxy hostname) and `ALLOWED_ORIGINS` (e.g. a pinned
 * `chrome-extension://<id>`) are comma-separated.
 */
function buildAccessPolicy(config) {
  const fromConfig = (list) => (list ?? []).map((v) => String(v).trim().toLowerCase()).filter(Boolean);
  return {
    allowedHosts: new Set([...splitList(process.env.ALLOWED_HOSTS), ...fromConfig(config.allowedHosts)]),
    allowedOrigins: new Set([...splitList(process.env.ALLOWED_ORIGINS), ...fromConfig(config.allowedOrigins)]),
  };
}

function isAllowedHostHeader(hostHeader, localPort, policy) {
  const host = String(hostHeader ?? "").trim().toLowerCase();
  if (!host) return false;
  if (policy.allowedHosts.has(host)) return true;
  const match = /^(\[[^\]]+\]|[^:]+)(?::(\d+))?$/.exec(host);
  if (!match) return false;
  const port = match[2] ? Number(match[2]) : 80;
  return LOOPBACK_HOSTNAMES.has(match[1]) && port === localPort;
}

function isAllowedOrigin(origin, hostHeader, policy) {
  const value = String(origin ?? "").trim().toLowerCase();
  if (!value || value === "null") return false;
  if (value === `http://${String(hostHeader ?? "").trim().toLowerCase()}`) return true;
  if (policy.allowedOrigins.has(value)) return true;
  // The bundled Chrome extension calls the API from its own origin; pin its ID via ALLOWED_ORIGINS to restrict this.
  const extensionPinned = [...policy.allowedOrigins].some((o) => o.startsWith("chrome-extension://"));
  return !extensionPinned && value.startsWith("chrome-extension://");
}

/**
 * Reject cross-site browser requests (CSRF form posts, `<img>` GETs) and DNS-rebinding attempts.
 * Non-browser clients (curl, scripts, tests) send neither `Origin` nor `Sec-Fetch-Site` and pass.
 * @returns {string | null} rejection reason
 */
function rejectUntrustedRequest(req, pathname, policy) {
  if (!isAllowedHostHeader(req.headers.host, req.socket?.localPort, policy)) {
    return "Forbidden: unexpected Host header (set ALLOWED_HOSTS when serving behind a proxy)";
  }
  const origin = req.headers.origin;
  if (origin !== undefined) {
    return isAllowedOrigin(origin, req.headers.host, policy) ? null : "Forbidden: cross-origin request";
  }
  const fetchSite = String(req.headers["sec-fetch-site"] ?? "").toLowerCase();
  if (pathname.startsWith("/api/") && (fetchSite === "cross-site" || fetchSite === "same-site")) {
    return "Forbidden: cross-site request";
  }
  return null;
}

function normalizeServiceUrl(value) {
  try {
    const parsed = new URL(String(value ?? "").trim());
    return `${parsed.origin}${parsed.pathname.replace(/\/+$/, "")}`.toLowerCase();
  } catch {
    return "";
  }
}

/**
 * Credential to send to a caller-chosen service URL (SMTP relay / Reacher). This server's own secret is
 * only ever sent to the URL it was configured with; any other URL gets the caller's own secret or none.
 */
function credentialForCallerUrl(callerUrl, configuredUrl, callerSecret, configuredSecret) {
  if (typeof callerSecret === "string") return callerSecret;
  const target = normalizeServiceUrl(callerUrl);
  if (target && target === normalizeServiceUrl(configuredUrl)) return configuredSecret;
  return "";
}

function tokensMatch(provided, expected) {
  const a = createHash("sha256").update(String(provided ?? "")).digest();
  const b = createHash("sha256").update(String(expected)).digest();
  return timingSafeEqual(a, b);
}

/**
 * Validate a remote worker probe request so nothing but well-formed addresses at the requested
 * domain (and sane HELO / MAIL FROM / MX values) can reach the SMTP dialogue.
 * @returns {string | null} validation error
 */
function validateWorkerProbeRequest(body) {
  const domain = normalizeDomain(body.domain || "");
  if (!domain) return "domain is required";
  const candidates = body.candidateEmails;
  if (!Array.isArray(candidates) || candidates.length === 0) return "a non-empty candidateEmails array is required";
  if (candidates.length > MAX_WORKER_CANDIDATES) return `at most ${MAX_WORKER_CANDIDATES} candidateEmails per request`;
  for (const candidate of candidates) {
    const parsed = typeof candidate === "string" && !/[\r\n<>]/.test(candidate) ? classifyEmail(candidate) : null;
    if (!parsed || (parsed.domain !== domain && !parsed.domain.endsWith(`.${domain}`))) {
      return `invalid candidate email for ${domain}: ${JSON.stringify(String(candidate)).slice(0, 120)}`;
    }
  }
  if (body.heloDomain !== undefined && (typeof body.heloDomain !== "string" || !HOSTNAME_RE.test(body.heloDomain))) {
    return "heloDomain must be a plain hostname";
  }
  if (
    body.mailFrom !== undefined &&
    body.mailFrom !== "" &&
    (typeof body.mailFrom !== "string" || /[\r\n<>]/.test(body.mailFrom) || !classifyEmail(body.mailFrom))
  ) {
    return "mailFrom must be an email address (or empty for the null sender)";
  }
  if (body.mxRecords !== undefined) {
    if (!Array.isArray(body.mxRecords) || body.mxRecords.length > MAX_WORKER_MX_RECORDS) {
      return `mxRecords must be an array of at most ${MAX_WORKER_MX_RECORDS} records`;
    }
    for (const record of body.mxRecords) {
      const exchange = String(record?.exchange ?? "");
      if (!HOSTNAME_RE.test(exchange) && net.isIP(exchange) === 0) {
        return "mxRecords[].exchange must be a hostname or IP address";
      }
    }
  }
  return null;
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
  const overrides = {
    ...runtimeOptions,
    ...(typeof body.smtpPort === "number" ? { smtpPort: body.smtpPort } : {}),
    ...(body.mxHostOverride ? { mxHostOverride: body.mxHostOverride } : {}),
    ...(typeof body.disableReacherBackend === "boolean"
      ? { disableReacherBackend: body.disableReacherBackend }
      : {}),
  };

  if (typeof body.smtpRelayUrl === "string") {
    overrides.smtpRelayUrl = body.smtpRelayUrl;
    overrides.smtpRelayToken = credentialForCallerUrl(
      body.smtpRelayUrl,
      runtimeOptions.smtpRelayUrl ?? process.env.SMTP_RELAY_URL,
      body.smtpRelayToken,
      runtimeOptions.smtpRelayToken ?? process.env.SMTP_RELAY_TOKEN,
    );
  } else if (typeof body.smtpRelayToken === "string") {
    overrides.smtpRelayToken = body.smtpRelayToken;
  }

  if (typeof body.reacherUrl === "string") {
    overrides.reacherUrl = body.reacherUrl;
    overrides.reacherSecret = credentialForCallerUrl(
      body.reacherUrl,
      runtimeOptions.reacherUrl ?? process.env.REACHER_API_URL,
      body.reacherSecret,
      runtimeOptions.reacherSecret ?? process.env.REACHER_SECRET,
    );
  } else if (typeof body.reacherSecret === "string") {
    overrides.reacherSecret = body.reacherSecret;
  }

  return overrides;
}

/**
 * Create the HTTP request handler + server for the Email Finder Engine.
 * @param {{ db?: import("node:sqlite").DatabaseSync, dbPath?: string, runtimeOptions?: object }} [config]
 */
export function createApp(config = {}) {
  const db = config.db ?? openDatabase(config.dbPath);
  const runtimeOptions = config.runtimeOptions ?? {};
  const accessPolicy = buildAccessPolicy(config);

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || "/", "http://localhost");
      const method = (req.method || "GET").toUpperCase();
      const pathname = url.pathname;

      // The token-authenticated worker endpoint is called server-to-server (often through a proxy);
      // everything else is a local browser/extension API and must not be reachable cross-site.
      if (pathname !== WORKER_ROUTE) {
        const rejection = rejectUntrustedRequest(req, pathname, accessPolicy);
        if (rejection) {
          sendJson(res, 403, { error: rejection });
          return;
        }
      }

      if (method === "GET" && (pathname === "/" || pathname === "/index.html")) {
        const html = await readFile(resolve(PUBLIC_DIR, "index.html"), "utf8");
        res.writeHead(200, { ...SECURITY_HEADERS, "Content-Type": "text/html; charset=utf-8" });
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
        const force = url.searchParams.get("force") === "1";
        const probe = await checkPort25Connectivity({ ...runtimeOptions, force });
        sendJson(res, 200, {
          ...probe,
          relayConfigured: Boolean(relayUrl),
          relayUrl: relayUrl || null,
        });
        return;
      }

      if (method === "GET" && pathname === "/api/v1/network/reacher-status") {
        const callerUrl = url.searchParams.get("reacherUrl");
        const healthOptions = { ...runtimeOptions };
        if (callerUrl !== null) {
          healthOptions.reacherUrl = callerUrl;
          healthOptions.reacherSecret = credentialForCallerUrl(
            callerUrl,
            runtimeOptions.reacherUrl ?? process.env.REACHER_API_URL,
            undefined,
            runtimeOptions.reacherSecret ?? process.env.REACHER_SECRET,
          );
        }
        const status = await checkReacherBackendHealth(healthOptions);
        sendJson(res, 200, status);
        return;
      }

      if (method === "POST" && pathname === WORKER_ROUTE) {
        const requiredToken = String(runtimeOptions.workerToken ?? process.env.SMTP_RELAY_TOKEN ?? "").trim();
        if (!requiredToken) {
          sendJson(res, 503, {
            error: "SMTP worker is disabled. Set SMTP_RELAY_TOKEN on this server to enable remote probing.",
          });
          return;
        }
        if (!tokensMatch(req.headers["x-worker-token"], requiredToken)) {
          sendJson(res, 401, { error: "Unauthorized worker token" });
          return;
        }
        const body = await readJsonBody(req, 64_000);
        const invalid = validateWorkerProbeRequest(body);
        if (invalid) {
          sendJson(res, 400, { error: invalid });
          return;
        }
        const domain = normalizeDomain(body.domain);
        const mxRecords =
          Array.isArray(body.mxRecords) && body.mxRecords.length > 0
            ? body.mxRecords.map((r) => ({ exchange: String(r.exchange), priority: Number(r.priority ?? 10) }))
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

      if (method === "POST" && pathname === "/api/v1/verify/bulk") {
        const body = await readJsonBody(req);
        const listFromText = typeof body.emailsText === "string"
          ? body.emailsText.split(/[\r\n,;\s]+/).map((s) => s.trim()).filter(Boolean)
          : [];
        const emails = Array.isArray(body.emails) ? body.emails : listFromText;
        if (emails.length === 0) {
          sendJson(res, 400, { error: "emails array or emailsText string is required" });
          return;
        }
        const bulk = await verifyBulkEmails(emails, {
          ...buildSmtpOverrides(body, runtimeOptions),
          skipSmtp: body.enableSmtp === false,
          concurrency: body.concurrency,
        });
        sendJson(res, 200, bulk);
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
        const extraSamples = extractStructuredSiblingSamples(crawl.companyEmails).map((s) => ({
          ...s,
          observed: true,
        }));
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

      if (method === "POST" && pathname === "/api/v1/patterns/import") {
        const body = await readJsonBody(req);
        if (!body.csv && !Array.isArray(body.entries)) {
          sendJson(res, 400, { error: "csv string or entries array is required" });
          return;
        }
        const summary = importCompanyPatterns(db, body);
        sendJson(res, 200, summary);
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

  server.on("clientError", (_err, socket) => {
    if (socket?.writable && !socket.destroyed) {
      socket.end("HTTP/1.1 400 Bad Request\r\n\r\n");
    } else {
      socket?.destroy?.();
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
