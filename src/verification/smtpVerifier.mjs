import { randomBytes } from "node:crypto";
import dns, { Resolver } from "node:dns/promises";
import net from "node:net";
import { classifyEmail, normalizeDomain } from "../domain/emailClassify.mjs";

const DEFAULT_TIMEOUT_MS = 6000;
const DEFAULT_HELO_DOMAIN = "verify.local";
const DEFAULT_MAIL_FROM = "probe@verify.local";
const DNS_TRANSPORT_ERRORS = new Set(["ECONNREFUSED", "ETIMEOUT", "EREFUSED", "ESERVFAIL"]);

let cachedPublicResolver = null;
function getPublicDnsResolver() {
  if (!cachedPublicResolver) {
    cachedPublicResolver = new Resolver();
    cachedPublicResolver.setServers(["1.1.1.1", "8.8.8.8"]);
  }
  return cachedPublicResolver;
}

/**
 * Fingerprint mail hosting provider from sorted MX exchange hostnames.
 * @param {Array<{ exchange: string, priority: number }>} mxRecords
 * @returns {string}
 */
export function detectMxProvider(mxRecords) {
  if (!mxRecords || mxRecords.length === 0) return "none";
  const joined = mxRecords.map((r) => r.exchange.toLowerCase()).join(" ");
  if (joined.includes("google.com") || joined.includes("googlemail.com")) return "google_workspace";
  if (joined.includes("outlook.com") || joined.includes("protection.outlook.com")) return "microsoft_365";
  if (joined.includes("pphosted.com") || joined.includes("proofpoint.com")) return "proofpoint";
  if (joined.includes("mimecast.com")) return "mimecast";
  if (joined.includes("zoho.")) return "zoho";
  if (joined.includes("messagingengine.com") || joined.includes("fastmail.com")) return "fastmail";
  if (joined.includes("protonmail.ch") || joined.includes("proton.ch")) return "proton";
  if (joined.includes("yahoodns.net")) return "yahoo";
  if (joined.includes("icloud.com") || joined.includes("mail.icloud.com")) return "icloud";
  if (joined.includes("secureserver.net")) return "godaddy";
  if (joined.includes("emailsrvr.com")) return "rackspace";
  if (joined.includes("amazonses.com")) return "amazon_ses";
  if (joined.includes("sendgrid.net")) return "sendgrid";
  return "custom";
}

/**
 * Inspect DNS MX, SPF, and DMARC records for a domain.
 * @param {string} rawDomain
 * @param {{ resolver?: typeof dns }} [options]
 */
export async function inspectDomainDns(rawDomain, options = {}) {
  const domain = normalizeDomain(rawDomain);
  let resolver = options.resolver;
  if (!resolver) {
    // On Windows, Node's c-ares can default to ['127.0.0.1'] when no local resolver listens on :53.
    const servers = dns.getServers();
    const onlyLoopback =
      servers.length > 0 && servers.every((s) => s === "127.0.0.1" || s === "::1");
    resolver = onlyLoopback ? getPublicDnsResolver() : dns;
  }
  if (!domain) {
    return {
      domain: "",
      hasMx: false,
      mxRecords: [],
      mxProvider: "none",
      hasSpf: false,
      hasDmarc: false,
      error: "invalid_domain",
    };
  }

  let mxRecords = [];
  let mxError = null;
  try {
    let rawMx;
    try {
      rawMx = await resolver.resolveMx(domain);
    } catch (err) {
      if (!options.resolver && DNS_TRANSPORT_ERRORS.has(err?.code) && resolver === dns) {
        resolver = getPublicDnsResolver();
        rawMx = await resolver.resolveMx(domain);
      } else {
        throw err;
      }
    }
    mxRecords = rawMx
      .filter((r) => r && r.exchange)
      .map((r) => ({ exchange: String(r.exchange).replace(/\.$/, ""), priority: Number(r.priority ?? 10) }))
      .sort((a, b) => a.priority - b.priority);
  } catch (err) {
    mxError = err?.code || err?.message || "mx_lookup_failed";
  }

  let hasSpf = false;
  try {
    const txtRows = await resolver.resolveTxt(domain);
    hasSpf = txtRows.some((chunks) => chunks.join("").toLowerCase().includes("v=spf1"));
  } catch {
    hasSpf = false;
  }

  let hasDmarc = false;
  try {
    const dmarcRows = await resolver.resolveTxt(`_dmarc.${domain}`);
    hasDmarc = dmarcRows.some((chunks) => chunks.join("").toLowerCase().includes("v=dmarc1"));
  } catch {
    hasDmarc = false;
  }

  return {
    domain,
    hasMx: mxRecords.length > 0,
    mxRecords,
    mxProvider: detectMxProvider(mxRecords),
    hasSpf,
    hasDmarc,
    error: mxRecords.length === 0 ? mxError || "no_mx_records" : null,
  };
}

/**
 * Classify raw SMTP response code + message into normalized outcome.
 * Separates user-unknown hard bounces (`550 5.1.1`) from policy/IP-reputation blocks (`550 5.7.1`).
 * @param {number} code
 * @param {string} message
 */
export function classifySmtpReply(code, message) {
  const text = String(message ?? "").toLowerCase();
  if (code >= 200 && code < 300) {
    return "accepted";
  }
  if (code >= 400 && code < 500) {
    return "temporary_greylist";
  }
  if (code >= 500 && code < 600) {
    const policyIndicators = [
      "5.7.",
      "relay access denied",
      "client host",
      "blocked using",
      "spamhaus",
      "sorbs",
      "barracuda",
      "spf",
      "dmarc",
      "authentication required",
      "policy",
      "reputation",
    ];
    if (policyIndicators.some((hint) => text.includes(hint))) {
      return "rejected_policy";
    }
    return "rejected_user_unknown";
  }
  return "unknown_response";
}

/**
 * Minimal promise-based SMTP line reader over a TCP socket.
 */
class SmtpConnection {
  constructor(socket, timeoutMs) {
    this.socket = socket;
    this.timeoutMs = timeoutMs;
    this.buffer = "";
    this.closed = false;
    this.waiter = null;
    this.linesQueue = [];

    socket.setEncoding("utf8");
    socket.on("data", (chunk) => {
      this.buffer += chunk;
      let idx;
      while ((idx = this.buffer.indexOf("\n")) !== -1) {
        const line = this.buffer.slice(0, idx).replace(/\r$/, "");
        this.buffer = this.buffer.slice(idx + 1);
        this.#pushLine(line);
      }
    });
    socket.on("error", (err) => this.#failWaiter(err));
    socket.on("close", () => {
      this.closed = true;
      this.#failWaiter(new Error("smtp_connection_closed"));
    });
  }

  #pushLine(line) {
    if (this.waiter) {
      const resolve = this.waiter.resolve;
      this.waiter = null;
      resolve(line);
    } else {
      this.linesQueue.push(line);
    }
  }

  #failWaiter(err) {
    if (this.waiter) {
      const reject = this.waiter.reject;
      this.waiter = null;
      reject(err);
    }
  }

  async #nextLine() {
    if (this.linesQueue.length > 0) {
      return this.linesQueue.shift();
    }
    if (this.closed) {
      throw new Error("smtp_connection_closed");
    }
    return await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.waiter) {
          this.waiter = null;
          reject(new Error("smtp_read_timeout"));
        }
      }, this.timeoutMs);
      this.waiter = {
        resolve: (line) => {
          clearTimeout(timer);
          resolve(line);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      };
    });
  }

  async readReply() {
    const lines = [];
    let finalCode = 0;
    while (true) {
      const line = await this.#nextLine();
      lines.push(line);
      const match = /^(\d{3})([ -])(.*)$/.exec(line);
      if (match) {
        finalCode = Number(match[1]);
        if (match[2] === " ") {
          return { code: finalCode, message: lines.join("\n") };
        }
      } else if (lines.length > 32) {
        return { code: finalCode || 500, message: lines.join("\n") };
      }
    }
  }

  async command(line) {
    if (this.closed) {
      throw new Error("smtp_connection_closed");
    }
    await new Promise((resolve, reject) => {
      this.socket.write(`${line}\r\n`, (err) => (err ? reject(err) : resolve()));
    });
    return await this.readReply();
  }

  async close() {
    if (this.closed) return;
    this.closed = true;
    await new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.socket.destroy();
        resolve();
      }, 250);
      timer.unref?.();
      this.socket.once("close", () => {
        clearTimeout(timer);
        resolve();
      });
      try {
        this.socket.end("QUIT\r\n");
      } catch {
        clearTimeout(timer);
        this.socket.destroy();
        resolve();
      }
    });
  }
}

/**
 * Open a TCP connection to an SMTP server and complete greeting + EHLO/HELO + MAIL FROM.
 */
async function openSmtpSession({ host, port, heloDomain, mailFrom, timeoutMs }) {
  const isIpLiteral = net.isIP(host) !== 0;
  const socket = await new Promise((resolve, reject) => {
    const connectOpts = isIpLiteral ? { host, port } : { host, port, family: 4 };
    const sock = net.createConnection(connectOpts);
    const timer = setTimeout(() => {
      sock.destroy();
      const err = new Error(`smtp_connect_timeout_${host}:${port}`);
      err.code = "ETIMEDOUT";
      reject(err);
    }, timeoutMs);

    sock.once("connect", () => {
      clearTimeout(timer);
      resolve(sock);
    });
    sock.once("error", (err) => {
      clearTimeout(timer);
      sock.destroy();
      reject(err);
    });
  });

  const conn = new SmtpConnection(socket, timeoutMs);
  try {
    const banner = await conn.readReply();
    if (banner.code < 200 || banner.code >= 400) {
      throw Object.assign(new Error(`smtp_banner_${banner.code}: ${banner.message}`), {
        smtpCode: banner.code,
      });
    }

    let ehlo = await conn.command(`EHLO ${heloDomain}`);
    if (ehlo.code >= 500) {
      ehlo = await conn.command(`HELO ${heloDomain}`);
    }
    if (ehlo.code >= 400) {
      throw Object.assign(new Error(`smtp_helo_${ehlo.code}: ${ehlo.message}`), {
        smtpCode: ehlo.code,
      });
    }

    const mailFromRes = await conn.command(`MAIL FROM:<${mailFrom}>`);
    if (mailFromRes.code >= 400) {
      throw Object.assign(new Error(`smtp_mail_from_${mailFromRes.code}: ${mailFromRes.message}`), {
        smtpCode: mailFromRes.code,
      });
    }

    return { conn, banner: banner.message };
  } catch (err) {
    await conn.close();
    throw err;
  }
}

/**
 * Probe catch-all behavior + candidate emails on a domain's MX server.
 * Reuses one SMTP session where possible, falls back cleanly when Port 25 is blocked.
 *
 * @param {string} domain
 * @param {string[]} candidateEmails
 * @param {{
 *   mxRecords?: Array<{ exchange: string, priority: number }>,
 *   smtpPort?: number,
 *   mxHostOverride?: string,
 *   heloDomain?: string,
 *   mailFrom?: string,
 *   timeoutMs?: number,
 *   checkCatchAll?: boolean,
 *   greylistRetryMs?: number,
 * }} [options]
 */
export async function probeDomainSmtp(domain, candidateEmails, options = {}) {
  const cleanDomain = normalizeDomain(domain);
  const mxHosts = options.mxHostOverride
    ? [options.mxHostOverride]
    : (options.mxRecords ?? []).slice(0, 2).map((r) => r.exchange).filter(Boolean);
  const port = options.smtpPort ?? 25;
  const heloDomain = options.heloDomain ?? DEFAULT_HELO_DOMAIN;
  const mailFrom = options.mailFrom ?? DEFAULT_MAIL_FROM;
  const timeoutMs = options.timeoutMs ?? 3500;
  const doCatchAll = options.checkCatchAll !== false;
  const greylistRetryMs = options.greylistRetryMs ?? 400;
  const relayUrl = String(options.smtpRelayUrl ?? process.env.SMTP_RELAY_URL ?? "").trim().replace(/\/$/, "");
  const relayToken = String(options.smtpRelayToken ?? process.env.SMTP_RELAY_TOKEN ?? "").trim();

  if (!cleanDomain || mxHosts.length === 0) {
    return {
      smtpReachable: false,
      mxHost: null,
      isCatchAll: null,
      catchAllVerdict: "no_mx",
      results: candidateEmails.map((email) => ({
        email,
        outcome: "no_mx",
        smtpCode: null,
        message: "No MX host available",
      })),
      error: "no_mx",
    };
  }

  // Optional remote SMTP worker relay (for networks where outbound TCP Port 25 is ISP-blocked).
  if (relayUrl && !options.disableRelay) {
    try {
      const fetchFn = options.fetchFn ?? fetch;
      const relayRes = await fetchFn(`${relayUrl}/api/v1/worker/smtp-probe`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(relayToken ? { "x-worker-token": relayToken } : {}),
        },
        body: JSON.stringify({
          domain: cleanDomain,
          candidateEmails,
          mxRecords: options.mxRecords,
          heloDomain,
          mailFrom,
          checkCatchAll: doCatchAll,
        }),
        signal: AbortSignal.timeout(Math.max(timeoutMs * 3, 12000)),
      });
      if (relayRes.ok) {
        const relayData = await relayRes.json();
        return { ...relayData, viaRelay: relayUrl };
      }
    } catch {
      // Fall back to direct SMTP attempt if relay request fails.
    }
  }

  let session = null;
  let activeMxHost = mxHosts[0];
  const results = [];
  let isCatchAll = null;
  let catchAllVerdict = "unknown";

  try {
    let connectErr = null;
    for (const candidateHost of mxHosts) {
      try {
        session = await openSmtpSession({
          host: candidateHost,
          port,
          heloDomain,
          mailFrom,
          timeoutMs,
        });
        activeMxHost = candidateHost;
        connectErr = null;
        break;
      } catch (err) {
        connectErr = err;
      }
    }
    if (!session) {
      throw connectErr || new Error("smtp_unreachable");
    }

    if (doCatchAll) {
      const probeLocal = `rea-probe-${randomBytes(5).toString("hex")}`;
      const catchAllReply = await session.conn.command(`RCPT TO:<${probeLocal}@${cleanDomain}>`);
      const catchAllClass = classifySmtpReply(catchAllReply.code, catchAllReply.message);
      if (catchAllClass === "accepted") {
        isCatchAll = true;
        catchAllVerdict = "catch_all";
      } else if (catchAllClass === "rejected_user_unknown") {
        isCatchAll = false;
        catchAllVerdict = "allow";
      } else {
        isCatchAll = null;
        catchAllVerdict = catchAllClass;
      }
      // Reset envelope state cleanly after catch-all probe.
      await session.conn.command("RSET").catch(() => null);
      await session.conn.command(`MAIL FROM:<${mailFrom}>`).catch(() => null);
    }

    for (const email of candidateEmails) {
      let reply = await session.conn.command(`RCPT TO:<${email}>`);
      let outcome = classifySmtpReply(reply.code, reply.message);

      if (outcome === "temporary_greylist" && greylistRetryMs > 0) {
        await new Promise((r) => setTimeout(r, greylistRetryMs));
        reply = await session.conn.command(`RCPT TO:<${email}>`);
        outcome = classifySmtpReply(reply.code, reply.message);
      }

      results.push({
        email,
        outcome,
        smtpCode: reply.code,
        message: reply.message,
      });

      // On non-catch-all servers, stop probing once the mailbox is accepted.
      if (outcome === "accepted" && isCatchAll === false) {
        break;
      }
    }

    return {
      smtpReachable: true,
      mxHost: activeMxHost,
      isCatchAll,
      catchAllVerdict,
      results,
      error: null,
    };
  } catch (err) {
    const reason = err?.code || err?.message || "smtp_unreachable";
    const remaining = candidateEmails.slice(results.length).map((email) => ({
      email,
      outcome: "port_blocked_or_unreachable",
      smtpCode: err?.smtpCode ?? null,
      message: reason,
    }));
    return {
      smtpReachable: false,
      mxHost: activeMxHost,
      isCatchAll,
      catchAllVerdict: isCatchAll === null ? "unreachable" : catchAllVerdict,
      results: [...results, ...remaining],
      error: reason,
    };
  } finally {
    if (session) {
      await session.conn.close();
    }
  }
}

/**
 * Verify a single email address end-to-end (format, free/disposable check, DNS MX, catch-all, SMTP).
 * @param {string} rawEmail
 * @param {object} [options]
 */
export async function verifySingleEmail(rawEmail, options = {}) {
  const parsed = classifyEmail(rawEmail);
  if (!parsed) {
    return {
      email: rawEmail,
      validFormat: false,
      email_status: "unavailable",
      email_true_status: "Unavailable",
      reason: "invalid_syntax",
      vendor_validation_statuses: [],
    };
  }

  const timestamp = new Date().toISOString();
  const validations = [];

  if (parsed.is_disposable) {
    validations.push({
      raw_status: "disposable_domain",
      third_party_validator_name: "local_disposable_filter",
      timestamp,
    });
    return {
      ...parsed,
      validFormat: true,
      email_status: "unavailable",
      email_true_status: "Unavailable",
      email_domain_catchall: false,
      email_domain_catchall_verdict: "disposable",
      reason: "disposable_domain",
      vendor_validation_statuses: validations,
    };
  }

  const dnsInfo = options.dnsInfo ?? (await inspectDomainDns(parsed.domain, options));
  validations.push({
    raw_status: dnsInfo.hasMx ? `mx_ok:${dnsInfo.mxProvider}` : `mx_fail:${dnsInfo.error}`,
    third_party_validator_name: "dns_mx_probe",
    timestamp,
  });

  if (!dnsInfo.hasMx) {
    return {
      ...parsed,
      validFormat: true,
      dns: dnsInfo,
      email_status: "unavailable",
      email_true_status: "Unavailable",
      email_domain_catchall: false,
      email_domain_catchall_verdict: "no_mx",
      reason: dnsInfo.error || "no_mx_records",
      vendor_validation_statuses: validations,
    };
  }

  if (options.skipSmtp === true) {
    validations.push({
      raw_status: "smtp_skipped",
      third_party_validator_name: "smtp_rcpt_probe",
      timestamp,
    });
    return {
      ...parsed,
      validFormat: true,
      dns: dnsInfo,
      email_status: "extrapolated",
      email_true_status: "Extrapolated",
      email_domain_catchall: false,
      email_domain_catchall_verdict: "smtp_skipped",
      smtpReachable: null,
      reason: "smtp_skipped",
      vendor_validation_statuses: validations,
    };
  }

  const smtp = await probeDomainSmtp(parsed.domain, [parsed.email], {
    ...options,
    mxRecords: dnsInfo.mxRecords,
  });
  const probe = smtp.results[0];
  validations.push({
    raw_status: `${probe.outcome}${probe.smtpCode ? `:${probe.smtpCode}` : ""}`,
    third_party_validator_name: "smtp_rcpt_probe",
    timestamp,
  });

  let emailStatus = "extrapolated";
  let emailTrueStatus = "Extrapolated";
  let reason = null;

  if (probe.outcome === "accepted" && smtp.isCatchAll === false) {
    emailStatus = "verified";
    emailTrueStatus = "Verified";
  } else if (probe.outcome === "rejected_user_unknown") {
    emailStatus = "unavailable";
    emailTrueStatus = "Unavailable";
    reason = "smtp_550_user_unknown";
  } else if (probe.outcome === "accepted" && smtp.isCatchAll === true) {
    emailStatus = "extrapolated";
    emailTrueStatus = "Extrapolated";
    reason = "catch_all_domain";
  } else if (!smtp.smtpReachable) {
    emailStatus = "extrapolated";
    emailTrueStatus = "Extrapolated";
    reason = `smtp_unreachable:${smtp.error}`;
  } else {
    reason = probe.outcome;
  }

  return {
    ...parsed,
    validFormat: true,
    dns: dnsInfo,
    smtpReachable: smtp.smtpReachable,
    email_status: emailStatus,
    email_true_status: emailTrueStatus,
    email_domain_catchall: Boolean(smtp.isCatchAll),
    email_domain_catchall_verdict: smtp.catchAllVerdict,
    smtpProbe: probe,
    viaRelay: smtp.viaRelay ?? null,
    reason,
    vendor_validation_statuses: validations,
  };
}

/**
 * Quick non-intrusive Port 25 outbound connectivity test (connects to an MX banner without sending RCPT).
 * @param {{ host?: string, port?: number, timeoutMs?: number }} [options]
 */
export async function checkPort25Connectivity(options = {}) {
  const host = options.host ?? "aspmx.l.google.com";
  const port = options.port ?? 25;
  const timeoutMs = options.timeoutMs ?? 2500;
  return await new Promise((resolve) => {
    const isIpLiteral = net.isIP(host) !== 0;
    const sock = net.createConnection(isIpLiteral ? { host, port } : { host, port, family: 4 });
    const timer = setTimeout(() => {
      sock.destroy();
      resolve({ port25Open: false, host, port, error: "ETIMEDOUT" });
    }, timeoutMs);
    sock.once("connect", () => {
      clearTimeout(timer);
      sock.destroy();
      resolve({ port25Open: true, host, port, error: null });
    });
    sock.once("error", (err) => {
      clearTimeout(timer);
      sock.destroy();
      resolve({ port25Open: false, host, port, error: err?.code || err?.message || "ERROR" });
    });
  });
}
