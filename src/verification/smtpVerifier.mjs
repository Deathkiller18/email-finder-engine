import { randomBytes } from "node:crypto";
import dns, { Resolver } from "node:dns/promises";
import net from "node:net";
import { classifyEmail, normalizeDomain } from "../domain/emailClassify.mjs";
import { cancelResponseBody, safeFetch } from "../net/safeFetch.mjs";
import { hasGravatar } from "./gravatar.mjs";
import {
  buildGravatarUrl,
  calculateReacherReachability,
  checkMicrosoft365Api,
  checkYahooApi,
  hasReacherRule,
  isHotmailB2B,
  isHotmailB2C,
  normalizeReacherEmail,
  queryReacherBackend,
  suggestSimilarMailProvider,
} from "./reacher.mjs";
import { assessEmailSignals } from "./score.mjs";

const DEFAULT_TIMEOUT_MS = 6000;
// Many MTAs reject senders whose domain does not resolve; set SMTP_HELO_DOMAIN / SMTP_MAIL_FROM
// to a real domain you control (with matching PTR/SPF) for reliable RCPT probing.
const DEFAULT_HELO_DOMAIN = "verify.local";
const DEFAULT_MAIL_FROM = "probe@verify.local";
const DEFAULT_PORT25_CANARY_HOST = "aspmx.l.google.com";
const PORT_BLOCKED_TTL_MS = 10 * 60 * 1000;
const PORT_OPEN_TTL_MS = 30 * 60 * 1000;
const DNS_TRANSPORT_ERRORS = new Set(["ECONNREFUSED", "ETIMEOUT", "EREFUSED", "ESERVFAIL"]);

/** SMTP outcomes that actually say something about the mailbox (vs. policy blocks, greylisting, unknowns). */
export const CONCLUSIVE_SMTP_OUTCOMES = new Set(["accepted", "rejected_user_unknown", "disabled_account", "full_inbox"]);

const DOH_MX_ENDPOINTS = [
  { name: "google", url: (d) => `https://dns.google/resolve?name=${encodeURIComponent(d)}&type=MX` },
  { name: "cloudflare", url: (d) => `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(d)}&type=MX` },
];

let cachedPublicResolver = null;
function getPublicDnsResolver() {
  if (!cachedPublicResolver) {
    cachedPublicResolver = new Resolver();
    cachedPublicResolver.setServers(["1.1.1.1", "8.8.8.8"]);
  }
  return cachedPublicResolver;
}

// Outbound SMTP reachability per destination port: { port25Open, host, port, error, checkedAt }.
// Only TCP-level evidence (or a canary connect) may mark a port as blocked, and every verdict expires.
const smtpPortReachability = new Map();

function getFreshPortStatus(port) {
  const status = smtpPortReachability.get(port);
  if (!status) return null;
  const ttl = status.port25Open ? PORT_OPEN_TTL_MS : PORT_BLOCKED_TTL_MS;
  if (Date.now() - status.checkedAt > ttl) {
    smtpPortReachability.delete(port);
    return null;
  }
  return status;
}

function rememberPortStatus(port, status) {
  const entry = { ...status, port, checkedAt: Date.now() };
  smtpPortReachability.set(port, entry);
  return entry;
}

/**
 * Plain TCP connect test (no SMTP dialogue).
 * @returns {Promise<{ port25Open: boolean, host: string, port: number, error: string | null }>}
 */
function tcpConnectProbe(host, port, timeoutMs) {
  return new Promise((resolve) => {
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

/**
 * Parse MX entries from a DoH JSON response (Google / Cloudflare RFC 8484 JSON).
 * @param {any} dohJson
 * @returns {{ status: "ok" | "nomx" | "nxdomain" | "error", records: Array<{ exchange: string, priority: number }> }}
 */
export function parseDohMx(dohJson) {
  if (!dohJson || typeof dohJson !== "object") {
    return { status: "error", records: [], isNullMx: false };
  }
  const dnsStatus = dohJson.Status ?? 0;
  if (dnsStatus === 3) return { status: "nxdomain", records: [], isNullMx: false };
  if (dnsStatus !== 0) return { status: "error", records: [], isNullMx: false };

  const records = [];
  let sawNullMx = false;
  for (const ans of dohJson.Answer ?? []) {
    if (ans?.type !== 15) continue;
    const parts = String(ans.data ?? "").trim().split(/\s+/);
    if (parts.length !== 2) continue;
    const pri = Number(parts[0]);
    const rawExchange = parts[1].trim();
    if (rawExchange === "." || rawExchange === "") {
      sawNullMx = true;
      continue;
    }
    const host = rawExchange.replace(/\.$/, "").toLowerCase();
    if (Number.isFinite(pri) && host) {
      records.push({ exchange: host, priority: pri });
    }
  }
  records.sort((a, b) => a.priority - b.priority);
  if (records.length === 0 && sawNullMx) {
    return { status: "null_mx", records: [], isNullMx: true };
  }
  return { status: records.length > 0 ? "ok" : "nomx", records, isNullMx: false };
}

/**
 * Parse TXT strings from a DoH JSON response.
 * @param {any} dohJson
 * @returns {string[]}
 */
export function parseDohTxt(dohJson) {
  if (!dohJson || typeof dohJson !== "object" || ![0, 3].includes(dohJson.Status ?? 0)) {
    return [];
  }
  const out = [];
  for (const ans of dohJson.Answer ?? []) {
    if (ans?.type !== 16) continue;
    const raw = String(ans.data ?? "").trim();
    const joined = raw
      .split(/"\s+"/)
      .map((chunk) => chunk.replace(/^"|"$/g, ""))
      .join("");
    if (joined) out.push(joined);
  }
  return out;
}

/**
 * Extract `p=...` policy from DMARC TXT strings.
 * @param {string[]} txtStrings
 */
function parseSpfAndDmarc(spfStrings, dmarcStrings) {
  const hasSpf = spfStrings.some((s) => s.toLowerCase().includes("v=spf1"));
  let hasDmarc = false;
  let dmarcPolicy = "";
  for (const txt of dmarcStrings) {
    const low = txt.toLowerCase();
    if (!low.includes("v=dmarc1")) continue;
    hasDmarc = true;
    for (const part of low.split(";")) {
      const trimmed = part.trim();
      if (trimmed.startsWith("p=")) {
        dmarcPolicy = trimmed.slice(2).trim();
      }
    }
  }
  return { hasSpf, hasDmarc, dmarcPolicy };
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
  if (joined.includes("outlook.com") || joined.includes("protection.outlook.com") || joined.includes(".mx.microsoft")) {
    return "microsoft_365";
  }
  if (joined.includes("pphosted.com") || joined.includes("ppe-hosted.com") || joined.includes("proofpoint.com")) {
    return "proofpoint";
  }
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
 * When no custom `resolver` is injected, queries Dual DoH (Google + Cloudflare) concurrently
 * to cross-check MX agreement and survive local DNS quirks, falling back to `node:dns`.
 * @param {string} rawDomain
 * @param {{ resolver?: typeof dns, fetchFn?: typeof fetch, timeoutMs?: number }} [options]
 */
export async function inspectDomainDns(rawDomain, options = {}) {
  const domain = normalizeDomain(rawDomain);
  if (!domain) {
    return {
      domain: "",
      hasMx: false,
      isNullMx: false,
      mxRecords: [],
      mxProvider: "none",
      mxResolversOk: 0,
      mxAgreement: false,
      mxUnknown: false,
      hasSpf: false,
      hasDmarc: false,
      dmarcPolicy: "",
      error: "invalid_domain",
    };
  }

  // Path 1: Custom injected resolver (unit/integration tests).
  if (options.resolver) {
    let mxRecords = [];
    let isNullMx = false;
    let mxError = null;
    try {
      const rawMx = await options.resolver.resolveMx(domain);
      isNullMx =
        Array.isArray(rawMx) &&
        rawMx.length > 0 &&
        rawMx.every((r) => !r?.exchange || String(r.exchange).trim() === ".");
      mxRecords = rawMx
        .filter((r) => r && r.exchange && String(r.exchange).trim() !== ".")
        .map((r) => ({ exchange: String(r.exchange).replace(/\.$/, "").toLowerCase(), priority: Number(r.priority ?? 10) }))
        .sort((a, b) => a.priority - b.priority);
    } catch (err) {
      mxError = err?.code || err?.message || "mx_lookup_failed";
    }

    let spfList = [];
    try {
      spfList = (await options.resolver.resolveTxt(domain)).map((chunks) => chunks.join(""));
    } catch {
      spfList = [];
    }
    let dmarcList = [];
    try {
      dmarcList = (await options.resolver.resolveTxt(`_dmarc.${domain}`)).map((chunks) => chunks.join(""));
    } catch {
      dmarcList = [];
    }
    const { hasSpf, hasDmarc, dmarcPolicy } = parseSpfAndDmarc(spfList, dmarcList);
    return {
      domain,
      hasMx: mxRecords.length > 0,
      isNullMx: Boolean(isNullMx && mxRecords.length === 0),
      mxRecords,
      mxProvider: detectMxProvider(mxRecords),
      mxResolversOk: mxRecords.length > 0 ? 1 : 0,
      mxAgreement: false,
      mxUnknown: Boolean(mxError && mxRecords.length === 0),
      hasSpf,
      hasDmarc,
      dmarcPolicy,
      error: mxRecords.length === 0 ? (isNullMx ? "null_mx_record" : mxError || "no_mx_records") : null,
    };
  }

  // Path 2: Dual DoH (Google + Cloudflare) cross-check + TXT SPF/DMARC.
  const fetchFn = options.fetchFn ?? safeFetch;
  const timeoutMs = options.timeoutMs ?? 4500;
  const queryDoh = async (url) => {
    const res = await fetchFn(url, {
      headers: { Accept: "application/dns-json", "User-Agent": "EmailFinderEngine/1.0" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) {
      await cancelResponseBody(res);
      throw new Error(`doh_http_${res.status}`);
    }
    return await res.json();
  };

  const [mxResults, spfDoh, dmarcDoh] = await Promise.all([
    Promise.allSettled(DOH_MX_ENDPOINTS.map((ep) => queryDoh(ep.url(domain)))),
    queryDoh(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=TXT`).catch(() => null),
    queryDoh(`https://dns.google/resolve?name=${encodeURIComponent(`_dmarc.${domain}`)}&type=TXT`).catch(() => null),
  ]);

  const parsedResolvers = mxResults.map((r) =>
    r.status === "fulfilled" ? parseDohMx(r.value) : { status: "error", records: [], isNullMx: false },
  );

  const okResolvers = parsedResolvers.filter((r) => r.status === "ok" && r.records.length > 0);
  const mergedMap = new Map();
  for (const r of okResolvers) {
    for (const rec of r.records) {
      if (!mergedMap.has(rec.exchange)) {
        mergedMap.set(rec.exchange, rec);
      }
    }
  }
  let mxRecords = [...mergedMap.values()].sort((a, b) => a.priority - b.priority);

  let mxAgreement = false;
  if (okResolvers.length >= 2) {
    const sets = okResolvers.map((r) => [...new Set(r.records.map((rec) => rec.exchange))].sort().join("|"));
    mxAgreement = sets[0] === sets[1];
  }

  let spfStrings = parseDohTxt(spfDoh);
  let dmarcStrings = parseDohTxt(dmarcDoh);
  const allDohErrored = parsedResolvers.every((r) => r.status === "error");

  // Fallback to native node:dns (1.1.1.1/8.8.8.8) if DoH failed completely.
  let fallbackError = null;
  let fallbackNullMx = false;
  if (allDohErrored) {
    const fallback = getPublicDnsResolver();
    try {
      const rawMx = await fallback.resolveMx(domain);
      fallbackNullMx =
        Array.isArray(rawMx) &&
        rawMx.length > 0 &&
        rawMx.every((r) => !r?.exchange || String(r.exchange).trim() === ".");
      mxRecords = rawMx
        .filter((r) => r && r.exchange && String(r.exchange).trim() !== ".")
        .map((r) => ({ exchange: String(r.exchange).replace(/\.$/, "").toLowerCase(), priority: Number(r.priority ?? 10) }))
        .sort((a, b) => a.priority - b.priority);
    } catch (err) {
      fallbackError = err?.code || err?.message || "dns_lookup_failed";
    }
    if (spfStrings.length === 0) {
      spfStrings = await fallback.resolveTxt(domain).then((r) => r.map((c) => c.join(""))).catch(() => []);
    }
    if (dmarcStrings.length === 0) {
      dmarcStrings = await fallback.resolveTxt(`_dmarc.${domain}`).then((r) => r.map((c) => c.join(""))).catch(() => []);
    }
  }

  const { hasSpf, hasDmarc, dmarcPolicy } = parseSpfAndDmarc(spfStrings, dmarcStrings);
  const isNullMx =
    mxRecords.length === 0 && (parsedResolvers.some((r) => r.isNullMx) || fallbackNullMx);
  const sawNxdomain = parsedResolvers.some((r) => r.status === "nxdomain");
  const mxUnknown = allDohErrored && mxRecords.length === 0 && !isNullMx && Boolean(fallbackError);

  return {
    domain,
    hasMx: mxRecords.length > 0,
    isNullMx,
    mxRecords,
    mxProvider: detectMxProvider(mxRecords),
    mxResolversOk: okResolvers.length > 0 ? okResolvers.length : mxRecords.length > 0 ? 1 : 0,
    mxAgreement,
    mxUnknown,
    hasSpf,
    hasDmarc,
    dmarcPolicy,
    error:
      mxRecords.length > 0
        ? null
        : isNullMx
          ? "null_mx_record"
          : sawNxdomain
            ? "nxdomain"
            : mxUnknown
              ? fallbackError || "dns_error"
              : "no_mx_records",
  };
}

// Mailbox-specific wording: reliable evidence that the recipient does not exist (any reply code).
const USER_UNKNOWN_PHRASES = [
  "user unknown",
  "unknown user",
  "no such user",
  "no such mailbox",
  "no such recipient",
  "no such person",
  "does not exist",
  "doesn't exist",
  "dosn't exist",
  "mailbox not found",
  "recipient not found",
  "recipient unknown",
  "unknown recipient",
  "invalid recipient",
  "recipient invalid",
  "invalid mailbox",
  "not a valid mailbox",
  "no mailbox",
  "unknown local part",
  "recipient is not exist",
  "account closed",
  "not our customer",
  "address is not handled",
  "utilisateur inconnu",
  "no mail-enabled subscriptions",
];

// Generic rejection wording that servers also use for policy blocks; only trusted on permanent 5xx
// replies that carry no more specific signal.
const WEAK_INVALID_PHRASES = [
  "address rejected",
  "unrouteable",
  "invalid address",
  "invalid email address",
  "may not exist",
  "recipient rejected",
  "undeliverable",
  "mailbox unavailable",
  "mailbox is unavailable",
  "have an account",
  "no longer available",
  "could not be found",
  "address error",
  "verify address failed",
  "unable to verify user",
];

const FULL_INBOX_PHRASES = [
  "mailbox full",
  "mailbox is full",
  "quota exceeded",
  "over quota",
  "overquota",
  "exceeds quota",
  "too many messages",
  "out of storage space",
  "exceeded storage allocation",
  "mailbox size limit",
];

const DISABLED_ACCOUNT_PHRASES = [
  "account disabled",
  "account is disabled",
  "account has been disabled",
  "mailbox disabled",
  "mailbox is disabled",
  "mailbox has been disabled",
  "user disabled",
  "user account is disabled",
  "tried to reach is disabled",
  "account inactive",
  "account is inactive",
  "inactive account",
  "mailbox inactive",
  "mailbox is inactive",
  "discontinued",
];

const POLICY_OR_IP_BLOCK_PHRASES = [
  "5.7.",
  "relay access denied",
  "relay not permitted",
  "access denied",
  "administratively denied",
  "client host",
  "blocked using",
  "spamhaus",
  "sorbs",
  "barracuda",
  "abusix",
  "blacklist",
  "black list",
  "block list",
  "poor reputation",
  "refused by proofpoint",
  "dnsbl",
  "sbrs score too low",
  "connection rejected",
  "cannot find your reverse hostname",
  "reverse dns entry",
  "banned",
  "spf",
  "dmarc",
  "authentication required",
  "policy",
  "reputation",
];

const GREYLIST_HINTS = ["greylist", "graylist", "grey-list", "gray-list", "postgrey"];

const ENHANCED_STATUS_RE = /(?<![\d.])([245])\.(\d{1,3})\.(\d{1,3})(?!\.?\d)/;

/**
 * Parse an RFC 3463 enhanced status code (`5.1.1`, `4.2.2`, `5.7.1`, ...) from SMTP reply text.
 * @param {string} text
 * @returns {{ cls: number, subject: number, detail: number } | null}
 */
export function parseEnhancedStatusCode(text) {
  const match = ENHANCED_STATUS_RE.exec(String(text ?? ""));
  return match ? { cls: Number(match[1]), subject: Number(match[2]), detail: Number(match[3]) } : null;
}

/**
 * Reacher-aligned SMTP response classifier separating greylisting, 421 close, disabled accounts,
 * full inboxes, Gmail rate limits, invalid users, and IP/policy blocks.
 *
 * RFC 3463 enhanced status codes win over free-text phrases (`5.7.x` is policy even when the text says
 * "address rejected"; `x.2.1` disabled; `x.2.2` full; `5.1.1/5.1.6/5.1.10` unknown user). An unexplained
 * 5xx is reported as `unknown_response`, never as proof that the mailbox does not exist.
 */
export function classifyReacherSmtpReply(code, message, email = "") {
  const text = String(message ?? "").toLowerCase();
  const base = {
    outcome: "unknown_response",
    isDeliverable: false,
    isDisabled: false,
    hasFullInbox: false,
    isGreylisted: false,
    isServiceClosing: false,
    isIpBlacklisted: false,
  };
  const verdict = (outcome, extra = {}) => ({ ...base, outcome, ...extra });

  if (code >= 200 && code < 300) {
    return verdict("accepted", { isDeliverable: true });
  }
  if (code === 421) {
    return verdict("temporary_greylist", { isServiceClosing: true });
  }
  if (GREYLIST_HINTS.some((h) => text.includes(h))) {
    return verdict("temporary_greylist", { isGreylisted: true });
  }
  if (text.includes("the user you are trying to contact is receiving mail at a rate that")) {
    return verdict("accepted", { isDeliverable: true });
  }

  const lowerEmail = String(email ?? "").trim().toLowerCase();
  const mailboxUnknown =
    USER_UNKNOWN_PHRASES.some((h) => text.includes(h)) ||
    Boolean(lowerEmail && text.includes(`mailbox ${lowerEmail} unknown`));
  const permanent = code >= 500 && code < 600;

  // 1. RFC 3463 enhanced status codes are the most reliable signal when present.
  const status = parseEnhancedStatusCode(text);
  if (status) {
    const { subject, detail } = status;
    if (subject === 2 && detail === 1) return verdict("disabled_account", { isDisabled: true });
    if (subject === 2 && detail === 2) return verdict("full_inbox", { hasFullInbox: true });
    if (permanent && subject === 1 && (detail === 1 || detail === 6 || detail === 10)) {
      return verdict("rejected_user_unknown");
    }
    if (subject === 7) {
      return mailboxUnknown
        ? verdict("rejected_user_unknown")
        : verdict("rejected_policy", { isIpBlacklisted: true });
    }
    // Microsoft 365 directory-based edge blocking: "550 5.4.1 Recipient address rejected: Access denied".
    if (permanent && subject === 4 && detail === 1 && text.includes("recipient address rejected")) {
      return verdict("rejected_user_unknown");
    }
  }

  // 2. Phrase heuristics for servers without (or with generic) enhanced codes.
  if (mailboxUnknown) {
    return verdict("rejected_user_unknown");
  }
  if (DISABLED_ACCOUNT_PHRASES.some((h) => text.includes(h))) {
    return verdict("disabled_account", { isDisabled: true });
  }
  if (FULL_INBOX_PHRASES.some((h) => text.includes(h))) {
    return verdict("full_inbox", { hasFullInbox: true });
  }
  if (POLICY_OR_IP_BLOCK_PHRASES.some((h) => text.includes(h))) {
    return verdict("rejected_policy", { isIpBlacklisted: true });
  }
  if (permanent && WEAK_INVALID_PHRASES.some((h) => text.includes(h))) {
    return verdict("rejected_user_unknown");
  }

  // 3. Temporary failures can be retried; an unexplained permanent failure stays inconclusive.
  if (code >= 400 && code < 500) {
    return verdict("temporary_greylist");
  }
  return base;
}

/**
 * Classify raw SMTP response code + message into normalized outcome.
 * Separates user-unknown hard bounces (`550 5.1.1`) from policy/IP-reputation blocks (`550 5.7.1`).
 * @param {number} code
 * @param {string} message
 * @param {string} [email]
 */
export function classifySmtpReply(code, message, email = "") {
  return classifyReacherSmtpReply(code, message, email).outcome;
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
    if (/[\r\n]/.test(String(line))) {
      // A CR/LF inside an argument would smuggle extra SMTP commands (e.g. DATA) into the session.
      throw Object.assign(new Error("smtp_command_contains_line_break"), { code: "ESMTPINJECTION" });
    }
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
      err.phase = "connect";
      reject(err);
    }, timeoutMs);

    sock.once("connect", () => {
      clearTimeout(timer);
      resolve(sock);
    });
    sock.once("error", (err) => {
      clearTimeout(timer);
      sock.destroy();
      // Errors before the TCP handshake completes (refused, unreachable, DNS) vs. SMTP-level refusals later.
      if (err && typeof err === "object") err.phase = "connect";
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
 * Distinguish "this domain's MX hosts are down" from "outbound SMTP on this port is blocked here"
 * by opening a plain TCP connection to a known-good canary MX. The verdict is cached with a TTL.
 * @returns {Promise<{ port25Open: boolean } | null>} null when no canary is known for the port.
 */
async function confirmOutboundSmtpPort(port, { timeoutMs, canaryHost } = {}) {
  const host = canaryHost || (port === 25 ? DEFAULT_PORT25_CANARY_HOST : null);
  if (!host) return null;
  const status = await tcpConnectProbe(host, port, Math.min(timeoutMs ?? 2500, 2500));
  return rememberPortStatus(port, status);
}

/**
 * Probe catch-all behavior + candidate emails on a domain's MX server.
 * Reuses one SMTP session where possible, falls back cleanly when Port 25 is blocked.
 * Only syntactically valid addresses at `domain` are ever sent in `RCPT TO`; anything else is reported
 * as `invalid_syntax` / `domain_mismatch` without touching the server.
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
 *   port25CanaryHost?: string,
 * }} [options]
 */
export async function probeDomainSmtp(domain, candidateEmails, options = {}) {
  const cleanDomain = normalizeDomain(domain);
  const mxHosts = options.mxHostOverride
    ? [options.mxHostOverride]
    : (options.mxRecords ?? []).slice(0, 2).map((r) => r.exchange).filter(Boolean);
  const port = options.smtpPort ?? 25;
  const heloDomain = String(options.heloDomain || process.env.SMTP_HELO_DOMAIN || DEFAULT_HELO_DOMAIN).trim();
  const mailFrom = String(options.mailFrom ?? process.env.SMTP_MAIL_FROM ?? DEFAULT_MAIL_FROM).trim();
  const timeoutMs = options.timeoutMs ?? 3500;
  const doCatchAll = options.checkCatchAll !== false;
  const greylistRetryMs = options.greylistRetryMs ?? 400;
  const relayUrl = String(options.smtpRelayUrl ?? process.env.SMTP_RELAY_URL ?? "").trim().replace(/\/$/, "");
  const relayToken = String(options.smtpRelayToken ?? process.env.SMTP_RELAY_TOKEN ?? "").trim();
  const candidateList = Array.isArray(candidateEmails) ? candidateEmails : [];

  if (!cleanDomain || mxHosts.length === 0) {
    return {
      smtpReachable: false,
      mxHost: null,
      isCatchAll: null,
      catchAllVerdict: "no_mx",
      results: candidateList.map((email) => ({
        email,
        outcome: "no_mx",
        smtpCode: null,
        message: "No MX host available",
      })),
      error: "no_mx",
    };
  }

  // Only well-formed addresses at the probed domain ever reach the SMTP dialogue.
  const targets = [];
  const skipped = [];
  const originalByAddress = new Map();
  for (const raw of candidateList) {
    const original = String(raw ?? "");
    const parsed = classifyEmail(original);
    if (!parsed) {
      skipped.push({ email: original, outcome: "invalid_syntax", smtpCode: null, message: "Not a valid email address; not probed" });
    } else if (parsed.domain !== cleanDomain && !parsed.domain.endsWith(`.${cleanDomain}`)) {
      skipped.push({ email: original, outcome: "domain_mismatch", smtpCode: null, message: `Address is not at ${cleanDomain}; not probed` });
    } else if (!originalByAddress.has(parsed.email)) {
      originalByAddress.set(parsed.email, original);
      targets.push(parsed.email);
    }
  }
  const withOriginalEmails = (list) =>
    (Array.isArray(list) ? list : []).map((r) => ({ ...r, email: originalByAddress.get(r?.email) ?? r?.email }));

  if (targets.length === 0) {
    return {
      smtpReachable: false,
      mxHost: mxHosts[0],
      isCatchAll: null,
      catchAllVerdict: "unknown",
      results: skipped,
      error: "no_valid_candidates",
    };
  }

  // Optional remote SMTP worker relay (for networks where outbound TCP Port 25 is ISP-blocked).
  if (relayUrl && !options.disableRelay) {
    try {
      const fetchFn = options.fetchFn ?? safeFetch;
      const relayRes = await fetchFn(`${relayUrl}/api/v1/worker/smtp-probe`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(relayToken ? { "x-worker-token": relayToken } : {}),
        },
        body: JSON.stringify({
          domain: cleanDomain,
          candidateEmails: targets,
          mxRecords: options.mxRecords,
          // Only forward explicit overrides; otherwise the worker uses its own HELO/MAIL FROM (its IP's PTR).
          ...(options.heloDomain ? { heloDomain: options.heloDomain } : {}),
          ...(options.mailFrom !== undefined && options.mailFrom !== null ? { mailFrom: options.mailFrom } : {}),
          checkCatchAll: doCatchAll,
        }),
        signal: AbortSignal.timeout(Math.max(timeoutMs * 3, 12000)),
        // Operator-configured service endpoint: it may legitimately live on a private network.
        allowPrivateNetwork: true,
      });
      if (relayRes.ok) {
        const relayData = await relayRes.json();
        return {
          ...relayData,
          results: [...withOriginalEmails(relayData?.results), ...skipped],
          viaRelay: relayUrl,
        };
      }
      await cancelResponseBody(relayRes);
    } catch {
      // Fall back to direct SMTP attempt if relay request fails.
    }
  }

  // Fast-skip direct SMTP waits while a recent canary check says outbound SMTP is blocked here.
  const useReachabilityCache = !options.mxHostOverride && !options.forceSmtp;
  const knownStatus = useReachabilityCache ? getFreshPortStatus(port) : null;
  if (knownStatus && !knownStatus.port25Open) {
    const cachedErr = knownStatus.error || "ETIMEDOUT";
    return {
      smtpReachable: false,
      port25Blocked: true,
      mxHost: mxHosts[0],
      isCatchAll: null,
      catchAllVerdict: "unreachable",
      results: [
        ...withOriginalEmails(
          targets.map((email) => ({
            email,
            outcome: "port_blocked_or_unreachable",
            smtpCode: null,
            message: cachedErr,
          })),
        ),
        ...skipped,
      ],
      error: cachedErr,
    };
  }

  let session = null;
  let activeMxHost = mxHosts[0];
  const results = [];
  let isCatchAll = null;
  let catchAllVerdict = "unknown";
  let port25Blocked = false;

  try {
    let connectErr = null;
    let reachedServer = false;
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
        reachedServer = true;
        break;
      } catch (err) {
        connectErr = err;
        // A banner/HELO/MAIL FROM refusal still proves the TCP port is reachable from here.
        if (err?.phase !== "connect") reachedServer = true;
      }
    }
    if (useReachabilityCache && reachedServer) {
      rememberPortStatus(port, { port25Open: true, host: activeMxHost, error: null });
    }
    if (!session) {
      if (useReachabilityCache && !reachedServer) {
        // Every MX failed at the TCP level: either this domain's servers are down or outbound SMTP is
        // blocked locally. Only a canary connect tells them apart; never cache "blocked" on one MX alone.
        const canary = await confirmOutboundSmtpPort(port, { timeoutMs, canaryHost: options.port25CanaryHost });
        port25Blocked = Boolean(canary && !canary.port25Open);
      }
      throw connectErr || new Error("smtp_unreachable");
    }

    if (doCatchAll) {
      const skipCatchAll =
        hasReacherRule(cleanDomain, mxHosts, "SkipCatchAll") &&
        !options.mxHostOverride &&
        options.forceCatchAll !== true;
      if (skipCatchAll) {
        isCatchAll = false;
        catchAllVerdict = "skip_rule";
      } else {
        const probeAddress = `rea-probe-${randomBytes(5).toString("hex")}@${cleanDomain}`;
        const catchAllReply = await session.conn.command(`RCPT TO:<${probeAddress}>`);
        const catchAllCls = classifyReacherSmtpReply(catchAllReply.code, catchAllReply.message, probeAddress);
        if (catchAllCls.outcome === "accepted") {
          isCatchAll = true;
          catchAllVerdict = "catch_all";
        } else if (catchAllCls.outcome === "rejected_user_unknown" || catchAllCls.outcome === "disabled_account") {
          isCatchAll = false;
          catchAllVerdict = "allow";
        } else {
          isCatchAll = null;
          catchAllVerdict = catchAllCls.outcome;
        }

        if (isCatchAll === true) {
          // The server accepted a random address, so a 250 for any candidate proves nothing. Skip the
          // per-candidate RCPTs (saves time and IP reputation) and report the inferred acceptance.
          return {
            smtpReachable: true,
            port25Blocked: false,
            mxHost: activeMxHost,
            isCatchAll,
            catchAllVerdict,
            results: [
              ...withOriginalEmails(
                targets.map((email) => ({
                  email,
                  outcome: "accepted",
                  smtpCode: catchAllReply.code,
                  message: "Catch-all server accepts any recipient (inferred from random-address probe; not probed individually)",
                  isDisabled: false,
                  hasFullInbox: false,
                  inferredFromCatchAll: true,
                })),
              ),
              ...skipped,
            ],
            error: null,
          };
        }

        // Reset envelope state cleanly after catch-all probe.
        await session.conn.command("RSET").catch(() => null);
        await session.conn.command(`MAIL FROM:<${mailFrom}>`).catch(() => null);
      }
    }

    const sendRcpt = async (targetEmail) => {
      try {
        return await session.conn.command(`RCPT TO:<${targetEmail}>`);
      } catch (cmdErr) {
        if (String(cmdErr?.message).includes("smtp_connection_closed")) {
          // Some MTAs close the socket after a catch-all/550 probe; reconnect once cleanly (Reacher io: incomplete fix).
          await session.conn.close().catch(() => null);
          session = await openSmtpSession({
            host: activeMxHost,
            port,
            heloDomain,
            mailFrom,
            timeoutMs,
          });
          return await session.conn.command(`RCPT TO:<${targetEmail}>`);
        }
        throw cmdErr;
      }
    };

    for (const email of targets) {
      let reply = await sendRcpt(email);
      let cls = classifyReacherSmtpReply(reply.code, reply.message, email);

      if (cls.outcome === "temporary_greylist" && greylistRetryMs > 0) {
        await new Promise((r) => setTimeout(r, greylistRetryMs));
        reply = await sendRcpt(email);
        cls = classifyReacherSmtpReply(reply.code, reply.message, email);
      }

      results.push({
        email,
        outcome: cls.outcome,
        smtpCode: reply.code,
        message: reply.message,
        isDisabled: cls.isDisabled,
        hasFullInbox: cls.hasFullInbox,
      });

      // On non-catch-all servers, stop probing once the mailbox is accepted.
      if (cls.outcome === "accepted" && isCatchAll === false) {
        break;
      }
    }

    return {
      smtpReachable: true,
      port25Blocked: false,
      mxHost: activeMxHost,
      isCatchAll,
      catchAllVerdict,
      results: [...withOriginalEmails(results), ...skipped],
      error: null,
    };
  } catch (err) {
    const reason = err?.code || err?.message || "smtp_unreachable";
    const probed = new Set(results.map((r) => r.email));
    const remaining = targets
      .filter((email) => !probed.has(email))
      .map((email) => ({
        email,
        outcome: "port_blocked_or_unreachable",
        smtpCode: err?.smtpCode ?? null,
        message: reason,
      }));
    return {
      smtpReachable: false,
      port25Blocked,
      mxHost: activeMxHost,
      isCatchAll,
      catchAllVerdict: isCatchAll === null ? "unreachable" : catchAllVerdict,
      results: [...withOriginalEmails([...results, ...remaining]), ...skipped],
      error: reason,
    };
  } finally {
    if (session) {
      await session.conn.close();
    }
  }
}

/**
 * Verify a single email address end-to-end using Reacher-aligned checks:
 * syntax + typo suggestion + Gmail normalization, Dual DoH MX + Null MX (RFC 7505),
 * optional live Reacher HTTP backend, Port-25-free HTTP checks (Gravatar, Microsoft 365 SharePoint 403, Yahoo API),
 * and full SMTP catch-all/disabled/full-inbox/deliverability probing.
 *
 * @param {string} rawEmail
 * @param {object} [options]
 */
export async function verifySingleEmail(rawEmail, options = {}) {
  const parsed = classifyEmail(rawEmail);
  const rawStr = String(rawEmail ?? "").trim();
  const atIdx = rawStr.lastIndexOf("@");
  const rawLocal = atIdx > 0 ? rawStr.slice(0, atIdx).toLowerCase() : "";
  const rawDomain = atIdx > 0 ? rawStr.slice(atIdx + 1).toLowerCase() : "";
  const suggestion = parsed
    ? suggestSimilarMailProvider(parsed.localPart, parsed.domain)
    : suggestSimilarMailProvider(rawLocal, rawDomain);

  if (!parsed) {
    return {
      email: rawEmail,
      validFormat: false,
      email_status: "unavailable",
      email_true_status: "Unavailable",
      score: 0,
      confidence_pct: 0,
      tier: "bad",
      reasons: ["invalid email syntax"],
      reason: "invalid_syntax",
      vendor_validation_statuses: [],
      reacher: {
        mode: "reacher_native",
        is_reachable: "invalid",
        syntax: {
          is_valid_syntax: false,
          username: rawLocal,
          domain: rawDomain,
          normalized_email: null,
          suggestion,
        },
        mx: { accepts_mail: false, records: [], is_null_mx: false },
        misc: { is_disposable: false, is_role_account: false, is_b2c: false, gravatar_url: null },
        smtp: null,
        http_checks: {},
      },
    };
  }

  const reacherSyntax = {
    is_valid_syntax: true,
    username: parsed.localPart,
    domain: parsed.domain,
    normalized_email: normalizeReacherEmail(parsed.localPart, parsed.domain),
    suggestion,
  };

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
      score: 0,
      confidence_pct: 0,
      tier: "bad",
      reasons: ["disposable / throwaway domain"],
      email_domain_catchall: false,
      email_domain_catchall_verdict: "disposable",
      reason: "disposable_domain",
      vendor_validation_statuses: validations,
      reacher: {
        mode: "reacher_native",
        is_reachable: "invalid",
        syntax: reacherSyntax,
        mx: { accepts_mail: false, records: [], is_null_mx: false },
        misc: {
          is_disposable: true,
          is_role_account: parsed.is_role,
          is_b2c: parsed.free_domain,
          gravatar_url: null,
        },
        smtp: null,
        http_checks: {},
      },
    };
  }

  // Optional live Reacher HTTP server (`reacherUrl` / REACHER_API_URL).
  let reacherFallbackError = null;
  const reacherUrl = String(options.reacherUrl ?? process.env.REACHER_API_URL ?? "").trim();
  if (reacherUrl && !options.disableReacherBackend) {
    const [remoteRes, dnsInfo] = await Promise.all([
      queryReacherBackend(parsed.email, options),
      options.dnsInfo ? Promise.resolve(options.dnsInfo) : inspectDomainDns(parsed.domain, options),
    ]);
    if (remoteRes.ok) {
      const rr = remoteRes.data;
      const rSmtp = rr.smtp ?? {};
      const rMisc = rr.misc ?? {};
      const rMx = rr.mx ?? {};
      const rReach = rr.is_reachable ?? "unknown";
      const acceptsMail = rMx.accepts_mail !== undefined ? Boolean(rMx.accepts_mail) : dnsInfo.hasMx;
      const smtpReachable = Boolean(rSmtp.can_connect_smtp);
      const isCatchAll = Boolean(rSmtp.is_catch_all);
      const isDisabled = Boolean(rSmtp.is_disabled);
      const hasFullInbox = Boolean(rSmtp.has_full_inbox);
      const isDeliverable = Boolean(rSmtp.is_deliverable);
      const gravatarHit = rMisc.gravatar_url ? true : null;

      validations.push({
        raw_status: acceptsMail ? `mx_ok:${dnsInfo.mxProvider}` : "no_mx",
        third_party_validator_name: "dns_mx_probe",
        timestamp,
      });
      validations.push({
        raw_status: `reacher_${rReach}`,
        third_party_validator_name: "reacher_backend",
        timestamp,
      });

      const assessment = assessEmailSignals({
        mxExists: acceptsMail,
        mxResolversOk: dnsInfo.mxResolversOk,
        mxAgreement: dnsInfo.mxAgreement,
        mxUnknown: dnsInfo.mxUnknown,
        mxProvider: dnsInfo.mxProvider,
        spfPresent: dnsInfo.hasSpf,
        dmarcPresent: dnsInfo.hasDmarc,
        dmarcPolicy: dnsInfo.dmarcPolicy,
        disposable: Boolean(rMisc.is_disposable || parsed.is_disposable),
        freeProvider: parsed.free_domain,
        roleAccount: Boolean(rMisc.is_role_account || parsed.is_role),
        disabledAccount: isDisabled,
        fullInbox: hasFullInbox,
        smtpVerified: smtpReachable && isDeliverable && !isCatchAll && !isDisabled && !hasFullInbox,
        smtpReachable,
        port25Blocked: !smtpReachable && acceptsMail,
        catchAll: isCatchAll,
        allSmtpBounced: smtpReachable && !isDeliverable && !isCatchAll && !isDisabled && !hasFullInbox && rReach === "invalid",
        gravatarHit: Boolean(rMisc.gravatar_url),
        commonPattern: !parsed.free_domain && !parsed.is_role,
        directVerify: true,
      });

      let reason = null;
      if (isDisabled) reason = "mailbox_disabled";
      else if (hasFullInbox) reason = "full_inbox";
      else if (isCatchAll) reason = "catch_all_domain";
      else if (rReach === "invalid") reason = "reacher_invalid";
      else if (!smtpReachable) reason = "reacher_smtp_unreachable";

      return {
        ...parsed,
        validFormat: true,
        dns: dnsInfo,
        smtpReachable,
        gravatarHit,
        email_status: assessment.email_status,
        email_true_status: assessment.email_true_status,
        score: assessment.score,
        confidence_pct: assessment.confidence_pct,
        tier: assessment.tier,
        extrapolated_email_confidence: assessment.extrapolated_email_confidence,
        reasons: [`Reacher HTTP backend verified (${rReach})`, ...assessment.reasons],
        email_domain_catchall: isCatchAll,
        email_domain_catchall_verdict: isCatchAll ? "catch_all" : smtpReachable ? "allow" : "unreachable",
        smtpProbe: {
          email: parsed.email,
          outcome: isDisabled
            ? "disabled_account"
            : hasFullInbox
              ? "full_inbox"
              : isDeliverable
                ? "accepted"
                : smtpReachable
                  ? "rejected_user_unknown"
                  : "port_blocked_or_unreachable",
          smtpCode: null,
          message: `Reacher backend (${remoteRes.endpoint})`,
          isDisabled,
          hasFullInbox,
        },
        viaRelay: remoteRes.endpoint,
        reason,
        vendor_validation_statuses: validations,
        reacher: {
          ...rr,
          syntax: {
            ...reacherSyntax,
            ...(rr.syntax ?? {}),
            normalized_email: rr.syntax?.normalized_email ?? reacherSyntax.normalized_email,
            suggestion: rr.syntax?.suggestion ?? reacherSyntax.suggestion,
          },
          mode: "reacher_remote",
          endpoint: remoteRes.endpoint,
        },
      };
    }
    reacherFallbackError = remoteRes.error;
  }

  const dnsInfo = options.dnsInfo ?? (await inspectDomainDns(parsed.domain, options));
  validations.push({
    raw_status: dnsInfo.hasMx
      ? `mx_ok:${dnsInfo.mxProvider}`
      : dnsInfo.isNullMx
        ? "null_mx_record"
        : `mx_fail:${dnsInfo.error}`,
    third_party_validator_name: "dns_mx_probe",
    timestamp,
  });

  if (!dnsInfo.hasMx) {
    const assessment = assessEmailSignals({
      mxExists: false,
      nullMx: Boolean(dnsInfo.isNullMx),
      mxUnknown: Boolean(dnsInfo.mxUnknown),
      directVerify: true,
    });
    return {
      ...parsed,
      validFormat: true,
      dns: dnsInfo,
      email_status: assessment.email_status,
      email_true_status: assessment.email_true_status,
      score: assessment.score,
      confidence_pct: assessment.confidence_pct,
      tier: assessment.tier,
      extrapolated_email_confidence: assessment.extrapolated_email_confidence,
      reasons: assessment.reasons,
      email_domain_catchall: false,
      email_domain_catchall_verdict: dnsInfo.isNullMx ? "null_mx" : "no_mx",
      reason: dnsInfo.isNullMx ? "null_mx_record" : dnsInfo.error || "no_mx_records",
      vendor_validation_statuses: validations,
      reacher: {
        mode: "reacher_native",
        is_reachable: dnsInfo.mxUnknown ? "unknown" : "invalid",
        syntax: reacherSyntax,
        mx: {
          accepts_mail: false,
          records: [],
          is_null_mx: Boolean(dnsInfo.isNullMx),
        },
        misc: {
          is_disposable: false,
          is_role_account: parsed.is_role,
          is_b2c: parsed.free_domain,
          gravatar_url: null,
        },
        smtp: null,
        http_checks: {},
        ...(reacherFallbackError ? { remote_fallback_error: reacherFallbackError } : {}),
      },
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
      reacher: {
        mode: "reacher_native",
        is_reachable: "unknown",
        syntax: reacherSyntax,
        mx: {
          accepts_mail: true,
          records: (dnsInfo.mxRecords ?? []).map((r) => r.exchange),
          is_null_mx: false,
        },
        misc: {
          is_disposable: false,
          is_role_account: parsed.is_role,
          is_b2c: parsed.free_domain,
          gravatar_url: null,
        },
        smtp: null,
        http_checks: {},
      },
    };
  }

  const primaryMxHost = dnsInfo.mxRecords?.[0]?.exchange ?? "";
  const isM365Corp =
    (dnsInfo.mxProvider === "microsoft_365" || isHotmailB2B(primaryMxHost)) &&
    !parsed.free_domain &&
    !options.skipHttpProviders;
  const isYahooHost =
    (dnsInfo.mxProvider === "yahoo" || parsed.domain === "yahoo.com" || parsed.domain === "ymail.com") &&
    !options.skipHttpProviders &&
    !options.skipYahooApi;

  const [smtp, gravatarHit, m365Res, yahooRes] = await Promise.all([
    probeDomainSmtp(parsed.domain, [parsed.email], {
      ...options,
      mxRecords: dnsInfo.mxRecords,
    }),
    options.skipGravatar ? Promise.resolve(null) : hasGravatar(parsed.email, options),
    isM365Corp ? checkMicrosoft365Api(parsed.email, options) : Promise.resolve({ exists: null, statusCode: null }),
    isYahooHost ? checkYahooApi(parsed.email, options) : Promise.resolve({ exists: null, reason: "skipped" }),
  ]);

  const probe = smtp.results[0];
  validations.push({
    raw_status: `${probe.outcome}${probe.smtpCode ? `:${probe.smtpCode}` : ""}`,
    third_party_validator_name: "smtp_rcpt_probe",
    timestamp,
  });
  if (gravatarHit !== null) {
    validations.push({
      raw_status: gravatarHit ? "gravatar_200_found" : "gravatar_404",
      third_party_validator_name: "gravatar_probe",
      timestamp,
    });
  }
  if (m365Res?.exists === true) {
    validations.push({
      raw_status: `m365_onedrive_http_${m365Res.statusCode}`,
      third_party_validator_name: "reacher_microsoft365_http",
      timestamp,
    });
  }
  if (yahooRes?.exists !== null && yahooRes?.reason !== "skipped") {
    validations.push({
      raw_status: `yahoo_api_${yahooRes.exists ? "exists" : "available"}:${yahooRes.reason}`,
      third_party_validator_name: "reacher_yahoo_http",
      timestamp,
    });
  }

  const disabledAccount = Boolean(probe.isDisabled || probe.outcome === "disabled_account");
  const fullInbox = Boolean(probe.hasFullInbox || probe.outcome === "full_inbox");
  const smtpVerified = probe.outcome === "accepted" && smtp.isCatchAll === false;
  const allSmtpBounced = probe.outcome === "rejected_user_unknown";
  const microsoft365Verified = Boolean(
    m365Res?.exists === true && !allSmtpBounced && !disabledAccount,
  );
  const yahooVerified = Boolean(yahooRes?.exists === true && !allSmtpBounced && !disabledAccount);
  const yahooRejected = Boolean(yahooRes?.exists === false && !smtpVerified && !gravatarHit);

  const assessment = assessEmailSignals({
    mxExists: dnsInfo.hasMx,
    nullMx: Boolean(dnsInfo.isNullMx),
    mxResolversOk: dnsInfo.mxResolversOk,
    mxAgreement: dnsInfo.mxAgreement,
    mxUnknown: dnsInfo.mxUnknown,
    mxProvider: dnsInfo.mxProvider,
    spfPresent: dnsInfo.hasSpf,
    dmarcPresent: dnsInfo.hasDmarc,
    dmarcPolicy: dnsInfo.dmarcPolicy,
    disposable: parsed.is_disposable,
    freeProvider: parsed.free_domain,
    roleAccount: parsed.is_role,
    disabledAccount,
    fullInbox,
    smtpVerified,
    smtpReachable: smtp.smtpReachable,
    port25Blocked: Boolean(smtp.port25Blocked || (!smtp.smtpReachable && probe.outcome === "port_blocked_or_unreachable")),
    catchAll: Boolean(smtp.isCatchAll),
    allSmtpBounced,
    gravatarHit: gravatarHit === true && !allSmtpBounced && !disabledAccount,
    microsoft365Verified,
    yahooVerified,
    providerRejected: yahooRejected,
    commonPattern: !parsed.free_domain && !parsed.is_role,
    directVerify: true,
  });

  const providerConfirmed =
    microsoft365Verified ||
    yahooVerified ||
    (gravatarHit === true && smtp.isCatchAll !== true && !allSmtpBounced && !disabledAccount);

  const reacherIsReachable = calculateReacherReachability({
    validSyntax: true,
    acceptsMail: dnsInfo.hasMx && !dnsInfo.isNullMx,
    isDisposable: parsed.is_disposable,
    isRoleAccount: parsed.is_role,
    smtpReachable: smtp.smtpReachable,
    isDeliverable: probe.outcome === "accepted" || fullInbox,
    isCatchAll: Boolean(smtp.isCatchAll),
    hasFullInbox: fullInbox,
    isDisabled: disabledAccount,
    providerConfirmed,
    providerRejected: yahooRejected,
    smtpInconclusive: Boolean(smtp.smtpReachable && !CONCLUSIVE_SMTP_OUTCOMES.has(probe.outcome)),
  });

  const reacherProvider = isHotmailB2C(primaryMxHost)
    ? "HotmailB2C"
    : isHotmailB2B(primaryMxHost)
      ? "HotmailB2B"
      : dnsInfo.mxProvider;

  let reason = null;
  if (disabledAccount) reason = "mailbox_disabled";
  else if (fullInbox) reason = "full_inbox";
  else if (allSmtpBounced) reason = "smtp_550_user_unknown";
  else if (probe.outcome === "accepted" && smtp.isCatchAll === true) reason = "catch_all_domain";
  else if (microsoft365Verified) reason = "microsoft365_onedrive_verified";
  else if (yahooVerified) reason = "yahoo_api_verified";
  else if (yahooRejected) reason = "yahoo_api_user_not_found";
  else if (!smtp.smtpReachable) reason = `smtp_unreachable:${smtp.error}`;
  else if (!smtpVerified) reason = probe.outcome;

  return {
    ...parsed,
    validFormat: true,
    dns: dnsInfo,
    smtpReachable: smtp.smtpReachable,
    gravatarHit,
    email_status: assessment.email_status,
    email_true_status: assessment.email_true_status,
    score: assessment.score,
    confidence_pct: assessment.confidence_pct,
    tier: assessment.tier,
    extrapolated_email_confidence: assessment.extrapolated_email_confidence,
    reasons: assessment.reasons,
    email_domain_catchall: Boolean(smtp.isCatchAll),
    email_domain_catchall_verdict: smtp.catchAllVerdict,
    smtpProbe: probe,
    viaRelay: smtp.viaRelay ?? null,
    reason,
    vendor_validation_statuses: validations,
    reacher: {
      mode: "reacher_native",
      is_reachable: reacherIsReachable,
      provider: reacherProvider,
      syntax: reacherSyntax,
      mx: {
        accepts_mail: dnsInfo.hasMx && !dnsInfo.isNullMx,
        records: (dnsInfo.mxRecords ?? []).map((r) => r.exchange),
        is_null_mx: Boolean(dnsInfo.isNullMx),
      },
      misc: {
        is_disposable: parsed.is_disposable,
        is_role_account: parsed.is_role,
        is_b2c: parsed.free_domain,
        gravatar_url: buildGravatarUrl(parsed.email, gravatarHit),
      },
      smtp: {
        can_connect_smtp: Boolean(smtp.smtpReachable),
        is_deliverable: probe.outcome === "accepted" && !disabledAccount && !fullInbox,
        is_catch_all: Boolean(smtp.isCatchAll),
        is_disabled: disabledAccount,
        has_full_inbox: fullInbox,
      },
      http_checks: {
        microsoft365: isM365Corp ? m365Res : null,
        yahoo: isYahooHost ? yahooRes : null,
      },
      ...(reacherFallbackError ? { remote_fallback_error: reacherFallbackError } : {}),
    },
  };
}

/**
 * Bulk-verify an array of email addresses with bounded concurrency via `verifySingleEmail`.
 * Caps per-request items cleanly at 100 so single-node execution stays responsive.
 *
 * @param {string[]} emails
 * @param {object} [options]
 */
export async function verifyBulkEmails(emails, options = {}) {
  const unique = [];
  const seen = new Set();
  for (const raw of Array.isArray(emails) ? emails : []) {
    const clean = String(raw ?? "").trim().toLowerCase();
    if (!clean || seen.has(clean)) continue;
    seen.add(clean);
    unique.push(clean);
    if (unique.length >= (options.maxBatch ?? 100)) break;
  }

  const concurrency = Math.max(1, Math.min(8, Number(options.concurrency ?? 4)));
  const results = new Array(unique.length);
  let cursor = 0;

  async function worker() {
    while (true) {
      const idx = cursor++;
      if (idx >= unique.length) return;
      results[idx] = await verifySingleEmail(unique[idx], options);
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, unique.length) }, worker));

  const summary = {
    total: results.length,
    safe: 0,
    risky: 0,
    invalid: 0,
    unknown: 0,
    verified: 0,
    extrapolated: 0,
    unavailable: 0,
  };
  for (const r of results) {
    const reach = r?.reacher?.is_reachable ?? "unknown";
    if (reach in summary) summary[reach] += 1;
    if (r?.email_status in summary) summary[r.email_status] += 1;
  }

  return { summary, results };
}

/**
 * Quick non-intrusive outbound SMTP connectivity test against a canary MX (default aspmx.l.google.com:25).
 * Shares the per-port reachability cache (with TTL) unless a custom `host` is given or `force: true`.
 * @param {{ host?: string, port?: number, timeoutMs?: number, force?: boolean }} [options]
 */
export async function checkPort25Connectivity(options = {}) {
  const port = options.port ?? 25;
  const host = options.host ?? DEFAULT_PORT25_CANARY_HOST;
  const sharesCache = !options.host;
  if (!options.force && sharesCache) {
    const fresh = getFreshPortStatus(port);
    if (fresh) return fresh;
  }
  const result = await tcpConnectProbe(host, port, options.timeoutMs ?? 2500);
  return sharesCache ? rememberPortStatus(port, result) : result;
}

/** Reset cached outbound SMTP reachability verdicts (used in tests). */
export function resetPort25Cache() {
  smtpPortReachability.clear();
}
