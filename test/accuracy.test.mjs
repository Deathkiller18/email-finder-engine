import test from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { openDatabase } from "../src/db.mjs";
import { resolveCompanyDomain } from "../src/discovery/domainResolver.mjs";
import { commitLikelyAuthoredBy, discoverGitHubEmails, extractStructuredSiblingSamples } from "../src/discovery/osint.mjs";
import { inferCompanyPattern } from "../src/discovery/patterns.mjs";
import { classifyEmail } from "../src/domain/emailClassify.mjs";
import { discoverAndVerifyPerson, ensureOrganization } from "../src/pipeline/discoverEmail.mjs";
import { calculateReacherReachability } from "../src/verification/reacher.mjs";
import {
  classifyReacherSmtpReply,
  parseEnhancedStatusCode,
  probeDomainSmtp,
  resetPort25Cache,
} from "../src/verification/smtpVerifier.mjs";

const healthyResolver = {
  resolveMx: async () => [{ exchange: "mx.acme.test", priority: 10 }],
  resolveTxt: async (host) => (host.startsWith("_dmarc.") ? [["v=DMARC1; p=reject;"]] : [["v=spf1 -all"]]),
};
const offline = { resolver: healthyResolver, skipHttpProviders: true };
const quiet = { enableSmtp: false, enableGravatar: false, enableMicrosoft365: false };

/**
 * Mock SMTP server. `onMailFrom(connectionNumber)` / `onRcpt(address)` return the reply line.
 */
async function startMockSmtp({ onMailFrom = () => "250 OK", onRcpt = () => "250 2.1.5 OK" } = {}) {
  const stats = { connections: 0, rcpt: [] };
  const sockets = new Set();
  const server = net.createServer((socket) => {
    stats.connections += 1;
    const connectionNumber = stats.connections;
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => {});
    socket.setEncoding("utf8");
    socket.write("220 mock ESMTP\r\n");
    let buf = "";
    socket.on("data", (chunk) => {
      buf += chunk;
      let idx;
      while ((idx = buf.indexOf("\n")) !== -1) {
        const line = buf.slice(0, idx).replace(/\r$/, "");
        buf = buf.slice(idx + 1);
        const upper = line.toUpperCase();
        if (upper.startsWith("EHLO") || upper.startsWith("HELO")) socket.write("250 mock\r\n");
        else if (upper.startsWith("MAIL FROM")) socket.write(`${onMailFrom(connectionNumber)}\r\n`);
        else if (upper.startsWith("RCPT TO")) {
          const address = (/<([^>]*)>/.exec(line)?.[1] ?? "").toLowerCase();
          stats.rcpt.push(address);
          socket.write(`${onRcpt(address)}\r\n`);
        } else if (upper === "QUIT") socket.end("221 bye\r\n");
        else socket.write("250 OK\r\n");
      }
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  return {
    port: server.address().port,
    stats,
    close: () => {
      for (const s of sockets) s.destroy();
      return new Promise((r) => server.close(r));
    },
  };
}

async function getClosedTcpPort() {
  const srv = net.createServer();
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const { port } = srv.address();
  await new Promise((r) => srv.close(r));
  return port;
}

test("an SMTP-level refusal from one MX never marks outbound SMTP as blocked for other domains", async () => {
  resetPort25Cache();
  // First connection rejects our sender (common for unresolvable sender domains); later ones accept it.
  const mx = await startMockSmtp({
    onMailFrom: (n) => (n === 1 ? "550 5.7.1 Sender domain verify.local does not exist" : "250 OK"),
    onRcpt: (address) => (address.startsWith("rea-probe-") ? "550 5.1.1 User unknown" : "250 2.1.5 OK"),
  });
  const mxRecords = [{ exchange: "127.0.0.1", priority: 10 }];
  try {
    const rejected = await probeDomainSmtp("first.test", ["a@first.test"], { mxRecords, smtpPort: mx.port, timeoutMs: 2000 });
    assert.equal(rejected.smtpReachable, false);
    assert.equal(rejected.port25Blocked, false);
    assert.match(rejected.error, /smtp_mail_from_550/);

    const next = await probeDomainSmtp("second.test", ["b@second.test"], { mxRecords, smtpPort: mx.port, timeoutMs: 2000 });
    assert.equal(next.smtpReachable, true);
    assert.equal(next.results[0].outcome, "accepted");
    assert.equal(mx.stats.connections, 2);
  } finally {
    await mx.close();
    resetPort25Cache();
  }
});

test("a dead MX is only treated as 'port blocked' when a canary connect also fails", async () => {
  resetPort25Cache();
  const mx = await startMockSmtp({
    onRcpt: (address) => (address.startsWith("rea-probe-") ? "550 5.1.1 User unknown" : "250 2.1.5 OK"),
  });
  try {
    // Unresolvable MX host, but the canary on the same port answers: this domain is broken, SMTP is not blocked.
    const deadMx = await probeDomainSmtp("dead.test", ["a@dead.test"], {
      mxRecords: [{ exchange: "unreachable.invalid", priority: 10 }],
      smtpPort: mx.port,
      timeoutMs: 1500,
      port25CanaryHost: "127.0.0.1",
    });
    assert.equal(deadMx.smtpReachable, false);
    assert.equal(deadMx.port25Blocked, false);

    const healthy = await probeDomainSmtp("alive.test", ["b@alive.test"], {
      mxRecords: [{ exchange: "127.0.0.1", priority: 10 }],
      smtpPort: mx.port,
      timeoutMs: 1500,
    });
    assert.equal(healthy.smtpReachable, true);
  } finally {
    await mx.close();
    resetPort25Cache();
  }

  // MX and canary both refuse: now the port really is unreachable from here, and that verdict is cached.
  const closedPort = await getClosedTcpPort();
  try {
    const blocked = await probeDomainSmtp("x.test", ["a@x.test"], {
      mxRecords: [{ exchange: "127.0.0.1", priority: 10 }],
      smtpPort: closedPort,
      timeoutMs: 800,
      port25CanaryHost: "127.0.0.1",
    });
    assert.equal(blocked.port25Blocked, true);
    const cached = await probeDomainSmtp("y.test", ["b@y.test"], {
      mxRecords: [{ exchange: "127.0.0.1", priority: 10 }],
      smtpPort: closedPort,
      timeoutMs: 800,
    });
    assert.equal(cached.port25Blocked, true);
    assert.equal(cached.results[0].outcome, "port_blocked_or_unreachable");
  } finally {
    resetPort25Cache();
  }
});

test("SMTP replies are classified by RFC 3463 enhanced codes before free-text phrases", () => {
  const cases = [
    [550, "550 5.7.1 Service disabled for your IP address (spam)", "rejected_policy"],
    [550, "550 5.7.1 <a@b.com>: Recipient address rejected: Access denied", "rejected_policy"],
    [554, "554 Transaction failed", "unknown_response"],
    [452, "452 4.3.1 Insufficient system storage", "temporary_greylist"],
    [450, "450 4.1.1 <a@b.com>: Recipient address rejected: unverified address", "temporary_greylist"],
    [550, "550 5.1.1 The email account that you tried to reach does not exist", "rejected_user_unknown"],
    [550, "550 5.4.1 Recipient address rejected: Access denied. AS(201806281)", "rejected_user_unknown"],
    [550, "550 5.7.1 Unknown user", "rejected_user_unknown"],
    [550, "550 Requested action not taken: mailbox unavailable", "rejected_user_unknown"],
    [550, "550 Your account has been disabled", "disabled_account"],
    [552, "552 Mailbox full", "full_inbox"],
  ];
  for (const [code, message, expected] of cases) {
    assert.equal(classifyReacherSmtpReply(code, message).outcome, expected, message);
  }
  assert.deepEqual(parseEnhancedStatusCode("550-5.7.1 blocked"), { cls: 5, subject: 7, detail: 1 });
  assert.equal(parseEnhancedStatusCode("blocked 5.6.7.8 by policy"), null);

  // A policy block or unexplained reply on a reachable server says nothing about the mailbox.
  const base = { validSyntax: true, acceptsMail: true, smtpReachable: true, isDeliverable: false };
  assert.equal(calculateReacherReachability({ ...base, smtpInconclusive: true }), "unknown");
  assert.equal(calculateReacherReachability(base), "invalid");
});

test("catch-all servers are detected once and candidates are not probed one by one", async () => {
  const mx = await startMockSmtp({ onRcpt: () => "250 2.1.5 OK" });
  try {
    const candidates = Array.from({ length: 16 }, (_, i) => `cand${i}@ca.test`);
    const res = await probeDomainSmtp("ca.test", candidates, { mxHostOverride: "127.0.0.1", smtpPort: mx.port, timeoutMs: 2000 });
    assert.equal(res.isCatchAll, true);
    assert.equal(mx.stats.rcpt.length, 1, "only the random catch-all probe is sent");
    assert.equal(res.results.length, 16);
    assert.ok(res.results.every((r) => r.outcome === "accepted" && r.inferredFromCatchAll));
  } finally {
    await mx.close();
  }
});

test("GitHub OSINT uses the commits API for current payloads and never attributes colleagues' commits", async () => {
  const requests = [];
  const fetchFn = async (url, init) => {
    requests.push({ url, headers: init?.headers ?? {} });
    if (url.startsWith("https://api.github.com/users/rahulv/events/public")) {
      return Response.json([
        { type: "PushEvent", repo: { name: "acme/app" }, payload: { repository_id: 1, push_id: 2, ref: "refs/heads/main", head: "abc", before: "def" } },
      ]);
    }
    if (url === "https://api.github.com/repos/acme/app/commits?author=rahulv&per_page=20") {
      return Response.json([
        { author: { login: "rahulv" }, commit: { author: { name: "Rahul Verma", email: "rahul.verma@acme.test" } } },
        { author: { login: "rahulv" }, commit: { author: { name: "Rahul Verma", email: "rahul.v.dev@gmail.com" } } },
        { author: { login: "priya" }, commit: { author: { name: "Priya Sharma", email: "priya.sharma@acme.test" } } },
      ]);
    }
    return new Response("Not Found", { status: 404 });
  };

  const res = await discoverGitHubEmails(
    { githubUsername: "rahulv", targetDomain: "acme.test", person: { firstName: "Rahul", lastName: "Verma" } },
    { fetchFn, githubToken: "ghp_test" },
  );
  assert.deepEqual(res.workEmails.map((e) => e.email), ["rahul.verma@acme.test"]);
  assert.equal(res.workEmails[0].authorConfirmed, true);
  assert.deepEqual(res.personalEmails.map((e) => e.email), ["rahul.v.dev@gmail.com"]);
  assert.ok(requests.every((r) => r.headers.Authorization === "Bearer ghp_test"));

  const limited = await discoverGitHubEmails(
    { githubUsername: "rahulv" },
    { fetchFn: async () => new Response("rate limited", { status: 403, headers: { "x-ratelimit-remaining": "0" } }) },
  );
  assert.equal(limited.error, "github_rate_limited");

  assert.equal(commitLikelyAuthoredBy({ firstName: "Rahul", lastName: "Verma" }, "Priya Sharma", "priya.sharma@acme.test"), false);
  assert.equal(commitLikelyAuthoredBy({ firstName: "Rahul", lastName: "Verma" }, "Rahul Gupta", "rahul.gupta@acme.test"), false);
  assert.equal(commitLikelyAuthoredBy({ firstName: "Rahul", lastName: "Verma" }, "R. Verma", "rv@acme.test"), true);
  assert.equal(commitLikelyAuthoredBy({ firstName: "Jaspreet", lastName: "Singh" }, "Jaspreet", "jaspreet.personal@gmail.com"), true);
  assert.equal(commitLikelyAuthoredBy({ firstName: "Priya", lastName: "Nair" }, "", "priya.dev@gmail.com"), true);
});

test("a colleague's commit in a legacy push payload never becomes the target's verified email", async () => {
  const db = openDatabase(":memory:");
  const fetchFn = async (url) => {
    if (url.startsWith("https://api.github.com/users/rahulv/events/public")) {
      return Response.json([
        {
          type: "PushEvent",
          repo: { name: "acme/app" },
          payload: { commits: [{ author: { name: "Priya Sharma", email: "priya.sharma@acme.test" } }] },
        },
      ]);
    }
    return new Response("Not Found", { status: 404 });
  };
  try {
    const result = await discoverAndVerifyPerson(
      db,
      { firstName: "Rahul", lastName: "Verma", domain: "acme.test", githubUsername: "rahulv", enableGitHubOsint: true, ...quiet },
      { ...offline, fetchFn },
    );
    assert.notEqual(result.contact.email, "priya.sharma@acme.test");
    assert.notEqual(result.contact.primary_email_source, "github_public_commit");
    assert.notEqual(result.contact.email_status, "verified");
  } finally {
    db.close();
  }
});

test("a transient DNS failure is not cached as 'no MX' and DNS facts survive a restart", async () => {
  const dir = mkdtempSync(join(tmpdir(), "efe-dns-"));
  const dbPath = join(dir, "engine.db");
  const failing = {
    resolveMx: async () => {
      throw Object.assign(new Error("servfail"), { code: "ESERVFAIL" });
    },
    resolveTxt: async () => [],
  };
  try {
    let db = openDatabase(dbPath);
    const first = await discoverAndVerifyPerson(
      db,
      { firstName: "Asha", lastName: "Rao", domain: "acme.test", ...quiet },
      { resolver: failing, skipHttpProviders: true },
    );
    assert.equal(first.contact.email_status, "extrapolated");
    assert.equal(db.prepare("SELECT last_mx_checked_at FROM organizations WHERE domain = 'acme.test'").get().last_mx_checked_at, null);
    db.close();

    db = openDatabase(dbPath); // restart, DNS is healthy again
    const second = await discoverAndVerifyPerson(db, { firstName: "Asha", lastName: "Rao", domain: "acme.test", ...quiet }, offline);
    assert.notEqual(second.contact.email_status, "unavailable");
    assert.equal(second.trace.mxRecords.length, 1);
    db.close();

    db = openDatabase(dbPath); // cold in-memory cache: DMARC policy & resolver facts come from the row
    const org = await ensureOrganization(db, { domain: "acme.test" }, offline);
    assert.equal(org._dnsDetails.dmarcPolicy, "reject");
    assert.equal(org._dnsDetails.mxResolversOk, 1);
    db.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("sibling emails written with initials teach the initial-based pattern", () => {
  const toSamples = (emails) => extractStructuredSiblingSamples(emails.map((e) => classifyEmail(e)));
  const initials = inferCompanyPattern(toSamples(["j.smith@acme.test", "a.jones@acme.test", "r.kumar@acme.test"]));
  assert.equal(initials.pattern, "{f}.{last}");
  assert.equal(initials.confidence > 0.9, true);

  const lastInitial = inferCompanyPattern(toSamples(["john.s@acme.test", "anna.j@acme.test"]));
  assert.equal(lastInitial.pattern, "{first}.{l}");

  const full = inferCompanyPattern(toSamples(["john.smith@acme.test", "anna.jones@acme.test"]));
  assert.equal(full.pattern, "{first}.{last}");
});

test("company-name lookups never match substrings or LIKE wildcards", async () => {
  const db = openDatabase(":memory:");
  const now = new Date().toISOString();
  const insert = db.prepare(
    "INSERT INTO organizations (id, name, domain, primary_domain, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
  );
  insert.run("o1", "Metabase Analytics", "metabase.test", "metabase.test", now, now);
  insert.run("o2", "Stripe, Inc.", "stripe.test", "stripe.test", now, now);
  const noMx = { resolver: { resolveMx: async () => [], resolveTxt: async () => [] }, enableExternalDomainLookup: false };
  try {
    for (const name of ["Meta", "a", "%", "_"]) {
      const res = await resolveCompanyDomain(db, { companyName: name }, noMx);
      assert.equal(res.domain, "", `${name} must not resolve to a cached organization`);
    }
    const exact = await resolveCompanyDomain(db, { companyName: "stripe" }, noMx);
    assert.deepEqual([exact.domain, exact.source, exact.confidence], ["stripe.test", "local_db", "high"]);
    const fuzzy = await resolveCompanyDomain(db, { companyName: "Stripe Payments" }, noMx);
    assert.deepEqual([fuzzy.domain, fuzzy.source, fuzzy.confidence], ["stripe.test", "local_db_fuzzy", "low"]);
  } finally {
    db.close();
  }
});

test("re-discovering the same person updates one record instead of duplicating it", async () => {
  const db = openDatabase(":memory:");
  try {
    const first = await discoverAndVerifyPerson(db, { firstName: "Asha", lastName: "Rao", domain: "acme.test", ...quiet }, offline);
    const second = await discoverAndVerifyPerson(
      db,
      { firstName: "asha", lastName: "rao", domain: "acme.test", title: "CTO", ...quiet },
      offline,
    );
    assert.equal(second.contact.id, first.contact.id);
    assert.equal(db.prepare("SELECT COUNT(*) AS n FROM people").get().n, 1);
    assert.equal(db.prepare("SELECT title FROM people").get().title, "CTO");
    assert.equal(
      db.prepare("SELECT COUNT(*) AS n FROM contact_emails WHERE third_party_vendor_name = 'in_house_engine'").get().n,
      1,
    );
    assert.equal(db.prepare("SELECT COUNT(*) AS n FROM email_verify_requests").get().n, 2);

    // Same name but a different LinkedIn profile is a different person.
    await discoverAndVerifyPerson(
      db,
      { firstName: "Asha", lastName: "Rao", domain: "acme.test", linkedinUrl: "https://www.linkedin.com/in/asha-rao-2", ...quiet },
      offline,
    );
    await discoverAndVerifyPerson(
      db,
      { firstName: "Asha", lastName: "Rao", domain: "acme.test", linkedinUrl: "https://www.linkedin.com/in/asha-rao-9", ...quiet },
      offline,
    );
    assert.equal(db.prepare("SELECT COUNT(*) AS n FROM people").get().n, 2);
  } finally {
    db.close();
  }
});
