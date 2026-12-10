import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";

import { createApp } from "../src/server.mjs";
import {
  checkMicrosoft365Api,
  checkYahooApi,
  hasReacherRule,
  isHotmailB2B,
  isHotmailB2C,
  normalizeReacherEmail,
  suggestSimilarMailProvider,
} from "../src/verification/reacher.mjs";
import {
  classifyReacherSmtpReply,
  inspectDomainDns,
  parseDohMx,
  probeDomainSmtp,
  verifySingleEmail,
} from "../src/verification/smtpVerifier.mjs";

async function getClosedTcpPort() {
  const srv = net.createServer();
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const { port } = srv.address();
  await new Promise((r) => srv.close(r));
  return port;
}

test("Reacher syntax normalization, typo suggestion, provider classification, and rules.json", () => {
  assert.equal(normalizeReacherEmail("A.B.C+newsletter", "googlemail.com"), "abc@gmail.com");
  assert.equal(normalizeReacherEmail("John.Doe", "stripe.com"), "john.doe@stripe.com");

  assert.equal(suggestSimilarMailProvider("alex", "gmali.com"), "alex@gmail.com");
  assert.equal(suggestSimilarMailProvider("alex", "hotmial.com"), "alex@hotmail.com");
  assert.equal(suggestSimilarMailProvider("alex", "gmail.com"), null);
  assert.equal(suggestSimilarMailProvider("alex", "stripe.com"), null);

  assert.equal(isHotmailB2C("outlook-com.olc.protection.outlook.com."), true);
  assert.equal(isHotmailB2C("hotmail-co-uk.a-v1.mx.microsoft."), true);
  assert.equal(isHotmailB2B("contoso-com.mail.protection.outlook.com."), true);
  assert.equal(isHotmailB2B("contoso-com.a-v1.mx.microsoft."), true);

  assert.equal(hasReacherRule("gmail.com", [], "SkipCatchAll"), true);
  assert.equal(hasReacherRule("custom.test", [{ exchange: "mx1.antispamcloud.com" }], "SkipCatchAll"), true);
  assert.equal(hasReacherRule("custom.test", [{ exchange: "aspmx.l.google.com" }], "SkipCatchAll"), false);
});

test("Reacher SMTP parser classifies greylist, 421, disabled, full inbox, Gmail rate-limit, and invalid phrases", () => {
  assert.equal(classifyReacherSmtpReply(421, "4.4.2 Recipient address rejected: closing").isServiceClosing, true);
  assert.equal(
    classifyReacherSmtpReply(450, "4.2.0 <foo@bar.test>: Recipient address rejected: Greylisted").outcome,
    "temporary_greylist",
  );
  assert.equal(
    classifyReacherSmtpReply(450, "4.2.1 The user you are trying to contact is receiving mail at a rate that").isDeliverable,
    true,
  );
  assert.equal(
    classifyReacherSmtpReply(554, "5.2.1 The email account that you tried to reach is disabled").outcome,
    "disabled_account",
  );
  assert.equal(classifyReacherSmtpReply(552, "5.2.2 Quota exceeded").outcome, "full_inbox");
  assert.equal(
    classifyReacherSmtpReply(554, "5.7.1 <mta.voipdir.net[]>: Client host rejected: Access denied").outcome,
    "rejected_policy",
  );
  assert.equal(classifyReacherSmtpReply(550, "5.1.0 Not our Customer").outcome, "rejected_user_unknown");
  assert.equal(
    classifyReacherSmtpReply(
      450,
      "4.4.4 Mail received as unauthenticated, tenant has no mail-enabled subscriptions",
    ).outcome,
    "rejected_user_unknown",
  );
});

test("Null MX (RFC 7505) marks domain invalid cleanly in inspectDomainDns and verifySingleEmail", async () => {
  const nullDohFetch = async () => Response.json({ Status: 0, Answer: [{ type: 15, data: "0 ." }] });
  assert.equal(parseDohMx({ Status: 0, Answer: [{ type: 15, data: "0 ." }] }).isNullMx, true);

  const dnsInfo = await inspectDomainDns("parked-null.test", { fetchFn: nullDohFetch });
  assert.equal(dnsInfo.hasMx, false);
  assert.equal(dnsInfo.isNullMx, true);
  assert.equal(dnsInfo.error, "null_mx_record");

  const ver = await verifySingleEmail("user@parked-null.test", { fetchFn: nullDohFetch });
  assert.equal(ver.email_status, "unavailable");
  assert.equal(ver.reason, "null_mx_record");
  assert.equal(ver.reacher.is_reachable, "invalid");
  assert.equal(ver.reacher.mx.is_null_mx, true);
});

test("SMTP probe reconnects after early socket close (Reacher io: incomplete handling) and flags disabled/full inbox", async () => {
  let connCount = 0;
  const sockets = new Set();
  const srv = net.createServer((socket) => {
    connCount += 1;
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => {});
    let buf = "";
    socket.setEncoding("utf8");
    socket.write("220 reconnect-mx.local ESMTP\r\n");
    socket.on("data", (chunk) => {
      buf += chunk;
      let idx;
      while ((idx = buf.indexOf("\n")) !== -1) {
        const line = buf.slice(0, idx).replace(/\r$/, "");
        buf = buf.slice(idx + 1);
        const upper = line.toUpperCase();
        if (upper.startsWith("EHLO ") || upper.startsWith("MAIL FROM:") || upper === "RSET") {
          socket.write("250 OK\r\n");
        } else if (upper === "QUIT") {
          socket.write("221 Bye\r\n");
          socket.end();
        } else if (upper.startsWith("RCPT TO:")) {
          const email = (/<([^>]+)>/.exec(line)?.[1] ?? "").toLowerCase();
          if (email.startsWith("rea-probe-")) {
            socket.write("550 5.1.1 No such user\r\n");
          } else if (email === "drop@reconnect.test" && connCount === 1) {
            // Simulate MTA abruptly closing socket right after catch-all probe.
            socket.destroy();
          } else if (email === "full@reconnect.test") {
            socket.write("552 5.2.2 Quota exceeded\r\n");
          } else if (email === "disabled@reconnect.test") {
            socket.write("554 The email account that you tried to reach is disabled\r\n");
          } else {
            socket.write("250 2.1.5 OK\r\n");
          }
        }
      }
    });
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const { port } = srv.address();

  try {
    const res = await probeDomainSmtp("reconnect.test", ["drop@reconnect.test"], {
      mxHostOverride: "127.0.0.1",
      smtpPort: port,
      timeoutMs: 2000,
    });
    assert.equal(res.smtpReachable, true);
    assert.equal(res.results[0].outcome, "accepted");
    assert.ok(connCount >= 2);

    const fullVer = await verifySingleEmail("full@reconnect.test", {
      mxHostOverride: "127.0.0.1",
      smtpPort: port,
      skipGravatar: true,
      dnsInfo: {
        domain: "reconnect.test",
        hasMx: true,
        mxRecords: [{ exchange: "127.0.0.1", priority: 10 }],
        mxProvider: "custom",
        hasSpf: true,
        hasDmarc: true,
      },
    });
    assert.equal(fullVer.reacher.smtp.has_full_inbox, true);
    assert.equal(fullVer.reacher.is_reachable, "risky");
    assert.equal(fullVer.reason, "full_inbox");

    const disabledVer = await verifySingleEmail("disabled@reconnect.test", {
      mxHostOverride: "127.0.0.1",
      smtpPort: port,
      skipGravatar: true,
      dnsInfo: {
        domain: "reconnect.test",
        hasMx: true,
        mxRecords: [{ exchange: "127.0.0.1", priority: 10 }],
        mxProvider: "custom",
        hasSpf: true,
        hasDmarc: true,
      },
    });
    assert.equal(disabledVer.reacher.smtp.is_disabled, true);
    assert.equal(disabledVer.reacher.is_reachable, "invalid");
    assert.equal(disabledVer.email_status, "unavailable");
    assert.equal(disabledVer.reason, "mailbox_disabled");
  } finally {
    for (const s of sockets) s.destroy();
    await new Promise((r) => srv.close(r));
  }
});

test("Port-25-free Yahoo HTTP API & direct Gmail fallback behave accurately and never bypass challenges", async () => {
  const yahooMockFetch = async (url, init = {}) => {
    if (url.startsWith("https://login.yahoo.com/account/create?")) {
      return new Response(
        '<input type="hidden" name="sessionIndex" value="QQ--"><input type="hidden" name="acrumb" value="ac1"><input type="hidden" name="crumb" value="cr1">',
        { status: 200, headers: { "set-cookie": "AS=v=1&s=ac1; Path=/" } },
      );
    }
    if (url.startsWith("https://login.yahoo.com/account/create/validate")) {
      const bodyStr = String(init.body ?? "");
      if (bodyStr.includes("userId=realuser")) {
        return Response.json({ fields: { userId: { error: { id: "IDENTIFIER_EXISTS" } } } });
      }
      if (bodyStr.includes("userId=challenged")) {
        return Response.json({ redirect: "/account/challenge/fail" });
      }
      return Response.json({ fields: { userId: {} } });
    }
    return new Response("Not found", { status: 404 });
  };

  assert.equal((await checkYahooApi("realuser@yahoo.com", { fetchFn: yahooMockFetch })).exists, true);
  assert.equal((await checkYahooApi("freeuser@yahoo.com", { fetchFn: yahooMockFetch })).exists, false);
  const chal = await checkYahooApi("challenged@yahoo.com", { fetchFn: yahooMockFetch });
  assert.equal(chal.exists, null);
  assert.equal(chal.reason, "yahoo_challenge_redirect");

  const closedPort = await getClosedTcpPort();
  const gmailDirect = await verifySingleEmail("alice@gmail.com", {
    smtpPort: closedPort,
    mxHostOverride: "127.0.0.1",
    skipGravatar: true,
    dnsInfo: {
      domain: "gmail.com",
      hasMx: true,
      mxRecords: [{ exchange: "gmail-smtp-in.l.google.com", priority: 5 }],
      mxProvider: "google_workspace",
      hasSpf: true,
      hasDmarc: true,
    },
  });
  assert.equal(gmailDirect.email_status, "extrapolated");
  assert.equal(gmailDirect.tier, "risky");
  assert.equal(gmailDirect.reacher.is_reachable, "unknown");
});

test("Microsoft 365 SharePoint 403 & live Reacher HTTP backend verify and bulk-verify cleanly without Port 25", async () => {
  const closedPort = await getClosedTcpPort();

  // Start mock remote Reacher HTTP backend (`/v1/version` + `/v1/check_email`).
  const reacherServer = http.createServer(async (req, res) => {
    const url = new URL(req.url || "/", "http://127.0.0.1");
    if (req.method === "GET" && url.pathname === "/v1/version") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ version: "0.11.0" }));
      return;
    }
    if (req.method === "POST" && url.pathname === "/v1/check_email") {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const { to_email } = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      res.writeHead(200, { "Content-Type": "application/json" });
      if (to_email === "remote.ok@remote-reacher.test") {
        res.end(
          JSON.stringify({
            input: to_email,
            is_reachable: "safe",
            syntax: { is_valid_syntax: true, username: "remote.ok", domain: "remote-reacher.test" },
            mx: { accepts_mail: true, records: ["mx.remote-reacher.test"] },
            misc: { is_disposable: false, is_role_account: false, gravatar_url: null },
            smtp: {
              can_connect_smtp: true,
              is_deliverable: true,
              is_catch_all: false,
              is_disabled: false,
              has_full_inbox: false,
            },
          }),
        );
      } else {
        res.end(
          JSON.stringify({
            input: to_email,
            is_reachable: "invalid",
            syntax: { is_valid_syntax: true, username: "bad", domain: "remote-reacher.test" },
            mx: { accepts_mail: true, records: ["mx.remote-reacher.test"] },
            misc: { is_disposable: false, is_role_account: false, gravatar_url: null },
            smtp: {
              can_connect_smtp: true,
              is_deliverable: false,
              is_catch_all: false,
              is_disabled: false,
              has_full_inbox: false,
            },
          }),
        );
      }
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((r) => reacherServer.listen(0, "127.0.0.1", r));
  const reacherUrl = `http://127.0.0.1:${reacherServer.address().port}`;

  const mockFetch = async (url, init) => {
    if (url.startsWith(reacherUrl)) {
      return fetch(url, init);
    }
    if (url === "https://m365corp-my.sharepoint.com/personal/r_kapoor_m365corp_test/_layouts/15/onedrive.aspx") {
      return new Response("", { status: 403 });
    }
    return new Response("Not found", { status: 404 });
  };

  assert.equal((await checkMicrosoft365Api("r.kapoor@m365corp.test", { fetchFn: mockFetch })).exists, true);

  const mockResolver = {
    resolveMx: async (domain) =>
      domain === "m365corp.test"
        ? [{ exchange: "m365corp-test.mail.protection.outlook.com", priority: 0 }]
        : [{ exchange: "mx.remote-reacher.test", priority: 10 }],
    resolveTxt: async (host) =>
      host.startsWith("_dmarc.")
        ? [["v=DMARC1; p=reject;"]]
        : [["v=spf1 include:spf.protection.outlook.com ~all"]],
  };

  const { server } = createApp({
    dbPath: ":memory:",
    runtimeOptions: {
      fetchFn: mockFetch,
      resolver: mockResolver,
      smtpPort: closedPort,
      mxHostOverride: "127.0.0.1",
      timeoutMs: 1200,
    },
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    // 1. M365 SharePoint 403 discovers exact pattern and verifies despite closed Port 25.
    const m365Disc = await fetch(`${baseUrl}/api/v1/discover/email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        firstName: "Rohan",
        lastName: "Kapoor",
        domain: "m365corp.test",
        enableWebsiteOsint: false,
        enableGitHubOsint: false,
        enableSmtp: true,
      }),
    });
    const m365Data = await m365Disc.json();
    assert.equal(m365Data.contact.email, "r.kapoor@m365corp.test");
    assert.equal(m365Data.contact.email_status, "verified");
    assert.equal(m365Data.contact.primary_email_source, "microsoft365_onedrive");
    assert.equal(m365Data.reacher.is_reachable, "safe");
    assert.equal(m365Data.contact.account.inferred_pattern, "{f}.{last}");

    // 2. Reacher backend health endpoint detects connected mock Reacher server.
    const healthRes = await fetch(
      `${baseUrl}/api/v1/network/reacher-status?reacherUrl=${encodeURIComponent(reacherUrl)}`,
    );
    const health = await healthRes.json();
    assert.equal(health.reachable, true);
    assert.equal(health.version, "0.11.0");
    assert.equal(health.mode, "reacher_remote");

    // 3. Bulk email verifier endpoint combines typo suggestions, disposable filtering, and remote Reacher.
    const bulkRes = await fetch(`${baseUrl}/api/v1/verify/bulk`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        reacherUrl,
        emailsText:
          "remote.ok@remote-reacher.test\nbad@remote-reacher.test\nuser@mailinator.com\nbob@gmali.com",
      }),
    });
    assert.equal(bulkRes.status, 200);
    const bulk = await bulkRes.json();
    assert.equal(bulk.summary.total, 4);
    assert.equal(bulk.summary.safe, 1);
    assert.equal(bulk.results[0].reacher.mode, "reacher_remote");
    assert.equal(bulk.results[1].reacher.is_reachable, "invalid");
    assert.equal(bulk.results[2].reacher.misc.is_disposable, true);
    assert.equal(bulk.results[3].reacher.syntax.suggestion, "bob@gmail.com");
  } finally {
    await new Promise((r) => server.close(r));
    await new Promise((r) => reacherServer.close(r));
  }
});
