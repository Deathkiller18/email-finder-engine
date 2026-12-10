import test from "node:test";
import assert from "node:assert/strict";
import net from "node:net";

import { createApp } from "../src/server.mjs";
import { classifySmtpReply, inspectDomainDns, probeDomainSmtp, verifySingleEmail } from "../src/verification/smtpVerifier.mjs";

/**
 * Start a lightweight local TCP SMTP server for deterministic protocol tests.
 */
async function startMockSmtpServer(handler) {
  const sockets = new Set();
  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => {});
    let buffer = "";
    let rcptAttempt = 0;
    socket.setEncoding("utf8");
    socket.write("220 mock-mx.local ESMTP ready\r\n");

    socket.on("data", (chunk) => {
      buffer += chunk;
      let idx;
      while ((idx = buffer.indexOf("\n")) !== -1) {
        const line = buffer.slice(0, idx).replace(/\r$/, "");
        buffer = buffer.slice(idx + 1);
        const upper = line.toUpperCase();

        if (upper.startsWith("EHLO ")) {
          socket.write("250-mock-mx.local\r\n250 SIZE 10485760\r\n");
        } else if (upper.startsWith("HELO ") || upper.startsWith("MAIL FROM:") || upper === "RSET") {
          socket.write("250 2.1.0 OK\r\n");
        } else if (upper === "QUIT") {
          socket.write("221 2.0.0 Bye\r\n");
          socket.end();
        } else if (upper.startsWith("RCPT TO:")) {
          const match = /<([^>]+)>/.exec(line);
          const addr = (match?.[1] ?? "").toLowerCase();
          rcptAttempt += 1;
          socket.write(`${handler(addr, rcptAttempt)}\r\n`);
        } else {
          socket.write("500 Unknown command\r\n");
        }
      }
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  return {
    port: address.port,
    close: () => {
      for (const s of sockets) s.destroy();
      return new Promise((resolve) => server.close(resolve));
    },
  };
}

test("classifySmtpReply separates user unknown from policy rejection", () => {
  assert.equal(classifySmtpReply(250, "2.1.5 OK"), "accepted");
  assert.equal(classifySmtpReply(450, "4.2.0 Greylisted"), "temporary_greylist");
  assert.equal(classifySmtpReply(550, "5.1.1 User unknown"), "rejected_user_unknown");
  assert.equal(classifySmtpReply(550, "5.7.1 Relay access denied"), "rejected_policy");
});

test("inspectDomainDns fingerprints provider and SPF/DMARC via injected resolver", async () => {
  const resolver = {
    resolveMx: async () => [{ exchange: "alt1.aspmx.l.google.com.", priority: 5 }],
    resolveTxt: async (host) =>
      host.startsWith("_dmarc.")
        ? [["v=DMARC1; p=reject;"]]
        : [["v=spf1 include:_spf.google.com ~all"]],
  };

  const info = await inspectDomainDns("example.com", { resolver });
  assert.equal(info.hasMx, true);
  assert.equal(info.mxProvider, "google_workspace");
  assert.equal(info.hasSpf, true);
  assert.equal(info.hasDmarc, true);
});

test("probeDomainSmtp detects non-catch-all server, stops early on 250, and verifies email", async () => {
  const mx = await startMockSmtpServer((addr) =>
    addr === "jaspreet@acme.test" ? "250 2.1.5 Recipient OK" : "550 5.1.1 User unknown",
  );
  try {
    const res = await probeDomainSmtp(
      "acme.test",
      ["jaspreet.singh@acme.test", "jaspreet@acme.test", "jsingh@acme.test"],
      {
        mxHostOverride: "127.0.0.1",
        smtpPort: mx.port,
        timeoutMs: 2000,
      },
    );

    assert.equal(res.smtpReachable, true);
    assert.equal(res.isCatchAll, false);
    assert.equal(res.catchAllVerdict, "allow");
    // Stopped immediately after second candidate returned 250 on non-catch-all server.
    assert.equal(res.results.length, 2);
    assert.equal(res.results[0].outcome, "rejected_user_unknown");
    assert.equal(res.results[1].email, "jaspreet@acme.test");
    assert.equal(res.results[1].outcome, "accepted");
  } finally {
    await mx.close();
  }
});

test("verifySingleEmail flags catch-all servers as extrapolated rather than falsely verified", async () => {
  const mx = await startMockSmtpServer(() => "250 2.1.5 Accepted");
  try {
    const verification = await verifySingleEmail("anyone@catchall.test", {
      mxHostOverride: "127.0.0.1",
      smtpPort: mx.port,
      timeoutMs: 2000,
      dnsInfo: {
        domain: "catchall.test",
        hasMx: true,
        mxRecords: [{ exchange: "127.0.0.1", priority: 10 }],
        mxProvider: "custom",
        hasSpf: true,
        hasDmarc: false,
        error: null,
      },
    });

    assert.equal(verification.email_domain_catchall, true);
    assert.equal(verification.email_status, "extrapolated");
    assert.equal(verification.reason, "catch_all_domain");
  } finally {
    await mx.close();
  }
});

test("probeDomainSmtp retries greylisted 450 responses and reports closed port honestly", async () => {
  let seenTarget = false;
  const mx = await startMockSmtpServer((addr) => {
    if (addr.startsWith("rea-probe-")) return "550 5.1.1 No such user";
    if (!seenTarget) {
      seenTarget = true;
      return "450 4.2.0 Greylisted, try again";
    }
    return "250 2.1.5 OK";
  });

  const closedPort = mx.port;
  try {
    const retryRes = await probeDomainSmtp("grey.test", ["alice@grey.test"], {
      mxHostOverride: "127.0.0.1",
      smtpPort: mx.port,
      greylistRetryMs: 25,
      timeoutMs: 2000,
    });
    assert.equal(retryRes.results[0].outcome, "accepted");
  } finally {
    await mx.close();
  }

  // Now that the server is closed, connection must report smtpReachable: false cleanly.
  const unreachable = await probeDomainSmtp("grey.test", ["alice@grey.test"], {
    mxHostOverride: "127.0.0.1",
    smtpPort: closedPort,
    timeoutMs: 1000,
  });
  assert.equal(unreachable.smtpReachable, false);
  assert.equal(unreachable.results[0].outcome, "port_blocked_or_unreachable");
});

test("probeDomainSmtp fails over to secondary MX record when primary MX is unreachable", async () => {
  const mx = await startMockSmtpServer((addr) =>
    addr === "alex@failover.test" ? "250 2.1.5 OK" : "550 5.1.1 User unknown",
  );
  try {
    const res = await probeDomainSmtp("failover.test", ["alex@failover.test"], {
      mxRecords: [
        { exchange: "unreachable.invalid", priority: 1 },
        { exchange: "127.0.0.1", priority: 10 },
      ],
      smtpPort: mx.port,
      timeoutMs: 1500,
    });
    assert.equal(res.smtpReachable, true);
    assert.equal(res.mxHost, "127.0.0.1");
    assert.equal(res.isCatchAll, false);
    assert.equal(res.results[0].outcome, "accepted");
  } finally {
    await mx.close();
  }
});

test("POST /api/v1/verify/email delegates SMTP and Catch-All probe via remote smtpRelayUrl worker", async () => {
  const mx = await startMockSmtpServer((addr) =>
    addr === "ishaan@boardy.test" ? "250 2.1.5 OK" : "550 5.1.1 No such user",
  );
  const mockDns = {
    resolveMx: async () => [{ exchange: "127.0.0.1", priority: 10 }],
    resolveTxt: async () => [["v=spf1 ~all"]],
  };

  // Remote worker app with access to the mock SMTP port (the worker endpoint always requires a token).
  const workerApp = createApp({
    dbPath: ":memory:",
    runtimeOptions: {
      resolver: mockDns,
      smtpPort: mx.port,
      mxHostOverride: "127.0.0.1",
      timeoutMs: 2000,
      workerToken: "test-worker-token",
    },
  });
  // Local app whose direct port is unreachable unless using smtpRelayUrl.
  const localApp = createApp({
    dbPath: ":memory:",
    runtimeOptions: { resolver: mockDns, smtpPort: 1, mxHostOverride: "127.0.0.1", timeoutMs: 800 },
  });

  await new Promise((r) => workerApp.server.listen(0, "127.0.0.1", r));
  await new Promise((r) => localApp.server.listen(0, "127.0.0.1", r));
  const workerUrl = `http://127.0.0.1:${workerApp.server.address().port}`;
  const localUrl = `http://127.0.0.1:${localApp.server.address().port}`;

  try {
    const res = await fetch(`${localUrl}/api/v1/verify/email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "ishaan@boardy.test", smtpRelayUrl: workerUrl, smtpRelayToken: "test-worker-token" }),
    });
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.verification.email_status, "verified");
    assert.equal(data.verification.email_domain_catchall, false);
    assert.equal(data.verification.email_domain_catchall_verdict, "allow");
    assert.equal(data.verification.viaRelay, workerUrl);
  } finally {
    await new Promise((r) => localApp.server.close(r));
    await new Promise((r) => workerApp.server.close(r));
    await mx.close();
  }
});
