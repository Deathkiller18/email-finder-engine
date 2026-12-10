import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import zlib from "node:zlib";

import { createApp } from "../src/server.mjs";
import { isPrivateNetworkAddress, safeFetch } from "../src/net/safeFetch.mjs";
import { probeDomainSmtp } from "../src/verification/smtpVerifier.mjs";

const listen = (server) => new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server.address().port)));
const closeServer = (server) =>
  new Promise((resolve) => {
    server.closeAllConnections?.();
    server.close(resolve);
  });

/** Raw HTTP request with full control over headers (Host, Origin, Sec-Fetch-Site, Content-Type). */
function rawRequest(port, { method = "GET", path = "/", headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, method, path, headers }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("error", reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

/** Mock SMTP server that records every raw line it receives. */
async function startRecordingSmtp() {
  const lines = [];
  let connections = 0;
  const sockets = new Set();
  const server = net.createServer((socket) => {
    connections += 1;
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
        lines.push(line);
        const upper = line.toUpperCase();
        if (upper === "QUIT") {
          socket.end("221 bye\r\n");
          return;
        }
        if (upper.startsWith("RCPT TO:")) {
          socket.write(line.includes("rea-probe-") ? "550 5.1.1 User unknown\r\n" : "250 2.1.5 OK\r\n");
        } else {
          socket.write(upper === "DATA" ? "354 go ahead\r\n" : "250 OK\r\n");
        }
      }
    });
  });
  const port = await listen(server);
  return {
    port,
    lines,
    get connections() {
      return connections;
    },
    close: () => {
      for (const s of sockets) s.destroy();
      return closeServer(server);
    },
  };
}

test("API rejects cross-site browser requests, non-JSON bodies and DNS-rebinding Host headers", async () => {
  const { server } = createApp({ dbPath: ":memory:" });
  const port = await listen(server);
  const jsonBody = JSON.stringify({ csv: "domain,format\nevil.test,first.last" });
  try {
    const textPlain = await rawRequest(port, {
      method: "POST",
      path: "/api/v1/patterns/import",
      headers: { "content-type": "text/plain" },
      body: jsonBody,
    });
    assert.equal(textPlain.status, 415);

    const evilOrigin = await rawRequest(port, {
      method: "POST",
      path: "/api/v1/patterns/import",
      headers: { "content-type": "application/json", origin: "https://evil.example" },
      body: jsonBody,
    });
    assert.equal(evilOrigin.status, 403);

    const nullOrigin = await rawRequest(port, {
      method: "PATCH",
      path: "/api/v1/teams/current",
      headers: { "content-type": "application/json", origin: "null" },
      body: "{}",
    });
    assert.equal(nullOrigin.status, 403);

    const ownOrigin = await rawRequest(port, {
      method: "POST",
      path: "/api/v1/patterns/import",
      headers: { "content-type": "application/json", origin: `http://127.0.0.1:${port}` },
      body: jsonBody,
    });
    assert.equal(ownOrigin.status, 200);

    const extension = await rawRequest(port, {
      method: "POST",
      path: "/api/v1/mixed_people/search",
      headers: { "content-type": "application/json", origin: "chrome-extension://abcdefghijklmnop" },
      body: "{}",
    });
    assert.equal(extension.status, 200);

    // `<img src=".../api/...">` from another site: no Origin, but Sec-Fetch-Site gives it away.
    const imgGet = await rawRequest(port, {
      path: "/api/v1/network/reacher-status",
      headers: { "sec-fetch-site": "cross-site", "sec-fetch-mode": "no-cors" },
    });
    assert.equal(imgGet.status, 403);

    // Top-level navigation to the UI from another site (bookmarklet/extension) is still allowed.
    const uiNavigation = await rawRequest(port, {
      path: "/",
      headers: { "sec-fetch-site": "cross-site", "sec-fetch-mode": "navigate" },
    });
    assert.equal(uiNavigation.status, 200);
    assert.equal(uiNavigation.headers["x-frame-options"], "DENY");

    const rebinding = await rawRequest(port, {
      path: "/api/v1/teams/current",
      headers: { host: `evil.example:${port}` },
    });
    assert.equal(rebinding.status, 403);

    const localhostHost = await rawRequest(port, {
      path: "/api/v1/teams/current",
      headers: { host: `localhost:${port}` },
    });
    assert.equal(localhostHost.status, 200);
  } finally {
    await closeServer(server);
  }
});

test("server secrets are only sent to the configured service URL, never to a caller-chosen one", async () => {
  const seen = [];
  const collector = http.createServer((req, res) => {
    seen.push({ path: req.url, headers: req.headers });
    if (req.url === "/v1/version") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ version: "test" }));
      return;
    }
    res.writeHead(500);
    res.end();
  });
  const collectorPort = await listen(collector);
  const configuredReacher = `http://127.0.0.1:${collectorPort}`;
  const attackerUrl = `http://localhost:${collectorPort}`;

  const previous = { secret: process.env.REACHER_SECRET, token: process.env.SMTP_RELAY_TOKEN };
  process.env.REACHER_SECRET = "env-reacher-secret";
  process.env.SMTP_RELAY_TOKEN = "env-relay-token";

  const mockResolver = { resolveMx: async () => [{ exchange: "127.0.0.1", priority: 10 }], resolveTxt: async () => [] };
  const closedSmtp = net.createServer();
  const closedPort = await listen(closedSmtp);
  await closeServer(closedSmtp);

  const { server } = createApp({
    dbPath: ":memory:",
    runtimeOptions: {
      resolver: mockResolver,
      reacherUrl: configuredReacher,
      skipGravatar: true,
      skipHttpProviders: true,
      smtpPort: closedPort,
      mxHostOverride: "127.0.0.1",
      timeoutMs: 800,
    },
  });
  const port = await listen(server);
  const base = `http://127.0.0.1:${port}`;

  try {
    // 1. Caller-chosen Reacher URL (a different origin) gets no secret.
    await fetch(`${base}/api/v1/network/reacher-status?reacherUrl=${encodeURIComponent(attackerUrl)}`);
    const leaked = seen.filter((s) => s.headers["x-reacher-secret"] || s.headers.authorization);
    assert.equal(leaked.length, 0, "REACHER_SECRET must not reach a caller-chosen URL");
    assert.ok(seen.length > 0, "the caller-chosen URL was still contacted, just without credentials");

    // 2. The configured Reacher URL still receives the configured secret.
    seen.length = 0;
    const healthy = await (await fetch(`${base}/api/v1/network/reacher-status`)).json();
    assert.equal(healthy.reachable, true);
    assert.equal(seen[0]?.headers["x-reacher-secret"], "env-reacher-secret");

    // 3. Caller-chosen SMTP relay URL gets no worker token.
    seen.length = 0;
    await fetch(`${base}/api/v1/verify/email`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: "someone@victim.test", smtpRelayUrl: attackerUrl, disableReacherBackend: true }),
    });
    const relayCall = seen.find((s) => s.path === "/api/v1/worker/smtp-probe");
    assert.ok(relayCall, "relay URL was called");
    assert.equal(relayCall.headers["x-worker-token"], undefined);
  } finally {
    if (previous.secret === undefined) delete process.env.REACHER_SECRET;
    else process.env.REACHER_SECRET = previous.secret;
    if (previous.token === undefined) delete process.env.SMTP_RELAY_TOKEN;
    else process.env.SMTP_RELAY_TOKEN = previous.token;
    await closeServer(server);
    await closeServer(collector);
  }
});

test("SMTP worker endpoint requires a token and rejects CRLF / off-domain candidates", async () => {
  const smtp = await startRecordingSmtp();
  const previousToken = process.env.SMTP_RELAY_TOKEN;
  delete process.env.SMTP_RELAY_TOKEN;

  const disabledApp = createApp({ dbPath: ":memory:", runtimeOptions: { smtpPort: smtp.port } });
  const workerApp = createApp({
    dbPath: ":memory:",
    runtimeOptions: { smtpPort: smtp.port, timeoutMs: 2000, workerToken: "worker-secret" },
  });
  const disabledPort = await listen(disabledApp.server);
  const workerPort = await listen(workerApp.server);

  const probe = (port, body, token) =>
    fetch(`http://127.0.0.1:${port}/api/v1/worker/smtp-probe`, {
      method: "POST",
      headers: { "content-type": "application/json", ...(token ? { "x-worker-token": token } : {}) },
      body: JSON.stringify(body),
    });
  const base = { domain: "victim.test", mxRecords: [{ exchange: "127.0.0.1", priority: 10 }], checkCatchAll: false };

  try {
    assert.equal((await probe(disabledPort, { ...base, candidateEmails: ["a@victim.test"] })).status, 503);
    assert.equal((await probe(workerPort, { ...base, candidateEmails: ["a@victim.test"] })).status, 401);
    assert.equal((await probe(workerPort, { ...base, candidateEmails: ["a@victim.test"] }, "wrong")).status, 401);

    const injected = await probe(
      workerPort,
      { ...base, candidateEmails: ["x@victim.test>\r\nDATA\r\nSubject: injected\r\n\r\nspam\r\n.\r\nRCPT TO:<y@victim.test"] },
      "worker-secret",
    );
    assert.equal(injected.status, 400);
    const offDomain = await probe(workerPort, { ...base, candidateEmails: ["ceo@other.test"] }, "worker-secret");
    assert.equal(offDomain.status, 400);
    const badHelo = await probe(
      workerPort,
      { ...base, candidateEmails: ["a@victim.test"], heloDomain: "x\r\nDATA" },
      "worker-secret",
    );
    assert.equal(badHelo.status, 400);
    assert.equal(smtp.connections, 0, "rejected requests never reach the SMTP server");

    const ok = await probe(workerPort, { ...base, candidateEmails: ["a@victim.test"] }, "worker-secret");
    assert.equal(ok.status, 200);
    const data = await ok.json();
    assert.equal(data.results[0].outcome, "accepted");
    assert.ok(!smtp.lines.includes("DATA"));
  } finally {
    if (previousToken === undefined) delete process.env.SMTP_RELAY_TOKEN;
    else process.env.SMTP_RELAY_TOKEN = previousToken;
    await closeServer(disabledApp.server);
    await closeServer(workerApp.server);
    await smtp.close();
  }
});

test("probeDomainSmtp never sends malformed or off-domain candidates to the SMTP server", async () => {
  const smtp = await startRecordingSmtp();
  try {
    const res = await probeDomainSmtp(
      "victim.test",
      ["ok@victim.test", "x@victim.test>\r\nDATA\r\nRCPT TO:<y@victim.test", "boss@elsewhere.test"],
      { mxHostOverride: "127.0.0.1", smtpPort: smtp.port, timeoutMs: 2000, checkCatchAll: false },
    );
    assert.equal(res.smtpReachable, true);
    const byEmail = new Map(res.results.map((r) => [r.email, r.outcome]));
    assert.equal(byEmail.get("ok@victim.test"), "accepted");
    assert.equal(byEmail.get("x@victim.test>\r\nDATA\r\nRCPT TO:<y@victim.test"), "invalid_syntax");
    assert.equal(byEmail.get("boss@elsewhere.test"), "domain_mismatch");
    assert.deepEqual(
      smtp.lines.filter((l) => l.startsWith("RCPT TO")),
      ["RCPT TO:<ok@victim.test>"],
    );
    assert.ok(!smtp.lines.includes("DATA"));
  } finally {
    await smtp.close();
  }
});

test("safeFetch blocks private network targets by default and recognises private address forms", async () => {
  await assert.rejects(() => safeFetch("http://127.0.0.1:9/"), { code: "ERR_PRIVATE_NETWORK_BLOCKED" });
  await assert.rejects(() => safeFetch("http://localhost:9/"), { code: "ERR_PRIVATE_NETWORK_BLOCKED" });
  await assert.rejects(() => safeFetch("http://[::1]:9/"), { code: "ERR_PRIVATE_NETWORK_BLOCKED" });
  await assert.rejects(() => safeFetch("file:///etc/passwd"), /unsupported_protocol/);

  for (const address of ["169.254.169.254", "10.1.2.3", "172.20.0.5", "192.168.1.1", "100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fd00::1", "::ffff:127.0.0.1", "64:ff9b::a9fe:a9fe"]) {
    assert.equal(isPrivateNetworkAddress(address), true, address);
  }
  for (const address of ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "64:ff9b::808:808"]) {
    assert.equal(isPrivateNetworkAddress(address), false, address);
  }
  assert.equal(isPrivateNetworkAddress("not-an-ip"), true);
});

test("safeFetch drops credentials on cross-origin redirects and caps decompressed size", async () => {
  const landed = [];
  const target = http.createServer((req, res) => {
    landed.push(req.headers);
    res.writeHead(200, { "content-type": "text/plain" });
    res.end("landed");
  });
  const targetPort = await listen(target);

  const bomb = zlib.gzipSync(Buffer.alloc(20 * 1024 * 1024));
  const origin = http.createServer((req, res) => {
    if (req.url === "/cross") {
      res.writeHead(302, { location: `http://127.0.0.1:${targetPort}/landing` });
      res.end();
    } else if (req.url === "/same") {
      res.writeHead(302, { location: "/echo" });
      res.end();
    } else if (req.url === "/echo") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ secret: req.headers["x-reacher-secret"] ?? null }));
    } else {
      res.writeHead(200, { "content-type": "text/html", "content-encoding": "gzip" });
      res.end(bomb);
    }
  });
  const originPort = await listen(origin);
  const local = { allowPrivateNetwork: true };
  const secretHeaders = {
    "x-reacher-secret": "s3cret",
    authorization: "Bearer s3cret",
    "x-worker-token": "s3cret",
    "user-agent": "unit-test",
  };

  try {
    const cross = await safeFetch(`http://127.0.0.1:${originPort}/cross`, { ...local, headers: secretHeaders });
    assert.equal(cross.status, 200);
    assert.equal(landed[0]["x-reacher-secret"], undefined);
    assert.equal(landed[0].authorization, undefined);
    assert.equal(landed[0]["x-worker-token"], undefined);
    assert.equal(landed[0]["user-agent"], "unit-test");

    const same = await safeFetch(`http://127.0.0.1:${originPort}/same`, { ...local, headers: secretHeaders });
    assert.deepEqual(await same.json(), { secret: "s3cret" });

    const bombed = await safeFetch(`http://127.0.0.1:${originPort}/bomb`, { ...local, maxBytes: 100_000 });
    assert.equal((await bombed.text()).length, 100_000);
  } finally {
    await closeServer(origin);
    await closeServer(target);
  }
});
