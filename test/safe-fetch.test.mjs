import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import zlib from "node:zlib";

import { safeFetch } from "../src/net/safeFetch.mjs";

// These tests talk to servers on 127.0.0.1, which safeFetch blocks unless explicitly allowed.
const local = { allowPrivateNetwork: true };

test("safeFetch handles gzip decoding, multi-value set-cookie, redirects, and LinkedIn 999 status", async () => {
  const srv = http.createServer((req, res) => {
    if (req.url === "/redirect") {
      res.writeHead(302, { Location: "/final-gzip" });
      res.end("redirecting...");
      return;
    }
    if (req.url === "/final-gzip") {
      const payload = zlib.gzipSync(Buffer.from(JSON.stringify({ ok: true, msg: "hello" })));
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Content-Encoding": "gzip",
        "Set-Cookie": ["AS=v=1&s=abc; Path=/", "B=xyz; Path=/"],
      });
      res.end(payload);
      return;
    }
    if (req.url === "/linkedin-999") {
      res.writeHead(999, { "Content-Type": "text/html" });
      res.end("<html>authwall</html>");
      return;
    }
    if (req.url === "/large") {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("A".repeat(32768));
      return;
    }
    res.writeHead(404);
    res.end("not found");
  });

  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const baseUrl = `http://127.0.0.1:${srv.address().port}`;

  try {
    const res1 = await safeFetch(`${baseUrl}/redirect`, { redirect: "follow", ...local });
    assert.equal(res1.status, 200);
    assert.equal(res1.ok, true);
    assert.equal(res1.redirected, true);
    assert.equal(res1.url, `${baseUrl}/final-gzip`);
    assert.deepEqual(await res1.json(), { ok: true, msg: "hello" });
    assert.equal(res1.headers.getSetCookie().length, 2);

    const manual = await safeFetch(`${baseUrl}/redirect`, { redirect: "manual", ...local });
    assert.equal(manual.status, 302);
    assert.equal(manual.headers.get("location"), "/final-gzip");

    const li999 = await safeFetch(`${baseUrl}/linkedin-999`, local);
    assert.equal(li999.status, 999);
    assert.equal(li999.ok, false);

    const bounded = await safeFetch(`${baseUrl}/large`, { maxBytes: 512, ...local });
    assert.equal(bounded.status, 200);
    const boundedText = await bounded.text();
    assert.equal(boundedText.length, 512);
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test("safeFetch rejects cleanly inside try/catch when remote closes socket mid-stream or times out", async () => {
  const sockets = new Set();
  const srv = net.createServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.on("data", (buf) => {
      const reqText = buf.toString("utf8");
      if (reqText.includes("GET /drop-midstream")) {
        socket.write("HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\npartial-chunk");
        setTimeout(() => socket.destroy(), 15);
      }
      // `/hang` intentionally never replies to verify AbortSignal.timeout cleanup.
    });
  });

  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const baseUrl = `http://127.0.0.1:${srv.address().port}`;

  try {
    await assert.rejects(() => safeFetch(`${baseUrl}/drop-midstream`, local), /aborted|remote_socket_closed|ECONNRESET/);
    await assert.rejects(() => safeFetch(`${baseUrl}/hang`, { signal: AbortSignal.timeout(80), ...local }), { name: "TimeoutError" });
  } finally {
    for (const s of sockets) s.destroy();
    await new Promise((r) => srv.close(r));
  }
});
