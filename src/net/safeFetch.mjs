import dns from "node:dns";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import zlib from "node:zlib";

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const BODYLESS_STATUSES = new Set([204, 205, 304]);

// Only these request headers survive a redirect to a different origin. Everything else
// (Authorization, Cookie, x-reacher-secret, x-worker-token, ...) is dropped so credentials
// meant for one service are never replayed to wherever that service redirects.
const CROSS_ORIGIN_SAFE_HEADERS = new Set([
  "accept",
  "accept-encoding",
  "accept-language",
  "connection",
  "content-type",
  "user-agent",
]);

// Loopback, private, link-local (incl. cloud metadata 169.254.169.254), CGNAT, multicast,
// documentation and reserved ranges. Crawled/OSINT URLs must never reach these.
const PRIVATE_NETWORK_BLOCKLIST = (() => {
  const list = new net.BlockList();
  const ipv4 = [
    ["0.0.0.0", 8],
    ["10.0.0.0", 8],
    ["100.64.0.0", 10],
    ["127.0.0.0", 8],
    ["169.254.0.0", 16],
    ["172.16.0.0", 12],
    ["192.0.0.0", 24],
    ["192.0.2.0", 24],
    ["192.88.99.0", 24],
    ["192.168.0.0", 16],
    ["198.18.0.0", 15],
    ["198.51.100.0", 24],
    ["203.0.113.0", 24],
    ["224.0.0.0", 4],
    ["240.0.0.0", 4],
  ];
  const ipv6 = [
    ["::", 96],
    ["100::", 64],
    ["2001:db8::", 32],
    ["fc00::", 7],
    ["fe80::", 10],
    ["fec0::", 10],
    ["ff00::", 8],
  ];
  for (const [addr, prefix] of ipv4) list.addSubnet(addr, prefix, "ipv4");
  for (const [addr, prefix] of ipv6) list.addSubnet(addr, prefix, "ipv6");
  return list;
})();

/**
 * Extract the IPv4 address embedded in a NAT64 (`64:ff9b::/96`) IPv6 address.
 * @param {string} ipv6
 * @returns {string | null}
 */
function nat64EmbeddedIpv4(ipv6) {
  let normalized;
  try {
    normalized = new URL(`http://[${ipv6}]/`).hostname.slice(1, -1);
  } catch {
    return null;
  }
  if (!normalized.startsWith("64:ff9b::")) return null;
  const groups = normalized.slice("64:ff9b::".length).split(":").filter(Boolean);
  if (groups.length > 2) return null;
  while (groups.length < 2) groups.unshift("0");
  const hi = Number.parseInt(groups[0], 16);
  const lo = Number.parseInt(groups[1], 16);
  return `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
}

/**
 * True when an IP address is loopback / private / link-local / otherwise not publicly routable.
 * Non-IP input is treated as unsafe.
 * @param {string} address
 */
export function isPrivateNetworkAddress(address) {
  let ip = String(address ?? "").trim().replace(/^\[|\]$/g, "");
  const zoneIdx = ip.indexOf("%");
  if (zoneIdx !== -1) ip = ip.slice(0, zoneIdx);
  const family = net.isIP(ip);
  if (family === 4) return PRIVATE_NETWORK_BLOCKLIST.check(ip, "ipv4");
  if (family === 6) {
    const embedded = nat64EmbeddedIpv4(ip);
    if (embedded) return PRIVATE_NETWORK_BLOCKLIST.check(embedded, "ipv4");
    return PRIVATE_NETWORK_BLOCKLIST.check(ip, "ipv6");
  }
  return true;
}

function privateNetworkError(hostname, address) {
  return Object.assign(new Error(`blocked_private_network_address: ${hostname} -> ${address}`), {
    code: "ERR_PRIVATE_NETWORK_BLOCKED",
  });
}

/**
 * `dns.lookup` replacement that refuses hostnames resolving to private addresses. Passed to
 * `http.request({ lookup })` so the validated IP is the one actually connected to (no DNS rebinding gap).
 */
function publicOnlyLookup(hostname, options, callback) {
  const lookupOptions = typeof options === "object" && options !== null ? options : {};
  dns.lookup(hostname, { ...lookupOptions, all: true }, (err, addresses) => {
    if (err) {
      callback(err);
      return;
    }
    const list = Array.isArray(addresses) ? addresses : [];
    if (list.length === 0) {
      callback(Object.assign(new Error(`getaddrinfo ENOTFOUND ${hostname}`), { code: "ENOTFOUND" }));
      return;
    }
    const blocked = list.find((entry) => isPrivateNetworkAddress(entry.address));
    if (blocked) {
      callback(privateNetworkError(hostname, blocked.address));
      return;
    }
    if (lookupOptions.all) {
      callback(null, list);
    } else {
      callback(null, list[0].address, list[0].family);
    }
  });
}

/**
 * Decompress a response body without ever producing more than `maxOutputBytes`
 * (guards against gzip/brotli "decompression bombs"). Truncated or misreported
 * encodings keep whatever decoded cleanly, falling back to the raw bytes.
 */
function decodePayload(buffer, contentEncoding, maxOutputBytes) {
  if (!buffer || buffer.length === 0) return Promise.resolve(buffer);
  const enc = String(contentEncoding ?? "").trim().toLowerCase();
  if (!enc || enc === "identity") return Promise.resolve(buffer);

  let decoder;
  if (enc.includes("gzip")) {
    decoder = zlib.createGunzip({ finishFlush: zlib.constants.Z_SYNC_FLUSH });
  } else if (enc.includes("br")) {
    decoder = zlib.createBrotliDecompress({ finishFlush: zlib.constants.BROTLI_OPERATION_FLUSH });
  } else if (enc.includes("deflate")) {
    decoder = zlib.createInflate({ finishFlush: zlib.constants.Z_SYNC_FLUSH });
  } else if (enc.includes("zstd") && typeof zlib.createZstdDecompress === "function") {
    decoder = zlib.createZstdDecompress();
  } else {
    return Promise.resolve(buffer);
  }

  return new Promise((resolve) => {
    const chunks = [];
    let total = 0;
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      resolve(total > 0 ? Buffer.concat(chunks, total) : buffer);
    };
    decoder.on("data", (chunk) => {
      if (done) return;
      const remaining = maxOutputBytes - total;
      if (chunk.length >= remaining) {
        chunks.push(chunk.subarray(0, remaining));
        total += remaining;
        finish();
        decoder.destroy();
        return;
      }
      chunks.push(chunk);
      total += chunk.length;
    });
    decoder.on("end", finish);
    decoder.on("error", finish);
    decoder.on("close", finish);
    decoder.end(buffer);
  });
}

function buildWebHeaders(rawHeaders) {
  const headers = new Headers();
  for (const [key, val] of Object.entries(rawHeaders ?? {})) {
    if (val === undefined) continue;
    if (Array.isArray(val)) {
      for (const item of val) {
        headers.append(key, String(item));
      }
    } else {
      headers.set(key, String(val));
    }
  }
  return headers;
}

/**
 * Safely cancel/drain a Fetch Response body when a caller skips reading `.text()`/`.json()`
 * (prevents dangling HTTP/2 streams when custom fetch implementations are used).
 * @param {any} response
 */
export async function cancelResponseBody(response) {
  try {
    await response?.body?.cancel?.();
  } catch {
    // Ignore cancellation errors on already-closed streams.
  }
}

function singleHttp1Request(urlString, options, maxBytes, fallbackTimeoutMs) {
  return new Promise((resolve, reject) => {
    const parsedUrl = new URL(urlString);
    if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
      reject(new TypeError(`unsupported_protocol: ${parsedUrl.protocol}`));
      return;
    }
    const allowPrivateNetwork = Boolean(options.allowPrivateNetwork);
    const literalHost = parsedUrl.hostname.replace(/^\[|\]$/g, "");
    if (!allowPrivateNetwork && net.isIP(literalHost) && isPrivateNetworkAddress(literalHost)) {
      reject(privateNetworkError(parsedUrl.hostname, literalHost));
      return;
    }

    const transport = parsedUrl.protocol === "https:" ? https : http;
    const method = String(options.method ?? "GET").toUpperCase();
    const signal = options.signal;

    if (signal?.aborted) {
      reject(signal.reason || new DOMException("The operation was aborted", "AbortError"));
      return;
    }

    const reqHeaders = new Headers(options.headers ?? {});
    if (!reqHeaders.has("accept-encoding")) {
      reqHeaders.set("accept-encoding", "gzip, deflate, br");
    }
    if (!reqHeaders.has("connection")) {
      reqHeaders.set("connection", "close");
    }

    const headersObj = {};
    for (const [k, v] of reqHeaders.entries()) {
      headersObj[k] = v;
    }

    let settled = false;
    let req = null;
    let resRef = null;

    const cleanup = () => {
      if (signal && onAbort) {
        signal.removeEventListener("abort", onAbort);
      }
    };

    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      resRef?.destroy?.();
      req?.destroy?.();
      reject(err);
    };

    const onAbort = () => {
      const reason = signal?.reason;
      const err =
        reason instanceof Error
          ? reason
          : new DOMException(String(reason || "Aborted"), "AbortError");
      fail(err);
    };

    if (signal) {
      signal.addEventListener("abort", onAbort, { once: true });
    }

    req = transport.request(
      parsedUrl,
      {
        method,
        headers: headersObj,
        timeout: fallbackTimeoutMs,
        ...(allowPrivateNetwork ? {} : { lookup: publicOnlyLookup }),
      },
      (res) => {
        resRef = res;
        const statusCode = Number(res.statusCode ?? 0);
        const rawHeaders = res.headers ?? {};

        res.on("error", (err) => fail(err));

        if (method === "HEAD" || BODYLESS_STATUSES.has(statusCode) || REDIRECT_STATUSES.has(statusCode)) {
          if (REDIRECT_STATUSES.has(statusCode)) res.destroy();
          else res.resume();
          if (settled) return;
          settled = true;
          cleanup();
          resolve({
            status: statusCode,
            statusText: res.statusMessage || "",
            rawHeaders,
            url: urlString,
            bodyBuffer: Buffer.alloc(0),
          });
          return;
        }

        const chunks = [];
        let total = 0;
        let truncated = false;

        res.on("data", (chunk) => {
          if (settled || truncated) return;
          const remaining = maxBytes - total;
          if (remaining <= 0) {
            truncated = true;
            res.destroy();
            return;
          }
          if (chunk.length > remaining) {
            chunks.push(chunk.subarray(0, remaining));
            total += remaining;
            truncated = true;
            res.destroy();
          } else {
            chunks.push(chunk);
            total += chunk.length;
          }
        });

        res.on("end", () => {
          if (settled) return;
          settled = true;
          cleanup();
          resolve({
            status: statusCode,
            statusText: res.statusMessage || "",
            rawHeaders,
            url: urlString,
            bodyBuffer: Buffer.concat(chunks),
          });
        });

        res.on("close", () => {
          if (settled) return;
          // If server truncated gracefully after sending bounded bytes, return what we collected.
          if (truncated && chunks.length > 0) {
            settled = true;
            cleanup();
            resolve({
              status: statusCode,
              statusText: res.statusMessage || "",
              rawHeaders,
              url: urlString,
              bodyBuffer: Buffer.concat(chunks),
            });
            return;
          }
          fail(new Error("remote_socket_closed"));
        });
      },
    );

    req.on("timeout", () => {
      fail(Object.assign(new DOMException("Request timed out", "TimeoutError"), { code: "ETIMEDOUT" }));
    });
    req.on("error", (err) => fail(err));

    if (options.body !== undefined && options.body !== null && method !== "GET" && method !== "HEAD") {
      req.write(options.body instanceof URLSearchParams ? options.body.toString() : options.body);
    }
    req.end();
  });
}

/**
 * Crash-proof HTTP/1.1 Fetch-compatible wrapper over `node:http` and `node:https`.
 * Avoids Node 26 / Undici 8 HTTP/2 `TLSSocket.onHttp2SocketEnd` unhandled stream crashes
 * when CDNs close sockets on IPv6/NAT64, closes connections cleanly (`Connection: close`),
 * bounds both downloaded and decompressed bytes, and decodes gzip/deflate/br/zstd natively.
 *
 * SSRF protection: by default only public internet addresses are reachable (checked on every
 * redirect hop, at connect time). Pass `allowPrivateNetwork: true` only for operator-configured
 * service endpoints (e.g. a self-hosted Reacher on localhost or a private SMTP worker).
 *
 * @param {string | URL} inputUrl
 * @param {{
 *   method?: string,
 *   headers?: Headers | Record<string, string>,
 *   body?: string | Buffer,
 *   redirect?: "follow" | "manual" | "error",
 *   signal?: AbortSignal,
 *   timeoutMs?: number,
 *   maxBytes?: number,
 *   maxRedirects?: number,
 *   allowPrivateNetwork?: boolean,
 * }} [options]
 */
export async function safeFetch(inputUrl, options = {}) {
  const redirectMode = options.redirect ?? "follow";
  const maxRedirects = options.maxRedirects ?? 6;
  const maxBytes = options.maxBytes ?? 1_500_000;
  const fallbackTimeoutMs = options.timeoutMs ?? 8000;

  let currentUrl = String(inputUrl);
  let currentMethod = String(options.method ?? "GET").toUpperCase();
  let currentBody = options.body;
  let currentHeaders = new Headers(options.headers ?? {});
  let hopCount = 0;

  while (true) {
    const raw = await singleHttp1Request(
      currentUrl,
      {
        ...options,
        method: currentMethod,
        headers: currentHeaders,
        body: currentBody,
      },
      maxBytes,
      fallbackTimeoutMs,
    );

    if (REDIRECT_STATUSES.has(raw.status) && raw.rawHeaders.location) {
      if (redirectMode === "error") {
        throw new TypeError(`Unexpected redirect (${raw.status}) from ${currentUrl}`);
      }
      if (redirectMode === "follow" && hopCount < maxRedirects) {
        const nextUrl = new URL(String(raw.rawHeaders.location), currentUrl).toString();
        const prevOrigin = new URL(currentUrl).origin;
        const nextOrigin = new URL(nextUrl).origin;
        if (prevOrigin !== nextOrigin) {
          for (const key of [...currentHeaders.keys()]) {
            if (!CROSS_ORIGIN_SAFE_HEADERS.has(key)) currentHeaders.delete(key);
          }
        }
        if (raw.status === 303 || ((raw.status === 301 || raw.status === 302) && currentMethod === "POST")) {
          currentMethod = "GET";
          currentBody = undefined;
          currentHeaders.delete("content-length");
          currentHeaders.delete("content-type");
        }
        currentUrl = nextUrl;
        hopCount += 1;
        continue;
      }
    }

    const headers = buildWebHeaders(raw.rawHeaders);
    const decoded = await decodePayload(raw.bodyBuffer, headers.get("content-encoding"), maxBytes);

    return {
      status: raw.status,
      statusText: raw.statusText,
      ok: raw.status >= 200 && raw.status < 300,
      url: raw.url,
      redirected: hopCount > 0,
      headers,
      body: {
        async cancel() {},
      },
      async arrayBuffer() {
        return decoded.buffer.slice(decoded.byteOffset, decoded.byteOffset + decoded.byteLength);
      },
      async text() {
        return decoded.toString("utf8");
      },
      async json() {
        return JSON.parse(decoded.toString("utf8"));
      },
    };
  }
}
