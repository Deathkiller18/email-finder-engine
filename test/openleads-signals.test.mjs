import test from "node:test";
import assert from "node:assert/strict";
import net from "node:net";

import { createApp } from "../src/server.mjs";
import { hashEmail, normalizePersonName } from "../src/domain/emailClassify.mjs";
import { extractStructuredSiblingSamples, searchGitHubUserByName } from "../src/discovery/osint.mjs";
import { parsePatternImportCsv } from "../src/discovery/patternImport.mjs";
import { findGravatarMatch, hasGravatar } from "../src/verification/gravatar.mjs";
import { assessEmailSignals } from "../src/verification/score.mjs";
import { inspectDomainDns, parseDohMx, parseDohTxt } from "../src/verification/smtpVerifier.mjs";

async function getClosedTcpPort() {
  const srv = net.createServer();
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const { port } = srv.address();
  await new Promise((r) => srv.close(r));
  return port;
}

test("normalizePersonName handles European transliterations cleanly", () => {
  assert.equal(normalizePersonName({ fullName: "Thomas Weiß" }).last, "weiss");
  assert.equal(normalizePersonName({ fullName: "Søren Lindqvist" }).first, "soren");
  assert.equal(normalizePersonName({ fullName: "Łukasz Nowak" }).first, "lukasz");
  assert.equal(normalizePersonName({ fullName: "Ægir Magnússon" }).first, "aegir");
  assert.equal(normalizePersonName({ fullName: "Đorđe Petrović" }).first, "dorde");
});

test("parseDohMx, parseDohTxt, and Dual DoH inspectDomainDns check agreement and DMARC policy", async () => {
  const googleMx = {
    Status: 0,
    Answer: [
      { type: 15, data: "10 aspmx.l.google.com." },
      { type: 15, data: "20 alt1.aspmx.l.google.com." },
    ],
  };
  const cfMx = {
    Status: 0,
    Answer: [
      { type: 15, data: "20 ALT1.ASPMX.L.GOOGLE.COM." },
      { type: 15, data: "10 ASPMX.L.GOOGLE.COM." },
    ],
  };

  assert.equal(parseDohMx(googleMx).status, "ok");
  assert.equal(parseDohMx({ Status: 3 }).status, "nxdomain");
  assert.deepEqual(parseDohTxt({ Status: 0, Answer: [{ type: 16, data: '"v=DMARC1; p=reject; pct=100"' }] }), [
    "v=DMARC1; p=reject; pct=100",
  ]);

  const mockFetch = async (url) => {
    if (url.startsWith("https://dns.google/resolve?name=dual-agree.test&type=MX")) {
      return Response.json(googleMx);
    }
    if (url.startsWith("https://cloudflare-dns.com/dns-query?name=dual-agree.test&type=MX")) {
      return Response.json(cfMx);
    }
    if (url.startsWith("https://dns.google/resolve?name=dual-agree.test&type=TXT")) {
      return Response.json({ Status: 0, Answer: [{ type: 16, data: '"v=spf1 include:_spf.google.com ~all"' }] });
    }
    if (url.startsWith("https://dns.google/resolve?name=_dmarc.dual-agree.test&type=TXT")) {
      return Response.json({ Status: 0, Answer: [{ type: 16, data: '"v=DMARC1; p=reject;"' }] });
    }
    return new Response("Not found", { status: 404 });
  };

  const dnsInfo = await inspectDomainDns("dual-agree.test", { fetchFn: mockFetch, timeoutMs: 1500 });
  assert.equal(dnsInfo.hasMx, true);
  assert.equal(dnsInfo.mxProvider, "google_workspace");
  assert.equal(dnsInfo.mxResolversOk, 2);
  assert.equal(dnsInfo.mxAgreement, true);
  assert.equal(dnsInfo.hasSpf, true);
  assert.equal(dnsInfo.hasDmarc, true);
  assert.equal(dnsInfo.dmarcPolicy, "reject");

  const errDns = await inspectDomainDns("broken.test", {
    resolver: {
      resolveMx: async () => {
        throw Object.assign(new Error("timed out"), { code: "ETIMEOUT" });
      },
      resolveTxt: async () => [],
    },
  });
  assert.equal(errDns.hasMx, false);
  assert.equal(errDns.mxUnknown, true);
});

test("hasGravatar and findGravatarMatch probe without Port 25 and tolerate errors", async () => {
  const hitMd5 = hashEmail("s.gupta@gravatar-co.test").email_md5;
  const mockFetch = async (url) => {
    if (url.includes(hitMd5)) return new Response("ok", { status: 200 });
    if (url.includes("err")) throw new Error("network reset");
    return new Response("not found", { status: 404 });
  };

  assert.equal(await hasGravatar("s.gupta@gravatar-co.test", { fetchFn: mockFetch }), true);
  assert.equal(await hasGravatar("nobody@gravatar-co.test", { fetchFn: mockFetch }), false);
  assert.equal(await hasGravatar("", { fetchFn: mockFetch }), null);

  const batch = await findGravatarMatch(
    ["shreya.gupta@gravatar-co.test", "s.gupta@gravatar-co.test", "sgupta@gravatar-co.test"],
    { fetchFn: mockFetch },
  );
  assert.equal(batch.matchedEmail, "s.gupta@gravatar-co.test");
  assert.equal(batch.probedCount, 3);
  assert.equal(batch.outcomes.get("s.gupta@gravatar-co.test"), true);
});

test("extractStructuredSiblingSamples filters role accounts and extracts first/last pairs", () => {
  const samples = extractStructuredSiblingSamples([
    { localPart: "info", email: "info@acme.test", is_role: true },
    { localPart: "press.team", email: "press.team@acme.test", is_role: false },
    { localPart: "sales2026", email: "sales2026@acme.test", is_role: false },
    { localPart: "sarah.jones", email: "sarah.jones@acme.test", is_role: false },
    { localPart: "a_lovelace", email: "a_lovelace@acme.test", is_role: false },
  ]);
  assert.deepEqual(
    samples.map((s) => ({ firstName: s.firstName, lastName: s.lastName, email: s.email })),
    [
      { firstName: "sarah", lastName: "jones", email: "sarah.jones@acme.test" },
      { firstName: "a", lastName: "lovelace", email: "a_lovelace@acme.test" },
    ],
  );
});

test("searchGitHubUserByName finds public profile and commit emails without explicit username", async () => {
  const mockFetch = async (url) => {
    if (url.startsWith("https://api.github.com/search/users?")) {
      return Response.json({ total_count: 1, items: [{ login: "priya-dev" }] });
    }
    if (url === "https://api.github.com/users/priya-dev") {
      return Response.json({
        login: "priya-dev",
        name: "Priya Nair",
        company: "GHCo Inc",
        email: "priya.nair@ghco.test",
      });
    }
    if (url.startsWith("https://api.github.com/users/priya-dev/events/public")) {
      return Response.json([
        {
          type: "PushEvent",
          payload: { commits: [{ author: { email: "priya.personal@gmail.com" } }] },
        },
      ]);
    }
    return new Response("Not found", { status: 404 });
  };

  const res = await searchGitHubUserByName(
    { fullName: "Priya Nair", companyName: "GHCo", targetDomain: "ghco.test" },
    { fetchFn: mockFetch },
  );
  assert.equal(res.username, "priya-dev");
  assert.equal(res.workEmails[0]?.email, "priya.nair@ghco.test");
  assert.equal(res.personalEmails[0]?.email, "priya.personal@gmail.com");

  const acronymFetch = async (url) => {
    if (url.startsWith("https://api.github.com/search/users?")) {
      return Response.json({ total_count: 1, items: [{ login: "kavya-tcs" }] });
    }
    if (url === "https://api.github.com/users/kavya-tcs") {
      return Response.json({
        login: "kavya-tcs",
        name: "Kavya Raman",
        company: "TCS",
        bio: "Software Engineer @ TCS",
        email: null,
      });
    }
    if (url.startsWith("https://api.github.com/users/kavya-tcs/events/public")) {
      return Response.json([
        { payload: { commits: [{ author: { email: "kavya.raman@tcs.test" } }] } },
      ]);
    }
    return new Response("Not found", { status: 404 });
  };
  const acronymRes = await searchGitHubUserByName(
    { fullName: "Kavya Raman", companyName: "Tata Consultancy Services", targetDomain: "tcs.test" },
    { fetchFn: acronymFetch },
  );
  assert.equal(acronymRes.username, "kavya-tcs");
  assert.equal(acronymRes.workEmails[0]?.email, "kavya.raman@tcs.test");
});

test("assessEmailSignals calibrates Port-25-free tiers, penalties, and catch-all caps honestly", () => {
  const gt = assessEmailSignals({ mxExists: true, groundtruthExact: true, roleAccount: true });
  assert.equal(gt.tier, "safe");
  assert.equal(gt.email_status, "verified");
  assert.equal(gt.score, 98);

  const blockedHealthy = assessEmailSignals({
    mxExists: true,
    mxResolversOk: 2,
    mxAgreement: true,
    mxProvider: "google_workspace",
    spfPresent: true,
    dmarcPresent: true,
    dmarcPolicy: "reject",
    port25Blocked: true,
    commonPattern: true,
  });
  assert.equal(blockedHealthy.tier, "risky");
  assert.equal(blockedHealthy.email_status, "extrapolated");
  assert.equal(blockedHealthy.score, 64);

  const catchAll = assessEmailSignals({
    mxExists: true,
    catchAll: true,
    commonPattern: true,
    gravatarHit: true,
  });
  assert.equal(catchAll.tier, "risky");
  assert.equal(catchAll.email_status, "extrapolated");
  assert.ok(catchAll.score <= 54);

  const roleDown = assessEmailSignals({
    mxExists: true,
    smtpVerified: true,
    roleAccount: true,
  });
  assert.equal(roleDown.tier, "risky");
  assert.equal(roleDown.email_status, "extrapolated");

  const disposable = assessEmailSignals({ mxExists: true, disposable: true });
  assert.equal(disposable.tier, "bad");
  assert.equal(disposable.email_status, "unavailable");
});

test("End-to-end Port-25-blocked discovery: Gravatar promotion, security.txt sibling learning, and CSV pattern import", async () => {
  const closedPort = await getClosedTcpPort();
  const gravatarHitMd5 = hashEmail("s.gupta@gravatar-co.test").email_md5;

  const mockFetch = async (url) => {
    if (url.includes(gravatarHitMd5)) {
      return new Response("avatar", { status: 200 });
    }
    if (url === "https://sib-learn.test/.well-known/security.txt") {
      return new Response("Contact: mailto:sarah.jones@sib-learn.test\nContact: mailto:security@sib-learn.test\n", {
        status: 200,
        headers: { "content-type": "text/plain" },
      });
    }
    if (url.startsWith("https://api.github.com/search/users?")) {
      return Response.json({ total_count: 1, items: [{ login: "priya-dev" }] });
    }
    if (url === "https://api.github.com/users/priya-dev") {
      return Response.json({
        login: "priya-dev",
        name: "Priya Nair",
        company: "GHCo",
        email: "priya.nair@ghco.test",
      });
    }
    if (url.startsWith("https://api.github.com/users/priya-dev/events/public")) {
      return Response.json([
        { payload: { commits: [{ author: { email: "priya.dev@gmail.com" } }] } },
      ]);
    }
    return new Response("Not Found", { status: 404 });
  };

  const mockDnsResolver = {
    resolveMx: async () => [{ exchange: "aspmx.l.google.com", priority: 10 }],
    resolveTxt: async (host) =>
      host.startsWith("_dmarc.")
        ? [["v=DMARC1; p=reject;"]]
        : [["v=spf1 include:_spf.google.com ~all"]],
  };

  const { server } = createApp({
    dbPath: ":memory:",
    runtimeOptions: {
      fetchFn: mockFetch,
      resolver: mockDnsResolver,
      smtpPort: closedPort,
      mxHostOverride: "127.0.0.1",
      timeoutMs: 1200,
    },
  });

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    // 1. Gravatar promotes `{f}.{last}` to verified/safe despite closed SMTP port, and teaches the pattern.
    const gravRes = await fetch(`${baseUrl}/api/v1/discover/email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        firstName: "Shreya",
        lastName: "Gupta",
        domain: "gravatar-co.test",
        enableWebsiteOsint: false,
        enableGitHubOsint: false,
        enableSmtp: true,
      }),
    });
    assert.equal(gravRes.status, 200);
    const gravData = await gravRes.json();
    assert.equal(gravData.contact.email, "s.gupta@gravatar-co.test");
    assert.equal(gravData.contact.email_status, "verified");
    assert.equal(gravData.contact.primary_email_source, "gravatar_verified");
    assert.equal(gravData.assessment.tier, "safe");
    assert.equal(gravData.contact.account.inferred_pattern, "{f}.{last}");

    // 2. Sibling learning from `/.well-known/security.txt` upgrades target guess to `safe` (observedPattern).
    const sibRes = await fetch(`${baseUrl}/api/v1/discover/email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        firstName: "Arjun",
        lastName: "Mehta",
        domain: "sib-learn.test",
        enableWebsiteOsint: true,
        enableGitHubOsint: false,
        enableSmtp: true,
      }),
    });
    assert.equal(sibRes.status, 200);
    const sibData = await sibRes.json();
    assert.equal(sibData.contact.email, "arjun.mehta@sib-learn.test");
    assert.equal(sibData.contact.email_status, "extrapolated");
    assert.equal(sibData.assessment.tier, "safe");
    assert.equal(sibData.trace.inferredPattern.pattern, "{first}.{last}");
    assert.equal(sibData.trace.inferredPattern.observed, true);
    assert.equal(sibData.trace.osintWebsite.siblingSamplesCount, 1);

    // 3. Keyless GitHub search (no githubUsername passed) discovers both work + personal emails.
    const ghRes = await fetch(`${baseUrl}/api/v1/discover/email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        fullName: "Priya Nair",
        domain: "ghco.test",
        companyName: "GHCo",
        enableWebsiteOsint: false,
        enableGitHubOsint: true,
        enableSmtp: false,
      }),
    });
    assert.equal(ghRes.status, 200);
    const ghData = await ghRes.json();
    assert.equal(ghData.contact.email, "priya.nair@ghco.test");
    assert.equal(ghData.contact.secondary_email, "priya.dev@gmail.com");
    assert.equal(ghData.contact.github_username, "priya-dev");
    assert.equal(ghData.contact.email_status, "verified");
    assert.equal(ghData.trace.osintGitHub.searchedByName, true);

    // 4. Bulk CSV pattern + observed contact import via POST /api/v1/patterns/import.
    const sampleCsv = [
      "domain,format",
      "notion-like.test,first.last",
      "karan.rao@seedco.test,Karan,Rao",
      "info@seedco.test,Info,Team",
    ].join("\n");
    assert.equal(parsePatternImportCsv(sampleCsv).length, 3);

    const importRes = await fetch(`${baseUrl}/api/v1/patterns/import`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ csv: sampleCsv }),
    });
    assert.equal(importRes.status, 200);
    const importData = await importRes.json();
    assert.equal(importData.importedFormats, 1);
    assert.equal(importData.importedContacts, 1);
    assert.equal(importData.skippedCount, 1);

    const seedRes = await fetch(`${baseUrl}/api/v1/discover/email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        firstName: "Meera",
        lastName: "Nair",
        domain: "seedco.test",
        enableWebsiteOsint: false,
        enableGitHubOsint: false,
        enableSmtp: false,
      }),
    });
    const seedData = await seedRes.json();
    assert.equal(seedData.contact.email, "meera.nair@seedco.test");
    assert.equal(seedData.assessment.tier, "safe");
    assert.equal(seedData.trace.inferredPattern.observed, true);

    const formatOnlyRes = await fetch(`${baseUrl}/api/v1/discover/email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        firstName: "Meera",
        lastName: "Nair",
        domain: "notion-like.test",
        enableWebsiteOsint: false,
        enableGitHubOsint: false,
        enableSmtp: false,
      }),
    });
    const formatOnlyData = await formatOnlyRes.json();
    assert.equal(formatOnlyData.contact.email, "meera.nair@notion-like.test");
    assert.equal(formatOnlyData.assessment.tier, "risky");
    assert.equal(formatOnlyData.trace.inferredPattern.imported, true);

    // 5. Subsequent person at `gravatar-co.test` inherits `{f}.{last}` learned from Gravatar hit.
    const nextGravRes = await fetch(`${baseUrl}/api/v1/discover/email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        firstName: "Rohan",
        lastName: "Sharma",
        domain: "gravatar-co.test",
        enableWebsiteOsint: false,
        enableGitHubOsint: false,
        enableSmtp: false,
      }),
    });
    const nextGravData = await nextGravRes.json();
    assert.equal(nextGravData.contact.email, "r.sharma@gravatar-co.test");
    assert.equal(nextGravData.trace.inferredPattern.observed, true);
    assert.equal(nextGravData.assessment.tier, "safe");

    // 6. Single-email verifier combines Gravatar + closed SMTP into verified/safe + reasons.
    const verifyRes = await fetch(`${baseUrl}/api/v1/verify/email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "s.gupta@gravatar-co.test" }),
    });
    assert.equal(verifyRes.status, 200);
    const verifyData = await verifyRes.json();
    assert.equal(verifyData.verification.gravatarHit, true);
    assert.equal(verifyData.verification.email_status, "verified");
    assert.equal(verifyData.verification.tier, "safe");
    assert.ok(Array.isArray(verifyData.verification.reasons) && verifyData.verification.reasons.length >= 2);
    // 7. Unverified blind pattern guesses never self-poison future lookups as a "learned" pattern.
    const blindFirstRes = await fetch(`${baseUrl}/api/v1/discover/email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        firstName: "Asha",
        lastName: "Verma",
        domain: "unconfirmed.test",
        enableWebsiteOsint: false,
        enableGitHubOsint: false,
        enableSmtp: false,
      }),
    });
    const blindFirst = await blindFirstRes.json();
    assert.equal(blindFirst.trace.inferredPattern.pattern, null);

    const blindSecondRes = await fetch(`${baseUrl}/api/v1/discover/email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        firstName: "Dev",
        lastName: "Patel",
        domain: "unconfirmed.test",
        enableWebsiteOsint: false,
        enableGitHubOsint: false,
        enableSmtp: false,
      }),
    });
    const blindSecond = await blindSecondRes.json();
    assert.equal(blindSecond.trace.inferredPattern.pattern, null);
  } finally {
    await new Promise((r) => server.close(r));
  }
});
