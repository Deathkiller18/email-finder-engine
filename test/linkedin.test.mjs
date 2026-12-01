import test from "node:test";
import assert from "node:assert/strict";
import net from "node:net";

import { openDatabase } from "../src/db.mjs";
import {
  generateCompanyDomainCandidates,
  resolveCompanyDomain,
} from "../src/discovery/domainResolver.mjs";
import {
  parseLinkedInProfileHtml,
  parseLinkedInProfileUrl,
  parseLinkedInSnippetText,
} from "../src/discovery/linkedin.mjs";
import { crawlCompanyWebsite } from "../src/discovery/osint.mjs";
import { createApp } from "../src/server.mjs";

async function startMockSmtp() {
  const sockets = new Set();
  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => { });
    let buf = "";
    socket.setEncoding("utf8");
    socket.write("220 mock.local ESMTP\r\n");
    socket.on("data", (chunk) => {
      buf += chunk;
      let idx;
      while ((idx = buf.indexOf("\n")) !== -1) {
        const line = buf.slice(0, idx).replace(/\r$/, "");
        buf = buf.slice(idx + 1);
        const upper = line.toUpperCase();
        if (upper.startsWith("EHLO ")) socket.write("250-mock.local\r\n250 OK\r\n");
        else if (upper.startsWith("MAIL FROM:") || upper === "RSET") socket.write("250 OK\r\n");
        else if (upper === "QUIT") {
          socket.write("221 Bye\r\n");
          socket.end();
        } else if (upper.startsWith("RCPT TO:")) {
          const email = (/<([^>]+)>/.exec(line)?.[1] ?? "").toLowerCase();
          if (
            email === "jane.doe@acme.com" ||
            email === "jsingh@qcells.com" ||
            email === "bpatel@qcells.com" ||
            email === "as@qualcomm.com"
          ) {
            socket.write("250 2.1.5 OK\r\n");
          } else {
            socket.write("550 5.1.1 User unknown\r\n");
          }
        }
      }
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  return {
    port: server.address().port,
    close: () => {
      for (const s of sockets) s.destroy();
      return new Promise((r) => server.close(r));
    },
  };
}

test("parseLinkedInProfileUrl extracts canonical URL and name from readable slugs", () => {
  const normal = parseLinkedInProfileUrl("https://in.linkedin.com/in/jaspreet-singh-4a2b19/?trk=public");
  assert.equal(normal.canonicalUrl, "https://www.linkedin.com/in/jaspreet-singh-4a2b19");
  assert.equal(normal.slug, "jaspreet-singh-4a2b19");
  assert.equal(normal.firstName, "Jaspreet");
  assert.equal(normal.lastName, "Singh");

  const legacy = parseLinkedInProfileUrl("linkedin.com/pub/jane-doe/12/34/567");
  assert.equal(legacy.canonicalUrl, "https://www.linkedin.com/pub/jane-doe");
  assert.equal(legacy.fullName, "Jane Doe");

  const numLast = parseLinkedInProfileUrl("https://www.linkedin.com/in/brijesh-patel810/");
  assert.equal(numLast.firstName, "Brijesh");
  assert.equal(numLast.lastName, "Patel");

  const singleWithDigits = parseLinkedInProfileUrl("https://www.linkedin.com/in/ishaangupta1201/");
  assert.equal(singleWithDigits.firstName, "Ishaangupta");
  assert.equal(singleWithDigits.lastName, "");

  assert.equal(parseLinkedInProfileUrl("https://example.com/in/jane-doe"), null);
  assert.equal(parseLinkedInProfileUrl("https://www.linkedin.com/company/stripe"), null);
});

test("parseLinkedInProfileHtml parses JSON-LD, titles, and authwalls", () => {
  const html = `
    <html>
      <head>
        <title>Jane Doe - VP Engineering - Acme Corp | LinkedIn</title>
        <script type="application/ld+json">
          {"@type":"Person","name":"Jane Doe","jobTitle":"VP Engineering","worksFor":{"name":"Acme Corp"},"address":{"addressLocality":"Austin","addressCountry":"US"}}
        </script>
      </head>
    </html>`;
  const parsed = parseLinkedInProfileHtml(html, "https://www.linkedin.com/in/jane-doe");
  assert.equal(parsed.isAuthWall, false);
  assert.equal(parsed.fullName, "Jane Doe");
  assert.equal(parsed.title, "VP Engineering");
  assert.equal(parsed.companyName, "Acme Corp");
  assert.equal(parsed.location, "Austin, US");

  const authwall = parseLinkedInProfileHtml(
    "<html><head><title>Sign In | LinkedIn</title></head></html>",
    "https://www.linkedin.com/authwall",
  );
  assert.equal(authwall.isAuthWall, true);

  const snippet = parseLinkedInSnippetText("Jaspreet Singh\nDirector of Product at Qcells North America");
  assert.equal(snippet.fullName, "Jaspreet Singh");
  assert.equal(snippet.title, "Director of Product");
  assert.equal(snippet.companyName, "Qcells North America");

  // Single-line headline-only paste must NOT become the person's fullName.
  const headlineOnly = parseLinkedInSnippetText(
    "Design verification Intern at SiFive  | MTECH in VLSI Design | ITNU | Gate Qualified EC’25",
  );
  assert.equal(headlineOnly.fullName, "");
  assert.equal(headlineOnly.title, "Design verification Intern");
  assert.equal(headlineOnly.companyName, "SiFive");

  const atNoSpace = parseLinkedInSnippetText("SWE @Qualcomm | Mnnit '24 | Specialist @codeforces");
  assert.equal(atNoSpace.fullName, "");
  assert.equal(atNoSpace.title, "SWE");
  assert.equal(atNoSpace.companyName, "Qualcomm");
});

test("resolveCompanyDomain resolves via Wikidata P856 and MX-verified guesses", async () => {
  const db = openDatabase(":memory:");
  try {
    const guesses = generateCompanyDomainCandidates("Qcells North America Inc.");
    assert.ok(guesses.includes("qcells.com"));

    const mockFetch = async (url) => {
      if (url.includes("wbsearchentities")) {
        return new Response(JSON.stringify({ search: [{ id: "Q123" }] }), { status: 200 });
      }
      if (url.includes("wbgetentities")) {
        return new Response(
          JSON.stringify({
            entities: {
              Q123: { claims: { P856: [{ mainsnak: { datavalue: { value: "https://www.acme.com" } } }] } },
            },
          }),
          { status: 200 },
        );
      }
      return new Response("Not Found", { status: 404 });
    };

    const mockDns = {
      resolveMx: async (d) => (d === "acme.com" ? [{ exchange: "mx.acme.com", priority: 10 }] : []),
      resolveTxt: async () => [],
    };

    const res = await resolveCompanyDomain(
      db,
      { companyName: "Acme Corp" },
      { fetchFn: mockFetch, resolver: mockDns },
    );
    assert.equal(res.domain, "acme.com");
    assert.equal(res.source, "wikidata_p856");
  } finally {
    db.close();
  }
});

test("POST /api/v1/discover/from-linkedin runs end-to-end from public HTML and authwall fallback", async () => {
  const smtp = await startMockSmtp();
  const mockFetch = async (url) => {
    if (url === "https://www.linkedin.com/in/jane-doe") {
      return new Response(
        `<html><head><title>Jane Doe - VP Engineering - Acme Corp | LinkedIn</title></head></html>`,
        { status: 200, headers: { "content-type": "text/html" } },
      );
    }
    if (url === "https://www.linkedin.com/in/jaspreet-singh-4a2b19") {
      // Simulate LinkedIn HTTP 999 anti-bot response object (Node's Response constructor rejects >599).
      return {
        status: 999,
        ok: false,
        url: "https://www.linkedin.com/in/jaspreet-singh-4a2b19",
        text: async () => "",
      };
    }
    if (url.includes("wbsearchentities") && url.includes("Acme")) {
      return new Response(JSON.stringify({ search: [{ id: "Q1" }] }), { status: 200 });
    }
    if (url.includes("wbgetentities")) {
      return new Response(
        JSON.stringify({
          entities: { Q1: { claims: { P856: [{ mainsnak: { datavalue: { value: "https://acme.com" } } }] } } },
        }),
        { status: 200 },
      );
    }
    return new Response("Not Found", { status: 404 });
  };

  const mockDns = {
    resolveMx: async (d) =>
      d === "acme.com" || d === "qcells.com" || d === "qualcomm.com"
        ? [{ exchange: "127.0.0.1", priority: 10 }]
        : [],
    resolveTxt: async () => [["v=spf1 ~all"]],
  };

  const { server } = createApp({
    dbPath: ":memory:",
    runtimeOptions: {
      fetchFn: mockFetch,
      resolver: mockDns,
      smtpPort: smtp.port,
      mxHostOverride: "127.0.0.1",
      timeoutMs: 2000,
    },
  });

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    // Case A: Public LinkedIn HTML -> auto-extracts Jane Doe + Acme Corp -> resolves acme.com -> SMTP verifies jane.doe@acme.com.
    const resA = await fetch(`${baseUrl}/api/v1/discover/from-linkedin`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ linkedinUrl: "https://www.linkedin.com/in/jane-doe" }),
    });
    assert.equal(resA.status, 200);
    const dataA = await resA.json();
    assert.equal(dataA.needsInput, false);
    assert.equal(dataA.linkedinProfile.fetchStatus, "public_metadata_extracted");
    assert.equal(dataA.domainResolution.domain, "acme.com");
    assert.equal(dataA.contact.email, "jane.doe@acme.com");
    assert.equal(dataA.contact.email_status, "verified");
    assert.equal(dataA.contact.linkedin_url, "https://www.linkedin.com/in/jane-doe");

    // Case B: LinkedIn returns 999 authwall + no company provided -> returns needsInput: true with slug name pre-parsed.
    const resB = await fetch(`${baseUrl}/api/v1/discover/from-linkedin`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ linkedinUrl: "https://www.linkedin.com/in/jaspreet-singh-4a2b19" }),
    });
    const dataB = await resB.json();
    assert.equal(dataB.needsInput, true);
    assert.equal(dataB.linkedinProfile.fetchStatus, "authwall_or_blocked");
    assert.equal(dataB.linkedinProfile.firstName, "Jaspreet");
    assert.equal(dataB.linkedinProfile.lastName, "Singh");

    // Case C: Same authwalled LinkedIn URL + pasted headline text ("Jaspreet Singh\nDirector at Qcells") -> auto-resolves qcells.com & verifies jsingh@qcells.com!
    const resC = await fetch(`${baseUrl}/api/v1/discover/from-linkedin`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        linkedinUrl: "https://www.linkedin.com/in/jaspreet-singh-4a2b19",
        profileText: "Jaspreet Singh\nDirector of Product at Qcells",
      }),
    });
    const dataC = await resC.json();
    assert.equal(dataC.needsInput, false);
    assert.equal(dataC.domainResolution.domain, "qcells.com");
    assert.equal(dataC.contact.email, "jsingh@qcells.com");
    assert.equal(dataC.contact.email_status, "verified");

    // Case D: Authwalled slug + headline-only paste (without Name line) uses slug name + extracted headline/company!
    const resD = await fetch(`${baseUrl}/api/v1/discover/from-linkedin`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        linkedinUrl: "https://www.linkedin.com/in/brijesh-patel810/",
        companyOrDomain: "https://www.qcells.com/",
        profileText: "Design verification Intern at SiFive  | MTECH in VLSI Design",
      }),
    });
    assert.equal(resD.status, 200);
    const dataD = await resD.json();
    assert.equal(dataD.contact.first_name, "Brijesh");
    assert.equal(dataD.contact.last_name, "Patel");
    assert.equal(dataD.contact.title, "Design verification Intern");
    assert.equal(dataD.contact.email, "bpatel@qcells.com");
    assert.equal(dataD.contact.email_status, "verified");

    // Case E: Non-LinkedIn URL returns HTTP 400 (never HTTP 500).
    const resE = await fetch(`${baseUrl}/api/v1/discover/from-linkedin`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ linkedinUrl: "http://127.0.0.1:4310/" }),
    });
    assert.equal(resE.status, 400);

    // Case F: Short-initial corporate pattern {f}{l} (e.g. as@qualcomm.com) is probed & verified within default candidates,
    // and "@Company" without space extracts title + company cleanly.
    const resF = await fetch(`${baseUrl}/api/v1/discover/from-linkedin`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        linkedinUrl: "https://www.linkedin.com/in/aniketshah999/",
        fullName: "Aniket Shah",
        title: "SWE @Qualcomm | Mnnit '24",
        domain: "qualcomm.com",
      }),
    });
    assert.equal(resF.status, 200);
    const dataF = await resF.json();
    assert.equal(dataF.linkedinProfile.title, "SWE");
    assert.equal(dataF.linkedinProfile.companyName, "Qualcomm");
    assert.equal(dataF.contact.email, "as@qualcomm.com");
    assert.equal(dataF.contact.email_status, "verified");
  } finally {
    await new Promise((r) => server.close(r));
    await smtp.close();
  }
});

test("crawlCompanyWebsite falls back to www.<domain> when apex fails", async () => {
  const mockFetch = async (url) => {
    if (url.startsWith("https://example-co.com")) {
      throw new Error("apex TLS error");
    }
    if (url === "https://www.example-co.com/en") {
      return new Response(
        '<html><body>Contact <a href="mailto:jane.doe@example-co.com">Jane Doe</a></body></html>',
        { status: 200, headers: { "content-type": "text/html" } },
      );
    }
    return new Response("Not Found", { status: 404 });
  };

  const crawl = await crawlCompanyWebsite("example-co.com", {
    fetchFn: mockFetch,
    extraPaths: ["/en"],
    paths: ["/"],
  });
  assert.equal(crawl.crawledUrls.length, 1);
  assert.equal(crawl.companyEmails[0].email, "jane.doe@example-co.com");
});
