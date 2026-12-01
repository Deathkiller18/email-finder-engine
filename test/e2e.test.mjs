import test from "node:test";
import assert from "node:assert/strict";
import net from "node:net";

import { createApp } from "../src/server.mjs";

async function startMockSmtp() {
  const sockets = new Set();
  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => {});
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
          if (email === "jsingh@qcells.test" || email === "mamin@qcells.test") {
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

test("end-to-end Apollo-style waterfall discovery, OSINT personal email, masking/reveal, and scoring", async () => {
  const smtp = await startMockSmtp();
  const mockFetch = async (url) => {
    if (url.startsWith("https://qcells.test/team")) {
      return new Response(
        '<html><body><div>Mihir Amin — Procurement <a href="mailto:mamin@qcells.test">mamin@qcells.test</a></div></body></html>',
        { status: 200, headers: { "content-type": "text/html" } },
      );
    }
    if (url.startsWith("https://api.github.com/users/jaspreets/events/public")) {
      return new Response(
        JSON.stringify([
          {
            type: "PushEvent",
            repo: { name: "jaspreets/solar" },
            payload: {
              commits: [
                { author: { name: "Jaspreet", email: "12345+jaspreets@users.noreply.github.com" } },
                { author: { name: "Jaspreet", email: "jaspreet.personal@gmail.com" } },
              ],
            },
          },
        ]),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    return new Response("Not Found", { status: 404 });
  };

  const mockDnsResolver = {
    resolveMx: async () => [{ exchange: "127.0.0.1", priority: 10 }],
    resolveTxt: async (host) =>
      host.startsWith("_dmarc.")
        ? [["v=DMARC1; p=quarantine;"]]
        : [["v=spf1 include:_spf.google.com ~all"]],
  };

  const { server } = createApp({
    dbPath: ":memory:",
    runtimeOptions: {
      fetchFn: mockFetch,
      resolver: mockDnsResolver,
      smtpPort: smtp.port,
      mxHostOverride: "127.0.0.1",
      timeoutMs: 2000,
    },
  });

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    // 1. Discover person saved as Net New (masked) using Website OSINT + GitHub OSINT + SMTP.
    const discoverRes = await fetch(`${baseUrl}/api/v1/discover/email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        firstName: "Jaspreet",
        lastName: "Singh",
        domain: "qcells.test",
        companyName: "Qcells Test",
        title: "Director of Product",
        githubUsername: "jaspreets",
        enableWebsiteOsint: true,
        enableGitHubOsint: true,
        enableSmtp: true,
        prospectedForTeam: false,
      }),
    });
    assert.equal(discoverRes.status, 200);
    const discoverData = await discoverRes.json();

    assert.equal(discoverData.contact.revealed_for_current_team, false);
    assert.equal(discoverData.contact.last_name, "S----");
    assert.equal(discoverData.contact.email, "email_not_unlocked@domain.com");
    assert.equal(discoverData.contact.email_status, "verified");
    assert.equal(discoverData.trace.smtpProbe.isCatchAll, false);

    // 2. Check search & search_metadata_mode return Net New masked person.
    const searchRes = await fetch(`${baseUrl}/api/v1/mixed_people/search`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    const searchData = await searchRes.json();
    assert.equal(searchData.people.length, 1);
    assert.equal(searchData.contacts.length, 0);

    const metaRes = await fetch(`${baseUrl}/api/v1/mixed_people/search_metadata_mode`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    const metaData = await metaRes.json();
    assert.equal(metaData.pipeline_total, 1);
    assert.equal(metaData.faceting.prospected_by_current_team_facets.no, 1);
    assert.equal(metaData.faceting.contact_email_status_v2_facets.verified, 1);

    // 3. Reveal person ("Access email") -> returns Business primary + Personal secondary email!
    const personId = discoverData.contact.id;
    const revealRes = await fetch(`${baseUrl}/api/v1/people/${personId}/reveal`, { method: "POST" });
    assert.equal(revealRes.status, 200);
    const revealData = await revealRes.json();

    assert.equal(revealData.contact.revealed_for_current_team, true);
    assert.equal(revealData.contact.last_name, "Singh");
    assert.equal(revealData.contact.email, "jsingh@qcells.test");
    assert.equal(revealData.contact.free_domain, false);
    assert.equal(revealData.contact.secondary_email, "jaspreet.personal@gmail.com");
    assert.equal(revealData.contact.contact_emails.length, 2);
    assert.equal(revealData.contact.contact_emails[0].free_domain, false);
    assert.equal(revealData.contact.contact_emails[1].free_domain, true);
    assert.equal(revealData.contact.contact_emails[1].source, "github_public_commit");

    // 4. Toggle "Do not deliver personal emails as secondary" -> personal email hidden from contact.
    await fetch(`${baseUrl}/api/v1/teams/current`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ deliver_personal_as_secondary: false }),
    });
    const contactRes = await fetch(`${baseUrl}/api/v1/contacts/${personId}`);
    const contactData = await contactRes.json();
    assert.equal(contactData.contact.contact_emails.length, 1);
    assert.equal(contactData.contact.secondary_email, null);

    // 5. Scoring endpoints behave like Apollo (404 on literal "score", 200 on saved model).
    const score404 = await fetch(`${baseUrl}/api/v1/recommendations/load_scores`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        recommendation_config_id: "score",
        account_ids: [discoverData.contact.organization_id],
      }),
    });
    assert.equal(score404.status, 404);

    const score200 = await fetch(`${baseUrl}/api/v1/recommendations/load_scores`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        recommendation_config_id: "default_icp_score",
        account_ids: [discoverData.contact.organization_id],
      }),
    });
    assert.equal(score200.status, 200);
    const scoreJson = await score200.json();
    assert.ok(scoreJson.scores[0].score > 0);

    // 6. Verify jobs log exists.
    const jobsRes = await fetch(`${baseUrl}/api/v1/email_verify_requests/search`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    const jobsData = await jobsRes.json();
    assert.equal(jobsData.email_verify_requests.length, 1);
    assert.equal(jobsData.email_verify_requests[0].num_verified, 1);
    assert.equal(jobsData.email_verify_requests[0].status, "auto_tickling_completed");

    // 7. Unknown person whose top candidates all bounce 550 becomes "unavailable".
    const bounceRes = await fetch(`${baseUrl}/api/v1/discover/email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        firstName: "Unknown",
        lastName: "Person",
        domain: "qcells.test",
        enableWebsiteOsint: false,
        enableGitHubOsint: false,
        enableSmtp: true,
      }),
    });
    const bounceData = await bounceRes.json();
    assert.equal(bounceData.contact.email_status, "unavailable");
    assert.equal(bounceData.contact.email_status_unavailable_reason, "all_probed_candidates_bounced_550");

    // 8. Web UI root serves HTML cleanly.
    const uiRes = await fetch(`${baseUrl}/`);
    assert.equal(uiRes.status, 200);
    const uiHtml = await uiRes.text();
    assert.ok(uiHtml.includes("In-House Email Discovery"));
  } finally {
    await new Promise((r) => server.close(r));
    await smtp.close();
  }
});
