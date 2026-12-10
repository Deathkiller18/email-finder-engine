import test from "node:test";
import assert from "node:assert/strict";
import net from "node:net";

import { openDatabase } from "../src/db.mjs";
import { hashEmail } from "../src/domain/emailClassify.mjs";
import { discoverAndVerifyPerson, getTeamSettings, serializePersonRecord } from "../src/pipeline/discoverEmail.mjs";
import { mergeDuplicatePeople } from "../src/pipeline/mergeDuplicatePeople.mjs";

function seedOrg(db, id, domain) {
  const now = "2026-12-01T00:00:00.000Z";
  db.prepare(
    "INSERT INTO organizations (id, name, domain, primary_domain, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
  ).run(id, domain, domain, domain, now, now);
}

function seedPerson(db, { id, orgId, first, last, createdAt, linkedinUrl = null, title = null, prospected = 1 }) {
  db.prepare(`
    INSERT INTO people (
      id, organization_id, first_name, last_name, full_name, title, linkedin_url,
      prospected_for_team, recommendations_score, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 75, ?, ?)
  `).run(id, orgId, first, last, `${first} ${last}`, title, linkedinUrl, prospected, createdAt, createdAt);
}

function seedEmail(db, { personId, email, status, createdAt, vendor = "in_house_engine", source = "pattern_guess", verifiedAt = null, personal = false, position = 0 }) {
  const { email_md5, email_sha256 } = hashEmail(email);
  db.prepare(`
    INSERT INTO contact_emails (
      id, person_id, email, email_md5, email_sha256, position, free_domain, domain_type,
      email_status, email_true_status, source, third_party_vendor_name, last_verified_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    `${personId}:${email}`,
    personId,
    email,
    email_md5,
    email_sha256,
    position,
    personal ? 1 : 0,
    personal ? "personal" : "business",
    status,
    status[0].toUpperCase() + status.slice(1),
    source,
    vendor,
    verifiedAt,
    createdAt,
  );
}

test("mergeDuplicatePeople keeps the oldest row, verified evidence and the newest guess", () => {
  const db = openDatabase(":memory:");
  try {
    seedOrg(db, "org1", "acme.test");
    seedOrg(db, "org2", "other.test");
    seedPerson(db, { id: "p1", orgId: "org1", first: "asha", last: "rao", createdAt: "2026-12-01T10:00:00.000Z", prospected: 0 });
    seedPerson(db, { id: "p2", orgId: "org1", first: "Asha", last: "Rao", createdAt: "2026-12-02T10:00:00.000Z", linkedinUrl: "https://www.linkedin.com/in/asha-rao" });
    seedPerson(db, { id: "p3", orgId: "org1", first: "Asha", last: "Rao", createdAt: "2026-12-03T10:00:00.000Z", title: "CTO" });
    seedEmail(db, { personId: "p1", email: "asha.rao@acme.test", status: "verified", source: "pattern_smtp", createdAt: "2026-12-01T10:00:00.000Z", verifiedAt: "2026-12-01T10:00:00.000Z" });
    seedEmail(db, { personId: "p2", email: "arao@acme.test", status: "extrapolated", createdAt: "2026-12-02T10:00:00.000Z" });
    seedEmail(db, { personId: "p2", email: "asha.dev@gmail.com", status: "verified", vendor: "in_house_osint", source: "github_public_commit", personal: true, createdAt: "2026-12-02T10:00:00.000Z", verifiedAt: "2026-12-02T10:00:00.000Z", position: 1 });
    seedEmail(db, { personId: "p3", email: "a.rao@acme.test", status: "extrapolated", createdAt: "2026-12-03T10:00:00.000Z" });
    seedEmail(db, { personId: "p3", email: "asha.rao@acme.test", status: "extrapolated", createdAt: "2026-12-03T10:00:00.000Z", position: 1 });

    // Same name at another company, and two different LinkedIn profiles, must stay separate.
    seedPerson(db, { id: "p4", orgId: "org2", first: "Asha", last: "Rao", createdAt: "2026-12-01T10:00:00.000Z" });
    seedPerson(db, { id: "p5", orgId: "org2", first: "Ravi", last: "Kumar", createdAt: "2026-12-01T10:00:00.000Z", linkedinUrl: "https://www.linkedin.com/in/ravi-1" });
    seedPerson(db, { id: "p6", orgId: "org2", first: "Ravi", last: "Kumar", createdAt: "2026-12-02T10:00:00.000Z", linkedinUrl: "https://www.linkedin.com/in/ravi-2" });

    const dry = mergeDuplicatePeople(db, { dryRun: true });
    assert.equal(dry.peopleRemoved, 2);
    assert.equal(dry.emailsRemoved, 2);
    assert.equal(db.prepare("SELECT COUNT(*) AS n FROM people").get().n, 6, "a dry run changes nothing");

    const report = mergeDuplicatePeople(db);
    assert.equal(report.merged.length, 1);
    assert.equal(report.peopleRemoved, 2);
    assert.equal(report.skipped.length, 1);
    assert.deepEqual(
      db.prepare("SELECT id FROM people ORDER BY id").all().map((r) => r.id),
      ["p1", "p4", "p5", "p6"],
    );

    const keeper = db.prepare("SELECT * FROM people WHERE id = 'p1'").get();
    assert.equal(keeper.full_name, "Asha Rao");
    assert.equal(keeper.title, "CTO");
    assert.equal(keeper.linkedin_url, "https://www.linkedin.com/in/asha-rao");
    assert.equal(keeper.prospected_for_team, 1);

    const emails = db
      .prepare("SELECT email, email_status FROM contact_emails WHERE person_id = 'p1' ORDER BY position")
      .all()
      .map((e) => `${e.email}:${e.email_status}`);
    // The older superseded guess (arao@) and the weaker duplicate asha.rao@ row are gone.
    assert.deepEqual(emails, [
      "asha.rao@acme.test:verified",
      "a.rao@acme.test:extrapolated",
      "asha.dev@gmail.com:verified",
    ]);
    assert.equal(db.prepare("SELECT COUNT(*) AS n FROM contact_emails").get().n, 3);

    const org = db.prepare("SELECT * FROM organizations WHERE id = 'org1'").get();
    const contact = serializePersonRecord(db, keeper, org, getTeamSettings(db));
    assert.equal(contact.email, "asha.rao@acme.test");
    assert.equal(contact.email_status, "verified");

    const again = mergeDuplicatePeople(db);
    assert.equal(again.peopleRemoved, 0, "merging is idempotent");
  } finally {
    db.close();
  }
});

test("rows for one LinkedIn profile merge even when their parsed names differ, and merges can be targeted", () => {
  const db = openDatabase(":memory:");
  try {
    seedOrg(db, "org1", "example-corp.test");
    const janeProfile = "https://www.linkedin.com/in/janedoe4821";
    seedPerson(db, { id: "a", orgId: "org1", first: "Janedoe4821", last: "", createdAt: "2026-12-01T06:22:00.000Z", linkedinUrl: janeProfile });
    seedPerson(db, { id: "b", orgId: "org1", first: "Janedoe", last: "", createdAt: "2026-12-01T07:52:00.000Z", linkedinUrl: janeProfile });
    seedPerson(db, { id: "c", orgId: "org1", first: "Jane", last: "Doe", createdAt: "2026-12-01T08:25:00.000Z", linkedinUrl: janeProfile });
    db.prepare("UPDATE people SET updated_at = ? WHERE id = 'c'").run("2026-12-01T09:55:00.000Z");
    seedEmail(db, { personId: "a", email: "janedoe4821@example-corp.test", status: "extrapolated", createdAt: "2026-12-01T06:28:00.000Z" });
    seedEmail(db, { personId: "b", email: "janedoe@example-corp.test", status: "extrapolated", createdAt: "2026-12-01T08:16:00.000Z" });
    seedEmail(db, { personId: "c", email: "jane@example-corp.test", status: "extrapolated", createdAt: "2026-12-01T09:55:00.000Z" });

    // A second same-profile cluster that a targeted merge must leave alone.
    const johnProfile = "https://www.linkedin.com/in/john-smith-77";
    seedPerson(db, { id: "d", orgId: "org1", first: "John", last: "", createdAt: "2026-12-01T06:06:00.000Z", linkedinUrl: johnProfile });
    seedPerson(db, { id: "e", orgId: "org1", first: "John", last: "Smith", createdAt: "2026-12-01T09:58:00.000Z", linkedinUrl: johnProfile });

    const targeted = mergeDuplicatePeople(db, { includeCluster: (rows) => rows.some((r) => r.linkedin_url === janeProfile) });
    assert.equal(targeted.merged.length, 1);
    assert.deepEqual(targeted.merged[0].mergedNames.length, 3);
    assert.deepEqual(
      db.prepare("SELECT id FROM people ORDER BY id").all().map((r) => r.id),
      ["a", "d", "e"],
    );
    const kept = db.prepare("SELECT first_name, last_name, full_name FROM people WHERE id = 'a'").get();
    assert.deepEqual({ ...kept }, { first_name: "Jane", last_name: "Doe", full_name: "Jane Doe" });
    assert.deepEqual(
      db.prepare("SELECT email FROM contact_emails WHERE person_id = 'a'").all().map((r) => r.email),
      ["jane@example-corp.test"],
    );

    const rest = mergeDuplicatePeople(db);
    assert.equal(rest.peopleRemoved, 1);
    assert.equal(db.prepare("SELECT full_name FROM people WHERE id = 'd'").get().full_name, "John Smith");
  } finally {
    db.close();
  }
});

test("re-running discovery keeps an earlier verified email unless the mailbox now bounces", async () => {
  let mailboxMoved = false;
  const sockets = new Set();
  const server = net.createServer((socket) => {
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
        if (upper.startsWith("RCPT TO:")) {
          const address = (/<([^>]*)>/.exec(line)?.[1] ?? "").toLowerCase();
          const live = mailboxMoved ? "arao@acme.test" : "asha.rao@acme.test";
          socket.write(address === live ? "250 2.1.5 OK\r\n" : "550 5.1.1 User unknown\r\n");
        } else if (upper === "QUIT") {
          socket.end("221 bye\r\n");
        } else {
          socket.write("250 OK\r\n");
        }
      }
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));

  const db = openDatabase(":memory:");
  const options = {
    resolver: { resolveMx: async () => [{ exchange: "mx.acme.test", priority: 10 }], resolveTxt: async () => [] },
    skipHttpProviders: true,
    mxHostOverride: "127.0.0.1",
    smtpPort: server.address().port,
    timeoutMs: 2000,
  };
  const person = { firstName: "Asha", lastName: "Rao", domain: "acme.test", enableGravatar: false, enableMicrosoft365: false };

  try {
    const first = await discoverAndVerifyPerson(db, { ...person, enableSmtp: true }, options);
    assert.equal(first.contact.email, "asha.rao@acme.test");
    assert.equal(first.contact.email_status, "verified");

    // Port 25 unavailable this time: the new run can only guess, so the verified result must survive.
    const second = await discoverAndVerifyPerson(db, { ...person, enableSmtp: false }, options);
    assert.equal(second.contact.id, first.contact.id);
    assert.equal(second.contact.email, "asha.rao@acme.test");
    assert.equal(second.contact.email_status, "verified");

    // The mailbox now bounces and another address is live: fresh negative evidence replaces the old result.
    mailboxMoved = true;
    const third = await discoverAndVerifyPerson(db, { ...person, enableSmtp: true }, options);
    assert.equal(third.contact.email, "arao@acme.test");
    assert.equal(third.contact.email_status, "verified");
    assert.equal(db.prepare("SELECT COUNT(*) AS n FROM people").get().n, 1);
    assert.equal(
      db.prepare("SELECT COUNT(*) AS n FROM contact_emails WHERE email = 'asha.rao@acme.test'").get().n,
      0,
    );
  } finally {
    db.close();
    for (const s of sockets) s.destroy();
    await new Promise((r) => server.close(r));
  }
});
