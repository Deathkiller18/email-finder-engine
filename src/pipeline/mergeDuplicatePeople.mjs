import { runInTransaction } from "../db.mjs";
import { reorderContactEmails } from "./discoverEmail.mjs";

const STATUS_RANK = { verified: 0, extrapolated: 1, unavailable: 2 };

function freshness(row) {
  return Date.parse(row.last_verified_at || row.created_at || "") || 0;
}

/** True when contact email row `a` is better evidence than `b` for the same address. */
function isStronger(a, b) {
  const rankA = STATUS_RANK[a.email_status] ?? 3;
  const rankB = STATUS_RANK[b.email_status] ?? 3;
  if (rankA !== rankB) return rankA < rankB;
  return freshness(a) >= freshness(b);
}

function latestNonEmpty(rows, field) {
  let value = null;
  for (const row of rows) {
    if (row[field] !== null && row[field] !== undefined && row[field] !== "") value = row[field];
  }
  return value;
}

function groupBy(items, keyOf) {
  const groups = new Map();
  for (const item of items) {
    const key = keyOf(item);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(item);
  }
  return groups;
}

/**
 * Cluster people rows that describe the same person, using the same identity rules as re-discovery:
 * same organization AND (same LinkedIn profile OR same case-insensitive first/last name). A name group whose
 * rows point at different LinkedIn profiles is never joined (they are different people), so every cluster
 * contains at most one LinkedIn profile.
 * @param {Array<Record<string, any>>} people rows ordered by created_at
 */
export function findDuplicatePeopleClusters(people) {
  const parent = new Map(people.map((p) => [p.id, p.id]));
  const find = (id) => {
    let root = id;
    while (parent.get(root) !== root) root = parent.get(root);
    parent.set(id, root);
    return root;
  };
  const union = (a, b) => {
    const rootA = find(a);
    const rootB = find(b);
    if (rootA !== rootB) parent.set(rootB, rootA);
  };

  const byProfile = groupBy(
    people.filter((p) => p.linkedin_url),
    (p) => JSON.stringify([p.organization_id, p.linkedin_url]),
  );
  for (const group of byProfile.values()) {
    for (const row of group.slice(1)) union(group[0].id, row.id);
  }

  const conflicts = [];
  const byName = groupBy(people, (p) =>
    JSON.stringify([p.organization_id, String(p.first_name ?? "").toLowerCase(), String(p.last_name ?? "").toLowerCase()]),
  );
  for (const group of byName.values()) {
    if (group.length < 2) continue;
    const profiles = new Set(group.map((p) => p.linkedin_url).filter(Boolean));
    if (profiles.size > 1) {
      conflicts.push(group);
      continue;
    }
    for (const row of group.slice(1)) union(group[0].id, row.id);
  }

  const clusters = [...groupBy(people, (p) => find(p.id)).values()].filter((c) => c.length > 1);
  return { clusters, conflicts };
}

/**
 * Merge `people` rows that were created for the same person at the same organization before re-discovery
 * started updating records in place (see `findDuplicatePeopleClusters` for the identity rules).
 *
 * The oldest row survives (its id stays valid) and takes the name and non-empty profile fields of the most
 * recently updated row. Emails follow the same rule as a re-run: verified engine results and imported/OSINT
 * addresses are kept, while unverified engine guesses older than the newest run's guess are dropped. When the
 * same address appears more than once, the strongest (then freshest) row is kept.
 *
 * @param {import("node:sqlite").DatabaseSync} db
 * @param {{ dryRun?: boolean, includeCluster?: (rows: Array<Record<string, any>>) => boolean }} [options]
 *   `includeCluster` restricts the merge to selected clusters (e.g. one LinkedIn profile).
 */
export function mergeDuplicatePeople(db, { dryRun = false, includeCluster = () => true } = {}) {
  const people = db
    .prepare(`
      SELECT p.*, o.domain AS org_domain
      FROM people p JOIN organizations o ON o.id = p.organization_id
      ORDER BY p.created_at ASC, p.id ASC
    `)
    .all();
  const { clusters, conflicts } = findDuplicatePeopleClusters(people);
  const selected = clusters.filter((rows) => includeCluster(rows));

  const report = {
    dryRun,
    groupsFound: selected.length,
    peopleRemoved: 0,
    emailsRemoved: 0,
    merged: [],
    skipped: conflicts.filter((rows) => includeCluster(rows)).map((rows) => ({
      name: rows[0].full_name,
      domain: rows[0].org_domain,
      reason: "rows point at different LinkedIn profiles",
      personIds: rows.map((r) => r.id),
    })),
  };
  const plan = [];

  for (const rows of selected) {
    const ids = rows.map((r) => r.id);
    const byActivity = [...rows].sort(
      (a, b) =>
        String(a.updated_at ?? "").localeCompare(String(b.updated_at ?? "")) ||
        String(a.created_at ?? "").localeCompare(String(b.created_at ?? "")),
    );
    const latest = byActivity[byActivity.length - 1];
    const emails = db
      .prepare(`SELECT * FROM contact_emails WHERE person_id IN (${ids.map(() => "?").join(", ")})`)
      .all(...ids);
    const newestEngineGuessAt = emails
      .filter((e) => e.third_party_vendor_name === "in_house_engine")
      .map((e) => String(e.created_at ?? ""))
      .sort()
      .at(-1);

    const keptByAddress = new Map();
    for (const email of emails) {
      const supersededGuess =
        email.third_party_vendor_name === "in_house_engine" &&
        email.email_status !== "verified" &&
        String(email.created_at ?? "") < newestEngineGuessAt;
      if (supersededGuess) continue;
      const current = keptByAddress.get(email.email);
      if (!current || isStronger(email, current)) keptByAddress.set(email.email, email);
    }
    const keepEmails = [...keptByAddress.values()];
    const keepIds = new Set(keepEmails.map((e) => e.id));
    const dropEmails = emails.filter((e) => !keepIds.has(e.id));

    plan.push({ keeper: rows[0], latest, byActivity, keepEmails, dropEmails });
    report.peopleRemoved += rows.length - 1;
    report.emailsRemoved += dropEmails.length;
    report.merged.push({
      keptPersonId: rows[0].id,
      name: latest.full_name,
      domain: rows[0].org_domain,
      mergedNames: [...new Set(rows.map((r) => r.full_name))],
      removedPersonIds: ids.slice(1),
      keptEmails: keepEmails.map((e) => `${e.email} (${e.email_status})`),
      droppedEmailRows: dropEmails.map((e) => `${e.email} (${e.email_status})`),
    });
  }

  if (dryRun || plan.length === 0) return report;

  runInTransaction(db, () => {
    const deleteEmail = db.prepare("DELETE FROM contact_emails WHERE id = ?");
    const moveEmail = db.prepare("UPDATE contact_emails SET person_id = ? WHERE id = ?");
    const deletePerson = db.prepare("DELETE FROM people WHERE id = ?");
    const updateKeeper = db.prepare(`
      UPDATE people
      SET first_name = ?, last_name = ?, full_name = ?, title = ?, seniority = ?, location = ?,
          linkedin_url = ?, github_username = ?, prospected_for_team = ?, recommendations_score = ?, updated_at = ?
      WHERE id = ?
    `);

    for (const { keeper, latest, byActivity, keepEmails, dropEmails } of plan) {
      // Drop superseded/duplicate rows first so moving the kept ones cannot hit UNIQUE(person_id, email).
      for (const email of dropEmails) deleteEmail.run(email.id);
      for (const email of keepEmails) moveEmail.run(keeper.id, email.id);
      updateKeeper.run(
        latest.first_name,
        latest.last_name,
        latest.full_name,
        latestNonEmpty(byActivity, "title"),
        latestNonEmpty(byActivity, "seniority"),
        latestNonEmpty(byActivity, "location"),
        latestNonEmpty(byActivity, "linkedin_url"),
        latestNonEmpty(byActivity, "github_username"),
        Math.max(...byActivity.map((r) => Number(r.prospected_for_team) || 0)),
        latest.recommendations_score,
        latest.updated_at,
        keeper.id,
      );
      for (const row of byActivity) {
        if (row.id !== keeper.id) deletePerson.run(row.id);
      }
      reorderContactEmails(db, keeper.id);
    }
  });

  return report;
}
