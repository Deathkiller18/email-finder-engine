// Merge duplicate `people` rows left behind by older versions (one row per discovery run).
//
//   npm run merge-duplicates                  # dry run: print what would change
//   npm run merge-duplicates -- --apply       # write a backup next to the DB, then merge
//   npm run merge-duplicates -- --db=path/to/engine.db --apply
//   npm run merge-duplicates -- --linkedin=jane-doe-123 --apply   # only the person with this LinkedIn profile
import { existsSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";

import { openDatabase } from "../src/db.mjs";
import { mergeDuplicatePeople } from "../src/pipeline/mergeDuplicatePeople.mjs";

const args = process.argv.slice(2);
const apply = args.includes("--apply");
const dbArg = args.find((a) => a.startsWith("--db="));
const dbPath = resolve(dbArg ? dbArg.slice("--db=".length) : "data/engine.db");
const linkedinArg = args.find((a) => a.startsWith("--linkedin="));
const linkedinFilter = linkedinArg
  ? linkedinArg.slice("--linkedin=".length).trim().toLowerCase().replace(/\/+$/, "")
  : null;
const includeCluster = linkedinFilter
  ? (rows) =>
      rows.some((r) => {
        const url = String(r.linkedin_url ?? "").toLowerCase().replace(/\/+$/, "");
        return url === linkedinFilter || url.endsWith(`/in/${linkedinFilter}`);
      })
  : undefined;

if (!existsSync(dbPath)) {
  console.error(`Database not found: ${dbPath}`);
  process.exit(1);
}

/** Write a transactionally consistent copy of `sourcePath` (including WAL contents) to `targetPath`. */
function snapshotDatabase(sourcePath, targetPath) {
  // Read-only so closing this connection never checkpoints or otherwise rewrites the source files.
  const raw = new DatabaseSync(sourcePath, { readOnly: true });
  try {
    raw.exec(`VACUUM INTO '${targetPath.replaceAll("'", "''")}'`);
  } finally {
    raw.close();
  }
}

let backupPath = null;
let workingPath = dbPath;
if (apply) {
  // Backup of the database exactly as it is now (before schema migrations and the merge).
  backupPath = `${dbPath.replace(/\.db$/i, "")}.backup-${new Date().toISOString().replace(/[:.]/g, "-")}.db`;
  snapshotDatabase(dbPath, backupPath);
} else {
  // A dry run works on a throwaway copy so the real database is never touched (not even migrations).
  workingPath = join(tmpdir(), `email-finder-dry-run-${process.pid}.db`);
  snapshotDatabase(dbPath, workingPath);
}

const db = openDatabase(workingPath);
try {
  const report = mergeDuplicatePeople(db, { dryRun: !apply, includeCluster });
  for (const m of report.merged) {
    const names = m.mergedNames.length > 1 ? ` (names: ${m.mergedNames.join(" | ")})` : "";
    console.log(
      `${apply ? "merged" : "would merge"}: ${m.name} @ ${m.domain}${names} -> keep ${m.keptPersonId}, ` +
        `remove ${m.removedPersonIds.length} row(s); emails kept: ${m.keptEmails.join(", ") || "-"}; ` +
        `email rows dropped: ${m.droppedEmailRows.join(", ") || "-"}`,
    );
  }
  for (const s of report.skipped) {
    console.log(`skipped: ${s.name} @ ${s.domain} (${s.reason})`);
  }
  console.log(
    `\n${report.groupsFound} duplicate group(s): ${report.peopleRemoved} people row(s) and ` +
      `${report.emailsRemoved} email row(s) ${apply ? "removed" : "would be removed"}.`,
  );
  if (backupPath) console.log(`Backup written to ${backupPath}`);
  if (!apply && report.merged.length > 0) console.log("Dry run only. Re-run with --apply to merge (a backup is written first).");
} finally {
  db.close();
  if (workingPath !== dbPath) rmSync(workingPath, { force: true });
}
