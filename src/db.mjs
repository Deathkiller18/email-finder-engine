import { mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { randomUUID } from "node:crypto";
import { DatabaseSync } from "node:sqlite";

/**
 * Open or initialize the SQLite database backing the email finder engine.
 * @param {string} dbPath Absolute path or ":memory:" for tests.
 * @returns {DatabaseSync}
 */
export function openDatabase(dbPath = resolve("data/engine.db")) {
  if (dbPath !== ":memory:") {
    mkdirSync(dirname(dbPath), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  db.exec("PRAGMA journal_mode = WAL;");
  db.exec("PRAGMA foreign_keys = ON;");
  migrateSchema(db);
  seedDefaults(db);
  return db;
}

/**
 * Create tables aligned with the Apollo-style domain model.
 * @param {DatabaseSync} db
 */
function migrateSchema(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS team_settings (
      id TEXT PRIMARY KEY,
      preferred_email_type TEXT NOT NULL DEFAULT 'business_email',
      deliver_personal_as_secondary INTEGER NOT NULL DEFAULT 1,
      catchall_protection_enabled INTEGER NOT NULL DEFAULT 1,
      include_catchall_emails INTEGER NOT NULL DEFAULT 1,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS organizations (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      domain TEXT NOT NULL UNIQUE,
      primary_domain TEXT NOT NULL,
      website_url TEXT,
      industries_json TEXT NOT NULL DEFAULT '[]',
      keywords_json TEXT NOT NULL DEFAULT '[]',
      estimated_num_employees INTEGER,
      location TEXT,
      mx_hosts_json TEXT NOT NULL DEFAULT '[]',
      mx_provider TEXT NOT NULL DEFAULT 'unknown',
      has_spf INTEGER NOT NULL DEFAULT 0,
      has_dmarc INTEGER NOT NULL DEFAULT 0,
      dmarc_policy TEXT,
      mx_agreement INTEGER NOT NULL DEFAULT 0,
      mx_resolvers_ok INTEGER,
      is_null_mx INTEGER NOT NULL DEFAULT 0,
      inferred_pattern TEXT,
      pattern_confidence REAL NOT NULL DEFAULT 0,
      email_domain_catchall INTEGER,
      email_domain_catchall_verdict TEXT NOT NULL DEFAULT 'unknown',
      smtp_reachable INTEGER,
      last_mx_checked_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS people (
      id TEXT PRIMARY KEY,
      organization_id TEXT REFERENCES organizations(id) ON DELETE SET NULL,
      first_name TEXT NOT NULL,
      last_name TEXT NOT NULL,
      full_name TEXT NOT NULL,
      title TEXT,
      seniority TEXT,
      location TEXT,
      linkedin_url TEXT,
      github_username TEXT,
      prospected_for_team INTEGER NOT NULL DEFAULT 0,
      recommendations_score REAL NOT NULL DEFAULT 50,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS contact_emails (
      id TEXT PRIMARY KEY,
      person_id TEXT NOT NULL REFERENCES people(id) ON DELETE CASCADE,
      email TEXT NOT NULL,
      email_md5 TEXT NOT NULL,
      email_sha256 TEXT NOT NULL,
      position INTEGER NOT NULL DEFAULT 0,
      free_domain INTEGER NOT NULL DEFAULT 0,
      domain_type TEXT NOT NULL DEFAULT 'business',
      email_status TEXT NOT NULL,
      email_true_status TEXT NOT NULL,
      extrapolated_email_confidence REAL,
      email_domain_catchall INTEGER NOT NULL DEFAULT 0,
      email_domain_catchall_verdict TEXT NOT NULL DEFAULT 'unknown',
      source TEXT NOT NULL,
      third_party_vendor_name TEXT,
      email_needs_tickling INTEGER NOT NULL DEFAULT 0,
      email_status_unavailable_reason TEXT,
      eligibility TEXT NOT NULL DEFAULT 'eligible',
      vendor_validation_statuses_json TEXT NOT NULL DEFAULT '[]',
      last_verified_at TEXT,
      created_at TEXT NOT NULL,
      UNIQUE(person_id, email)
    );

    CREATE TABLE IF NOT EXISTS email_verify_requests (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      status TEXT NOT NULL,
      type TEXT NOT NULL,
      num_contacts INTEGER NOT NULL DEFAULT 0,
      num_verified INTEGER NOT NULL DEFAULT 0,
      num_guessed INTEGER NOT NULL DEFAULT 0,
      num_bounced INTEGER NOT NULL DEFAULT 0,
      num_unavailable INTEGER NOT NULL DEFAULT 0,
      smtp_blocked_count INTEGER NOT NULL DEFAULT 0,
      details_json TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL,
      completed_at TEXT
    );

    CREATE TABLE IF NOT EXISTS recommendation_configs (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      modality TEXT NOT NULL DEFAULT 'accounts',
      weights_json TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_people_org ON people(organization_id);
    CREATE INDEX IF NOT EXISTS idx_contact_emails_person ON contact_emails(person_id, position);
    CREATE INDEX IF NOT EXISTS idx_contact_emails_email ON contact_emails(email);
  `);

  // Columns added after the first release; `CREATE TABLE IF NOT EXISTS` does not touch existing databases.
  ensureColumns(db, "organizations", {
    dmarc_policy: "TEXT",
    mx_agreement: "INTEGER NOT NULL DEFAULT 0",
    mx_resolvers_ok: "INTEGER",
    is_null_mx: "INTEGER NOT NULL DEFAULT 0",
  });
  db.exec("CREATE INDEX IF NOT EXISTS idx_people_org_linkedin ON people(organization_id, linkedin_url);");
}

/**
 * Add any missing columns to an existing table.
 * @param {DatabaseSync} db
 * @param {string} table
 * @param {Record<string, string>} columns column name -> type/constraint DDL
 */
function ensureColumns(db, table, columns) {
  const existing = new Set(db.prepare(`PRAGMA table_info(${table})`).all().map((c) => c.name));
  for (const [name, ddl] of Object.entries(columns)) {
    if (!existing.has(name)) {
      db.exec(`ALTER TABLE ${table} ADD COLUMN ${name} ${ddl};`);
    }
  }
}

/**
 * Seed default team settings and one default scoring model.
 * @param {DatabaseSync} db
 */
function seedDefaults(db) {
  const now = new Date().toISOString();
  const teamExists = db.prepare("SELECT id FROM team_settings WHERE id = 'default'").get();
  if (!teamExists) {
    db.prepare(`
      INSERT INTO team_settings (
        id, preferred_email_type, deliver_personal_as_secondary,
        catchall_protection_enabled, include_catchall_emails, updated_at
      ) VALUES ('default', 'business_email', 1, 1, 1, ?)
    `).run(now);
  }

  const scoreExists = db
    .prepare("SELECT id FROM recommendation_configs WHERE id = 'default_icp_score'")
    .get();
  if (!scoreExists) {
    db.prepare(`
      INSERT INTO recommendation_configs (id, name, modality, weights_json, created_at)
      VALUES (?, ?, 'accounts', ?, ?)
    `).run(
      "default_icp_score",
      "Default B2B ICP Score",
      JSON.stringify({
        relevant_jobs: 25,
        relevant_technology: 25,
        personas: 30,
        recent_funding: 20,
      }),
      now,
    );
  }
}

/**
 * Run `fn` inside one SQLite write transaction. `fn` must be synchronous (no awaits), which also
 * keeps concurrent requests from interleaving their writes.
 * @template T
 * @param {DatabaseSync} db
 * @param {() => T} fn
 * @returns {T}
 */
export function runInTransaction(db, fn) {
  db.exec("BEGIN IMMEDIATE");
  try {
    const result = fn();
    db.exec("COMMIT");
    return result;
  } catch (err) {
    try {
      db.exec("ROLLBACK");
    } catch {
      // Transaction already rolled back by SQLite.
    }
    throw err;
  }
}

/**
 * Generate a 24-hex Apollo-style object ID.
 * @returns {string}
 */
export function newObjectId() {
  return randomUUID().replaceAll("-", "").slice(0, 24);
}
