-- Times are seconds since 1970 (UTC).
CREATE TABLE IF NOT EXISTS recipes (
  name TEXT PRIMARY KEY,
  path TEXT NOT NULL,              -- of recipe.toml, in the repository
  version TEXT NOT NULL,
  release INTEGER NOT NULL,
  provider TEXT,                   -- NULL: not checked
  newest TEXT,
  last_check INTEGER,
  last_error TEXT,
  next_check INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS proposals (
  id INTEGER PRIMARY KEY,
  package TEXT NOT NULL,
  path TEXT NOT NULL,
  old_version TEXT NOT NULL,
  new_version TEXT NOT NULL,
  state TEXT NOT NULL,
  base_text TEXT NOT NULL,         -- the recipe on main
  text TEXT NOT NULL DEFAULT '',   -- the proposed recipe
  edited INTEGER NOT NULL DEFAULT 0,
  flags TEXT NOT NULL DEFAULT '[]',
  reasons TEXT NOT NULL DEFAULT '[]',   -- why it needs manual work, or failed
  sources TEXT NOT NULL DEFAULT '[]',
  lint TEXT NOT NULL DEFAULT '[]',
  build TEXT,                      -- JSON, see build.rs
  superseded_by INTEGER,
  snoozed_until INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  decided_at INTEGER,
  decision_reason TEXT,
  commit_id TEXT,
  group_name TEXT                  -- a group proposal, see proposal_members
);
-- A group proposal (docs/updater.md §3): `package` is the group's name,
-- `path`, `old_version` and `base_text` are the leader's; the members are in
-- proposal_members. `group_name` is added to older databases by Db::open.
CREATE TABLE IF NOT EXISTS proposal_members (
  proposal_id INTEGER NOT NULL,
  package TEXT NOT NULL,
  path TEXT NOT NULL,
  old_version TEXT NOT NULL,
  base_text TEXT NOT NULL,
  text TEXT NOT NULL DEFAULT '',
  sources TEXT NOT NULL DEFAULT '[]',
  lint TEXT NOT NULL DEFAULT '[]',
  problem TEXT,                    -- why verifying it failed
  build TEXT,                      -- JSON, see build.rs
  PRIMARY KEY (proposal_id, package)
);
CREATE UNIQUE INDEX IF NOT EXISTS one_open_proposal ON proposals(package)
  WHERE state IN ('detected','verifying','building','pending','needs_manual','snoozed');
CREATE INDEX IF NOT EXISTS proposals_by_state ON proposals(state);

CREATE TABLE IF NOT EXISTS rejected_versions (
  package TEXT NOT NULL,
  version TEXT NOT NULL,
  reason TEXT NOT NULL,
  at INTEGER NOT NULL,
  PRIMARY KEY (package, version)
);

-- CVEs that affect one version of a package.
CREATE TABLE IF NOT EXISTS cves (
  id TEXT NOT NULL,
  package TEXT NOT NULL,
  version TEXT NOT NULL,
  severity TEXT NOT NULL,
  cvss REAL,
  summary TEXT NOT NULL,
  PRIMARY KEY (package, version, id)
);
CREATE TABLE IF NOT EXISTS cve_checks (
  package TEXT NOT NULL,
  version TEXT NOT NULL,
  at INTEGER NOT NULL,
  known INTEGER NOT NULL,          -- 1: some check worked, the table cves is right
  error TEXT,
  PRIMARY KEY (package, version)
);

-- Append-only; also written to audit.log.
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY,
  at INTEGER NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  proposal_id INTEGER,
  ip TEXT,
  details TEXT NOT NULL DEFAULT ''
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  totp_secret TEXT NOT NULL,       -- base32
  totp_last INTEGER NOT NULL DEFAULT 0,   -- last accepted time step: every code works once
  recovery_codes TEXT NOT NULL     -- JSON, hashes of the unused ones
);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,             -- hash of the cookie
  user_id INTEGER NOT NULL,
  csrf TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  ip TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS login_failures (ip TEXT NOT NULL, at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
