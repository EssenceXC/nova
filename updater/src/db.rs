//! SQLite: recipes, proposals, decisions, accounts (schema.sql).

use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use anyhow::{Context, Result};
use nova_core::bump::SourceReport;
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::de::DeserializeOwned;

use crate::build::BuildReport;
use crate::cve::Cve;

pub fn now() -> i64 {
    jiff::Timestamp::now().as_second()
}

/// States with at most one proposal per package.
pub const OPEN: &str = "('detected','verifying','building','pending','needs_manual','snoozed')";

pub struct Db {
    conn: Mutex<Connection>,
    audit_file: PathBuf,
}

#[derive(Debug, Clone)]
pub struct RecipeRow {
    pub name: String,
    pub path: String,
    pub version: String,
    pub provider: Option<String>,
    pub newest: Option<String>,
    pub last_check: Option<i64>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Proposal {
    pub id: i64,
    pub package: String,
    pub path: String,
    pub old_version: String,
    pub new_version: String,
    pub state: String,
    pub base_text: String,
    pub text: String,
    pub edited: bool,
    pub flags: Vec<String>,
    pub reasons: Vec<String>,
    pub sources: Vec<SourceReport>,
    pub lint: Vec<String>,
    pub build: Option<BuildReport>,
    pub superseded_by: Option<i64>,
    pub snoozed_until: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
    pub decided_at: Option<i64>,
    pub decision_reason: Option<String>,
    pub commit_id: Option<String>,
    /// A group proposal: `package` is the group's name.
    pub group_name: Option<String>,
}

/// One recipe of a group proposal.
#[derive(Debug, Clone, Default)]
pub struct Member {
    pub package: String,
    pub path: String,
    pub old_version: String,
    pub base_text: String,
    pub text: String,
    pub sources: Vec<SourceReport>,
    pub lint: Vec<String>,
    pub problem: Option<String>,
    pub build: Option<BuildReport>,
}

fn member(r: &Row<'_>) -> rusqlite::Result<Member> {
    let build: Option<String> = r.get("build")?;
    Ok(Member {
        package: r.get("package")?,
        path: r.get("path")?,
        old_version: r.get("old_version")?,
        base_text: r.get("base_text")?,
        text: r.get("text")?,
        sources: json(r, "sources")?,
        lint: json(r, "lint")?,
        problem: r.get("problem")?,
        build: build.and_then(|b| serde_json::from_str(&b).ok()),
    })
}

impl Proposal {
    pub fn is_open(&self) -> bool {
        OPEN.contains(&format!("'{}'", self.state))
    }
}

#[derive(Debug, Clone)]
pub struct Audit {
    pub at: i64,
    pub actor: String,
    pub action: String,
    pub proposal_id: Option<i64>,
    pub ip: Option<String>,
    pub details: String,
}

#[derive(Debug, Clone)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub password_hash: String,
    pub totp_secret: String,
    pub totp_last: i64,
    pub recovery_codes: Vec<String>,
}

fn json<T: DeserializeOwned>(r: &Row<'_>, col: &str) -> rusqlite::Result<T> {
    let s: String = r.get(col)?;
    serde_json::from_str(&s).map_err(|e| rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e)))
}

fn proposal(r: &Row<'_>) -> rusqlite::Result<Proposal> {
    let build: Option<String> = r.get("build")?;
    Ok(Proposal {
        id: r.get("id")?,
        package: r.get("package")?,
        path: r.get("path")?,
        old_version: r.get("old_version")?,
        new_version: r.get("new_version")?,
        state: r.get("state")?,
        base_text: r.get("base_text")?,
        text: r.get("text")?,
        edited: r.get("edited")?,
        flags: json(r, "flags")?,
        reasons: json(r, "reasons")?,
        sources: json(r, "sources")?,
        lint: json(r, "lint")?,
        build: build.and_then(|b| serde_json::from_str(&b).ok()),
        superseded_by: r.get("superseded_by")?,
        snoozed_until: r.get("snoozed_until")?,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
        decided_at: r.get("decided_at")?,
        decision_reason: r.get("decision_reason")?,
        commit_id: r.get("commit_id")?,
        group_name: r.get("group_name")?,
    })
}

/// Everything the pipeline finds out about a proposal.
pub struct Findings<'a> {
    pub state: &'a str,
    pub text: &'a str,
    pub flags: &'a [String],
    pub reasons: &'a [String],
    pub sources: &'a [SourceReport],
    pub lint: &'a [String],
}

/// A recipe as it is on `main`.
pub struct OnMain<'a> {
    pub name: &'a str,
    pub path: &'a str,
    pub version: &'a str,
    pub release: i64,
    pub provider: Option<&'a str>,
    pub text: &'a str,
    /// `[update] group`.
    pub group: Option<&'a str>,
    /// `[update] group_leader`.
    pub leader: bool,
}

/// The member that is checked: the one marked as leader, else the first.
pub fn leader<'a, 'b>(members: &'b [&'b OnMain<'a>]) -> Option<&'b OnMain<'a>> {
    members.iter().find(|m| m.leader).or_else(|| members.iter().min_by_key(|m| m.name)).copied()
}

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        conn.pragma_update(None, "journal_mode", "wal")?;
        // Older databases: the table proposals came before groups.
        let cols: Vec<String> = conn.prepare("SELECT name FROM pragma_table_info('proposals')")?.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        if !cols.is_empty() && !cols.iter().any(|c| c == "group_name") {
            conn.execute_batch("ALTER TABLE proposals ADD COLUMN group_name TEXT")?;
        }
        conn.execute_batch(include_str!("schema.sql"))?;
        Ok(Self { conn: Mutex::new(conn), audit_file: path.with_file_name("audit.log") })
    }

    fn c(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn rows<T>(&self, sql: &str, p: impl rusqlite::Params, f: impl FnMut(&Row<'_>) -> rusqlite::Result<T>) -> Result<Vec<T>> {
        let c = self.c();
        let mut st = c.prepare(sql)?;
        let v = st.query_map(p, f)?.collect::<rusqlite::Result<_>>()?;
        Ok(v)
    }

    // ---------------------------------------------------------------- recipes

    /// Take over the state of `main`. Open proposals whose recipe changed
    /// there start again, or end if the version is there already.
    pub fn sync_recipes(&self, recipes: &[OnMain<'_>]) -> Result<()> {
        let mut c = self.c();
        let tx = c.transaction()?;
        let mut gone: HashSet<String> = tx.prepare("SELECT name FROM recipes")?.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        for r in recipes {
            gone.remove(r.name);
            tx.execute(
                "INSERT INTO recipes (name, path, version, release, provider) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(name) DO UPDATE SET path = ?2, release = ?4, provider = ?5,
                   next_check = CASE WHEN version = ?3 THEN next_check ELSE 0 END, version = ?3",
                params![r.name, r.path, r.version, r.release, r.provider],
            )?;
            let open: Option<(i64, String, String)> = tx
                .query_row(&format!("SELECT id, new_version, base_text FROM proposals WHERE package = ?1 AND state IN {OPEN} AND group_name IS NULL"), [r.name], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .optional()?;
            if let Some((id, new, _)) = open.filter(|o| o.2 != r.text) {
                if nova_recipe::vercmp(r.version, &new).is_ge() {
                    tx.execute("UPDATE proposals SET state = 'superseded', decision_reason = 'changed on main', decided_at = ?2, updated_at = ?2 WHERE id = ?1", params![id, now()])?;
                } else {
                    // An edited text was made for the old base.
                    tx.execute("UPDATE proposals SET state = 'detected', edited = 0, text = '', base_text = ?2, path = ?3, old_version = ?4, updated_at = ?5 WHERE id = ?1", params![id, r.text, r.path, r.version, now()])?;
                }
            }
        }
        for g in gone {
            tx.execute("DELETE FROM recipes WHERE name = ?1", [&g])?;
            tx.execute(&format!("UPDATE proposals SET state = 'superseded', decision_reason = 'removed from main', decided_at = ?2, updated_at = ?2 WHERE package = ?1 AND state IN {OPEN} AND group_name IS NULL"), params![g, now()])?;
        }
        // Group proposals start again when a member changed, came or went.
        let groups: Vec<(i64, String, String)> =
            tx.prepare(&format!("SELECT id, group_name, new_version FROM proposals WHERE group_name IS NOT NULL AND state IN {OPEN}"))?.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rusqlite::Result<_>>()?;
        for (id, group, new) in groups {
            let mut now_members: Vec<&OnMain<'_>> = recipes.iter().filter(|r| r.group == Some(group.as_str())).collect();
            now_members.sort_by_key(|m| m.name);
            let Some(lead) = leader(&now_members) else {
                tx.execute("UPDATE proposals SET state = 'superseded', decision_reason = 'removed from main', decided_at = ?2, updated_at = ?2 WHERE id = ?1", params![id, now()])?;
                continue;
            };
            if nova_recipe::vercmp(lead.version, &new).is_ge() {
                tx.execute("UPDATE proposals SET state = 'superseded', decision_reason = 'changed on main', decided_at = ?2, updated_at = ?2 WHERE id = ?1", params![id, now()])?;
                continue;
            }
            let had: Vec<(String, String)> = tx.prepare("SELECT package, base_text FROM proposal_members WHERE proposal_id = ?1 ORDER BY package")?.query_map([id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
            let same = had.len() == now_members.len() && had.iter().zip(&now_members).all(|(h, m)| h.0 == m.name && h.1 == m.text);
            if !same {
                tx.execute("UPDATE proposals SET state = 'detected', text = '', base_text = ?2, path = ?3, old_version = ?4, updated_at = ?5 WHERE id = ?1", params![id, lead.text, lead.path, lead.version, now()])?;
                set_members(&tx, id, &now_members)?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn recipes(&self) -> Result<Vec<RecipeRow>> {
        self.rows("SELECT * FROM recipes ORDER BY name", [], |r| {
            Ok(RecipeRow { name: r.get("name")?, path: r.get("path")?, version: r.get("version")?, provider: r.get("provider")?, newest: r.get("newest")?, last_check: r.get("last_check")?, last_error: r.get("last_error")? })
        })
    }

    pub fn due(&self) -> Result<Vec<String>> {
        self.rows("SELECT name FROM recipes WHERE provider IS NOT NULL AND next_check <= ?1 ORDER BY next_check", [now()], |r| r.get(0))
    }

    /// Check this package, or all, at the next opportunity.
    pub fn check_now(&self, package: Option<&str>) -> Result<()> {
        self.c().execute("UPDATE recipes SET next_check = 0 WHERE ?1 IS NULL OR name = ?1", [package])?;
        Ok(())
    }

    pub fn checked(&self, package: &str, result: std::result::Result<&str, &str>, next: i64) -> Result<()> {
        let (newest, error) = (result.ok(), result.err());
        self.c().execute("UPDATE recipes SET newest = coalesce(?2, newest), last_error = ?3, last_check = ?4, next_check = ?5 WHERE name = ?1", params![package, newest, error, now(), next])?;
        Ok(())
    }

    pub fn rejected_versions(&self, package: &str) -> Result<HashSet<String>> {
        Ok(self.rows("SELECT version FROM rejected_versions WHERE package = ?1", [package], |r| r.get(0))?.into_iter().collect())
    }

    // ---------------------------------------------------------------- proposals

    /// Upstream has `new`. Returns the id of a proposal that is new or starts
    /// again after a failure.
    pub fn propose(&self, r: &OnMain<'_>, new: &str) -> Result<Option<i64>> {
        let mut c = self.c();
        let tx = c.transaction()?;
        let t = now();
        let open: Option<(i64, String)> =
            tx.query_row(&format!("SELECT id, new_version FROM proposals WHERE package = ?1 AND state IN {OPEN}"), [r.name], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
        if open.as_ref().is_some_and(|o| o.1 == new) {
            return Ok(None);
        }
        let failed: Option<i64> = tx
            .query_row("SELECT id FROM proposals WHERE package = ?1 AND new_version = ?2 AND state = 'failed' ORDER BY id DESC LIMIT 1", [r.name, new], |r| r.get(0))
            .optional()?;
        if let Some((old, _)) = &open {
            tx.execute("UPDATE proposals SET state = 'superseded', decided_at = ?2, updated_at = ?2 WHERE id = ?1", params![old, t])?;
        }
        let id = if let Some(id) = failed {
            tx.execute("UPDATE proposals SET state = 'detected', old_version = ?2, base_text = ?3, path = ?4, updated_at = ?5 WHERE id = ?1", params![id, r.version, r.text, r.path, t])?;
            id
        } else {
            tx.execute(
                "INSERT INTO proposals (package, path, old_version, new_version, state, base_text, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, 'detected', ?5, ?6, ?6)",
                params![r.name, r.path, r.version, new, r.text, t],
            )?;
            tx.last_insert_rowid()
        };
        if let Some((old, _)) = open {
            tx.execute("UPDATE proposals SET superseded_by = ?2 WHERE id = ?1", [old, id])?;
        }
        // An older attempt that failed is of no interest any more.
        tx.execute("UPDATE proposals SET state = 'superseded', superseded_by = ?3, updated_at = ?4 WHERE package = ?1 AND state = 'failed' AND id != ?2", params![r.name, id, id, t])?;
        tx.commit()?;
        Ok(Some(id))
    }

    /// Upstream has `new` for a group, found through its leader: one
    /// proposal for all members. Open proposals of single members end.
    pub fn propose_group(&self, group: &str, members: &[&OnMain<'_>], new: &str) -> Result<Option<i64>> {
        let lead = leader(members).context("a group without members")?;
        let mut c = self.c();
        let tx = c.transaction()?;
        let t = now();
        let open: Option<(i64, String)> = tx
            .query_row(&format!("SELECT id, new_version FROM proposals WHERE package = ?1 AND state IN {OPEN}"), [group], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        if open.as_ref().is_some_and(|o| o.1 == new) {
            return Ok(None);
        }
        let failed: Option<i64> = tx
            .query_row("SELECT id FROM proposals WHERE package = ?1 AND new_version = ?2 AND state = 'failed' AND group_name IS NOT NULL ORDER BY id DESC LIMIT 1", [group, new], |r| r.get(0))
            .optional()?;
        if let Some((old, _)) = &open {
            tx.execute("UPDATE proposals SET state = 'superseded', decided_at = ?2, updated_at = ?2 WHERE id = ?1", params![old, t])?;
        }
        let id = if let Some(id) = failed {
            tx.execute("UPDATE proposals SET state = 'detected', text = '', old_version = ?2, base_text = ?3, path = ?4, updated_at = ?5 WHERE id = ?1", params![id, lead.version, lead.text, lead.path, t])?;
            id
        } else {
            tx.execute(
                "INSERT INTO proposals (package, path, old_version, new_version, state, base_text, created_at, updated_at, group_name) VALUES (?1, ?2, ?3, ?4, 'detected', ?5, ?6, ?6, ?1)",
                params![group, lead.path, lead.version, new, lead.text, t],
            )?;
            tx.last_insert_rowid()
        };
        set_members(&tx, id, members)?;
        let reason = format!("part of the group proposal {group} {new}");
        for m in members {
            tx.execute(&format!("UPDATE proposals SET state = 'superseded', superseded_by = ?2, decision_reason = ?3, decided_at = ?4, updated_at = ?4 WHERE package = ?1 AND group_name IS NULL AND (state = 'failed' OR state IN {OPEN})"), params![m.name, id, reason, t])?;
        }
        if let Some((old, _)) = open {
            tx.execute("UPDATE proposals SET superseded_by = ?2 WHERE id = ?1", [old, id])?;
        }
        tx.execute("UPDATE proposals SET state = 'superseded', superseded_by = ?3, updated_at = ?4 WHERE package = ?1 AND state = 'failed' AND id != ?2", params![group, id, id, t])?;
        tx.commit()?;
        Ok(Some(id))
    }

    /// The recipes of a group proposal, by name.
    pub fn members(&self, id: i64) -> Result<Vec<Member>> {
        self.rows("SELECT * FROM proposal_members WHERE proposal_id = ?1 ORDER BY package", [id], member)
    }

    /// Like `found`, with what was found for every member.
    pub fn found_group(&self, p: &Proposal, from: &str, f: &Findings<'_>, members: &[Member]) -> Result<bool> {
        let mut c = self.c();
        let tx = c.transaction()?;
        let n = tx.execute(
            "UPDATE proposals SET state = ?3, text = ?4, flags = ?5, reasons = ?6, sources = ?7, lint = ?8, build = NULL, updated_at = ?9 WHERE id = ?1 AND state = ?2 AND base_text = ?10",
            params![p.id, from, f.state, f.text, serde_json::to_string(f.flags)?, serde_json::to_string(f.reasons)?, serde_json::to_string(f.sources)?, serde_json::to_string(f.lint)?, now(), p.base_text],
        )?;
        if n > 0 {
            for m in members {
                tx.execute(
                    "UPDATE proposal_members SET text = ?3, sources = ?4, lint = ?5, problem = ?6, build = NULL WHERE proposal_id = ?1 AND package = ?2 AND base_text = ?7",
                    params![p.id, m.package, m.text, serde_json::to_string(&m.sources)?, serde_json::to_string(&m.lint)?, m.problem, m.base_text],
                )?;
            }
        }
        tx.commit()?;
        Ok(n > 0)
    }

    /// Like `built`, with the report of every member.
    pub fn built_group(&self, p: &Proposal, state: &str, flags: &[String], reasons: &[String], b: &BuildReport, members: &[(String, BuildReport)]) -> Result<bool> {
        let mut c = self.c();
        let tx = c.transaction()?;
        let n = tx.execute(
            "UPDATE proposals SET state = ?2, flags = ?3, reasons = ?4, build = ?5, updated_at = ?6 WHERE id = ?1 AND state = 'building' AND text = ?7",
            params![p.id, state, serde_json::to_string(flags)?, serde_json::to_string(reasons)?, serde_json::to_string(b)?, now(), p.text],
        )?;
        if n > 0 {
            for (name, r) in members {
                tx.execute("UPDATE proposal_members SET build = ?3 WHERE proposal_id = ?1 AND package = ?2", params![p.id, name, serde_json::to_string(r)?])?;
            }
        }
        tx.commit()?;
        Ok(n > 0)
    }

    /// A proposal for a single member of a group ends.
    pub fn end_single(&self, id: i64, reason: &str) -> Result<()> {
        self.c().execute("UPDATE proposals SET state = 'superseded', decision_reason = ?2, decided_at = ?3, updated_at = ?3 WHERE id = ?1 AND group_name IS NULL", params![id, reason, now()])?;
        Ok(())
    }

    /// The package is checked through its group's leader.
    pub fn checked_with_group(&self, package: &str, next: i64) -> Result<()> {
        self.c().execute("UPDATE recipes SET last_error = NULL, last_check = ?2, next_check = ?3 WHERE name = ?1", params![package, now(), next])?;
        Ok(())
    }

    pub fn get(&self, id: i64) -> Result<Option<Proposal>> {
        Ok(self.c().query_row("SELECT * FROM proposals WHERE id = ?1", [id], proposal).optional()?)
    }

    /// `state`: one state, `open` or `all`.
    pub fn proposals(&self, state: &str, package: Option<&str>) -> Result<Vec<Proposal>> {
        let cond = match state {
            "all" => "1".to_owned(),
            "open" => format!("state IN {OPEN}"),
            _ => "state = ?1".to_owned(),
        };
        self.rows(&format!("SELECT * FROM proposals WHERE {cond} AND (?2 IS NULL OR package = ?2) AND ?1 IS NOT NULL ORDER BY updated_at DESC, id DESC LIMIT 500"), params![state, package], proposal)
    }

    pub fn counts(&self) -> Result<Vec<(String, i64)>> {
        self.rows("SELECT state, count(*) FROM proposals GROUP BY state ORDER BY state", [], |r| Ok((r.get(0)?, r.get(1)?)))
    }

    /// Next proposal in `from`, moved to `to`.
    pub fn take(&self, from: &str, to: &str) -> Result<Option<Proposal>> {
        Ok(self.c().query_row("UPDATE proposals SET state = ?2, updated_at = ?3 WHERE id = (SELECT id FROM proposals WHERE state = ?1 ORDER BY updated_at LIMIT 1) RETURNING *", params![from, to, now()], proposal).optional()?)
    }

    /// After a restart: begin interrupted work again.
    pub fn resume(&self) -> Result<()> {
        self.c().execute("UPDATE proposals SET state = 'detected' WHERE state = 'verifying'", [])?;
        Ok(())
    }

    /// Only while the proposal is still in state `from` with the same base:
    /// a decision or a change on main in the meantime wins.
    pub fn found(&self, p: &Proposal, from: &str, f: &Findings<'_>) -> Result<bool> {
        let n = self.c().execute(
            "UPDATE proposals SET state = ?3, text = ?4, flags = ?5, reasons = ?6, sources = ?7, lint = ?8, build = NULL, updated_at = ?9 WHERE id = ?1 AND state = ?2 AND base_text = ?10",
            params![p.id, from, f.state, f.text, serde_json::to_string(f.flags)?, serde_json::to_string(f.reasons)?, serde_json::to_string(f.sources)?, serde_json::to_string(f.lint)?, now(), p.base_text],
        )?;
        Ok(n > 0)
    }

    pub fn built(&self, p: &Proposal, state: &str, flags: &[String], reasons: &[String], b: &BuildReport) -> Result<bool> {
        let n = self.c().execute(
            "UPDATE proposals SET state = ?2, flags = ?3, reasons = ?4, build = ?5, updated_at = ?6 WHERE id = ?1 AND state = 'building' AND text = ?7",
            params![p.id, state, serde_json::to_string(flags)?, serde_json::to_string(reasons)?, serde_json::to_string(b)?, now(), p.text],
        )?;
        Ok(n > 0)
    }

    /// Change the state if it is one of `from`.
    pub fn set_state(&self, id: i64, from: &[&str], to: &str) -> Result<bool> {
        let list = serde_json::to_string(from)?;
        Ok(self.c().execute("UPDATE proposals SET state = ?2, updated_at = ?3 WHERE id = ?1 AND state IN (SELECT value FROM json_each(?4))", params![id, to, now(), list])? > 0)
    }

    pub fn edited(&self, id: i64, text: &str) -> Result<bool> {
        Ok(self.c().execute("UPDATE proposals SET text = ?2, edited = 1, state = 'detected', updated_at = ?3 WHERE id = ?1 AND state IN ('pending','needs_manual','snoozed') AND group_name IS NULL", params![id, text, now()])? > 0)
    }

    pub fn merged(&self, id: i64, commit: &str) -> Result<()> {
        self.c().execute("UPDATE proposals SET state = 'merged', commit_id = ?2, decided_at = ?3, updated_at = ?3 WHERE id = ?1", params![id, commit, now()])?;
        Ok(())
    }

    pub fn reject(&self, id: i64, reason: &str) -> Result<bool> {
        let mut c = self.c();
        let tx = c.transaction()?;
        let n = tx.execute(&format!("UPDATE proposals SET state = 'rejected', decision_reason = ?2, decided_at = ?3, updated_at = ?3 WHERE id = ?1 AND (state = 'failed' OR state IN {OPEN})"), params![id, reason, now()])?;
        if n > 0 {
            tx.execute("INSERT OR REPLACE INTO rejected_versions SELECT package, new_version, ?2, ?3 FROM proposals WHERE id = ?1", params![id, reason, now()])?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    pub fn snooze(&self, id: i64, until: i64) -> Result<bool> {
        Ok(self.c().execute("UPDATE proposals SET state = 'snoozed', snoozed_until = ?2, updated_at = ?3 WHERE id = ?1 AND state IN ('pending','needs_manual')", params![id, until, now()])? > 0)
    }

    pub fn wake(&self) -> Result<()> {
        self.c().execute("UPDATE proposals SET state = CASE WHEN reasons = '[]' THEN 'pending' ELSE 'needs_manual' END, snoozed_until = NULL, updated_at = ?1 WHERE state = 'snoozed' AND snoozed_until <= ?1", [now()])?;
        Ok(())
    }

    // ---------------------------------------------------------------- CVEs

    /// (package, version) pairs whose CVEs are missing or older than `before`.
    /// Proposed versions too, to see what they fix.
    pub fn cves_due(&self, before: i64) -> Result<Vec<(String, String)>> {
        self.rows(
            &format!(
                "SELECT n, v FROM (SELECT name AS n, version AS v FROM recipes UNION SELECT package, new_version FROM proposals WHERE state IN {OPEN})
                 LEFT JOIN cve_checks ON package = n AND version = v WHERE at IS NULL OR at < ?1 OR error IS NOT NULL AND at < ?2 ORDER BY at"
            ),
            [before, now() - 3600],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
    }

    pub fn store_cves(&self, package: &str, version: &str, found: std::result::Result<&[Cve], &str>) -> Result<()> {
        let mut c = self.c();
        let tx = c.transaction()?;
        if let Ok(list) = found {
            tx.execute("DELETE FROM cves WHERE package = ?1 AND version = ?2", [package, version])?;
            for v in list {
                tx.execute("INSERT OR REPLACE INTO cves VALUES (?1, ?2, ?3, ?4, ?5, ?6)", params![v.id, package, version, v.severity, v.cvss, v.summary])?;
            }
        }
        tx.execute("INSERT INTO cve_checks VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT DO UPDATE SET at = ?3, known = max(known, ?4), error = ?5", params![package, version, now(), found.is_ok(), found.err()])?;
        tx.commit()?;
        Ok(())
    }

    /// `None`: never checked.
    pub fn cves(&self, package: &str, version: &str) -> Result<Option<Vec<Cve>>> {
        let known = self.rows("SELECT 1 FROM cve_checks WHERE package = ?1 AND version = ?2 AND known", [package, version], |_| Ok(()))?;
        if known.is_empty() {
            return Ok(None);
        }
        Ok(Some(self.rows("SELECT id, severity, cvss, summary FROM cves WHERE package = ?1 AND version = ?2 ORDER BY cvss DESC, id", [package, version], |r| {
            Ok(Cve { id: r.get(0)?, severity: r.get(1)?, cvss: r.get(2)?, summary: r.get(3)? })
        })?))
    }

    // ---------------------------------------------------------------- audit

    pub fn audit(&self, actor: &str, action: &str, proposal: Option<i64>, ip: Option<&str>, details: &str) -> Result<()> {
        let at = now();
        self.c().execute("INSERT INTO audit_log (at, actor, action, proposal_id, ip, details) VALUES (?1, ?2, ?3, ?4, ?5, ?6)", params![at, actor, action, proposal, ip, details])?;
        let line = serde_json::json!({"at": at, "actor": actor, "action": action, "proposal": proposal, "ip": ip, "details": details});
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&self.audit_file)?;
        writeln!(f, "{line}")?;
        Ok(())
    }

    pub fn audit_log(&self, action: Option<&str>, limit: i64) -> Result<Vec<Audit>> {
        self.rows("SELECT * FROM audit_log WHERE ?1 IS NULL OR action = ?1 ORDER BY id DESC LIMIT ?2", params![action, limit], |r| {
            Ok(Audit { at: r.get("at")?, actor: r.get("actor")?, action: r.get("action")?, proposal_id: r.get("proposal_id")?, ip: r.get("ip")?, details: r.get("details")? })
        })
    }

    // ---------------------------------------------------------------- accounts

    pub fn user(&self, name: &str) -> Result<Option<User>> {
        Ok(self.rows("SELECT * FROM users WHERE name = ?1", [name], |r| {
            Ok(User { id: r.get("id")?, name: r.get("name")?, password_hash: r.get("password_hash")?, totp_secret: r.get("totp_secret")?, totp_last: r.get("totp_last")?, recovery_codes: json(r, "recovery_codes")? })
        })?.pop())
    }

    pub fn save_user(&self, name: &str, password_hash: &str, totp_secret: &str, recovery: &[String]) -> Result<()> {
        self.c().execute(
            "INSERT INTO users (name, password_hash, totp_secret, recovery_codes) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(name) DO UPDATE SET password_hash = ?2, totp_secret = ?3, recovery_codes = ?4, totp_last = 0",
            params![name, password_hash, totp_secret, serde_json::to_string(recovery)?],
        )?;
        Ok(())
    }

    pub fn set_password(&self, user: i64, hash: &str) -> Result<()> {
        self.c().execute("UPDATE users SET password_hash = ?2 WHERE id = ?1", params![user, hash])?;
        Ok(())
    }

    /// Mark a TOTP step as used; false if it, or a later one, was used before.
    pub fn use_totp(&self, user: i64, step: i64) -> Result<bool> {
        Ok(self.c().execute("UPDATE users SET totp_last = ?2 WHERE id = ?1 AND totp_last < ?2", [user, step])? > 0)
    }

    pub fn use_recovery(&self, user: &User, hash: &str) -> Result<bool> {
        let left: Vec<&String> = user.recovery_codes.iter().filter(|c| *c != hash).collect();
        if left.len() == user.recovery_codes.len() {
            return Ok(false);
        }
        let n = self.c().execute("UPDATE users SET recovery_codes = ?2 WHERE id = ?1 AND recovery_codes = ?3", params![user.id, serde_json::to_string(&left)?, serde_json::to_string(&user.recovery_codes)?])?;
        Ok(n > 0)
    }

    pub fn new_session(&self, id: &str, user: i64, csrf: &str, ip: &str) -> Result<()> {
        let t = now();
        self.c().execute("INSERT INTO sessions VALUES (?1, ?2, ?3, ?4, ?4, ?5)", params![id, user, csrf, t, ip])?;
        Ok(())
    }

    /// User name, csrf token and user id of a session that is neither too old
    /// nor idle for too long; counts as activity.
    pub fn session(&self, id: &str, max_age: i64, max_idle: i64) -> Result<Option<(String, String, i64)>> {
        let t = now();
        let c = self.c();
        let hit = c
            .query_row("SELECT name, csrf, user_id FROM sessions JOIN users ON users.id = user_id WHERE sessions.id = ?1 AND created_at > ?2 AND last_seen > ?3", params![id, t - max_age, t - max_idle], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;
        if hit.is_some() {
            c.execute("UPDATE sessions SET last_seen = ?2 WHERE id = ?1", params![id, t])?;
        }
        Ok(hit)
    }

    /// `None`: all of them.
    pub fn end_sessions(&self, id: Option<&str>) -> Result<()> {
        self.c().execute("DELETE FROM sessions WHERE ?1 IS NULL OR id = ?1", [id])?;
        Ok(())
    }

    pub fn login_failed(&self, ip: &str) -> Result<()> {
        self.c().execute("INSERT INTO login_failures VALUES (?1, ?2)", params![ip, now()])?;
        Ok(())
    }

    pub fn login_failures(&self, ip: &str, since: i64) -> Result<i64> {
        Ok(self.c().query_row("SELECT count(*) FROM login_failures WHERE ip = ?1 AND at > ?2", params![ip, since], |r| r.get(0))?)
    }

    pub fn clean_up(&self, session_age: i64) -> Result<()> {
        let c = self.c();
        c.execute("DELETE FROM sessions WHERE created_at < ?1", [now() - session_age])?;
        c.execute("DELETE FROM login_failures WHERE at < ?1", [now() - 86400])?;
        Ok(())
    }

    // ---------------------------------------------------------------- misc

    pub fn meta(&self, key: &str) -> Result<Option<String>> {
        Ok(self.c().query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0)).optional()?)
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        self.c().execute("INSERT OR REPLACE INTO meta VALUES (?1, ?2)", [key, value])?;
        Ok(())
    }
}

/// Replace the members of a group proposal.
fn set_members(tx: &rusqlite::Transaction<'_>, id: i64, members: &[&OnMain<'_>]) -> Result<()> {
    tx.execute("DELETE FROM proposal_members WHERE proposal_id = ?1", [id])?;
    for m in members {
        tx.execute("INSERT INTO proposal_members (proposal_id, package, path, old_version, base_text) VALUES (?1, ?2, ?3, ?4, ?5)", params![id, m.name, m.path, m.version, m.text])?;
    }
    Ok(())
}
