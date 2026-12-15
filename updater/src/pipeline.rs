//! From a new upstream version to a proposal, and from an approved proposal
//! to a signed commit (docs/updater.md §2 to §7).

use std::collections::BTreeSet;
use std::fs::File;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use nova_core::{bump, upstream};
use nova_recipe::Recipe;
use nova_recipe::lint::{Diagnostic, Level, LintContext, lint_recipe, parse_recipe};
use nova_recipe::schema::Provider;
use nova_recipe::vars::version_parts;

use crate::app::{App, Tree, on_main};
use crate::build::{self, BuildReport};
use crate::config::{duration, time_of_day};
use crate::cve;
use crate::db::{Findings, Proposal, now};

/// Flags that need a second look: approving asks for a fresh code.
pub const WARNINGS: &[&str] = &["major", "unsigned", "signature_removed", "lint", "abi_change", "setuid", "edited"];

/// Ask upstream about one package.
pub fn check(app: &App, name: &str) -> Result<()> {
    let tree = app.tree()?;
    let Some(e) = tree.index.get(name) else { return Ok(()) };
    let interval = e.recipe.update.as_ref().and_then(|u| u.interval.as_deref()).and_then(|i| duration(i).ok()).map_or_else(|| duration(&app.cfg.check.default_interval), Ok)?;
    // ±20 %, so that the checks spread out.
    let next = now() + interval * 4 / 5 + i64::from(u16::from_ne_bytes(crate::auth::random())) * interval * 2 / 5 / 65536;
    let rejected = app.db.rejected_versions(name)?;
    match upstream::check_except(&e.recipe, &|v| rejected.contains(v)) {
        Ok(None) => Ok(()),
        Ok(Some(f)) => {
            app.db.checked(name, Ok(&f.newest), next)?;
            if f.outdated {
                let (path, text) = (tree.path_of(e), std::fs::read_to_string(&e.path)?);
                if let Some(id) = app.db.propose(&on_main(&path, &text, e), &f.newest)? {
                    app.db.audit("system", "detected", Some(id), None, &format!("{name} {} → {}", e.recipe.package.version, f.newest))?;
                }
            }
            Ok(())
        }
        // Sooner than usual, the server may be back.
        Err(x) => app.db.checked(name, Err(&format!("{x:#}")), now() + interval.min(3600)),
    }
}

/// What only a comparison of the recipes shows.
fn compare(old: &Recipe, new: &Recipe) -> Vec<String> {
    let mut flags = Vec::new();
    let (o, n) = (version_parts(&old.package.version), version_parts(&new.package.version));
    // A new kernel branch is as big a step as a major version elsewhere.
    let kernel = new.update.as_ref().is_some_and(|u| u.provider == Provider::Kernel);
    if o[0] != n[0] || kernel && o[1] != n[1] {
        flags.push("major".to_owned());
    }
    let signed = |r: &Recipe| r.source.iter().filter(|s| s.signature.is_some() || s.checksums_signed.is_some()).count();
    if signed(new) < signed(old) {
        flags.push("signature_removed".to_owned());
    } else if signed(new) == 0 && !new.source.is_empty() {
        flags.push("unsigned".to_owned());
    }
    flags
}

fn lint(tree: &Tree, p: &Proposal, text: &str) -> Vec<Diagnostic> {
    let recipe = match parse_recipe(text) {
        Ok(r) => r,
        Err(d) => return vec![d],
    };
    let known = tree.index.known_packages();
    let file = tree.dir.join(&p.path);
    lint_recipe(&recipe, &LintContext { recipe_dir: file.parent(), repo_root: Some(&tree.dir), known_packages: Some(&known) })
}

/// Fetch, verify and edit: state `verifying` to `building`, `pending`,
/// `needs_manual` or `failed`.
pub fn prepare(app: &App, p: &Proposal) -> Result<()> {
    let tree = app.tree()?;
    let keys = tree.dir.join("keys/pgp");
    std::fs::create_dir_all(app.cfg.logs())?;
    let mut log = File::create(app.cfg.logs().join(format!("verify-{}.log", p.id)))?;
    let parsed = if p.edited { parse_recipe(&p.text).err() } else { None };
    let draft = if let Some(d) = parsed {
        Ok(bump::Draft { text: p.text.clone(), sources: vec![], problem: Some(d.to_string()) })
    } else if p.edited {
        bump::verify(&p.text, &app.cfg.sources(), Some(&keys), &mut log)
    } else {
        bump::draft(&p.base_text, &p.new_version, &app.cfg.sources(), Some(&keys), &mut log)
    };
    let d = match draft {
        Ok(d) => d,
        Err(e) => {
            // Again at the next check.
            let reasons = [format!("{e:#}")];
            app.db.found(p, "verifying", &Findings { state: "failed", text: &p.text, flags: &[], reasons: &reasons, sources: &[], lint: &[] })?;
            return Ok(());
        }
    };
    let mut reasons: Vec<String> = d.problem.into_iter().collect();
    let mut flags = Vec::new();
    let before: BTreeSet<String> = lint(&tree, p, &p.base_text).iter().map(ToString::to_string).collect();
    let new: Vec<Diagnostic> = lint(&tree, p, &d.text).into_iter().filter(|x| !before.contains(&x.to_string())).collect();
    if let (Ok(old), Ok(new)) = (parse_recipe(&p.base_text), parse_recipe(&d.text)) {
        flags = compare(&old, &new);
        if (&new.package.name, &new.package.version) != (&p.package, &p.new_version) {
            reasons.push(format!("the recipe is no longer {} {}", p.package, p.new_version));
        }
    }
    if new.iter().any(|x| x.level == Level::Error) {
        reasons.push("nova lint reports errors".into());
    } else if !new.is_empty() {
        flags.push("lint".into());
    }
    if p.edited {
        flags.push("edited".into());
    }
    let state = if !reasons.is_empty() { "needs_manual" } else if app.cfg.build.enabled { "building" } else { "pending" };
    let lint: Vec<String> = new.iter().map(ToString::to_string).collect();
    app.db.found(p, "verifying", &Findings { state, text: &d.text, flags: &flags, reasons: &reasons, sources: &d.sources, lint: &lint })?;
    Ok(())
}

/// Test build: state `building` to `pending` or `needs_manual`.
pub fn test_build(app: &App, p: &Proposal) -> Result<()> {
    let tree = app.tree()?;
    let gone = || app.db.get(p.id).ok().flatten().is_none_or(|q| q.state != "building" || q.text != p.text);
    let report = if app.cfg.build.skip.contains(&p.package) {
        BuildReport::skipped("too large for a test build (build.skip)")
    } else {
        let job = build::Job { id: p.id, package: &p.package, path: &p.path, text: &p.text, tree: &tree.dir };
        build::run(&app.cfg, &job, &gone).unwrap_or_else(|e| BuildReport { log: Some(format!("build-{}.log", p.id)), ..BuildReport::skipped(&format!("{e:#}")) })
    };
    let mut flags: Vec<String> = p.flags.iter().filter(|f| !["abi_change", "setuid"].contains(&f.as_str())).cloned().collect();
    let mut reasons = Vec::new();
    if report.status == "failed" {
        reasons.push(format!("the test build failed{}{}", if report.note.is_empty() { "" } else { ": " }, report.note));
    }
    if !report.sonames_removed.is_empty() {
        flags.push("abi_change".into());
    }
    if !report.new_setuid.is_empty() {
        flags.push("setuid".into());
    }
    app.db.built(p, if reasons.is_empty() { "pending" } else { "needs_manual" }, &flags, &reasons, &report)?;
    Ok(())
}

/// Create the signed commit. `actor` already showed who they are.
pub fn approve(app: &App, id: i64, actor: &str, ip: &str) -> Result<String> {
    let p = app.db.get(id)?.context("no such proposal")?;
    ensure!(p.state == "pending", "only a pending proposal can be approved, this one is {}", p.state);
    let fixed = fixed_cves(app, &p)?;
    let mut message = format!("{}: {} -> {}\n\nProposal: {}\nApproved-by: {actor}\n", p.package, p.old_version, p.new_version, p.id);
    for s in p.sources.iter().filter_map(|s| s.signer.as_ref()).collect::<BTreeSet<_>>() {
        message += &format!("Upstream-Signature: {s}\n");
    }
    message += &format!("Test-Build: {}\n", p.build.as_ref().map_or("none", |b| &b.status));
    for c in &fixed {
        message += &format!("Fixes: {}\n", c.id);
    }
    let commit = app.commit(&p.path, &p.text, &message, |on_main| {
        if on_main != Some(&p.base_text) {
            bail!("the recipe changed on main in the meantime, the proposal is being prepared again");
        }
        // Someone else may have decided, or an edit may have come in.
        let again = app.db.get(id)?.context("no such proposal")?;
        ensure!(again.state == "pending" && again.text == p.text, "the proposal changed in the meantime, look at it again");
        Ok(())
    })?;
    app.db.merged(id, &commit)?;
    app.db.audit(actor, "approve", Some(id), Some(ip), &format!("{} {} → {}, commit {commit}", p.package, p.old_version, p.new_version))?;
    app.reload()?;
    Ok(commit)
}

/// CVEs of the old version that the new one does not have. Empty if unknown.
pub fn fixed_cves(app: &App, p: &Proposal) -> Result<Vec<cve::Cve>> {
    let (Some(old), Some(new)) = (app.db.cves(&p.package, &p.old_version)?, app.db.cves(&p.package, &p.new_version)?) else { return Ok(Vec::new()) };
    Ok(old.into_iter().filter(|c| !new.iter().any(|n| n.id == c.id)).collect())
}

/// The signed sign of life (docs/repository.md §4).
pub fn heartbeat(app: &App) -> Result<()> {
    let time = jiff::Timestamp::from_second(now())?.to_string();
    let commit = app.commit(".nova/heartbeat", &format!("{time}\n"), &format!("heartbeat: {time}\n"), |_| Ok(()))?;
    app.db.set_meta("heartbeat", &now().to_string())?;
    app.db.audit("system", "heartbeat", None, None, &commit)?;
    app.reload()
}

/// Send `main` to the servers that serve it, if it moved since. A failure is
/// tried again, and shown on the dashboard.
pub fn publish(app: &App) -> Result<()> {
    let head = app.git.head()?;
    for url in &app.cfg.repo.publish {
        let done = format!("published {url}");
        if app.db.meta(&done)?.as_deref() == Some(head.as_str()) {
            continue;
        }
        let failed = format!("publish error {url}");
        match app.git.push(url, &app.cfg.repo) {
            Ok(()) => {
                app.db.set_meta(&done, &head)?;
                app.db.set_meta(&failed, "")?;
            }
            Err(e) => {
                let e = format!("{e:#}");
                if app.db.meta(&failed)?.as_deref() != Some(e.as_str()) {
                    eprintln!("error: publishing to {url}: {e}");
                }
                app.db.set_meta(&failed, &e)?;
            }
        }
    }
    Ok(())
}

/// Due at the configured time of day, or if the last one is over a day old.
fn heartbeat_due(last: Option<i64>, at: i64, now: i64) -> bool {
    let today = now - now.rem_euclid(86400) + at * 60;
    let slot = if today <= now { today } else { today - 86400 };
    last.is_none_or(|l| l < slot)
}

// -------------------------------------------------------------------- workers

static STOP: AtomicBool = AtomicBool::new(false);

pub fn stop() {
    STOP.store(true, Ordering::Relaxed);
}

/// Call `f` again and again; it returns whether there may be more to do.
fn worker(app: &Arc<App>, name: &'static str, idle: u64, f: impl Fn(&App) -> Result<bool> + Send + 'static) -> JoinHandle<()> {
    let app = Arc::clone(app);
    std::thread::spawn(move || {
        while !STOP.load(Ordering::Relaxed) {
            let more = f(&app).unwrap_or_else(|e| {
                eprintln!("error: {name}: {e:#}");
                false
            });
            if !more {
                for _ in 0..idle {
                    if STOP.load(Ordering::Relaxed) {
                        return;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        }
    })
}

pub fn start(app: &Arc<App>) -> Result<Vec<JoinHandle<()>>> {
    nova_core::util::remove_dir_all_if_exists(&app.cfg.trees())?;
    app.db.resume()?;
    app.reload()?;
    let mut w = vec![
        worker(app, "watching main", 10, |app| {
            app.reload()?;
            app.db.wake()?;
            Ok(false)
        }),
        worker(app, "preparing", 2, |app| {
            let Some(p) = app.db.take("detected", "verifying")? else { return Ok(false) };
            prepare(app, &p).or_else(|e| {
                app.db.found(&p, "verifying", &Findings { state: "failed", text: &p.text, flags: &[], reasons: &[format!("{e:#}")], sources: &[], lint: &[] }).map(|_| ())
            })?;
            Ok(true)
        }),
        worker(app, "test build", 2, |app| {
            let Some(p) = app.db.take("building", "building")? else { return Ok(false) };
            test_build(app, &p)?;
            Ok(true)
        }),
        worker(app, "publishing", 15, |app| publish(app).map(|()| false)),
        worker(app, "daily work", 60, |app| {
            let last = app.db.meta("heartbeat")?.and_then(|s| s.parse().ok());
            if heartbeat_due(last, time_of_day(&app.cfg.repo.heartbeat_at)?, now()) {
                heartbeat(app)?;
            }
            app.db.clean_up(crate::auth::SESSION_AGE)?;
            prune(app)?;
            Ok(false)
        }),
    ];
    if app.cfg.check.enabled {
        w.push(worker(app, "checking", 5, |app| {
            let due = app.db.due()?;
            for names in due.chunks(app.cfg.check.concurrency) {
                if STOP.load(Ordering::Relaxed) {
                    break;
                }
                std::thread::scope(|s| {
                    for n in names {
                        s.spawn(move || check(app, n).unwrap_or_else(|e| eprintln!("error: checking {n}: {e:#}")));
                    }
                });
            }
            Ok(false)
        }));
    }
    if app.cfg.cve.enabled {
        w.push(worker(app, "CVEs", 30, cves));
    }
    Ok(w)
}

fn cves(app: &App) -> Result<bool> {
    let key = app.cfg.cve.nvd_api_key_file.as_ref().map(std::fs::read_to_string).transpose().context("reading the NVD key")?;
    let key = key.as_deref().map(str::trim);
    let due = app.db.cves_due(now() - duration(&app.cfg.cve.refresh)?)?;
    let tree = app.tree()?;
    let mut failures = 0;
    for (name, version) in due {
        let Some(sec) = tree.index.get(&name).and_then(|e| e.recipe.security.as_ref()).filter(|s| !s.cpe.is_empty() || !s.osv.is_empty()) else { continue };
        if STOP.load(Ordering::Relaxed) {
            break;
        }
        match cve::lookup(sec, &version, key) {
            Ok(v) => {
                app.db.store_cves(&name, &version, Ok(&v))?;
                failures = 0;
            }
            Err(e) => {
                app.db.store_cves(&name, &version, Err(&format!("{e:#}")))?;
                failures += 1;
                if failures == 3 {
                    bail!("{name} {version}: {e:#}; giving up for now");
                }
            }
        }
        std::thread::sleep(cve::pause(key.is_some()));
    }
    Ok(false)
}

/// Sources and packages not touched for a month.
fn prune(app: &App) -> Result<()> {
    let old = std::time::SystemTime::now() - Duration::from_secs(30 * 86400);
    for dir in [app.cfg.sources(), app.cfg.cache().join("pkgs"), app.cfg.logs()] {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let m = e.metadata()?;
            if m.is_file() && m.modified()? < old {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heartbeats() {
        let day = 20_000 * 86400;
        let three = 180;
        assert!(heartbeat_due(None, three, day));
        assert!(heartbeat_due(Some(day - 86400 + 3 * 3600 + 5), three, day + 3 * 3600));
        assert!(!heartbeat_due(Some(day + 3 * 3600 + 5), three, day + 80_000));
        assert!(!heartbeat_due(Some(day - 60), three, day + 3600), "the one of yesterday is still good");
        assert!(heartbeat_due(Some(day - 86400), three, day + 3600), "yesterday's was missed");
    }
}
