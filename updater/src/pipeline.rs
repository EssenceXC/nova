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
use crate::db::{Findings, Member, OnMain, Proposal, leader, now};

/// Flags that need a second look: approving asks for a fresh code.
pub const WARNINGS: &[&str] = &["major", "unsigned", "signature_removed", "lint", "abi_change", "setuid", "edited"];

/// The recipes of a group on `main`, as (path, text, entry), by name.
fn group_on_main<'t>(tree: &'t Tree, group: &str) -> Result<Vec<(String, String, &'t nova_recipe::repo::RecipeEntry)>> {
    let mut v = Vec::new();
    for e in &tree.index.recipes {
        if e.recipe.update.as_ref().filter(|u| !u.disabled).and_then(|u| u.group.as_deref()) == Some(group) {
            v.push((tree.path_of(e), std::fs::read_to_string(&e.path)?, e));
        }
    }
    v.sort_by(|a, b| a.2.recipe.package.name.cmp(&b.2.recipe.package.name));
    Ok(v)
}

/// The group of a recipe, if it is updated as one with others.
fn group_of<'t>(tree: &'t Tree, package: &str) -> Option<&'t str> {
    tree.index.get(package)?.recipe.update.as_ref().filter(|u| !u.disabled)?.group.as_deref().filter(|g| !g.is_empty())
}

/// Ask upstream about one package. Members of a group are asked through
/// their leader.
pub fn check(app: &App, name: &str) -> Result<()> {
    let tree = app.tree()?;
    let Some(e) = tree.index.get(name) else { return Ok(()) };
    let interval = e.recipe.update.as_ref().and_then(|u| u.interval.as_deref()).and_then(|i| duration(i).ok()).map_or_else(|| duration(&app.cfg.check.default_interval), Ok)?;
    // ±20 %, so that the checks spread out.
    let next = now() + interval * 4 / 5 + i64::from(u16::from_ne_bytes(crate::auth::random())) * interval * 2 / 5 / 65536;
    let group = group_of(&tree, name);
    let members = group.map(|g| group_on_main(&tree, g)).transpose()?.unwrap_or_default();
    let on: Vec<OnMain<'_>> = members.iter().map(|(p, t, e)| on_main(p, t, e)).collect();
    let refs: Vec<&OnMain<'_>> = on.iter().collect();
    if group.is_some() && leader(&refs).is_some_and(|l| l.name != name) {
        return app.db.checked_with_group(name, next);
    }
    let rejected = app.db.rejected_versions(group.unwrap_or(name))?;
    match upstream::check_except(&e.recipe, &|v| rejected.contains(v)) {
        Ok(None) => Ok(()),
        Ok(Some(f)) => {
            app.db.checked(name, Ok(&f.newest), next)?;
            if f.outdated {
                let (path, text) = (tree.path_of(e), std::fs::read_to_string(&e.path)?);
                let id = match group {
                    Some(g) => app.db.propose_group(g, &refs, &f.newest)?,
                    None => app.db.propose(&on_main(&path, &text, e), &f.newest)?,
                };
                if let Some(id) = id {
                    let what = group.map_or_else(|| name.to_owned(), |g| format!("{g} ({} packages)", refs.len()));
                    app.db.audit("system", "detected", Some(id), None, &format!("{what} {} → {}", e.recipe.package.version, f.newest))?;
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

/// A proposal for one member of a group, from before groups: it ends, and
/// the group's leader is asked at once. True if so.
fn moved_to_group(app: &App, tree: &Tree, p: &Proposal) -> Result<bool> {
    if p.group_name.is_some() {
        return Ok(false);
    }
    let Some(g) = group_of(tree, &p.package) else { return Ok(false) };
    let members = group_on_main(tree, g)?;
    let on: Vec<OnMain<'_>> = members.iter().map(|(p, t, e)| on_main(p, t, e)).collect();
    let refs: Vec<&OnMain<'_>> = on.iter().collect();
    app.db.end_single(p.id, &format!("updates of {g} come as one group proposal"))?;
    if let Some(l) = leader(&refs) {
        app.db.check_now(Some(l.name))?;
    }
    Ok(true)
}

/// Open proposals of members, from before their recipe joined a group,
/// whatever state they are in.
pub fn end_moved(app: &App) -> Result<()> {
    let tree = app.tree()?;
    for p in app.db.proposals("open", None)? {
        moved_to_group(app, &tree, &p)?;
    }
    Ok(())
}

/// Fetch, verify and edit: state `verifying` to `building`, `pending`,
/// `needs_manual` or `failed`.
pub fn prepare(app: &App, p: &Proposal) -> Result<()> {
    let tree = app.tree()?;
    if moved_to_group(app, &tree, p)? {
        return Ok(());
    }
    if p.group_name.is_some() {
        return prepare_group(app, &tree, p);
    }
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
    let (mut flags, reasons, lint) = findings(&tree, p, &d.text, d.problem);
    if p.edited {
        flags.push("edited".into());
    }
    let state = if !reasons.is_empty() { "needs_manual" } else if app.cfg.build.enabled { "building" } else { "pending" };
    app.db.found(p, "verifying", &Findings { state, text: &d.text, flags: &flags, reasons: &reasons, sources: &d.sources, lint: &lint })?;
    Ok(())
}

/// Verify every member of a group proposal. One that fails makes the whole
/// proposal `needs_manual`.
fn prepare_group(app: &App, tree: &Tree, p: &Proposal) -> Result<()> {
    let keys = tree.dir.join("keys/pgp");
    std::fs::create_dir_all(app.cfg.logs())?;
    let mut log = File::create(app.cfg.logs().join(format!("verify-{}.log", p.id)))?;
    let mut members = app.db.members(p.id)?;
    let (mut flags, mut reasons, mut lints) = (BTreeSet::new(), Vec::new(), Vec::new());
    for m in &mut members {
        use std::io::Write;
        writeln!(log, ":: ==== {} {} → {}", m.package, m.old_version, p.new_version)?;
        let mut q = p.clone();
        (q.package, q.path, q.base_text) = (m.package.clone(), m.path.clone(), m.base_text.clone());
        match bump::draft(&m.base_text, &p.new_version, &app.cfg.sources(), Some(&keys), &mut log) {
            Err(e) => {
                m.problem = Some(format!("{e:#}"));
                m.text.clear();
            }
            Ok(d) => {
                let (f, r, lint) = findings(tree, &q, &d.text, d.problem);
                flags.extend(f);
                m.problem = (!r.is_empty()).then(|| r.join("; "));
                lints.extend(lint.iter().map(|l| format!("{}: {l}", m.package)));
                (m.text, m.sources, m.lint) = (d.text, d.sources, lint);
            }
        }
        if let Some(why) = &m.problem {
            reasons.push(format!("{}: {why}", m.package));
        }
    }
    let flags: Vec<String> = flags.into_iter().collect();
    let state = if !reasons.is_empty() { "needs_manual" } else if app.cfg.build.enabled { "building" } else { "pending" };
    // The leader's text stands for the proposal: an edit on main shows there.
    let text = members.iter().find(|m| m.path == p.path).map(|m| m.text.clone()).unwrap_or_default();
    app.db.found_group(p, "verifying", &Findings { state, text: &text, flags: &flags, reasons: &reasons, sources: &[], lint: &lints }, &members)?;
    Ok(())
}

/// Flags, reasons for manual work and new lint messages of a drafted recipe.
fn findings(tree: &Tree, p: &Proposal, text: &str, problem: Option<String>) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut reasons: Vec<String> = problem.into_iter().collect();
    let mut flags = Vec::new();
    let before: BTreeSet<String> = lint(tree, p, &p.base_text).iter().map(ToString::to_string).collect();
    let new: Vec<Diagnostic> = lint(tree, p, text).into_iter().filter(|x| !before.contains(&x.to_string())).collect();
    if let (Ok(old), Ok(new)) = (parse_recipe(&p.base_text), parse_recipe(text)) {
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
    (flags, reasons, new.iter().map(ToString::to_string).collect())
}

/// Members in an order where each comes after the members it needs.
pub fn build_order(members: &[Member]) -> Vec<&Member> {
    let names: BTreeSet<&str> = members.iter().map(|m| m.package.as_str()).collect();
    let needs = |m: &Member| -> BTreeSet<String> {
        let Ok(r) = parse_recipe(if m.text.is_empty() { &m.base_text } else { &m.text }) else { return BTreeSet::new() };
        r.dependencies.build.iter().chain(&r.dependencies.runtime).map(|d| d.split(|c: char| c.is_whitespace() || "<>=".contains(c)).next().unwrap_or_default().to_owned()).filter(|d| names.contains(d.as_str()) && d != &m.package).collect()
    };
    let mut left: Vec<(&Member, BTreeSet<String>)> = members.iter().map(|m| (m, needs(m))).collect();
    let mut done: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::new();
    while !left.is_empty() {
        // A cycle: take the first one anyway.
        let i = left.iter().position(|(_, n)| n.is_subset(&done)).unwrap_or(0);
        let (m, _) = left.remove(i);
        done.insert(m.package.clone());
        out.push(m);
    }
    out
}

/// Test build: state `building` to `pending` or `needs_manual`.
pub fn test_build(app: &App, p: &Proposal) -> Result<()> {
    let tree = app.tree()?;
    if moved_to_group(app, &tree, p)? {
        return Ok(());
    }
    if p.group_name.is_some() {
        return test_build_group(app, &tree, p);
    }
    let gone = || app.db.get(p.id).ok().flatten().is_none_or(|q| q.state != "building" || q.text != p.text);
    let report = if app.cfg.build.skip.contains(&p.package) {
        BuildReport::skipped("too large for a test build (build.skip)")
    } else {
        let job = build::Job { id: p.id, changes: vec![build::Change { package: &p.package, path: &p.path, text: &p.text }], tree: &tree.dir };
        build::run(&app.cfg, &job, &gone).map(|r| r.0).unwrap_or_else(|e| BuildReport { log: Some(format!("build-{}.log", p.id)), ..BuildReport::skipped(&format!("{e:#}")) })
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

/// All members of a group in one container, in dependency order.
fn test_build_group(app: &App, tree: &Tree, p: &Proposal) -> Result<()> {
    let gone = || app.db.get(p.id).ok().flatten().is_none_or(|q| q.state != "building" || q.text != p.text);
    let members = app.db.members(p.id)?;
    let order = build_order(&members);
    let (report, each) = if let Some(m) = members.iter().find(|m| app.cfg.build.skip.contains(&m.package)) {
        (BuildReport::skipped(&format!("{} is too large for a test build (build.skip)", m.package)), vec![])
    } else {
        let job = build::Job { id: p.id, changes: order.iter().map(|m| build::Change { package: &m.package, path: &m.path, text: &m.text }).collect(), tree: &tree.dir };
        build::run(&app.cfg, &job, &gone).unwrap_or_else(|e| (BuildReport { log: Some(format!("build-{}.log", p.id)), ..BuildReport::skipped(&format!("{e:#}")) }, vec![]))
    };
    let mut flags: Vec<String> = p.flags.iter().filter(|f| !["abi_change", "setuid"].contains(&f.as_str())).cloned().collect();
    let mut reasons = Vec::new();
    if report.status == "failed" {
        reasons.push(format!("the test build failed{}{}", if report.note.is_empty() { "" } else { ": " }, report.note));
    }
    if each.iter().any(|r| !r.sonames_removed.is_empty()) {
        flags.push("abi_change".into());
    }
    if each.iter().any(|r| !r.new_setuid.is_empty()) {
        flags.push("setuid".into());
    }
    let each: Vec<(String, BuildReport)> = order.iter().map(|m| m.package.clone()).zip(each).collect();
    app.db.built_group(p, if reasons.is_empty() { "pending" } else { "needs_manual" }, &flags, &reasons, &report, &each)?;
    Ok(())
}

/// Create the signed commit. `actor` already showed who they are.
pub fn approve(app: &App, id: i64, actor: &str, ip: &str) -> Result<String> {
    let p = app.db.get(id)?.context("no such proposal")?;
    ensure!(p.state == "pending", "only a pending proposal can be approved, this one is {}", p.state);
    if p.group_name.is_some() {
        return approve_group(app, &p, actor, ip);
    }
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

/// One commit with every member's recipe.
fn approve_group(app: &App, p: &Proposal, actor: &str, ip: &str) -> Result<String> {
    let members = app.db.members(p.id)?;
    ensure!(members.iter().all(|m| !m.text.is_empty()), "a member has no new recipe");
    let mut message = format!("{}: {} -> {} ({} packages)\n\nProposal: {}\nApproved-by: {actor}\n", p.package, p.old_version, p.new_version, members.len(), p.id);
    for s in members.iter().flat_map(|m| &m.sources).filter_map(|s| s.signer.as_ref()).collect::<BTreeSet<_>>() {
        message += &format!("Upstream-Signature: {s}\n");
    }
    message += &format!("Test-Build: {}\nPackages: {}\n", p.build.as_ref().map_or("none", |b| &b.status), members.iter().map(|m| m.package.as_str()).collect::<Vec<_>>().join(" "));
    let files: Vec<(&str, &str)> = members.iter().map(|m| (m.path.as_str(), m.text.as_str())).collect();
    let commit = app.commit_files(&files, &message, |on_main| {
        if members.iter().zip(on_main).any(|(m, now)| now.as_deref() != Some(m.base_text.as_str())) {
            bail!("a recipe of the group changed on main in the meantime, the proposal is being prepared again");
        }
        let again = app.db.get(p.id)?.context("no such proposal")?;
        ensure!(again.state == "pending" && again.text == p.text, "the proposal changed in the meantime, look at it again");
        Ok(())
    })?;
    app.db.merged(p.id, &commit)?;
    app.db.audit(actor, "approve", Some(p.id), Some(ip), &format!("{} {} → {} ({} packages), commit {commit}", p.package, p.old_version, p.new_version, members.len()))?;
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
    end_moved(app)?;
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
