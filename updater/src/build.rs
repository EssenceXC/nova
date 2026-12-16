//! Test builds in throwaway containers (docs/updater.md §6).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use nova_core::archive::read_meta;
use nova_core::db::{Db as InstallDb, Installed};
use nova_core::manifest::FileEntry;
use serde::{Deserialize, Serialize};

use crate::config::{Config, duration};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BuildReport {
    /// `passed`, `failed` or `skipped`.
    pub status: String,
    /// Why it was skipped or failed.
    pub note: String,
    pub seconds: u64,
    /// File name in the log directory.
    pub log: Option<String>,
    /// Version in the build image that the new package is compared with.
    pub compared_with: Option<String>,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed_modes: Vec<String>,
    pub new_setuid: Vec<String>,
    pub sonames_removed: Vec<String>,
    pub sonames_added: Vec<String>,
    /// Packages that need a removed SONAME.
    pub dependents: Vec<String>,
    pub size_old: Option<u64>,
    pub size_new: u64,
}

impl BuildReport {
    pub fn skipped(why: &str) -> Self {
        Self { status: "skipped".into(), note: why.into(), ..Self::default() }
    }
}

const NOVA_TOML: &str = r#"format_version = 1
[build]
cflags    = "-march=x86-64 -mtune=generic -O2 -pipe"
rustflags = "-C target-cpu=x86-64 -C opt-level=2"
build_dir = "/var/tmp/nova/build"
keep_build_dir = "never"
run_checks = false
[cache]
sources_dir = "/var/cache/nova/sources"
[local]
path = "/recipes"
"#;

/// Copy of the recipes with the changed ones.
fn tree_with(tree: &Path, changed: &[Change<'_>], to: &Path) -> Result<()> {
    fs::create_dir_all(to)?;
    let st = Command::new("cp").args(["-r", "--reflink=auto", "--"]).arg(tree.join(".")).arg(to).status()?;
    anyhow::ensure!(st.success(), "copying the recipes failed");
    for c in changed {
        fs::write(to.join(c.path), c.text)?;
    }
    Ok(())
}

/// One changed recipe.
pub struct Change<'a> {
    pub package: &'a str,
    /// Of `recipe.toml`, in the repository.
    pub path: &'a str,
    pub text: &'a str,
}

pub struct Job<'a> {
    pub id: i64,
    /// Built in this order, in one container: a group's members after the
    /// members they need.
    pub changes: Vec<Change<'a>>,
    pub tree: &'a Path,
}

/// Each package is built with what it needs. Members of a group that an
/// earlier one needed come from the cache then (`--reuse`); the build image's
/// older version of a member is replaced right away.
const SCRIPT: &str = r#"set -u
cp -r /var/lib/nova/db /out/db || exit 1
for p in "$@"; do
  echo ":: ==== test build of $p"
  if ! nova -y build --with-deps --reuse --nocheck --output "/out/pkg/$p" "$p"; then
    echo "$p" > /out/failed
    exit 1
  fi
  if nova files "$p" > /dev/null 2>&1 && ! nova -y upgrade --reuse --nocheck --only "$p"; then
    echo "$p" > /out/failed
    exit 1
  fi
done
"#;

/// Build the packages. The first report is about all of them, then one per
/// package, in the job's order. `Err`: the test itself did not work.
pub fn run(cfg: &Config, job: &Job<'_>, cancelled: &dyn Fn() -> bool) -> Result<(BuildReport, Vec<BuildReport>)> {
    let b = &cfg.build;
    let work = cfg.data_dir.join(format!("build-{}", job.id));
    nova_core::util::remove_dir_all_if_exists(&work)?;
    let cleanup = RemoveDir(work.clone());
    let out = work.join("out");
    fs::create_dir_all(&out)?;
    fs::create_dir_all(cfg.cache())?;
    fs::create_dir_all(cfg.logs())?;
    tree_with(job.tree, &job.changes, &work.join("recipes"))?;
    fs::write(work.join("nova.toml"), NOVA_TOML)?;
    let log_name = format!("build-{}.log", job.id);
    let log = File::create(cfg.logs().join(&log_name))?;
    let name = format!("nova-updater-build-{}", job.id);
    let engine = |args: &[&str]| {
        let mut c = Command::new(&b.engine);
        c.args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        c
    };
    let _ = engine(&["rm", "-f", &name]).status(); // left over from a restart
    // The engine may run outside of this container: paths as it sees them.
    let seen = |p: &Path| match (&b.host_data_dir, p.strip_prefix(&cfg.data_dir)) {
        (Some(h), Ok(rel)) => h.join(rel),
        _ => fs::canonicalize(p).unwrap_or_else(|_| p.to_owned()),
    };
    let volume = |p: &Path, at: &str, ro: bool| format!("{}:{at}{}", seen(p).display(), if ro { ":ro" } else { "" });
    let mut c = Command::new(&b.engine);
    c.args(["run", "--rm", "--init", "--name", &name, "--pids-limit", "4096"])
        .args(["--cpus", &b.cpus.to_string(), "--memory", &b.memory])
        // Nova puts every build step into a sandbox of its own (bubblewrap),
        // which needs an unmasked /proc.
        .args(["--security-opt", "label=disable", "--security-opt", "unmask=ALL"])
        .args(["-v", &volume(&work.join("nova.toml"), "/etc/nova/nova.toml", true)])
        .args(["-v", &volume(&work.join("recipes"), "/recipes", true)])
        .args(["-v", &volume(&cfg.cache(), "/var/cache/nova", false)])
        .args(["-v", &volume(&out, "/out", false)])
        .arg(&b.image)
        // The package database first: what the new packages are compared
        // with. Dependencies come from earlier test builds where nothing
        // changed (`--reuse`); the packages themselves are always built.
        .args(["/usr/bin/bash", "-c", SCRIPT, "build"])
        .args(job.changes.iter().map(|c| c.package))
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    let start = Instant::now();
    // The time limit is per package.
    let limit = Duration::from_secs(duration(&b.timeout)?.unsigned_abs()) * u32::try_from(job.changes.len().max(1)).unwrap_or(u32::MAX);
    let mut child = c.spawn().with_context(|| format!("starting {}", b.engine))?;
    let mut note = String::new();
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if start.elapsed() > limit {
            note = format!("not finished after {}", b.timeout);
        } else if cancelled() {
            note = "cancelled".into();
        }
        if !note.is_empty() {
            let _ = engine(&["kill", &name]).status();
            break child.wait()?;
        }
        std::thread::sleep(Duration::from_secs(1));
    };
    let mut r = BuildReport { status: "failed".into(), note, seconds: start.elapsed().as_secs(), log: Some(log_name), ..BuildReport::default() };
    // 125 to 127: the container did not start.
    if matches!(status.code(), Some(125..=127)) {
        bail!("{} could not start the build, see the log", b.engine);
    }
    let failed = fs::read_to_string(out.join("failed")).ok().map(|s| s.trim().to_owned());
    let mut each = Vec::new();
    let mut reached = true;
    for c in &job.changes {
        let mut m = BuildReport { status: "failed".into(), log: r.log.clone(), ..BuildReport::default() };
        if failed.as_deref() == Some(c.package) {
            reached = false;
            m.note = r.note.clone();
        } else if !reached || !out.join("pkg").join(c.package).is_dir() {
            m = BuildReport::skipped(if r.note.is_empty() { "not built: an earlier package failed" } else { &r.note });
        } else {
            compare(&mut m, c.package, &out).with_context(|| format!("reading the built package {}", c.package))?;
            m.status = "passed".into();
        }
        each.push(m);
    }
    if status.success() && r.note.is_empty() && each.iter().all(|m| m.status == "passed") {
        r.status = "passed".into();
        if let [one] = &each[..] {
            r = BuildReport { seconds: r.seconds, log: r.log, ..one.clone() };
        }
    } else if let Some(f) = failed.filter(|_| job.changes.len() > 1) {
        r.note = if r.note.is_empty() { format!("{f} failed") } else { format!("{f}: {}", r.note) };
    }
    drop(cleanup);
    Ok((r, each))
}

fn compare(r: &mut BuildReport, package: &str, out: &Path) -> Result<()> {
    let file = fs::read_dir(out.join("pkg").join(package))?.filter_map(|e| Some(e.ok()?.path())).find(|p| p.extension().is_some_and(|x| x == "nova")).context("no .nova file")?;
    let new = read_meta(&file)?;
    let installed = InstallDb::new(&out.join("db")).load_all()?;
    let old = installed.iter().find(|i| i.name() == package);
    r.size_new = new.manifest.package.installed_size;
    r.size_old = old.map(|o| o.manifest.package.installed_size);
    r.compared_with = old.map(|o| o.manifest.full_version());
    diff(r, old.map(|o| &o.files[..]), &new.files);
    if let Some(o) = old {
        sonames(r, o, &new.manifest.sonames.provides, &installed);
    }
    Ok(())
}

fn diff(r: &mut BuildReport, old: Option<&[FileEntry]>, new: &[FileEntry]) {
    let special = |f: &FileEntry| f.mode & 0o6000 != 0 && f.is_regular();
    let before: BTreeMap<&str, &FileEntry> = old.unwrap_or_default().iter().map(|f| (f.path.as_str(), f)).collect();
    let after: BTreeMap<&str, &FileEntry> = new.iter().map(|f| (f.path.as_str(), f)).collect();
    for (p, f) in &after {
        if special(f) && !before.get(p).is_some_and(|b| special(b)) {
            r.new_setuid.push(format!("/{p} ({:04o}, {}:{})", f.mode, f.owner, f.group));
        }
        match before.get(p) {
            None if old.is_some() => r.added.push(format!("/{p}")),
            Some(b) if (b.mode, &b.owner, &b.group) != (f.mode, &f.owner, &f.group) => {
                r.changed_modes.push(format!("/{p}: {:04o} {}:{} → {:04o} {}:{}", b.mode, b.owner, b.group, f.mode, f.owner, f.group));
            }
            _ => {}
        }
    }
    r.removed = before.keys().filter(|p| !after.contains_key(*p)).map(|p| format!("/{p}")).collect();
}

fn sonames(r: &mut BuildReport, old: &Installed, new: &[String], installed: &[Installed]) {
    let had = &old.manifest.sonames.provides;
    r.sonames_removed = had.iter().filter(|s| !new.contains(s)).cloned().collect();
    r.sonames_added = new.iter().filter(|s| !had.contains(s)).cloned().collect();
    r.dependents = installed
        .iter()
        .filter(|i| i.name() != old.name() && i.manifest.sonames.needs.iter().any(|n| r.sonames_removed.contains(n)))
        .map(|i| i.name().to_owned())
        .collect();
}

struct RemoveDir(PathBuf);

impl Drop for RemoveDir {
    fn drop(&mut self) {
        let _ = nova_core::util::remove_dir_all_if_exists(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_changes() {
        let f = |l: &str| FileEntry::parse_line(l).unwrap();
        let e = |path: &str, mode: u32| {
            let mut x = FileEntry { ty: nova_core::manifest::FileType::File, path: path.into(), mode, owner: "0".into(), group: "0".into(), size: 1, data: "x".into() };
            x = f(&x.to_line());
            x
        };
        let (old, new) = ([e("usr/bin/a", 0o755), e("usr/bin/b", 0o755), e("usr/bin/s", 0o4755)], [e("usr/bin/a", 0o4755), e("usr/bin/c", 0o755), e("usr/bin/s", 0o4755)]);
        let mut r = BuildReport::default();
        diff(&mut r, Some(&old), &new);
        assert_eq!((r.added, r.removed), (vec!["/usr/bin/c".to_owned()], vec!["/usr/bin/b".to_owned()]));
        assert_eq!(r.new_setuid, ["/usr/bin/a (4755, 0:0)"]);
        assert_eq!(r.changed_modes, ["/usr/bin/a: 0755 0:0 → 4755 0:0"]);
        // a new package: nothing to compare, but setuid files are still worth a look
        let mut r = BuildReport::default();
        diff(&mut r, None, &new);
        assert!(r.added.is_empty() && r.new_setuid.len() == 2);
    }
}
