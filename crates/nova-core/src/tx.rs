//! Transactions, journal, apply, recovery and rollback
//! (docs/package-format.md §5.1, §5.2, §7, §9).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use nova_recipe::schema::Hook;
use serde::{Deserialize, Serialize};

use crate::accounts;
use crate::{bootstate, snapshot};
use crate::archive::{self, PackageFile};
use crate::config::Config;
use crate::db::{Db, Installed, Reason, State, installonly_key, key_for};
use crate::error::Failure;
use crate::manifest::{FileEntry, FileType, package_file_name};
use crate::util::{self, atomic_write, fsync_dir, join_under, sha256_file, tmp_sibling};

// ------------------------------------------------------------------ lock

/// Exclusive or shared `flock` on `/var/lib/nova/lock`; released on drop.
pub struct Lock {
    _file: File,
}

impl Lock {
    pub fn acquire(cfg: &Config, exclusive: bool) -> Result<Self> {
        use rustix::fs::{FlockOperation, flock};
        let p = &cfg.paths.lock;
        if let Some(d) = p.parent() {
            fs::create_dir_all(d).with_context(|| format!("creating {}", d.display()))?;
        }
        let mut file = OpenOptions::new().create(true).truncate(false).read(true).write(true).open(p)
            .with_context(|| format!("opening {}", p.display()))?;
        let op = if exclusive { FlockOperation::NonBlockingLockExclusive } else { FlockOperation::NonBlockingLockShared };
        let start = Instant::now();
        loop {
            match flock(&file, op) {
                Ok(()) => break,
                Err(_) if start.elapsed() < Duration::from_secs(5) => std::thread::sleep(Duration::from_millis(200)),
                Err(_) => {
                    let mut pid = String::new();
                    let _ = File::open(p).and_then(|mut f| f.read_to_string(&mut pid));
                    return Err(Failure::Lock(format!("another nova process (pid {}) holds the lock", pid.trim())).into());
                }
            }
        }
        if exclusive {
            file.set_len(0)?;
            write!(file, "{}", std::process::id())?;
        }
        Ok(Self { _file: file })
    }
}

// ------------------------------------------------------------------ records

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActionKind {
    Install,
    Upgrade,
    Downgrade,
    Reinstall,
    Remove,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    pub kind: ActionKind,
    pub name: String,
    pub from: Option<String>,
    pub to: Option<String>,
    pub reason: Option<Reason>,
    /// Versions of this package are installed side by side.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub installonly: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxState {
    Planned,
    Building,
    Applying,
    Done,
    DoneWithErrors,
    Failed,
    Interrupted,
    RolledBack,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TxRecord {
    pub id: u64,
    pub started: toml::value::Datetime,
    pub finished: Option<toml::value::Datetime>,
    pub command: String,
    pub state: TxState,
    pub snapshot: Option<String>,
    #[serde(default)]
    pub action: Vec<Action>,
}

fn record_path(cfg: &Config, id: u64) -> PathBuf {
    cfg.paths.transactions.join(format!("{id}.toml"))
}

pub fn load_record(cfg: &Config, id: u64) -> Result<TxRecord> {
    let p = record_path(cfg, id);
    toml::from_str(&fs::read_to_string(&p).with_context(|| format!("transaction {id} not found"))?)
        .with_context(|| format!("parsing {}", p.display()))
}

pub fn save_record(cfg: &Config, r: &TxRecord) -> Result<()> {
    atomic_write(&record_path(cfg, r.id), toml::to_string(r)?.as_bytes())
}

/// All transaction records, oldest first.
pub fn history(cfg: &Config) -> Result<Vec<TxRecord>> {
    let mut ids: Vec<u64> = match fs::read_dir(&cfg.paths.transactions) {
        Ok(rd) => rd
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().to_str()?.strip_suffix(".toml")?.parse().ok())
            .collect(),
        Err(_) => vec![],
    };
    ids.sort();
    ids.into_iter().map(|id| load_record(cfg, id)).collect()
}

fn next_txid(cfg: &Config) -> Result<u64> {
    let last = cfg.paths.transactions.join("last");
    let n = fs::read_to_string(&last).ok().and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(0) + 1;
    atomic_write(&last, format!("{n}\n").as_bytes())?;
    Ok(n)
}

// ------------------------------------------------------------------ journal

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct JournalRecord {
    pub tx: u64,
    pub step: String,
    pub pkg: Option<String>,
    pub action: Option<String>,
    /// Package file (install) or DB key (remove), on the first record of a package.
    pub file: Option<String>,
    /// `planned` records only: how to apply the package.
    pub reason: Option<Reason>,
    pub repo: Option<String>,
    #[serde(default)]
    pub nosave: bool,
}

impl JournalRecord {
    fn to_line(&self) -> String {
        let q = |s: &str| toml::Value::String(s.to_owned()).to_string();
        let mut parts = vec![format!("tx = {}", self.tx)];
        if let Some(p) = &self.pkg {
            parts.push(format!("pkg = {}", q(p)));
        }
        if let Some(a) = &self.action {
            parts.push(format!("action = {}", q(a)));
        }
        if let Some(f) = &self.file {
            parts.push(format!("file = {}", q(f)));
        }
        if let Some(r) = &self.reason {
            parts.push(format!("reason = {}", toml::Value::try_from(r).expect("a string")));
        }
        if let Some(r) = &self.repo {
            parts.push(format!("repo = {}", q(r)));
        }
        if self.nosave {
            parts.push("nosave = true".into());
        }
        parts.push(format!("step = {}", q(&self.step)));
        format!("{{ {} }}", parts.join(", "))
    }

    fn parse(line: &str) -> Result<Self> {
        #[derive(Deserialize)]
        struct W {
            r: JournalRecord,
        }
        Ok(toml::from_str::<W>(&format!("r = {line}"))?.r)
    }
}

struct Journal {
    file: File,
    tx: u64,
}

impl Journal {
    fn create(path: &Path, tx: u64) -> Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)
            .with_context(|| format!("opening journal {}", path.display()))?;
        if let Some(d) = path.parent() {
            fsync_dir(d)?;
        }
        Ok(Self { file, tx })
    }

    fn log(&mut self, pkg: Option<&str>, action: Option<&str>, file: Option<&str>, step: &str) -> Result<()> {
        let r = JournalRecord {
            tx: self.tx,
            step: step.into(),
            pkg: pkg.map(Into::into),
            action: action.map(Into::into),
            file: file.map(Into::into),
            ..Default::default()
        };
        self.append(&[r])
    }

    fn append(&mut self, records: &[JournalRecord]) -> Result<()> {
        let text: String = records.iter().map(|r| r.to_line() + "\n").collect();
        self.file.write_all(text.as_bytes())?;
        self.file.sync_all()?;
        Ok(())
    }
}

pub fn read_journal(cfg: &Config) -> Result<Option<Vec<JournalRecord>>> {
    match fs::read_to_string(&cfg.paths.journal) {
        Ok(t) => {
            // A power loss can leave half a record at the end: it never happened.
            let complete = t.rfind('\n').map_or("", |n| &t[..n]);
            Ok(Some(complete.lines().filter(|l| !l.trim().is_empty()).map(JournalRecord::parse).collect::<Result<_>>()?))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

// ------------------------------------------------------------------ operations

/// What to do with one package.
#[derive(Debug, Clone)]
pub enum Op {
    /// Install/upgrade/downgrade/reinstall from a package file.
    Install { file: PathBuf, reason: Reason, repo: String },
    /// Remove the DB entry `key`.
    Remove { key: String, nosave: bool },
}

/// A running transaction.
pub struct Tx<'a> {
    pub cfg: &'a Config,
    pub record: TxRecord,
    db: Db,
    journal: Option<Journal>,
    overwrite: Vec<glob::Pattern>,
    /// `-o` choices per package name, recorded in the new state.
    cli_options: BTreeMap<String, BTreeMap<String, bool>>,
    touched: BTreeSet<String>,
    post_hooks: Vec<(String, Vec<Hook>)>,
    errors: Vec<String>,
    /// DB keys of kernels this transaction installed.
    new_kernels: BTreeSet<String>,
    /// Remove superseded kernels in `finish` (not when rolling back).
    prune_kernels: bool,
    recovering: bool,
    _lock: Lock,
    out: &'a mut dyn Write,
}

/// Messages for the user.
macro_rules! say {
    ($tx:expr, $($a:tt)*) => { let _ = writeln!($tx.out, $($a)*); };
}

impl<'a> Tx<'a> {
    /// Take the lock, refuse if an interrupted transaction exists, allocate an id.
    pub fn begin(cfg: &'a Config, command: &str, out: &'a mut dyn Write) -> Result<Self> {
        if let Some(s) = snapshot::booted_snapshot().filter(|_| cfg.paths.root == Path::new("/")) {
            bail!("this is a boot of the snapshot {s}: changes would be lost. Make it permanent with `nova snapshot restore {s}` and reboot");
        }
        let lock = Lock::acquire(cfg, true)?;
        if let Some(j) = read_journal(cfg)? {
            return Err(Failure::Interrupted(j.first().map_or(0, |r| r.tx)).into());
        }
        Self::begin_locked(cfg, command, out, lock)
    }

    fn begin_locked(cfg: &'a Config, command: &str, out: &'a mut dyn Write, lock: Lock) -> Result<Self> {
        ensure_skeleton(&cfg.paths.root)?;
        fs::create_dir_all(&cfg.paths.transactions)?;
        let id = next_txid(cfg)?;
        let record = TxRecord {
            id,
            started: util::toml_datetime_now(),
            finished: None,
            command: command.into(),
            state: TxState::Planned,
            snapshot: None,
            action: vec![],
        };
        save_record(cfg, &record)?;
        Ok(Self {
            cfg,
            record,
            db: Db::new(&cfg.paths.db),
            journal: None,
            overwrite: vec![],
            cli_options: BTreeMap::new(),
            touched: BTreeSet::new(),
            post_hooks: vec![],
            errors: vec![],
            new_kernels: BTreeSet::new(),
            prune_kernels: true,
            recovering: false,
            _lock: lock,
            out,
        })
    }

    pub fn id(&self) -> u64 {
        self.record.id
    }

    pub fn set_overwrite(&mut self, globs: &[String]) -> Result<()> {
        self.overwrite = globs.iter().map(|g| glob::Pattern::new(g.trim_start_matches('/'))).collect::<Result<_, _>>()?;
        Ok(())
    }

    /// Remember `-o` choices of packages installed by this transaction.
    pub fn set_cli_options(&mut self, opts: BTreeMap<String, BTreeMap<String, bool>>) {
        self.cli_options = opts;
    }

    pub fn set_state(&mut self, s: TxState) -> Result<()> {
        self.record.state = s;
        save_record(self.cfg, &self.record)
    }

    fn root(&self) -> &Path {
        &self.cfg.paths.root
    }

    /// Build failed or the user aborted before apply: nothing changed.
    pub fn fail(mut self) -> Result<()> {
        self.record.finished = Some(util::toml_datetime_now());
        self.set_state(TxState::Failed)
    }

    // -------------------------------------------------------------- planning checks

    /// File conflicts of all install ops (§5.1).
    fn check_conflicts(&self, ops: &[(Op, Option<PackageFile>)]) -> Result<()> {
        let owners = self.db.owners()?;
        let mut leaving: HashSet<String> = HashSet::new();
        for (op, pf) in ops {
            match op {
                Op::Remove { key, .. } => {
                    leaving.insert(key.clone());
                }
                Op::Install { .. } => {
                    let m = &pf.as_ref().expect("install has package").manifest;
                    leaving.insert(key_for(m));
                    for r in &m.package.replaces {
                        leaving.insert(r.clone());
                    }
                }
            }
        }
        let mut claimed: HashMap<&str, &str> = HashMap::new();
        let mut problems = Vec::new();
        for (_, pf) in ops {
            let Some(pf) = pf else { continue };
            let me = pf.manifest.package.name.as_str();
            for f in pf.files.iter().filter(|f| f.ty != FileType::Dir) {
                if let Some(other) = claimed.insert(&f.path, me) {
                    if other != me {
                        problems.push(format!("/{}: in both {other} and {me}", f.path));
                    }
                }
                match owners.get(&f.path) {
                    Some(owner) if !leaving.contains(owner) && owner != &key_for(&pf.manifest) => {
                        problems.push(format!("/{}: {me} conflicts with installed {owner}", f.path));
                    }
                    Some(_) => {}
                    None => {
                        let disk = join_under(self.root(), &f.path)?;
                        // An unowned symlink with exactly the packaged target is
                        // adopted: replacing it changes nothing (the usr-merge
                        // links bootstrap/stage1.sh creates before `filesystem`).
                        let same_link = f.ty == FileType::Link
                            && fs::read_link(&disk).is_ok_and(|t| t.as_os_str() == f.data.as_str());
                        // /boot is not part of snapshots: a restored root does not
                        // know kernels installed after it.
                        let old_kernel = pf.manifest.package.installonly && f.path.starts_with("boot/");
                        if !same_link && !old_kernel && fs::symlink_metadata(&disk).is_ok() && !self.overwrite.iter().any(|g| g.matches(&f.path)) {
                            problems.push(format!("/{}: exists on disk and is not owned by any package (use --overwrite)", f.path));
                        }
                    }
                }
            }
        }
        if !problems.is_empty() {
            return Err(Failure::Conflict(problems.join("\n  ")).into());
        }
        Ok(())
    }

    // -------------------------------------------------------------- apply

    fn journal(&mut self) -> Result<&mut Journal> {
        if self.journal.is_none() {
            if let Some(d) = self.cfg.paths.journal.parent() {
                fs::create_dir_all(d)?;
            }
            let mut j = Journal::create(&self.cfg.paths.journal, self.record.id)?;
            j.log(None, None, None, "begin")?;
            self.journal = Some(j);
        }
        Ok(self.journal.as_mut().expect("journal"))
    }

    fn jlog(&mut self, pkg: &str, step: &str) -> Result<()> {
        self.journal()?.log(Some(pkg), None, None, step)?;
        // Test seam for crash recovery: hard exit right after this journal step.
        if std::env::var("NOVA_DEBUG_CRASH_AFTER").is_ok_and(|v| v == step) {
            eprintln!("NOVA_DEBUG_CRASH_AFTER={step}: simulating a crash");
            std::process::exit(99);
        }
        Ok(())
    }

    /// Apply a batch of operations (in the given order).
    pub fn apply(&mut self, ops: Vec<Op>) -> Result<()> {
        if self.record.state != TxState::Applying {
            self.set_state(TxState::Applying)?;
        }
        let mut loaded = Vec::new();
        for op in ops {
            let pf = match &op {
                Op::Install { file, .. } => Some(archive::read_meta(file)?),
                Op::Remove { .. } => None,
            };
            loaded.push((op, pf));
        }
        if let Err(e) = self.check_conflicts(&loaded) {
            if self.journal.is_none() && self.record.action.is_empty() {
                self.record.finished = Some(util::toml_datetime_now());
                self.set_state(TxState::Failed)?;
            }
            return Err(e);
        }
        if self.record.snapshot.is_none() && self.journal.is_none() {
            self.record.snapshot = snapshot::create(self.cfg, self.record.id, &self.record.command, self.out)?;
            save_record(self.cfg, &self.record)?;
        }
        // The whole batch first: recovery finishes it even if the power fails
        // at the first package (a library and its rebuilt users belong together).
        let tx = self.record.id;
        let mut plan = Vec::new();
        for (op, pf) in &loaded {
            let base = JournalRecord { tx, step: "planned".into(), ..Default::default() };
            plan.push(match op {
                Op::Install { file, reason, repo } => JournalRecord {
                    pkg: pf.as_ref().map(|p| p.manifest.package.name.clone()),
                    action: Some("install".into()),
                    file: Some(std::path::absolute(file)?.display().to_string()),
                    reason: Some(*reason),
                    repo: Some(repo.clone()),
                    ..base
                },
                Op::Remove { key, nosave } => JournalRecord {
                    pkg: self.db.load_key(key)?.map(|i| i.name().to_owned()),
                    action: Some("remove".into()),
                    file: Some(key.clone()),
                    nosave: *nosave,
                    ..base
                },
            });
        }
        self.journal()?.append(&plan)?;
        for (op, pf) in loaded {
            match op {
                Op::Install { reason, repo, .. } => {
                    let pf = pf.expect("package");
                    self.install_one(&pf, reason, &repo, false)?;
                }
                Op::Remove { key, nosave } => self.remove_one(&key, nosave)?,
            }
        }
        self.run_triggers()?;
        Ok(())
    }

    fn run_hooks(&mut self, pkg: &str, ev: &str, hooks: &[Hook]) -> Result<()> {
        for h in hooks {
            let mut c = if self.root() == Path::new("/") {
                let mut c = Command::new(&h.run[0]);
                c.args(&h.run[1..]);
                c
            } else {
                let mut c = Command::new("chroot");
                c.arg(self.root()).args(&h.run);
                c
            };
            let st = c.status();
            if !st.as_ref().is_ok_and(|s| s.success()) {
                let msg = format!("{pkg}: {ev} hook `{}` failed", h.run.join(" "));
                // Recovery must get to the end.
                if ev.starts_with("pre_") && !self.recovering {
                    bail!(Failure::Hook(msg));
                }
                say!(self, "warning: {msg}");
                self.errors.push(msg);
            }
        }
        Ok(())
    }

    fn chown_allowed(&self) -> bool {
        util::is_real_root()
    }

    fn set_owner(&self, path: &Path, f: &FileEntry) -> Result<()> {
        if !self.chown_allowed() {
            return Ok(());
        }
        let uid = accounts::resolve_uid(self.root(), &f.owner)?;
        let gid = accounts::resolve_gid(self.root(), &f.group)?;
        std::os::unix::fs::lchown(path, Some(uid), Some(gid))?;
        Ok(())
    }

    /// Stage all payload files as `<path>.nova-tmp` (directories directly).
    fn stage(&self, pf: &PackageFile) -> Result<()> {
        let entries: HashMap<&str, &FileEntry> = pf.files.iter().map(|f| (f.path.as_str(), f)).collect();
        let root = self.root().to_path_buf();
        archive::for_each_payload(&pf.path, |rel, data| {
            let Some(f) = entries.get(rel) else { bail!("{}: payload `{rel}` not in .NOVA/files", pf.path.display()) };
            let target = join_under(&root, rel)?;
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            match f.ty {
                FileType::Dir => {
                    match fs::metadata(&target) {
                        Ok(m) if m.is_dir() => {}
                        Ok(_) => bail!("/{rel}: exists and is not a directory"),
                        Err(_) => {
                            fs::create_dir(&target)?;
                            fs::set_permissions(&target, fs::Permissions::from_mode(f.mode))?;
                            self.set_owner(&target, f)?;
                        }
                    }
                }
                FileType::Link => {
                    let tmp = tmp_sibling(&target, ".nova-tmp");
                    let _ = fs::remove_file(&tmp);
                    symlink(&f.data, &tmp)?;
                    self.set_owner(&tmp, f)?;
                }
                FileType::File | FileType::Config => {
                    let tmp = tmp_sibling(&target, ".nova-tmp");
                    let _ = fs::remove_file(&tmp);
                    let mut out = File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
                    io::copy(data, &mut out)?;
                    self.set_owner(&tmp, f)?;
                    // chown clears setuid bits, so set the mode afterwards.
                    fs::set_permissions(&tmp, fs::Permissions::from_mode(f.mode))?;
                    // Content, owner and mode are on disk before the rename is.
                    out.sync_all()?;
                }
            }
            Ok(())
        })
    }

    /// Rename staged files into place; config files follow §5.2.
    fn commit(&mut self, pf: &PackageFile, old: Option<&Installed>) -> Result<()> {
        let old_map = old.map(Installed::file_map).unwrap_or_default();
        let mut dirs = BTreeSet::new();
        for f in &pf.files {
            let target = join_under(self.root(), &f.path)?;
            if f.ty == FileType::Dir {
                // Possibly created while staging.
                dirs.extend(target.parent().map(Path::to_path_buf));
                continue;
            }
            let tmp = tmp_sibling(&target, ".nova-tmp");
            if fs::symlink_metadata(&tmp).is_err() {
                // Already committed (recovery roll-forward).
                continue;
            }
            if let Some(p) = target.parent() {
                dirs.insert(p.to_path_buf());
            }
            if crate::service::is_runlevel_link(f) && old_map.contains_key(f.path.as_str()) && fs::symlink_metadata(&target).is_err() {
                fs::remove_file(&tmp)?; // the user disabled this service
                continue;
            }
            if f.ty == FileType::Config && fs::symlink_metadata(&target).is_ok() {
                let cur = sha256_file(&target).ok();
                let old_hash = old_map.get(f.path.as_str()).map(|o| o.data.clone());
                let new = &f.data;
                if cur.as_ref() == old_hash.as_ref() && old_hash.is_some() {
                    fs::rename(&tmp, &target)?;
                } else if old_hash.as_ref() == Some(new) || cur.as_ref() == Some(new) {
                    fs::remove_file(&tmp)?;
                } else {
                    let nn = tmp_sibling(&target, ".novanew");
                    fs::rename(&tmp, &nn)?;
                    say!(self, "note: /{} was modified, new version saved as /{}.novanew", f.path, f.path);
                }
            } else {
                if fs::symlink_metadata(&target).is_ok_and(|m| m.is_dir()) {
                    bail!("/{}: a directory is in the way", f.path);
                }
                fs::rename(&tmp, &target).with_context(|| format!("installing /{}", f.path))?;
            }
            self.touched.insert(f.path.clone());
        }
        for d in dirs {
            fsync_dir(&d)?;
        }
        Ok(())
    }

    /// Delete `files` of a package that are not in `keep`.
    fn remove_files(&mut self, files: &[FileEntry], keep: &HashSet<&str>, nosave: bool, exclude_key: Option<&str>) -> Result<()> {
        let all_dirs: HashSet<String> = {
            let mut s = HashSet::new();
            for i in self.db.load_all()?.into_iter().filter(|i| Some(i.key.as_str()) != exclude_key) {
                for f in i.files.iter().filter(|f| f.ty == FileType::Dir) {
                    s.insert(f.path.clone());
                }
            }
            s
        };
        let mut dirs = Vec::new();
        let mut changed = BTreeSet::new();
        for f in files {
            if keep.contains(f.path.as_str()) {
                continue;
            }
            let p = join_under(self.root(), &f.path)?;
            changed.extend(p.parent().map(Path::to_path_buf));
            match f.ty {
                FileType::Dir => dirs.push((f.path.clone(), p)),
                FileType::Config => {
                    if fs::symlink_metadata(&p).is_err() {
                        continue;
                    }
                    let modified = sha256_file(&p).map(|h| h != f.data).unwrap_or(true);
                    if modified && !nosave {
                        fs::rename(&p, tmp_sibling(&p, ".novasave"))?;
                        say!(self, "note: /{} was modified, saved as /{}.novasave", f.path, f.path);
                    } else {
                        fs::remove_file(&p)?;
                    }
                    self.touched.insert(f.path.clone());
                }
                FileType::File | FileType::Link => {
                    match fs::remove_file(&p) {
                        Ok(()) => {}
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e).with_context(|| format!("removing /{}", f.path)),
                    }
                    self.touched.insert(f.path.clone());
                }
            }
        }
        // Deepest first; only empty dirs that no remaining package lists.
        dirs.sort_by(|a, b| b.0.cmp(&a.0));
        for (rel, p) in dirs {
            if keep.contains(rel.as_str()) || all_dirs.contains(&rel) {
                continue;
            }
            if fs::remove_dir(&p).is_ok() {
                changed.extend(p.parent().map(Path::to_path_buf));
            }
        }
        // On disk before the journal says so.
        for d in changed.iter().filter(|d| d.is_dir()) {
            fsync_dir(d)?;
        }
        Ok(())
    }

    fn install_one(&mut self, pf: &PackageFile, reason: Reason, repo: &str, recovering: bool) -> Result<()> {
        let m = &pf.manifest;
        let name = m.package.name.clone();
        let key = key_for(m);
        let old = self.db.load_key(&key)?;
        let kind = match &old {
            None => ActionKind::Install,
            Some(o) => match nova_recipe::version::compare_full(&m.full_version(), &o.manifest.full_version()) {
                std::cmp::Ordering::Greater => ActionKind::Upgrade,
                std::cmp::Ordering::Less => ActionKind::Downgrade,
                std::cmp::Ordering::Equal => ActionKind::Reinstall,
            },
        };
        let kind_s = format!("{kind:?}").to_lowercase();
        // installonly packages have no upgrade events: a new release of an
        // installed kernel needs its initramfs and test boot like a new one.
        let upgrade = old.is_some() && !m.package.installonly;
        // A further version of an installonly package inherits from the newest one.
        let model = if old.is_none() && m.package.installonly { self.db.get(&name)? } else { old.clone() };
        let (reason, pinned) = match &model {
            Some(o) if reason != Reason::Explicit => (o.state.reason, o.state.pinned),
            Some(o) => (Reason::Explicit, o.state.pinned),
            None => (reason, false),
        };
        // Record the action before touching the system, so that an interrupted
        // transaction can still be rolled back after recovery.
        let action = Action { kind, name: name.clone(), from: old.as_ref().map(|o| o.manifest.full_version()), to: Some(m.full_version()), reason: Some(reason), installonly: m.package.installonly };
        if !self.record.action.iter().any(|a| a.name == action.name && a.to == action.to) {
            self.record.action.push(action);
            save_record(self.cfg, &self.record)?;
        }
        if !recovering {
            say!(self, ":: {kind_s} {name} {}", m.full_version());
            let file = std::path::absolute(&pf.path)?.display().to_string();
            self.journal()?.log(Some(&name), Some(&kind_s), Some(&file), "begin_pkg")?;
            let hooks = pf.hooks.clone().unwrap_or_default();
            let (ev, pre) = if upgrade { ("pre_upgrade", &hooks.pre_upgrade) } else { ("pre_install", &hooks.pre_install) };
            self.run_hooks(&name, ev, pre)?;
            if !m.groups.is_empty() || !m.users.is_empty() {
                accounts::ensure(self.root(), &m.groups, &m.users)?;
            }
            self.jlog(&name, "users_created")?;
        }
        self.stage(pf)?;
        self.jlog(&name, "files_staged")?;
        self.commit(pf, old.as_ref())?;
        self.jlog(&name, "files_committed")?;

        let inst = Installed {
            key: key.clone(),
            manifest: m.clone(),
            files: pf.files.clone(),
            hooks: pf.hooks.clone(),
            state: State {
                reason,
                installed_at: util::toml_datetime_now(),
                transaction: self.record.id,
                options: m.options.clone(),
                cli_options: {
                    // Earlier choices, overridden by this transaction's, limited
                    // to options the new build still has.
                    let mut c = model.as_ref().map(|o| o.state.cli_options.clone()).unwrap_or_default();
                    if let Some(now) = self.cli_options.get(&name) {
                        c.extend(now.iter().map(|(k, v)| (k.clone(), *v)));
                    }
                    c.retain(|k, _| m.options.contains_key(k));
                    c
                },
                origin: m.package.origin,
                stage: self.cfg.active_profile().and_then(|p| p.stage.clone()),
                pinned,
                repo: repo.into(),
            },
        };
        // Keep the old file list until its files are gone (recovery after db_updated).
        let prev = self.db.dir.join(&key).join("files.prev");
        if let Some(o) = &old {
            atomic_write(&prev, crate::manifest::files_to_string(&o.files).as_bytes())?;
        }
        self.db.write(&inst)?;
        self.jlog(&name, "db_updated")?;

        if let Some(o) = &old {
            let keep: HashSet<&str> = pf.files.iter().map(|f| f.path.as_str()).collect();
            let files = o.files.clone();
            self.remove_files(&files, &keep, false, None)?;
        }
        let _ = fs::remove_file(&prev);
        self.jlog(&name, "old_files_removed")?;

        self.installed_hooks(pf, upgrade);
        Ok(())
    }

    /// Queue what `finish` does for an installed package.
    fn installed_hooks(&mut self, pf: &PackageFile, upgrade: bool) {
        let m = &pf.manifest;
        if m.package.installonly && bootstate::kver_of(&pf.files).is_some() {
            self.new_kernels.insert(key_for(m));
        }
        let hooks = pf.hooks.clone().unwrap_or_default();
        let (ev, post) = if upgrade { ("post_upgrade", hooks.post_upgrade) } else { ("post_install", hooks.post_install) };
        if !post.is_empty() {
            self.post_hooks.push((format!("{}:{ev}", m.package.name), post));
        }
    }

    fn remove_one(&mut self, key: &str, nosave: bool) -> Result<()> {
        let Some(old) = self.db.load_key(key)? else { bail!("{key} is not installed") };
        let name = old.name().to_owned();
        say!(self, ":: remove {name} {}", old.manifest.full_version());
        let action = Action {
            kind: ActionKind::Remove,
            name: name.clone(),
            from: Some(old.manifest.full_version()),
            to: None,
            reason: Some(old.state.reason),
            installonly: old.manifest.package.installonly,
        };
        if !self.record.action.iter().any(|a| a.kind == ActionKind::Remove && a.name == action.name && a.from == action.from) {
            self.record.action.push(action);
        }
        save_record(self.cfg, &self.record)?;
        self.journal()?.log(Some(&name), Some("remove"), Some(key), "begin_pkg")?;
        let hooks = old.hooks.clone().unwrap_or_default();
        self.run_hooks(&name, "pre_remove", &hooks.pre_remove)?;
        self.remove_files(&old.files, &HashSet::new(), nosave, Some(key))?;
        self.jlog(&name, "files_removed")?;
        self.db.remove(key)?;
        self.jlog(&name, "db_removed")?;
        if !hooks.post_remove.is_empty() {
            self.post_hooks.push((format!("{name}:post_remove"), hooks.post_remove));
        }
        Ok(())
    }

    // -------------------------------------------------------------- triggers

    fn run_triggers(&mut self) -> Result<()> {
        let touched = std::mem::take(&mut self.touched);
        if touched.is_empty() {
            return Ok(());
        }
        let live = self.root() == Path::new("/");
        for t in TRIGGERS {
            if !t.matches(touched.iter().map(String::as_str)) {
                continue;
            }
            if t.live_only && !live {
                continue;
            }
            // A daemon's control socket: without it (chroot, daemon not
            // running) there is nothing to notify.
            if let Some(path) = t.needs {
                if fs::symlink_metadata(join_under(self.root(), path.trim_start_matches('/'))?).is_err() {
                    continue;
                }
            }
            let tool = join_under(self.root(), t.argv[0].trim_start_matches('/'))?;
            if !tool.is_file() {
                continue;
            }
            // depmod & co.: once per kernel whose modules changed (and that
            // is still installed), not for the running kernel.
            let runs: Vec<Vec<String>> = if t.per_kernel {
                let kvers: BTreeSet<&str> = touched
                    .iter()
                    .filter_map(|p| p.strip_prefix("usr/lib/modules/")?.split('/').next())
                    .filter(|k| !k.is_empty())
                    .collect();
                kvers
                    .into_iter()
                    .filter(|k| self.root().join("usr/lib/modules").join(k).is_dir())
                    .map(|k| t.argv.iter().map(|a| (*a).to_owned()).chain([k.to_owned()]).collect())
                    .collect()
            } else {
                vec![t.argv.iter().map(|a| (*a).to_owned()).collect()]
            };
            for argv in runs {
                let mut c = if live {
                    let mut c = Command::new(&argv[0]);
                    c.args(&argv[1..]);
                    c
                } else if util::is_root_user() {
                    let mut c = Command::new("chroot");
                    c.arg(self.root()).args(&argv);
                    c
                } else {
                    let root = self.root().display().to_string();
                    say!(self, "note: trigger `{}` skipped (needs root for --root {root})", argv.join(" "));
                    continue;
                };
                let ok = c.status().is_ok_and(|s| s.success());
                if !ok {
                    say!(self, "warning: trigger `{}` failed", argv.join(" "));
                }
            }
        }
        if let Some(j) = self.journal.as_mut() {
            j.log(None, None, None, "triggers_done")?;
        }
        Ok(())
    }

    /// Remove the kernels that are no longer kept after this transaction
    /// installed one (docs/kernel-and-boot.md §4.4).
    fn remove_superseded_kernels(&mut self) -> Result<()> {
        if !self.prune_kernels || self.new_kernels.is_empty() {
            return Ok(());
        }
        let installed: Vec<bootstate::InstalledKernel> = self
            .db
            .load_all()?
            .into_iter()
            .filter(|i| i.manifest.package.installonly)
            .filter_map(|i| {
                let kver = bootstate::kver_of(&i.files)?;
                Some(bootstate::InstalledKernel { package: i.name().to_owned(), new: self.new_kernels.contains(&i.key), kver, key: i.key })
            })
            .collect();
        let state = bootstate::State::load(self.root())?;
        let keep = self.cfg.nova.kernel.as_ref().map_or(3, |k| k.keep) as usize;
        let in_snapshots: HashSet<String> = snapshot::load(self.root())?.into_iter().filter_map(|s| s.kernel).collect();
        let kver = |key: &String| installed.iter().find(|i| &i.key == key).map(|i| i.kver.clone()).unwrap_or_default();
        for key in bootstate::superseded(&state, &installed, running_kernel(self.cfg).as_deref(), keep) {
            if in_snapshots.contains(&kver(&key)) {
                continue; // the snapshot could not boot without it
            }
            self.remove_one(&key, false)?;
        }
        self.run_triggers()
    }

    /// Finish: post hooks, journal removal, final state, cache pruning.
    pub fn finish(mut self) -> Result<TxState> {
        self.remove_superseded_kernels()?;
        let hooks = std::mem::take(&mut self.post_hooks);
        for (label, list) in hooks {
            let (pkg, ev) = label.split_once(':').unwrap_or((&label, "post"));
            let (pkg, ev) = (pkg.to_owned(), ev.to_owned());
            self.run_hooks(&pkg, &ev, &list)?;
        }
        if let Some(mut j) = self.journal.take() {
            j.log(None, None, None, "end")?;
            drop(j);
            fs::remove_file(&self.cfg.paths.journal)?;
        }
        let state = if self.errors.is_empty() { TxState::Done } else { TxState::DoneWithErrors };
        self.record.finished = Some(util::toml_datetime_now());
        self.set_state(state)?;
        let root = self.root().to_path_buf();
        refresh_init(&root, self.out);
        prune_cache(self.cfg)?;
        if state == TxState::DoneWithErrors {
            return Err(Failure::Hook(format!("transaction {} done with errors: {}", self.record.id, self.errors.join("; "))).into());
        }
        Ok(state)
    }
}

/// `uname -r`, if the target root is the running system.
fn running_kernel(cfg: &Config) -> Option<String> {
    let live = cfg.paths.root == Path::new("/");
    live.then(|| fs::read_to_string("/proc/sys/kernel/osrelease").ok()).flatten().map(|s| s.trim().to_owned())
}

/// Refuse to remove the running kernel before anything is changed.
pub fn check_kernel_removal<'k>(cfg: &Config, keys: impl Iterator<Item = &'k str>) -> Result<()> {
    let Some(running) = running_kernel(cfg) else { return Ok(()) };
    let db = Db::new(&cfg.paths.db);
    for key in keys {
        if db.load_key(key)?.is_some_and(|i| i.manifest.package.installonly && bootstate::kver_of(&i.files).as_ref() == Some(&running)) {
            bail!("{key} is the running kernel; boot another one first (GRUB: Advanced options)");
        }
    }
    Ok(())
}

/// Runtime directories no package may contain (package-format.md §2.4):
/// created when missing, never changed when present.
const SKELETON_DIRS: &[(&str, u32)] = &[
    ("dev", 0o755), ("proc", 0o555), ("sys", 0o555), ("run", 0o755),
    ("tmp", 0o1777), ("root", 0o750), ("home", 0o755), ("var", 0o755), ("var/tmp", 0o1777),
];
const SKELETON_LINKS: &[(&str, &str)] = &[("var/run", "../run"), ("var/lock", "../run/lock")];

/// Create the runtime skeleton of `root` where it is missing.
pub fn ensure_skeleton(root: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    for (d, mode) in SKELETON_DIRS {
        let p = root.join(d);
        if fs::symlink_metadata(&p).is_err() {
            fs::create_dir(&p).with_context(|| format!("creating {}", p.display()))?;
            fs::set_permissions(&p, fs::Permissions::from_mode(*mode))?;
        }
    }
    for (l, t) in SKELETON_LINKS {
        let p = root.join(l);
        if fs::symlink_metadata(&p).is_err() {
            std::os::unix::fs::symlink(t, &p).with_context(|| format!("creating {}", p.display()))?;
        }
    }
    Ok(())
}

struct Trigger {
    globs: &'static [&'static str],
    argv: &'static [&'static str],
    live_only: bool,
    /// Only run when this path exists in the root.
    needs: Option<&'static str>,
    /// Run once per changed `usr/lib/modules/<kver>` with `<kver>` appended.
    per_kernel: bool,
}

impl Trigger {
    /// `*` stays within one directory (kernel packages have
    /// `usr/lib/modules/<kver>/vdso/*.so`, which is nothing for ldconfig).
    fn matches<'p>(&self, mut touched: impl Iterator<Item = &'p str>) -> bool {
        let pats: Vec<glob::Pattern> = self.globs.iter().map(|g| glob::Pattern::new(g).expect("valid pattern")).collect();
        let opts = glob::MatchOptions { require_literal_separator: true, ..Default::default() };
        touched.any(|p| pats.iter().any(|g| g.matches_with(p, opts)))
    }
}

/// OpenRC's init keeps the files it has mapped (libc, ld.so.cache) open after
/// an upgrade deleted them; `/` could then not be remounted read-only at
/// shutdown. Let it execute itself again, which keeps the running services.
fn refresh_init(root: &Path, out: &mut dyn Write) {
    let shutdown = Path::new("/usr/bin/openrc-shutdown");
    let init = fs::read_link("/proc/1/exe").unwrap_or_default();
    let is_openrc = init.to_string_lossy().trim_end_matches(" (deleted)").ends_with("/openrc-init");
    if root != Path::new("/") || !is_openrc || !shutdown.is_file() {
        return;
    }
    if fs::read_to_string("/proc/1/maps").is_ok_and(|m| m.lines().any(|l| l.ends_with(" (deleted)"))) {
        let ok = Command::new(shutdown).arg("--reexec").status().is_ok_and(|s| s.success());
        let _ = if ok { writeln!(out, ":: restarted init (it used replaced files)") } else { writeln!(out, "warning: `openrc-shutdown --reexec` failed") };
    }
}

/// Global triggers (docs/recipe-format.md §14).
const TRIGGERS: &[Trigger] = &[
    Trigger { globs: &["usr/lib/*.so*", "usr/lib32/*.so*"], argv: &["/usr/bin/ldconfig"], live_only: false, needs: None, per_kernel: false },
    Trigger { globs: &["usr/share/glib-2.0/schemas/*"], argv: &["/usr/bin/glib-compile-schemas", "/usr/share/glib-2.0/schemas"], live_only: false, needs: None, per_kernel: false },
    Trigger { globs: &["usr/share/icons/*/**"], argv: &["/usr/bin/gtk-update-icon-cache", "-q", "-t", "-f", "/usr/share/icons/hicolor"], live_only: false, needs: None, per_kernel: false },
    // Image loaders (librsvg's SVG loader) and GTK 3 input methods: their caches.
    Trigger { globs: &["usr/lib/gdk-pixbuf-2.0/*/loaders/*", "usr/bin/gdk-pixbuf-query-loaders"], argv: &["/usr/bin/gdk-pixbuf-query-loaders", "--update-cache"], live_only: false, needs: None, per_kernel: false },
    Trigger { globs: &["usr/lib/gtk-3.0/*/immodules/*", "usr/bin/gtk-query-immodules-3.0"], argv: &["/usr/bin/gtk-query-immodules-3.0", "--update-cache"], live_only: false, needs: None, per_kernel: false },
    Trigger { globs: &["usr/share/applications/*.desktop"], argv: &["/usr/bin/update-desktop-database", "-q"], live_only: false, needs: None, per_kernel: false },
    Trigger { globs: &["usr/share/mime/packages/*"], argv: &["/usr/bin/update-mime-database", "/usr/share/mime"], live_only: false, needs: None, per_kernel: false },
    Trigger { globs: &["usr/share/fonts/**"], argv: &["/usr/bin/fc-cache", "-s"], live_only: false, needs: None, per_kernel: false },
    Trigger { globs: &["usr/lib/udev/rules.d/*"], argv: &["/usr/bin/udevadm", "control", "--reload"], live_only: true, needs: Some("/run/udev/control"), per_kernel: false },
    Trigger { globs: &["usr/lib/modules/*/**"], argv: &["/usr/bin/depmod", "-a"], live_only: false, needs: None, per_kernel: true },
];

// ------------------------------------------------------------------ cache

/// Path of a package version in the cache.
pub fn cached_package(cfg: &Config, name: &str, full_version: &str) -> PathBuf {
    cfg.paths.pkg_cache.join(package_file_name(name, full_version, "x86_64"))
}

/// Where a same-version rebuild in transaction `tag` keeps the package it
/// replaced in the cache, so that rolling the rebuild back restores the old
/// build (SONAME rebuilds, `nova rebuild`).
pub fn superseded_package(cfg: &Config, tag: &str, name: &str, full_version: &str) -> PathBuf {
    cfg.paths.pkg_cache.join("superseded").join(tag).join(package_file_name(name, full_version, "x86_64"))
}

/// Keep the cached package `name full_version` before it is rebuilt (hard
/// link: packaging replaces the cache file by rename, so the cache keeps the
/// old build until the new one is complete). The first one per transaction
/// wins: it is the pre-transaction build.
pub fn supersede_cached(cfg: &Config, tag: &str, name: &str, full_version: &str) -> Result<()> {
    let cur = cached_package(cfg, name, full_version);
    if !cur.is_file() {
        return Ok(());
    }
    let dst = superseded_package(cfg, tag, name, full_version);
    if dst.is_file() {
        return Ok(());
    }
    fs::create_dir_all(dst.parent().expect("has parent"))?;
    if fs::hard_link(&cur, &dst).is_err() {
        fs::copy(&cur, &dst).with_context(|| format!("keeping {}", cur.display()))?;
    }
    Ok(())
}

/// Keep the installed version of every package plus the newest
/// `keep_versions` others; never touch files younger than `keep_days`.
pub fn prune_cache(cfg: &Config) -> Result<()> {
    let Ok(rd) = fs::read_dir(&cfg.paths.pkg_cache) else { return Ok(()) };
    let installed: HashSet<String> = Db::new(&cfg.paths.db)
        .load_all()?
        .iter()
        .map(|i| i.manifest.file_name())
        .collect();
    let mut by_name: BTreeMap<String, Vec<(PathBuf, std::time::SystemTime)>> = BTreeMap::new();
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().is_none_or(|x| x != "nova") {
            continue;
        }
        let Ok(meta) = archive::read_meta(&p) else { continue };
        let mtime = e.metadata()?.modified()?;
        by_name.entry(meta.manifest.package.name.clone()).or_default().push((p, mtime));
    }
    let max_age = Duration::from_secs(u64::from(cfg.nova.cache.keep_days) * 86400);
    if let Ok(rd) = fs::read_dir(cfg.paths.pkg_cache.join("superseded")) {
        for e in rd.flatten() {
            if e.metadata().and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().unwrap_or_default() >= max_age) {
                let _ = util::remove_dir_all_if_exists(&e.path());
            }
        }
    }
    for (_, mut files) in by_name {
        files.sort_by(|a, b| b.1.cmp(&a.1));
        let mut kept_old = 0;
        for (p, mtime) in files {
            let name = p.file_name().unwrap_or_default().to_string_lossy().into_owned();
            if installed.contains(&name) {
                continue;
            }
            if kept_old < cfg.nova.cache.keep_versions || mtime.elapsed().unwrap_or_default() < max_age {
                kept_old += 1;
                continue;
            }
            let _ = fs::remove_file(&p);
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ recovery

/// Finish an interrupted transaction (roll forward), see §7.4.
/// With `rollback`, the finished transaction is then reversed.
pub fn recover(cfg: &Config, rollback_after: bool, out: &mut dyn Write) -> Result<Option<u64>> {
    let lock = Lock::acquire(cfg, true)?;
    let Some(records) = read_journal(cfg)? else {
        writeln!(out, ":: no interrupted transaction")?;
        return Ok(None);
    };
    let txid = records.first().map_or(0, |r| r.tx);
    writeln!(out, ":: recovering transaction {txid}")?;
    let mut record = load_record(cfg, txid)?;
    record.state = TxState::Interrupted;
    save_record(cfg, &record)?;

    // Every package of the transaction with its last step, in order.
    struct Item {
        pkg: String,
        action: String,
        file: String,
        last: String,
        reason: Option<Reason>,
        repo: Option<String>,
        nosave: bool,
    }
    let mut items: Vec<Item> = Vec::new();
    for r in records {
        let Some(pkg) = r.pkg else { continue };
        let (action, file) = (r.action.unwrap_or_default(), r.file.unwrap_or_default());
        match r.step.as_str() {
            "begin_pkg" => match items.iter_mut().find(|e| e.last == "planned" && e.pkg == pkg && e.file == file) {
                Some(e) => (e.last, e.action) = (r.step, action),
                None => items.push(Item { pkg, action, file, last: r.step, reason: None, repo: None, nosave: false }),
            },
            "planned" => items.push(Item { pkg, action, file, last: r.step, reason: r.reason, repo: r.repo, nosave: r.nosave }),
            _ => {
                if let Some(e) = items.iter_mut().rev().find(|e| e.pkg == pkg && e.last != "planned") {
                    e.last = r.step;
                }
            }
        }
    }

    let mut tx = Tx {
        cfg,
        record,
        db: Db::new(&cfg.paths.db),
        journal: Some(Journal::create(&cfg.paths.journal, txid)?),
        overwrite: vec![],
        cli_options: BTreeMap::new(),
        touched: BTreeSet::new(),
        post_hooks: vec![],
        errors: vec![],
        new_kernels: BTreeSet::new(),
        prune_kernels: true,
        recovering: true,
        _lock: lock,
        out: &mut *out,
    };
    for it in items {
        say!(tx, "  {} ({}): last step `{}`", it.pkg, it.action, it.last);
        if it.action == "remove" {
            if it.last != "db_removed" && tx.db.load_key(&it.file)?.is_some() {
                tx.remove_one(&it.file, it.nosave)?;
            }
            continue;
        }
        let pf = match archive::read_meta(Path::new(&it.file)) {
            Ok(pf) => pf,
            // Not started: the package stays at its old version.
            Err(e) if it.last == "planned" => {
                let msg = format!("{}: not installed, {} is missing ({e:#})", it.pkg, it.file);
                say!(tx, "warning: {msg}");
                tx.errors.push(msg);
                continue;
            }
            Err(e) => return Err(e.context(format!("package {} needed for recovery is missing", it.file))),
        };
        let installed = tx.db.load_key(&key_for(&pf.manifest))?;
        let repo = it.repo.or_else(|| installed.as_ref().map(|i| i.state.repo.clone())).unwrap_or_else(|| "local".into());
        let reason = it.reason.or_else(|| installed.as_ref().map(|i| i.state.reason)).unwrap_or(Reason::Explicit);
        match it.last.as_str() {
            "planned" | "begin_pkg" => tx.install_one(&pf, reason, &repo, false)?,
            "db_updated" | "old_files_removed" => {
                // New files and DB entry are in place; remove what is left of the old version.
                let key = key_for(&pf.manifest);
                let prev = tx.db.dir.join(&key).join("files.prev");
                if let Ok(text) = fs::read_to_string(&prev) {
                    let old = crate::manifest::parse_files(&text)?;
                    let keep: HashSet<&str> = pf.files.iter().map(|f| f.path.as_str()).collect();
                    tx.remove_files(&old, &keep, false, None)?;
                    let _ = fs::remove_file(&prev);
                }
                // Triggers and post hooks run at the end of a transaction,
                // so they have not run yet.
                tx.touched.extend(pf.files.iter().filter(|f| f.ty != FileType::Dir).map(|f| f.path.clone()));
                tx.installed_hooks(&pf, it.action != "install" && !pf.manifest.package.installonly);
            }
            // users_created / files_staged / files_committed: roll forward.
            // Already-committed files are skipped.
            _ => tx.install_one(&pf, reason, &repo, true)?,
        }
    }
    tx.run_triggers()?;
    let finished = tx.finish();
    writeln!(out, ":: transaction {txid} completed (rolled forward)")?;
    if rollback_after {
        rollback(cfg, txid, out)?;
    } else {
        finished?;
    }
    Ok(Some(txid))
}

// ------------------------------------------------------------------ rollback

/// `version` of `[epoch:]version-release`.
fn upstream_version(full: &str) -> &str {
    let v = full.split_once(':').map_or(full, |(_, v)| v);
    v.rsplit_once('-').map_or(v, |(v, _)| v)
}

/// Operations that restore every package touched by `actions` (in
/// transaction order) to its state before the first of them.
fn restore_ops(cfg: &Config, actions: &[(u64, Action)]) -> Result<Vec<Op>> {
    let db = Db::new(&cfg.paths.db);
    // DB key: every version of an installonly package is restored by itself.
    let key_of = |a: &Action| {
        let full = a.to.as_ref().or(a.from.as_ref()).filter(|_| a.installonly);
        full.map_or_else(|| a.name.clone(), |v| installonly_key(&a.name, upstream_version(v)))
    };
    let mut first: BTreeMap<String, &(u64, Action)> = BTreeMap::new();
    for ta in actions {
        first.entry(key_of(&ta.1)).or_insert(ta);
    }
    let (mut installs, mut removes, mut missing) = (Vec::new(), Vec::new(), Vec::new());
    for (key, (txid, a)) in &first {
        let name = a.name.as_str();
        let current = if a.installonly { db.load_key(key)? } else { db.get(name)? };
        match &a.from {
            None => {
                if let Some(i) = current {
                    removes.push(Op::Remove { key: i.key, nosave: false });
                }
            }
            Some(from) => {
                let old_build = superseded_package(cfg, &txid.to_string(), name, from);
                let rebuilt = a.kind == ActionKind::Reinstall && old_build.is_file();
                if !rebuilt && current.as_ref().is_some_and(|i| &i.manifest.full_version() == from) && actions.iter().all(|(_, b)| key_of(b) != *key || b.kind != ActionKind::Reinstall) {
                    continue; // already there (and never rebuilt in between)
                }
                let file = if rebuilt { old_build } else { cached_package(cfg, name, from) };
                if !file.is_file() {
                    missing.push(format!("{name} {from}"));
                    continue;
                }
                let repo = current.map(|i| i.state.repo).unwrap_or_else(|| "local".into());
                installs.push(Op::Install { file, reason: a.reason.unwrap_or(Reason::Explicit), repo });
            }
        }
    }
    if !missing.is_empty() {
        bail!(
            "packages needed for the rollback are not in the cache: {}\nhint: rebuild them with `nova build` from the recipe commit in their manifest",
            missing.join(", ")
        );
    }
    check_kernel_removal(cfg, removes.iter().filter_map(|o| if let Op::Remove { key, .. } = o { Some(key.as_str()) } else { None }))?;
    installs.extend(removes);
    Ok(installs)
}

/// Transactions that changed the system.
fn applied(rec: &TxRecord) -> bool {
    matches!(rec.state, TxState::Done | TxState::DoneWithErrors)
}

/// Reverse transaction `txid` as a new transaction (§7.5). Returns its id.
pub fn rollback(cfg: &Config, txid: u64, out: &mut dyn Write) -> Result<u64> {
    let rec = load_record(cfg, txid)?;
    if !applied(&rec) {
        bail!("transaction {txid} is {:?}; it did not change the system", rec.state);
    }
    let ops = restore_ops(cfg, &rec.action.iter().map(|a| (txid, a.clone())).collect::<Vec<_>>())?;
    let mut tx = Tx::begin(cfg, &format!("nova rollback {txid}"), out)?;
    tx.prune_kernels = false;
    let id = tx.id();
    tx.apply(ops)?;
    tx.finish()?;
    Ok(id)
}

/// Transactions after `txid` that `rollback_to` would reverse.
pub fn after(cfg: &Config, txid: u64) -> Result<Vec<TxRecord>> {
    load_record(cfg, txid)?;
    Ok(history(cfg)?.into_iter().filter(|r| r.id > txid && applied(r)).collect())
}

/// `nova rollback --to <txid>`: return the system to its state right after
/// `txid` by reversing every later transaction, as one new transaction.
pub fn rollback_to(cfg: &Config, txid: u64, out: &mut dyn Write) -> Result<u64> {
    let later = after(cfg, txid)?;
    if later.is_empty() {
        bail!("no transactions after {txid}");
    }
    let actions: Vec<(u64, Action)> = later.iter().flat_map(|r| r.action.iter().map(move |a| (r.id, a.clone()))).collect();
    let ops = restore_ops(cfg, &actions)?;
    let mut tx = Tx::begin(cfg, &format!("nova rollback --to {txid}"), out)?;
    tx.prune_kernels = false;
    let id = tx.id();
    tx.apply(ops)?;
    tx.finish()?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_lines() {
        let r = JournalRecord { tx: 42, step: "files_staged".into(), pkg: Some("openssl".into()), action: Some("upgrade".into()), file: Some("/var/cache/nova/pkgs/a \"b\".nova".into()), reason: Some(Reason::Build), repo: Some("favor".into()), nosave: true };
        let l = r.to_line();
        assert!(l.starts_with("{ tx = 42, pkg = \"openssl\""), "{l}");
        assert_eq!(JournalRecord::parse(&l).unwrap(), r);
    }
}

/// `nova cache clean`: prune (default), or remove every package that is not
/// installed (`all`), and optionally the whole source cache. Returns
/// (files removed, bytes freed).
pub fn clean_cache(cfg: &Config, all: bool, sources: bool) -> Result<(usize, u64)> {
    let _lock = Lock::acquire(cfg, true)?;
    let mut count = 0;
    let mut bytes = 0;
    let remove = |p: &Path, count: &mut usize, bytes: &mut u64| {
        if let Ok(m) = fs::symlink_metadata(p) {
            if fs::remove_file(p).is_ok() {
                *count += 1;
                *bytes += m.len();
            }
        }
    };
    if all {
        let installed: HashSet<String> = Db::new(&cfg.paths.db).load_all()?.iter().map(|i| i.manifest.file_name()).collect();
        if let Ok(rd) = fs::read_dir(&cfg.paths.pkg_cache) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.ends_with(".nova") && !installed.contains(&name) {
                    remove(&e.path(), &mut count, &mut bytes);
                }
            }
        }
        let sup = cfg.paths.pkg_cache.join("superseded");
        for f in glob::glob(&format!("{}/*/*.nova", sup.display())).into_iter().flatten().flatten() {
            remove(&f, &mut count, &mut bytes);
        }
        let _ = util::remove_dir_all_if_exists(&sup);
    } else {
        let before: Vec<PathBuf> = fs::read_dir(&cfg.paths.pkg_cache).map(|rd| rd.flatten().map(|e| e.path()).collect()).unwrap_or_default();
        let sizes: HashMap<PathBuf, u64> = before.iter().filter_map(|p| Some((p.clone(), fs::metadata(p).ok()?.len()))).collect();
        prune_cache(cfg)?;
        for p in before {
            if !p.exists() {
                count += 1;
                bytes += sizes.get(&p).copied().unwrap_or(0);
            }
        }
    }
    if sources {
        if let Ok(rd) = fs::read_dir(&cfg.paths.sources) {
            for e in rd.flatten() {
                if e.file_type().is_ok_and(|t| t.is_dir()) {
                    let _ = util::remove_dir_all_if_exists(&e.path());
                } else {
                    remove(&e.path(), &mut count, &mut bytes);
                }
            }
        }
    }
    Ok((count, bytes))
}

#[cfg(test)]
mod skeleton_tests {
    use super::*;

    #[test]
    fn skeleton_is_created_but_never_changed() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        fs::create_dir(r.join("home")).unwrap();
        fs::set_permissions(r.join("home"), fs::Permissions::from_mode(0o700)).unwrap();
        ensure_skeleton(r).unwrap();
        let mode = |p: &str| fs::symlink_metadata(r.join(p)).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode("tmp"), 0o1777);
        assert_eq!(mode("var/tmp"), 0o1777);
        assert_eq!(mode("root"), 0o750);
        assert_eq!(mode("home"), 0o700, "existing directory untouched");
        assert_eq!(fs::read_link(r.join("var/run")).unwrap(), Path::new("../run"));
        ensure_skeleton(r).unwrap(); // idempotent
    }
}

#[cfg(test)]
mod trigger_tests {
    use super::*;

    fn fired(path: &str) -> Vec<&'static str> {
        TRIGGERS.iter().filter(|t| t.matches([path].into_iter())).map(|t| t.argv[0]).collect()
    }

    #[test]
    fn triggers_match_their_paths() {
        assert_eq!(fired("usr/lib/libz.so.1.3"), ["/usr/bin/ldconfig"]);
        assert_eq!(fired("usr/lib32/libz.so"), ["/usr/bin/ldconfig"]);
        assert_eq!(fired("usr/lib/modules/7.3.8-favor/vdso/vdso64.so"), ["/usr/bin/depmod"]);
        assert_eq!(fired("usr/lib/modules/7.3.8-favor/kernel/fs/xfs/xfs.ko.zst"), ["/usr/bin/depmod"]);
        assert_eq!(fired("usr/lib/modules/7.3.8-favor/modules.order"), ["/usr/bin/depmod"]);
        assert_eq!(fired("usr/share/icons/hicolor/48x48/apps/x.png"), ["/usr/bin/gtk-update-icon-cache"]);
        assert_eq!(fired("usr/share/fonts/TTF/a/x.ttf"), ["/usr/bin/fc-cache"]);
        assert_eq!(fired("usr/lib/gdk-pixbuf-2.0/2.10.0/loaders/libpixbufloader_svg.so"), ["/usr/bin/gdk-pixbuf-query-loaders"]);
        assert_eq!(fired("usr/lib/gtk-3.0/3.0.0/immodules/im-ibus.so"), ["/usr/bin/gtk-query-immodules-3.0"]);
        assert!(fired("usr/bin/ls").is_empty());
    }
}
