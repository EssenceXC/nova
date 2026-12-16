//! `nova`: the Favor Linux package manager (docs/nova-cli.md).

use std::collections::{BTreeMap, HashSet};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use nova_core::build::{self, BuildRequest};
use nova_core::config::Config;
use nova_core::db::{Db, Installed, Reason};
use nova_core::manifest::FileType;
use nova_core::options::{OptionSet, parse_cli_option};
use nova_core::resolve::{PlanItem, Planner, Recipes, reverse_deps};
use nova_core::tx::{self, Op, Tx, TxState};
use nova_core::{archive, util};
use nova_recipe::{Diagnostic, Level, RepoIndex, lint_file, lint_repo};

/// Output must never abort a transaction: these shadow std's `print!`/
/// `println!` (which panic on a closed pipe) and drop write errors.
macro_rules! print {
    ($($t:tt)*) => {{
        let _ = ::std::io::Write::write_fmt(&mut $crate::Out, format_args!($($t)*));
    }};
}
macro_rules! println {
    () => { print!("\n") };
    ($($t:tt)*) => {{
        print!($($t)*);
        print!("\n");
    }};
}

/// stdout that pretends to succeed once the reader has gone away.
struct Out;

impl Write for Out {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match io::stdout().write(buf) {
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(buf.len()),
            r => r,
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match io::stdout().flush() {
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            r => r,
        }
    }
}

mod query;
use query::*;

#[derive(Parser)]
#[command(name = "nova", version, about = "Favor Linux package manager")]
struct Cli {
    /// Operate on another root (bootstrap, installer, rescue)
    #[arg(long, global = true, default_value = "/")]
    root: PathBuf,
    /// Alternative nova.toml
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    /// Do not ask for confirmation
    #[arg(short = 'y', long, global = true)]
    yes: bool,
    /// Plan only, change nothing
    #[arg(short = 'n', long, global = true)]
    dry_run: bool,
    /// Override parallel jobs
    #[arg(short = 'j', long, global = true)]
    jobs: Option<u32>,
    /// Skip the btrfs snapshot for this transaction
    #[arg(long, global = true)]
    no_snapshot: bool,
    /// Bootstrap profile from nova.toml ([profile.<name>])
    #[arg(long, global = true, value_name = "NAME")]
    profile: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Args, Clone, Default)]
struct BuildFlags {
    /// Set an option for the named packages (name=on|off), repeatable
    #[arg(short = 'o', long = "option", value_name = "NAME=on|off")]
    options: Vec<String>,
    /// Skip test suites
    #[arg(long)]
    nocheck: bool,
    /// Run test suites even if nova.toml disables them
    #[arg(long, conflicts_with = "nocheck")]
    check: bool,
    /// Treat a package as installed (e.g. provided by the host during bootstrap)
    #[arg(long = "assume-installed", value_name = "PKG")]
    assume_installed: Vec<String>,
    /// Install from repositories with trust = "unsigned" without asking
    #[arg(long)]
    allow_unsigned: bool,
    /// Apply even if an upgrade drops a SONAME that installed packages need
    #[arg(long)]
    break_sonames: bool,
    /// Use the upstream binary ([binary]) of the named packages
    #[arg(long)]
    binary: bool,
    /// Build from source even if prefer_binary/package.toml say binary
    #[arg(long, conflicts_with = "binary")]
    source: bool,
    /// Install a cached build instead of building again when recipe,
    /// options and flags are the same and its libraries are present
    #[arg(long)]
    reuse: bool,
}

impl BuildFlags {
    fn binary_choice(&self) -> Option<bool> {
        if self.binary {
            Some(true)
        } else if self.source {
            Some(false)
        } else {
            None
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Kernel boot state: `nova kernel list`, … (runs nova-kernel)
    Kernel {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Build and install packages (or install local .nova files)
    Install {
        packages: Vec<String>,
        #[command(flatten)]
        flags: BuildFlags,
        /// Install as dependency
        #[arg(long)]
        asdeps: bool,
        /// Reinstall even if up to date
        #[arg(long)]
        rebuild: bool,
        /// Allow overwriting unowned files matching this glob
        #[arg(long, value_name = "GLOB")]
        overwrite: Vec<String>,
    },
    /// Remove packages
    Remove {
        packages: Vec<String>,
        /// Also remove packages that depend on them
        #[arg(long)]
        cascade: bool,
        /// Also remove dependencies that nothing needs afterwards
        #[arg(long)]
        recursive: bool,
        /// Delete modified config files instead of saving them as .novasave
        #[arg(long)]
        nosave: bool,
    },
    /// Upgrade installed packages to the recipe versions
    Upgrade {
        #[command(flatten)]
        flags: BuildFlags,
        /// Do not upgrade this package
        #[arg(long)]
        exclude: Vec<String>,
        /// Upgrade only these packages
        #[arg(long, num_args = 1..)]
        only: Vec<String>,
        /// Also rebuild packages whose options changed in nova.toml/package.toml
        #[arg(long)]
        rebuild_options: bool,
    },
    /// Build into the package cache only
    Build {
        package: String,
        #[command(flatten)]
        flags: BuildFlags,
        /// Copy the .nova file into this directory
        #[arg(long)]
        output: Option<PathBuf>,
        /// Install missing dependencies first
        #[arg(long)]
        with_deps: bool,
    },
    /// List installed packages
    List {
        /// Only explicitly installed packages
        #[arg(long)]
        explicit: bool,
        /// Only packages installed as dependencies
        #[arg(long)]
        deps: bool,
        /// Dependencies nothing explicit needs anymore
        #[arg(long)]
        orphans: bool,
        /// Packages not built from source (upstream-binary, binary-only)
        #[arg(long)]
        binary: bool,
        /// Packages without a recipe in any repository
        #[arg(long)]
        foreign: bool,
        /// Packages with a newer recipe
        #[arg(long)]
        upgradable: bool,
        /// Packages built by a bootstrap profile with stage = "temp"
        #[arg(long)]
        temp: bool,
    },
    /// Files of an installed package
    Files { package: String },
    /// Which package owns a path
    Owns { path: PathBuf },
    /// Recipe or package metadata
    Info { package: String },
    /// Compare installed files with the DB
    Verify { packages: Vec<String> },
    /// List files that no package owns
    Unowned {
        /// Directories to search
        #[arg(default_value = "/usr")]
        dirs: Vec<String>,
    },
    /// List transactions, or show one
    History {
        txid: Option<u64>,
        /// Show only the last N transactions
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Reverse a transaction
    Rollback {
        #[arg(required_unless_present = "to", conflicts_with = "to")]
        txid: Option<u64>,
        /// Undo every transaction after this one, as one transaction
        #[arg(long, value_name = "TXID")]
        to: Option<u64>,
    },
    /// Finish (default) or roll back an interrupted transaction
    Recover {
        #[arg(long)]
        rollback: bool,
    },
    /// Fetch all configured repositories and verify their signatures
    Sync,
    /// Search recipe names and descriptions
    Search {
        regex: String,
        /// Search installed packages instead of recipes
        #[arg(long)]
        installed: bool,
        /// Only this repository
        #[arg(long)]
        repo: Option<String>,
    },
    /// Print a recipe
    Recipe {
        package: String,
        /// Print its location only
        #[arg(long, conflicts_with = "field")]
        path: bool,
        /// Print one value, `${var}`s substituted (e.g. `package.version`,
        /// `source.url`, `source.0.sha256`); arrays print one line per element
        #[arg(long, value_name = "PATH")]
        field: Option<String>,
    },
    /// Dependency tree from the recipes
    Deps {
        package: String,
        /// Recipes that depend on the package
        #[arg(long)]
        reverse: bool,
        /// Include build (and check) dependencies
        #[arg(long)]
        build: bool,
        /// Maximum depth
        #[arg(long, default_value_t = 32)]
        depth: usize,
    },
    /// Rebuild and reinstall installed packages at the same version
    Rebuild {
        #[arg(required_unless_present = "all")]
        packages: Vec<String>,
        /// Every installed package that has a recipe, dependencies first
        #[arg(long, conflicts_with = "packages")]
        all: bool,
        /// With --all: leave out these packages
        #[arg(long, value_name = "PKG", requires = "all")]
        exclude: Vec<String>,
        #[command(flatten)]
        flags: BuildFlags,
    },
    /// Re-download a recipe's sources and print their sha256
    Checksum { package: String },
    /// Download and verify a recipe's sources; print their cache paths
    Fetch { packages: Vec<String> },
    /// Scaffold a recipe from a tarball URL
    New {
        name: String,
        /// Tarball URL (https)
        #[arg(long)]
        url: String,
        /// Build system (default: guessed from the archive)
        #[arg(long)]
        system: Option<String>,
        /// Category directory
        #[arg(long, default_value = "extra")]
        category: String,
        /// Repository directory to write into (default: local recipes dir)
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Exclude packages from upgrades
    Pin { packages: Vec<String> },
    /// OpenRC services of installed packages
    Service {
        #[command(subcommand)]
        cmd: ServiceCmd,
    },
    /// btrfs snapshots taken before transactions
    Snapshot {
        #[command(subcommand)]
        cmd: SnapshotCmd,
    },
    /// Include pinned packages in upgrades again
    Unpin { packages: Vec<String> },
    /// Change the install reason
    Mark {
        packages: Vec<String>,
        #[arg(long, conflicts_with = "asdeps", required_unless_present = "asdeps")]
        explicit: bool,
        #[arg(long)]
        asdeps: bool,
    },
    /// Remove dependency packages that nothing needs anymore
    Autoremove {
        /// Also remove build-only dependencies
        #[arg(long)]
        build_deps: bool,
    },
    /// Package and source cache
    Cache {
        #[command(subcommand)]
        command: CacheCommand,
    },
    /// Find unresolved shared libraries of installed packages
    CheckLibs,
    /// Handle .novanew/.novasave files
    ConfigDiff,
    /// Sanity checks
    Doctor,
    /// Compare recipes with the upstream versions ([update])
    Outdated {
        /// Recipe repository (directory with repo.toml)
        #[arg(long, default_value = ".")]
        recipes: PathBuf,
        /// Only these packages
        names: Vec<String>,
    },
    /// Put the newest upstream version into recipes: checksums, signatures
    Bump {
        /// Recipe repository (directory with repo.toml)
        #[arg(long, default_value = ".")]
        recipes: PathBuf,
        /// Where sources are kept (default: cache.sources_dir)
        #[arg(long)]
        sources: Option<PathBuf>,
        /// Packages, or NAME=VERSION
        #[arg(required = true)]
        names: Vec<String>,
    },
    /// Lint recipes: recipe.toml files, recipe directories or whole repositories
    Lint {
        paths: Vec<PathBuf>,
        /// Treat warnings as errors
        #[arg(long)]
        strict: bool,
    },
}

#[derive(Subcommand)]
enum CacheCommand {
    /// Prune old packages (keeps installed + cache.keep_versions)
    Clean {
        /// Also clear the source cache
        #[arg(long)]
        sources: bool,
        /// Remove every package that is not installed
        #[arg(long)]
        all: bool,
    },
}

#[derive(Subcommand)]
enum ServiceCmd {
    /// List the services with their runlevels
    List,
    /// Start services at boot
    Enable {
        #[arg(required = true)]
        names: Vec<String>,
        /// Instead of the runlevel the package suggests
        #[arg(long)]
        runlevel: Option<String>,
    },
    /// Do not start services at boot
    Disable {
        #[arg(required = true)]
        names: Vec<String>,
        /// Only in this runlevel (default: all)
        #[arg(long)]
        runlevel: Option<String>,
    },
}

fn cmd_service(cfg: &Config, cmd: &ServiceCmd) -> Result<()> {
    use nova_core::service;
    let root = &cfg.paths.root;
    let live = root == Path::new("/") && Path::new("/run/openrc/started").is_dir();
    let running = |name: &str| live && std::fs::symlink_metadata(Path::new("/run/openrc/started").join(name)).is_ok();
    match cmd {
        ServiceCmd::List => {
            println!("{:<22} {:<18} {:<9}{}", "SERVICE", "ENABLED IN", if live { "STATE" } else { "" }, "PACKAGE");
            for s in service::list(root, &installed(cfg)?) {
                let levels = if s.enabled.is_empty() { "-".into() } else { s.enabled.join(",") };
                println!("{:<22} {levels:<18} {:<9}{}", s.name, if running(&s.name) { "started" } else { "" }, s.package);
            }
        }
        ServiceCmd::Enable { names, runlevel } => {
            let known = service::list(root, &installed(cfg)?);
            for name in names {
                let suggested = || {
                    let s = known.iter().find(|s| &s.name == name)?;
                    s.suggested.clone().or_else(|| {
                        // Packages built before the manifest had runlevels.
                        let recipes = Recipes::load(cfg).ok()?;
                        let f = recipes.lookup(&s.package)?;
                        f.entry.recipe.service.iter().find(|r| &r.name == name).map(|r| r.runlevel.clone().unwrap_or_else(|| "default".into()))
                    })
                };
                let Some(level) = runlevel.clone().or_else(suggested) else {
                    if !known.iter().any(|s| &s.name == name) {
                        bail!("no installed package ships the service `{name}` (see `nova service list`); to enable it anyway pass --runlevel");
                    }
                    // A guess can break the boot (udev outside sysinit).
                    bail!("the package does not say in which runlevel {name} belongs, pass --runlevel (usually `default`)");
                };
                if service::enable(root, name, &level)? {
                    println!(":: {name} enabled in runlevel {level}");
                } else {
                    println!(":: {name} is already enabled in runlevel {level}");
                }
                if live && !running(name) {
                    println!("   start it now with `rc-service {name} start`");
                }
            }
        }
        ServiceCmd::Disable { names, runlevel } => {
            for name in names {
                let levels = service::disable(root, name, runlevel.as_deref())?;
                if levels.is_empty() {
                    println!(":: {name} is not enabled");
                } else {
                    println!(":: {name} disabled in runlevel {}", levels.join(", "));
                }
                if running(name) {
                    println!("   it is still running, stop it with `rc-service {name} stop`");
                }
            }
        }
    }
    Ok(())
}

#[derive(Subcommand)]
enum SnapshotCmd {
    /// List the snapshots
    List,
    /// Delete a snapshot
    Delete { name: String },
    /// Make a snapshot the root of the next boot (the current root is kept)
    Restore { name: String },
}

fn cmd_snapshot(ctx: &Ctx, cmd: &SnapshotCmd) -> Result<()> {
    use nova_core::snapshot;
    let cfg = &ctx.cfg;
    match cmd {
        SnapshotCmd::List => {
            let list = snapshot::load(&cfg.paths.root)?;
            if list.is_empty() {
                println!(":: no snapshots{}", snapshot::layout(cfg).err().map(|e| format!(" ({e})")).unwrap_or_default());
            }
            for s in list {
                println!("{:<18} {}  {:<20} {}", s.name, s.created, s.kernel.as_deref().unwrap_or("-"), s.command);
            }
        }
        SnapshotCmd::Delete { name } => {
            let _lock = tx::Lock::acquire(cfg, true)?;
            snapshot::delete(cfg, name)?;
            println!(":: deleted {name}");
        }
        SnapshotCmd::Restore { name } => {
            let _lock = tx::Lock::acquire(cfg, true)?;
            println!(":: {name} replaces the root file system; /home, /var/log and the package cache stay as they are");
            if ctx.dry_run || !confirm(ctx, "Proceed?")? {
                return Ok(());
            }
            let broken = snapshot::restore(cfg, name)?;
            println!(":: {name} is the root of the next boot, reboot now");
            println!(":: the previous root is kept as the btrfs subvolume {broken}");
        }
    }
    Ok(())
}

struct Ctx {
    cfg: Config,
    yes: bool,
    dry_run: bool,
}

fn confirm(ctx: &Ctx, question: &str) -> Result<bool> {
    if ctx.yes {
        return Ok(true);
    }
    print!(":: {question} [Y/n] ");
    Out.flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(matches!(line.trim(), "" | "y" | "Y" | "yes"))
}

/// Confirmation that `--yes` does not answer (security-relevant), default no.
fn confirm_explicit(question: &str) -> Result<bool> {
    print!(":: {question} [y/N] ");
    Out.flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes"))
}

fn print_problems(recipes: &Recipes) {
    for p in &recipes.problems {
        println!("warning: recipe unavailable: {p}");
    }
}

/// Packages from unsigned repositories need an explicit yes.
fn check_unsigned(items: &[PlanItem<'_>], flags: &BuildFlags) -> Result<bool> {
    let unsigned: Vec<String> = items.iter().filter(|i| i.found.source.unsigned).map(|i| format!("{} ({})", i.name, i.found.source.name)).collect();
    if unsigned.is_empty() || flags.allow_unsigned {
        return Ok(true);
    }
    println!("warning: from UNSIGNED repositories: {}", unsigned.join(", "));
    confirm_explicit("Install packages whose recipes are not signature-verified?")
}

fn installed(cfg: &Config) -> Result<Vec<Installed>> {
    Db::new(&cfg.paths.db).load_all()
}

/// `-o` flags → per-package option sets (only for packages defining the option).
fn cli_options(recipes: &Recipes, packages: &[String], opts: &[String]) -> Result<BTreeMap<String, OptionSet>> {
    let mut out: BTreeMap<String, OptionSet> = BTreeMap::new();
    for o in opts {
        let (k, v) = parse_cli_option(o)?;
        let mut used = false;
        for p in packages {
            if let Some(f) = recipes.lookup(p) {
                if f.entry.recipe.options.contains_key(&k) {
                    out.entry(f.package_name()).or_default().insert(k.clone(), v);
                    used = true;
                }
            }
        }
        if !used {
            bail!("none of {} defines option `{k}`", packages.join(", "));
        }
    }
    Ok(out)
}

fn run_checks(cfg: &Config, flags: &BuildFlags, pkg: &str) -> bool {
    if flags.nocheck {
        return false;
    }
    if flags.check {
        return true;
    }
    cfg.packages.get(pkg).and_then(|p| p.run_checks).unwrap_or(cfg.nova.build.run_checks)
}

fn print_plan(items: &[PlanItem<'_>]) {
    for it in items {
        let v = it.found.full_version();
        let what = match &it.installed {
            None => format!("install  {} {v}", it.name),
            Some(old) if old == &v => format!("rebuild  {} {v}", it.name),
            Some(old) if it.found.entry.recipe.package.installonly => format!("install  {} {v}, next to {old}", it.name),
            Some(old) => format!("upgrade  {} {old} -> {v}", it.name),
        };
        let opts: Vec<String> = it.options.iter().map(|(k, v)| format!("{k}={}", if *v { "on" } else { "off" })).collect();
        let extra = if opts.is_empty() { String::new() } else { format!("  [{}]", opts.join(" ")) };
        let bin = if it.binary { "  [binary]" } else { "" };
        println!("   {what}  ({}){extra}{bin}", it.found.source.name);
    }
}

/// SONAMEs that `ops` would drop although installed packages outside
/// `exclude` still need them: `(user, soname, provider)`.
fn soname_breaks(ops: &[Op], installed: &[Installed], exclude: &HashSet<String>) -> Result<Vec<(String, String, String)>> {
    let mut out = Vec::new();
    for op in ops {
        let Op::Install { file, .. } = op else { continue };
        let new = archive::read_meta(file)?.manifest;
        let Some(old) = installed.iter().find(|i| i.name() == new.package.name) else { continue };
        for (soname, users) in nova_core::maint::soname_breakage(&old.manifest, &new, installed, exclude) {
            for u in users {
                out.push((u, soname.clone(), new.package.name.clone()));
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Installed packages outside `exclude` whose recipe lists a package that
/// `ops` installs in `rebuild_on` (out-of-tree kernel modules and a new
/// kernel): `(user, trigger)`.
fn rebuild_on_triggers(ops: &[Op], installed: &[Installed], recipes: &Recipes, exclude: &HashSet<String>) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for op in ops {
        let Op::Install { file, .. } = op else { continue };
        let new = archive::read_meta(file)?.manifest.package.name;
        for i in installed.iter().filter(|i| !exclude.contains(i.name())) {
            if recipes.lookup(i.name()).is_some_and(|f| f.entry.recipe.package.rebuild_on.contains(&new)) {
                out.push((i.name().to_owned(), new.clone()));
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Build every item and apply in rounds: a package whose build depends on a
/// package of this plan is built only after that one is installed.
///
/// Before each round is applied, installed packages that need a SONAME the
/// round drops are rebuilt (same version) against the new libraries, which
/// are staged into a build overlay — the system is untouched until apply
/// (docs/package-format.md §8). The same for installed packages whose
/// `rebuild_on` names a package of the round: a new kernel gets its modules
/// in the same round.
fn build_and_apply(ctx: &Ctx, recipes: &Recipes, items: Vec<PlanItem<'_>>, flags: &BuildFlags, command: &str, overwrite: &[String]) -> Result<()> {
    let cfg = &ctx.cfg;
    let mut stdout = Out;
    let mut tx = Tx::begin(cfg, command, &mut stdout)?;
    tx.set_overwrite(overwrite)?;
    tx.set_cli_options(items.iter().filter(|i| !i.cli_options.is_empty()).map(|i| (i.name.clone(), i.cli_options.clone())).collect());
    tx.set_state(TxState::Building)?;
    let txid = tx.id();
    let mut pending: Vec<Op> = Vec::new();
    let mut pending_names: HashSet<String> = HashSet::new();
    let mut applied_any = false;
    let mut out = Out;

    let mut plan_names: HashSet<String> = items.iter().map(|i| i.name.clone()).collect();
    let all_installed = installed(cfg)?;
    let stage_root = cfg.paths.build_dir.join(format!(".stage-{txid}"));
    let mut staged: Vec<PathBuf> = Vec::new();

    // Rebuild dependants of dropped SONAMEs into `pending`, or explain why not.
    let mut settle = |pending: &mut Vec<Op>, pending_names: &mut HashSet<String>, plan_names: &mut HashSet<String>| -> Result<()> {
        loop {
            let mut breaks = soname_breaks(pending, &all_installed, plan_names)?;
            let triggers = rebuild_on_triggers(pending, &all_installed, recipes, plan_names)?;
            if breaks.is_empty() && triggers.is_empty() {
                return Ok(());
            }
            if flags.break_sonames && !breaks.is_empty() {
                for (u, so, p) in &breaks {
                    println!("warning: {p} drops {so}, still needed by {u} (--break-sonames)");
                }
                breaks.clear();
                if triggers.is_empty() {
                    return Ok(());
                }
            }
            let mut blocked = Vec::new();
            let mut todo: Vec<(String, String)> = Vec::new();
            for (u, p) in &triggers {
                let inst = all_installed.iter().find(|i| i.name() == u).expect("user is installed");
                match recipes.lookup(u) {
                    Some(f) if f.full_version() == inst.manifest.full_version() => {
                        if !todo.iter().any(|(n, _)| n == u) {
                            todo.push((u.clone(), format!("rebuild_on {p}")));
                        }
                    }
                    Some(f) => blocked.push(format!("{u} must be rebuilt for {p} (recipe has {}, installed {}: upgrade it in the same command)", f.full_version(), inst.manifest.full_version())),
                    None => blocked.push(format!("{u} must be rebuilt for {p} (no recipe)")),
                }
            }
            for (u, so, p) in &breaks {
                let inst = all_installed.iter().find(|i| i.name() == u).expect("user is installed");
                match recipes.lookup(u) {
                    _ if inst.state.origin != nova_core::manifest::Origin::Source => {
                        blocked.push(format!("{p} drops {so}, needed by {u} ({} package, cannot be rebuilt)", inst.state.origin));
                    }
                    Some(f) if f.full_version() == inst.manifest.full_version() => {
                        if !todo.iter().any(|(n, _)| n == u) {
                            todo.push((u.clone(), format!("{so} dropped by {p}")));
                        }
                    }
                    Some(f) => blocked.push(format!("{p} drops {so}, needed by {u} (recipe has {}, installed {}: upgrade it in the same command)", f.full_version(), inst.manifest.full_version())),
                    None => blocked.push(format!("{p} drops {so}, needed by {u} (no recipe to rebuild it)")),
                }
            }
            if !blocked.is_empty() {
                return Err(nova_core::Failure::Resolve(format!(
                    "this would break installed packages:\n  {}\nhint: include them in the same command, or pass --break-sonames and rebuild them afterwards",
                    blocked.join("\n  ")
                ))
                .into());
            }
            // Stage every package of this round that is not staged yet.
            for op in pending.iter() {
                let Op::Install { file, .. } = op else { continue };
                let dir = stage_root.join(file.file_name().unwrap_or_default());
                if !staged.contains(&dir) {
                    util::remove_dir_all_if_exists(&dir)?;
                    archive::stage(file, &dir)?;
                    staged.push(dir);
                }
            }
            for (name, why) in todo {
                let inst = all_installed.iter().find(|i| i.name() == name).expect("user is installed");
                let f = recipes.lookup(&name).expect("checked above");
                println!(":: rebuilding {name} {} ({why})", inst.manifest.full_version());
                let req = BuildRequest {
                    entry: f.entry,
                    repo: &f.source.name,
                    keys_dir: Some(f.source.keys_dir()),
                    options: inst.state.options.clone(),
                    variant: f.variant,
                    run_checks: run_checks(cfg, flags, &name),
                    runtime_deps: inst.manifest.dependencies.runtime.clone(),
                    tag: txid.to_string(),
                    overlay: staged.clone(),
                    binary: false,
                    reuse: false,
                };
                let file = build::build(cfg, &req, &mut Out).map_err(|e| e.context(format!("rebuild of {name} ({why})")))?;
                // Reason::Dependency keeps the installed reason.
                pending.push(Op::Install { file, reason: Reason::Dependency, repo: f.source.name.clone() });
                pending_names.insert(name.clone());
                plan_names.insert(name);
            }
        }
    };

    let result = (|| -> Result<()> {
        for it in &items {
            // Build and runtime deps alike: the build sees the installed
            // system, and a library dependency is linked against (readline-32
            // needs ncurses-32 from the same plan on disk).
            let needs_pending = it.build_deps.iter().chain(&it.runtime_deps).chain(&it.found.entry.recipe.package.rebuild_on).any(|d| {
                d.parse::<nova_recipe::Dependency>().is_ok_and(|d| pending_names.contains(&d.name))
            });
            if needs_pending {
                settle(&mut pending, &mut pending_names, &mut plan_names)?;
                tx.apply(std::mem::take(&mut pending))?;
                pending_names.clear();
                applied_any = true;
                tx.set_state(TxState::Building)?;
            }
            let req = BuildRequest {
                entry: it.found.entry,
                repo: &it.found.source.name,
                keys_dir: Some(it.found.source.keys_dir()),
                options: it.options.clone(),
                variant: it.found.variant,
                run_checks: run_checks(cfg, flags, &it.name),
                runtime_deps: it.runtime_deps.clone(),
                tag: txid.to_string(),
                overlay: vec![],
                binary: it.binary,
                // A rebuild of the installed version is asked for explicitly.
                reuse: flags.reuse && it.installed.as_deref() != Some(it.found.full_version().as_str()),
            };
            let file = build::build(cfg, &req, &mut out)?;
            pending.push(Op::Install { file, reason: it.reason, repo: it.found.source.name.clone() });
            pending_names.insert(it.name.clone());
        }
        settle(&mut pending, &mut pending_names, &mut plan_names)?;
        Ok(())
    })();
    let _ = util::remove_dir_all_if_exists(&stage_root);
    if let Err(e) = result {
        if applied_any {
            let _ = tx.finish();
            return Err(e.context("earlier packages of this transaction were installed"));
        }
        tx.fail()?;
        return Err(e.context("nothing was changed on the system; built packages stay in the cache"));
    }
    // A conflict is detected before this batch changes anything; earlier
    // batches may already be applied, so the transaction is still closed
    // (otherwise it would stay `applying` and block the next command).
    if let Err(e) = tx.apply(pending) {
        if applied_any {
            let _ = tx.finish();
            return Err(e.context("earlier packages of this transaction were installed"));
        }
        return Err(e);
    }
    tx.finish()?;
    println!(":: transaction {txid} done");
    Ok(())
}

fn cmd_install(ctx: &Ctx, packages: Vec<String>, flags: BuildFlags, asdeps: bool, rebuild: bool, overwrite: Vec<String>) -> Result<()> {
    if packages.is_empty() {
        bail!("no packages given");
    }
    let cfg = &ctx.cfg;
    let reason = if asdeps { Reason::Dependency } else { Reason::Explicit };
    let (files, names): (Vec<String>, Vec<String>) = packages.into_iter().partition(|p| p.ends_with(".nova") && Path::new(p).is_file());

    if !files.is_empty() {
        if !names.is_empty() {
            bail!("mix of package files and names; install them separately");
        }
        for f in &files {
            let m = archive::read_meta(Path::new(f))?.manifest;
            println!("   install  {} {} (local file, no signature)", m.package.name, m.full_version());
        }
        println!("warning: local package files are not verified");
        if ctx.dry_run || !confirm(ctx, "Proceed?")? {
            return Ok(());
        }
        let mut out = Out;
        let mut tx = Tx::begin(cfg, &format!("nova install {}", files.join(" ")), &mut out)?;
        tx.set_overwrite(&overwrite)?;
        let ops = files.iter().map(|f| Op::Install { file: PathBuf::from(f), reason, repo: "local-file".into() }).collect();
        tx.apply(ops)?;
        tx.finish()?;
        return Ok(());
    }

    let recipes = Recipes::load(cfg)?;
    print_problems(&recipes);
    let inst = installed(cfg)?;
    let planner = Planner {
        cfg,
        recipes: &recipes,
        installed: &inst,
        assume: cfg.assumed(&flags.assume_installed),
        cli_options: cli_options(&recipes, &names, &flags.options)?,
        rebuild,
        run_checks: !flags.nocheck && (flags.check || cfg.nova.build.run_checks),
        binary_cli: flags.binary_choice(),
    };
    let (items, notes) = planner.plan(&names, reason)?;
    for n in &notes {
        println!(":: {n}");
    }
    if items.is_empty() {
        return Ok(());
    }
    println!(":: Packages ({}):", items.len());
    print_plan(&items);
    if ctx.dry_run || !confirm(ctx, "Proceed?")? || !check_unsigned(&items, &flags)? {
        return Ok(());
    }
    build_and_apply(ctx, &recipes, items, &flags, &format!("nova install {}", names.join(" ")), &overwrite)
}

fn cmd_upgrade(ctx: &Ctx, flags: BuildFlags, exclude: Vec<String>, only: Vec<String>, rebuild_options: bool) -> Result<()> {
    let cfg = &ctx.cfg;
    let mut stale = Vec::new();
    for r in &cfg.nova.repo {
        if let Some(w) = nova_core::repo::is_stale(cfg, r) {
            println!("warning: {w}");
            stale.push(r.name.clone());
        }
    }
    if !stale.is_empty() && !ctx.dry_run && !confirm_explicit("Upgrade from a possibly frozen repository anyway?")? {
        return Ok(());
    }
    let recipes = Recipes::load(cfg)?;
    print_problems(&recipes);
    let inst = installed(cfg)?;
    let mut planner = Planner {
        cfg,
        recipes: &recipes,
        installed: &inst,
        assume: cfg.assumed(&flags.assume_installed),
        cli_options: BTreeMap::new(),
        rebuild: false,
        run_checks: !flags.nocheck && (flags.check || cfg.nova.build.run_checks),
        binary_cli: flags.binary_choice(),
    };
    for o in &only {
        if !inst.iter().any(|i| i.name() == o) {
            bail!("{o} is not installed");
        }
    }
    let mut candidates = planner.upgradable();
    if rebuild_options {
        // Same version, but the configured options differ from the installed build.
        for i in &inst {
            if candidates.iter().any(|c| c == i.name()) || i.state.pinned || i.state.origin != nova_core::manifest::Origin::Source {
                continue;
            }
            let Some(f) = recipes.lookup(i.name()) else { continue };
            if f.full_version() != i.manifest.full_version() {
                continue;
            }
            let want = nova_core::options::resolve(&f.entry.recipe, cfg, &BTreeMap::new(), Some(&i.state.cli_options))?;
            if want != i.state.options {
                let diff: Vec<String> = want
                    .iter()
                    .filter(|(k, v)| i.state.options.get(*k) != Some(v))
                    .map(|(k, v)| format!("{k}={}", if *v { "on" } else { "off" }))
                    .collect();
                println!(":: {}: options changed ({})", i.name(), diff.join(" "));
                candidates.push(i.name().to_owned());
            }
        }
        planner.rebuild = true;
    }
    let names: Vec<String> = candidates
        .into_iter()
        .filter(|n| !exclude.contains(n) && (only.is_empty() || only.contains(n)))
        .collect();
    if names.is_empty() {
        println!(":: everything is up to date");
        return Ok(());
    }
    planner.cli_options = cli_options(&recipes, &names, &flags.options)?;
    let (items, _) = planner.plan(&names, Reason::Dependency)?;
    println!(":: Packages ({}):", items.len());
    print_plan(&items);
    if ctx.dry_run || !confirm(ctx, "Proceed?")? || !check_unsigned(&items, &flags)? {
        return Ok(());
    }
    build_and_apply(ctx, &recipes, items, &flags, "nova upgrade", &[])
}

fn cmd_remove(ctx: &Ctx, packages: Vec<String>, cascade: bool, recursive: bool, nosave: bool) -> Result<()> {
    let cfg = &ctx.cfg;
    let inst = installed(cfg)?;
    let mut names: HashSet<String> = HashSet::new();
    for p in &packages {
        if !inst.iter().any(|i| i.name() == p || i.key == *p) {
            bail!("{p} is not installed");
        }
        names.insert(p.clone());
    }
    loop {
        let rdeps = reverse_deps(&inst, &names);
        if rdeps.is_empty() {
            break;
        }
        if !cascade {
            let list: Vec<String> = rdeps.iter().map(|i| i.name().to_owned()).collect();
            return Err(nova_core::Failure::Resolve(format!("required by installed packages: {} (use --cascade)", list.join(", "))).into());
        }
        for r in rdeps {
            names.insert(r.name().to_owned());
        }
    }
    if recursive {
        // Dependencies that become orphans once these are gone.
        let before: HashSet<String> = nova_core::maint::orphans(&inst, false).iter().map(|i| i.key.clone()).collect();
        let rest: Vec<Installed> = inst.iter().filter(|i| !names.contains(i.name()) && !names.contains(&i.key)).cloned().collect();
        for o in nova_core::maint::orphans(&rest, false) {
            if !before.contains(&o.key) {
                names.insert(o.name().to_owned());
            }
        }
    }
    let keys: Vec<&Installed> = inst.iter().filter(|i| names.contains(i.name()) || names.contains(&i.key)).collect();
    tx::check_kernel_removal(cfg, keys.iter().map(|i| i.key.as_str()))?;
    println!(":: Remove ({}):", keys.len());
    for i in &keys {
        println!("   remove  {} {}", i.name(), i.manifest.full_version());
    }
    if ctx.dry_run || !confirm(ctx, "Proceed?")? {
        return Ok(());
    }
    let mut out = Out;
    let mut tx = Tx::begin(cfg, &format!("nova remove {}", packages.join(" ")), &mut out)?;
    let id = tx.id();
    tx.apply(keys.iter().map(|i| Op::Remove { key: i.key.clone(), nosave }).collect())?;
    tx.finish()?;
    println!(":: transaction {id} done");
    Ok(())
}

fn cmd_build(ctx: &Ctx, package: String, flags: BuildFlags, output: Option<PathBuf>, with_deps: bool) -> Result<()> {
    let cfg = &ctx.cfg;
    if with_deps {
        let recipes = Recipes::load(cfg)?;
        let Some(found) = recipes.lookup(&package) else { bail!("no recipe for {package}") };
        let planner = Planner {
            cfg,
            recipes: &recipes,
            installed: &installed(cfg)?,
            assume: cfg.assumed(&flags.assume_installed),
            cli_options: cli_options(&recipes, std::slice::from_ref(&package), &flags.options)?,
            rebuild: true,
            run_checks: flags.check,
            binary_cli: flags.binary_choice(),
        };
        let (items, _) = planner.plan(std::slice::from_ref(&package), Reason::Explicit)?;
        let missing: Vec<String> = items.into_iter().map(|i| i.name).filter(|n| n != &found.package_name()).collect();
        if !missing.is_empty() {
            cmd_install(ctx, missing, BuildFlags { allow_unsigned: flags.allow_unsigned, assume_installed: flags.assume_installed.clone(), reuse: flags.reuse, ..BuildFlags::default() }, true, false, vec![])?;
            if ctx.dry_run {
                return Ok(());
            }
        }
    }
    let recipes = Recipes::load(cfg)?;
    let Some(found) = recipes.lookup(&package) else { bail!("no recipe for {package}") };
    let inst = installed(cfg)?;
    let planner = Planner {
        cfg,
        recipes: &recipes,
        installed: &inst,
        assume: cfg.assumed(&flags.assume_installed),
        cli_options: cli_options(&recipes, std::slice::from_ref(&package), &flags.options)?,
        rebuild: true,
        run_checks: false,
        binary_cli: flags.binary_choice(),
    };
    // Reuse the planner for options and dependency lists; missing build deps are only reported.
    let (items, _) = planner.plan(std::slice::from_ref(&package), Reason::Explicit).or_else(|e| {
        println!("warning: {e:#}");
        Ok::<_, anyhow::Error>((vec![], vec![]))
    })?;
    let item = items.into_iter().find(|i| i.name == found.package_name());
    let (options, runtime_deps, binary) = match &item {
        Some(i) => (i.options.clone(), i.runtime_deps.clone(), i.binary),
        None => (
            nova_core::options::resolve(&found.entry.recipe, cfg, &BTreeMap::new(), None)?,
            found.entry.recipe.dependencies.runtime.clone(),
            false,
        ),
    };
    if ctx.dry_run {
        println!(":: would build {} {}", found.package_name(), found.full_version());
        return Ok(());
    }
    let _lock = tx::Lock::acquire(cfg, false)?;
    let req = BuildRequest {
        entry: found.entry,
        repo: &found.source.name,
        keys_dir: Some(found.source.keys_dir()),
        options,
        variant: found.variant,
        run_checks: run_checks(cfg, &flags, &package),
        runtime_deps,
        tag: "build".into(),
        overlay: vec![],
        binary,
        reuse: false,
    };
    let file = build::build(cfg, &req, &mut Out)?;
    println!(":: {}", file.display());
    if let Some(dir) = output {
        std::fs::create_dir_all(&dir)?;
        let dest = dir.join(file.file_name().context("file name")?);
        std::fs::copy(&file, &dest)?;
        println!(":: copied to {}", dest.display());
    }
    Ok(())
}

struct ListFilter {
    explicit: bool,
    deps: bool,
    orphans: bool,
    binary: bool,
    foreign: bool,
    upgradable: bool,
    temp: bool,
}

fn cmd_list(cfg: &Config, f: ListFilter) -> Result<()> {
    let inst = installed(cfg)?;
    let recipes = if f.foreign || f.upgradable { Some(Recipes::load(cfg)?) } else { None };
    let orphans: HashSet<String> = if f.orphans { nova_core::maint::orphans(&inst, false).iter().map(|i| i.key.clone()).collect() } else { HashSet::new() };
    for i in &inst {
        let found = recipes.as_ref().and_then(|r| r.lookup(i.name()));
        let keep = !(f.explicit && i.state.reason != Reason::Explicit)
            && !(f.deps && i.state.reason == Reason::Explicit)
            && !(f.orphans && !orphans.contains(&i.key))
            && !(f.binary && i.state.origin == nova_core::manifest::Origin::Source)
            && !(f.foreign && found.is_some())
            && !(f.temp && i.state.stage.as_deref() != Some("temp"))
            && !(f.upgradable && !found.is_some_and(|r| nova_recipe::version::compare_full(&r.full_version(), &i.manifest.full_version()).is_gt()));
        if !keep {
            continue;
        }
        match found.filter(|_| f.upgradable) {
            Some(r) => println!("{} {} -> {}", i.name(), i.manifest.full_version(), r.full_version()),
            None if f.binary => println!("{} {} [{}]", i.name(), i.manifest.full_version(), i.state.origin),
            None => println!("{} {}", i.name(), i.manifest.full_version()),
        }
    }
    Ok(())
}

fn find_installed(cfg: &Config, name: &str) -> Result<Installed> {
    Db::new(&cfg.paths.db).get(name)?.with_context(|| format!("{name} is not installed"))
}

fn cmd_files(cfg: &Config, name: &str) -> Result<()> {
    for f in find_installed(cfg, name)?.files {
        let suffix = if f.ty == FileType::Dir { "/" } else { "" };
        println!("/{}{suffix}", f.path);
    }
    Ok(())
}

fn cmd_owns(cfg: &Config, path: &Path) -> Result<()> {
    let s = path.to_string_lossy();
    let rel = util::normalize_rel(&s).context("invalid path")?;
    for i in installed(cfg)? {
        if i.files.iter().any(|f| f.path == rel) {
            println!("/{rel} is owned by {} {}", i.name(), i.manifest.full_version());
            return Ok(());
        }
    }
    bail!("/{rel} is not owned by any package")
}

fn cmd_info(cfg: &Config, name: &str) -> Result<()> {
    if name.ends_with(".nova") && Path::new(name).is_file() {
        let pf = archive::read_meta(Path::new(name))?;
        print!("{}", pf.manifest.to_toml()?);
        return Ok(());
    }
    let recipes = Recipes::load(cfg)?;
    let inst = Db::new(&cfg.paths.db).get(name)?;
    let found = recipes.lookup(name);
    if inst.is_none() && found.is_none() {
        bail!("{name}: no such package");
    }
    if let Some(f) = &found {
        let r = &f.entry.recipe;
        println!("Name         : {}", f.package_name());
        println!("Description  : {}", r.package.description);
        println!("Repo version : {} ({})", r.full_version(), f.source.name);
        println!("Recipe       : {}", f.entry.path.display());
        println!("Build system : {:?}{}", r.build.system, if r.build.system == nova_recipe::schema::BuildSystem::Binary { " (binary-only)" } else { "" });
        println!("License      : {}", r.package.license.to_vec().join(", "));
        if !r.dependencies.runtime.is_empty() {
            println!("Runtime deps : {}", r.dependencies.runtime.join(" "));
        }
        if !r.dependencies.build.is_empty() {
            println!("Build deps   : {}", r.dependencies.build.join(" "));
        }
        for (o, d) in &r.options {
            let cur = inst.as_ref().and_then(|i| i.state.options.get(o)).copied();
            println!("Option       : {o} (default {}{}) — {}",
                if d.default == Some(true) { "on" } else { "off" },
                cur.map(|c| format!(", installed {}", if c { "on" } else { "off" })).unwrap_or_default(),
                d.description.as_deref().unwrap_or(""));
        }
        if r.multilib_enabled() {
            println!("Multilib     : {}-32", r.package.name);
        }
        if let Some(b) = &r.binary {
            match b.version.as_deref().filter(|v| *v != r.package.version) {
                Some(v) => println!("Binary       : upstream binary lags behind ({v}), source build only"),
                None => println!("Binary       : upstream binary available (`--binary`)"),
            }
        }
        for s in &r.service {
            println!("Service      : {} (runlevel {})", s.name, s.runlevel.as_deref().unwrap_or("default"));
        }
    }
    if let Some(i) = inst {
        println!("Installed    : {} ({:?}, tx {}, origin {})", i.manifest.full_version(), i.state.reason, i.state.transaction, i.state.origin);
        if let Some(st) = &i.state.stage {
            println!("Stage        : {st} (bootstrap)");
        }
        if !i.manifest.sonames.provides.is_empty() {
            println!("Sonames      : {}", i.manifest.sonames.provides.join(" "));
        }
    }
    Ok(())
}

fn cmd_verify(cfg: &Config, packages: Vec<String>) -> Result<bool> {
    let mut ok = true;
    for i in installed(cfg)? {
        if !packages.is_empty() && !packages.iter().any(|p| p == i.name()) {
            continue;
        }
        for f in &i.files {
            let p = util::join_under(&cfg.paths.root, &f.path)?;
            let problem = match std::fs::symlink_metadata(&p) {
                Err(_) if nova_core::service::is_runlevel_link(f) => Some("service disabled (config)".to_owned()),
                Err(_) => Some("missing".to_owned()),
                Ok(m) => match f.ty {
                    FileType::Dir => (!m.is_dir()).then(|| "not a directory".to_owned()),
                    FileType::Link => match std::fs::read_link(&p) {
                        Ok(t) if t.to_string_lossy() == f.data => None,
                        _ => Some("symlink target differs".into()),
                    },
                    FileType::File | FileType::Config => {
                        use std::os::unix::fs::PermissionsExt;
                        if util::sha256_file(&p)? != f.data {
                            Some(if f.ty == FileType::Config { "modified (config)".into() } else { "content differs".into() })
                        } else if m.permissions().mode() & 0o7777 != f.mode {
                            Some(format!("mode {:04o}, expected {:04o}", m.permissions().mode() & 0o7777, f.mode))
                        } else {
                            None
                        }
                    }
                },
            };
            if let Some(pr) = problem {
                let info = pr.ends_with("(config)");
                println!("{}: /{}: {pr}", i.name(), f.path);
                ok &= info;
            }
        }
    }
    Ok(ok)
}

fn cmd_history(cfg: &Config, txid: Option<u64>, limit: Option<usize>) -> Result<()> {
    if let Some(id) = txid {
        print!("{}", toml::to_string(&tx::load_record(cfg, id)?)?);
        return Ok(());
    }
    let all = tx::history(cfg)?;
    let skip = limit.map_or(0, |l| all.len().saturating_sub(l));
    for r in all.into_iter().skip(skip) {
        let summary: Vec<String> = r
            .action
            .iter()
            .map(|a| match (&a.from, &a.to) {
                (Some(f), Some(t)) if f != t => format!("{} {f}->{t}", a.name),
                (None, Some(t)) => format!("+{} {t}", a.name),
                (Some(f), None) => format!("-{} {f}", a.name),
                (_, Some(t)) => format!("{} {t}", a.name),
                _ => a.name.clone(),
            })
            .collect();
        println!("{:>4}  {}  {:<16} {:<28} {}", r.id, r.started, format!("{:?}", r.state).to_lowercase(), r.command, summary.join(", "));
    }
    Ok(())
}

fn cmd_sync(cfg: &Config) -> Result<()> {
    let _lock = tx::Lock::acquire(cfg, true)?;
    if cfg.nova.repo.is_empty() {
        println!(":: no [[repo]] configured");
    }
    let mut failed = None;
    for r in &cfg.nova.repo {
        if let Err(e) = nova_core::repo::sync_repo(cfg, r, &mut Out) {
            eprintln!("error: {}: {e:#}", r.name);
            failed = Some(e);
        }
    }
    let recipes = Recipes::load(cfg)?;
    print_problems(&recipes);
    let n: usize = recipes.sources.iter().map(|s| s.index.recipes.len()).sum();
    println!(":: {n} recipes available from {} source(s)", recipes.sources.len());
    match failed {
        Some(e) => Err(e.context("some repositories were not updated; their previous verified state is kept")),
        None => Ok(()),
    }
}

/// Rewrite the DB state of installed packages.
fn update_state(cfg: &Config, packages: &[String], f: impl Fn(&mut Installed)) -> Result<()> {
    let _lock = tx::Lock::acquire(cfg, true)?;
    let db = Db::new(&cfg.paths.db);
    for p in packages {
        let mut i = db.get(p)?.with_context(|| format!("{p} is not installed"))?;
        f(&mut i);
        db.write(&i)?;
        println!(":: {} {}: reason {:?}, pinned {}", i.name(), i.manifest.full_version(), i.state.reason, i.state.pinned);
    }
    Ok(())
}

fn cmd_autoremove(ctx: &Ctx, build_deps: bool) -> Result<()> {
    let cfg = &ctx.cfg;
    let inst = installed(cfg)?;
    let orphans = nova_core::maint::orphans(&inst, build_deps);
    if orphans.is_empty() {
        println!(":: nothing to remove");
        return Ok(());
    }
    println!(":: Remove ({}):", orphans.len());
    for i in &orphans {
        println!("   remove  {} {} ({:?})", i.name(), i.manifest.full_version(), i.state.reason);
    }
    if ctx.dry_run || !confirm(ctx, "Proceed?")? {
        return Ok(());
    }
    let mut out = Out;
    let mut tx = Tx::begin(cfg, "nova autoremove", &mut out)?;
    tx.apply(orphans.iter().map(|i| Op::Remove { key: i.key.clone(), nosave: false }).collect())?;
    tx.finish()?;
    Ok(())
}

fn cmd_check_libs(cfg: &Config) -> Result<bool> {
    let missing = nova_core::maint::check_libs(&cfg.paths.root, &installed(cfg)?)?;
    for m in &missing {
        println!("{}: /{}: {} not found", m.package, m.file, m.needed);
    }
    println!(":: {} unresolved librar{}", missing.len(), if missing.len() == 1 { "y" } else { "ies" });
    Ok(missing.is_empty())
}

fn cmd_config_diff(ctx: &Ctx) -> Result<()> {
    let files = nova_core::maint::pending_configs(&ctx.cfg.paths.root);
    if files.is_empty() {
        println!(":: no .novanew/.novasave files");
        return Ok(());
    }
    let interactive = !ctx.yes && std::io::IsTerminal::is_terminal(&io::stdin());
    for f in files {
        let current = f.with_extension("");
        let is_new = f.extension().is_some_and(|x| x == "novanew");
        println!(":: {}", f.display());
        if !interactive {
            continue;
        }
        loop {
            if is_new {
                print!("   [d]iff, [k]eep current, use [n]ew, [s]kip? ");
            } else {
                print!("   [d]iff with current, [r]estore, [x] delete, [s]kip? ");
            }
            Out.flush()?;
            let mut a = String::new();
            io::stdin().lock().read_line(&mut a)?;
            match (a.trim(), is_new) {
                ("d", _) => {
                    let _ = std::process::Command::new("diff").arg("-u").arg(&current).arg(&f).status();
                }
                ("k", true) | ("x", false) => {
                    std::fs::remove_file(&f)?;
                    break;
                }
                ("n", true) | ("r", false) => {
                    std::fs::rename(&f, &current)?;
                    break;
                }
                ("s", _) | ("", _) => break,
                _ => {}
            }
        }
    }
    Ok(())
}

fn cmd_doctor(cfg: &Config) -> Result<bool> {
    let findings = nova_core::maint::doctor(cfg);
    for f in &findings {
        println!("{} {:<16} {}", if f.ok { "ok  " } else { "FAIL" }, f.check, f.detail);
    }
    Ok(findings.iter().all(|f| f.ok))
}

fn lint_path(path: &Path) -> Result<Vec<Diagnostic>> {
    let recipe_file = if path.is_dir() { path.join("recipe.toml") } else { path.to_path_buf() };
    if recipe_file.is_file() {
        let index = match RepoIndex::find_root(&recipe_file) {
            Some(root) => Some(RepoIndex::load(&root).with_context(|| format!("loading repository {}", root.display()))?),
            None => None,
        };
        return Ok(lint_file(&recipe_file, index.as_ref()));
    }
    if path.is_dir() {
        let index = RepoIndex::load(path).with_context(|| format!("loading repository {}", path.display()))?;
        if index.recipes.is_empty() && index.failures.is_empty() {
            bail!("{}: no recipes found (<category>/<name>/recipe.toml)", path.display());
        }
        return Ok(lint_repo(&index));
    }
    bail!("{}: no such file or directory", path.display())
}

fn cmd_bump(dir: &Path, sources: &Path, names: &[String]) -> Result<bool> {
    let index = RepoIndex::load(dir)?;
    let mut ok = true;
    for n in names {
        let (name, version) = n.split_once('=').map_or((n.as_str(), None), |(a, b)| (a, Some(b.to_owned())));
        let Some(e) = index.recipes.iter().find(|e| e.recipe.package.name == name) else { bail!("no recipe `{name}` in {}", dir.display()) };
        let one = || -> Result<()> {
            let old = &e.recipe.package.version;
            let version = match version {
                Some(v) => v,
                None => match nova_core::upstream::check(&e.recipe)? {
                    Some(f) if f.outdated => f.newest,
                    _ => {
                        println!(":: {name} {old} is current");
                        return Ok(());
                    }
                },
            };
            let text = std::fs::read_to_string(&e.path)?;
            let new = nova_core::bump::bump(&text, &version, sources, Some(&dir.join("keys/pgp")), &mut io::stdout())?;
            util::atomic_write(&e.path, new.as_bytes())?;
            println!(":: {name} {old} -> {version}");
            Ok(())
        };
        if let Err(err) = one() {
            ok = false;
            eprintln!("error: {name}: {err:#}");
        }
    }
    Ok(ok)
}

/// Returns false if a check failed.
fn cmd_outdated(dir: &Path, names: &[String]) -> Result<bool> {
    let index = RepoIndex::load(dir)?;
    let list: Vec<_> = index.recipes.iter().filter(|e| names.is_empty() || names.contains(&e.recipe.package.name)).collect();
    if let Some(n) = names.iter().find(|n| !list.iter().any(|e| &&e.recipe.package.name == n)) {
        bail!("no recipe `{n}` in {}", dir.display());
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let mut results = std::thread::scope(|s| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(|| {
                    let mut out = Vec::new();
                    while let Some(e) = list.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
                        out.push((&e.recipe.package, nova_core::upstream::check(&e.recipe)));
                    }
                    out
                })
            })
            .collect();
        workers.into_iter().flat_map(|w| w.join().expect("worker")).collect::<Vec<_>>()
    });
    results.sort_by(|a, b| a.0.name.cmp(&b.0.name));
    let (mut current, mut outdated, mut unchecked, mut failed) = (0, 0, 0, 0);
    for (p, r) in results {
        match r {
            Ok(Some(f)) if f.outdated => {
                outdated += 1;
                println!("{:<28} {} -> {}", p.name, p.version, f.newest);
            }
            Ok(Some(f)) => {
                current += 1;
                if f.newest != p.version {
                    println!("{:<28} {} (upstream lists only {})", p.name, p.version, f.newest);
                }
            }
            Ok(None) => unchecked += 1,
            Err(e) => {
                failed += 1;
                println!("{:<28} error: {e:#}", p.name);
            }
        }
    }
    println!(":: {outdated} outdated, {current} current, {unchecked} without [update], {failed} failed");
    Ok(failed == 0)
}

fn cmd_lint(paths: Vec<PathBuf>, strict: bool) -> Result<bool> {
    let paths = if paths.is_empty() { vec![PathBuf::from(".")] } else { paths };
    let mut diags = Vec::new();
    for p in &paths {
        diags.extend(lint_path(p)?);
    }
    diags.sort_by(|a, b| (&a.file, a.level, a.code).cmp(&(&b.file, b.level, b.code)));
    diags.dedup();
    for d in &diags {
        println!("{d}");
    }
    let errors = diags.iter().filter(|d| d.level == Level::Error).count();
    let warnings = diags.len() - errors;
    println!(":: {errors} error(s), {warnings} warning(s)");
    Ok(!(errors > 0 || (strict && warnings > 0)))
}


/// Read-only commands die quietly on a closed pipe (`nova list | head`).
fn read_only(c: &Command) -> bool {
    matches!(
        c,
        Command::List { .. } | Command::Files { .. } | Command::Owns { .. } | Command::Info { .. } | Command::Verify { .. }
            | Command::Unowned { .. } | Command::History { .. } | Command::Search { .. } | Command::Recipe { .. } | Command::Deps { .. }
            | Command::CheckLibs | Command::Doctor | Command::Lint { .. } | Command::Outdated { .. }
    )
}

fn run(cli: Cli) -> Result<bool> {
    if read_only(&cli.command) {
        // SAFETY: called before any threads are spawned; restores the default
        // SIGPIPE action that the Rust runtime replaced with SIG_IGN.
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        }
    }
    if let Command::Outdated { recipes, names } = &cli.command {
        return cmd_outdated(recipes, names);
    }
    if let Command::Lint { paths, strict } = cli.command {
        return cmd_lint(paths, strict);
    }
    if let Command::Kernel { args } = &cli.command {
        // nova-kernel sits next to nova (/usr/bin, /tools/bin).
        let exe = std::env::current_exe()?.with_file_name("nova-kernel");
        let args = if args.is_empty() { vec!["list".to_owned()] } else { args.clone() };
        let st = std::process::Command::new(&exe)
            .arg("--root")
            .arg(&cli.root)
            .args(&args)
            .status()
            .with_context(|| format!("starting {}", exe.display()))?;
        return Ok(st.success());
    }
    let root = std::path::absolute(&cli.root)?;
    let mut cfg = Config::load(&root, cli.config.as_deref())?;
    if let Some(j) = cli.jobs {
        cfg.nova.build.jobs = j;
    }
    if cli.no_snapshot {
        cfg.disable_snapshots();
    }
    if let Some(p) = &cli.profile {
        cfg.select_profile(p)?;
    }
    // A kernel whose test boot failed is reported by every command
    // (docs/kernel-and-boot.md §4.2).
    if let Ok(state) = nova_core::bootstate::State::load(&root) {
        for k in state.failed() {
            eprintln!("{}", nova_core::bootstate::failed_message(&k.kver));
        }
    }
    let ctx = Ctx { cfg, yes: cli.yes, dry_run: cli.dry_run };
    let cfg = &ctx.cfg;
    match cli.command {
        Command::Install { packages, flags, asdeps, rebuild, overwrite } => cmd_install(&ctx, packages, flags, asdeps, rebuild, overwrite)?,
        Command::Remove { packages, cascade, recursive, nosave } => cmd_remove(&ctx, packages, cascade, recursive, nosave)?,
        Command::Upgrade { flags, exclude, only, rebuild_options } => cmd_upgrade(&ctx, flags, exclude, only, rebuild_options)?,
        Command::Build { package, flags, output, with_deps } => cmd_build(&ctx, package, flags, output, with_deps)?,
        Command::List { explicit, deps, orphans, binary, foreign, upgradable, temp } => cmd_list(cfg, ListFilter { explicit, deps, orphans, binary, foreign, upgradable, temp })?,
        Command::Files { package } => cmd_files(cfg, &package)?,
        Command::Owns { path } => cmd_owns(cfg, &path)?,
        Command::Info { package } => cmd_info(cfg, &package)?,
        Command::Verify { packages } => return cmd_verify(cfg, packages),
        Command::Unowned { dirs } => {
            for p in nova_core::maint::unowned(&cfg.paths.root, &installed(cfg)?, &dirs)? {
                println!("/{p}");
            }
        }
        Command::History { txid, limit } => cmd_history(cfg, txid, limit)?,
        Command::Rollback { txid, to } => {
            if let Some(to) = to {
                let later = tx::after(cfg, to)?;
                println!(":: returning to the state after transaction {to}, reversing:");
                for r in &later {
                    println!("   {:>4}  {}", r.id, r.command);
                }
                if later.is_empty() || ctx.dry_run || !confirm(&ctx, "Proceed?")? {
                    return Ok(true);
                }
                let id = tx::rollback_to(cfg, to, &mut Out)?;
                println!(":: transaction {id} done");
            } else {
                let txid = txid.expect("clap requires txid or --to");
                let rec = tx::load_record(cfg, txid)?;
                println!(":: rolling back transaction {txid} ({})", rec.command);
                if ctx.dry_run || !confirm(&ctx, "Proceed?")? {
                    return Ok(true);
                }
                let id = tx::rollback(cfg, txid, &mut Out)?;
                println!(":: transaction {id} done");
            }
        }
        Command::Recover { rollback } => {
            tx::recover(cfg, rollback, &mut Out)?;
        }
        Command::Sync => cmd_sync(cfg)?,
        Command::Search { regex, installed, repo } => return cmd_search(cfg, &regex, installed, repo.as_deref()),
        Command::Recipe { package, path, field } => cmd_recipe(cfg, &package, path, field.as_deref())?,
        Command::Deps { package, reverse, build, depth } => cmd_deps(cfg, &package, reverse, build, depth)?,
        Command::Rebuild { packages, all, exclude, flags } => cmd_rebuild(&ctx, packages, all, &exclude, flags)?,
        Command::Bump { recipes, sources, names } => return cmd_bump(&recipes, sources.as_deref().unwrap_or(&cfg.paths.sources), &names),
        Command::Checksum { package } => cmd_checksum(cfg, &package)?,
        Command::Fetch { packages } => cmd_fetch(cfg, &packages)?,
        Command::New { name, url, system, category, dir } => cmd_new(cfg, &name, &url, system.as_deref(), &category, dir)?,
        Command::Service { cmd } => cmd_service(&ctx.cfg, &cmd)?,
        Command::Snapshot { cmd } => cmd_snapshot(&ctx, &cmd)?,
        Command::Pin { packages } => update_state(cfg, &packages, |i| i.state.pinned = true)?,
        Command::Unpin { packages } => update_state(cfg, &packages, |i| i.state.pinned = false)?,
        Command::Mark { packages, explicit, .. } => {
            let r = if explicit { Reason::Explicit } else { Reason::Dependency };
            update_state(cfg, &packages, |i| i.state.reason = r)?
        }
        Command::Autoremove { build_deps } => cmd_autoremove(&ctx, build_deps)?,
        Command::Cache { command: CacheCommand::Clean { sources, all } } => {
            let (n, bytes) = tx::clean_cache(cfg, all, sources)?;
            println!(":: removed {n} file(s), {:.1} MiB", bytes as f64 / 1048576.0);
        }
        Command::CheckLibs => return cmd_check_libs(cfg),
        Command::ConfigDiff => cmd_config_diff(&ctx)?,
        Command::Doctor => return cmd_doctor(cfg),
        Command::Lint { .. } | Command::Outdated { .. } | Command::Kernel { .. } => unreachable!(),
    }
    Ok(true)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(nova_core::exit_code(&e))
        }
    }
}
