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
}

#[derive(Subcommand)]
enum Command {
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
    },
    /// Build into the package cache only
    Build {
        package: String,
        #[command(flatten)]
        flags: BuildFlags,
        /// Copy the .nova file into this directory
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// List installed packages
    List {
        #[arg(long)]
        explicit: bool,
        #[arg(long)]
        deps: bool,
    },
    /// Files of an installed package
    Files { package: String },
    /// Which package owns a path
    Owns { path: PathBuf },
    /// Recipe or package metadata
    Info { package: String },
    /// Compare installed files with the DB
    Verify { packages: Vec<String> },
    /// List transactions, or show one
    History { txid: Option<u64> },
    /// Reverse a transaction
    Rollback { txid: u64 },
    /// Finish (default) or roll back an interrupted transaction
    Recover {
        #[arg(long)]
        rollback: bool,
    },
    /// Lint recipes: recipe.toml files, recipe directories or whole repositories
    Lint {
        paths: Vec<PathBuf>,
        /// Treat warnings as errors
        #[arg(long)]
        strict: bool,
    },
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
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(matches!(line.trim(), "" | "y" | "Y" | "yes"))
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
            Some(old) => format!("upgrade  {} {old} -> {v}", it.name),
        };
        let opts: Vec<String> = it.options.iter().map(|(k, v)| format!("{k}={}", if *v { "on" } else { "off" })).collect();
        let extra = if opts.is_empty() { String::new() } else { format!("  [{}]", opts.join(" ")) };
        println!("   {what}  ({}){extra}", it.found.source.name);
    }
}

/// Build every item and apply in rounds: a package whose build depends on a
/// package of this plan is built only after that one is installed.
fn build_and_apply(ctx: &Ctx, items: Vec<PlanItem<'_>>, flags: &BuildFlags, command: &str, overwrite: &[String]) -> Result<()> {
    let cfg = &ctx.cfg;
    let mut stdout = io::stdout();
    let mut tx = Tx::begin(cfg, command, &mut stdout)?;
    tx.set_overwrite(overwrite)?;
    tx.set_state(TxState::Building)?;
    let txid = tx.id();
    let mut pending: Vec<Op> = Vec::new();
    let mut pending_names: HashSet<String> = HashSet::new();
    let mut applied_any = false;
    let mut out = io::stdout();

    for it in &items {
        let needs_pending = it.build_deps.iter().any(|d| {
            d.parse::<nova_recipe::Dependency>().is_ok_and(|d| pending_names.contains(&d.name))
        });
        if needs_pending {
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
        };
        match build::build(cfg, &req, &mut out) {
            Ok(file) => {
                pending.push(Op::Install { file, reason: it.reason, repo: it.found.source.name.clone() });
                pending_names.insert(it.name.clone());
            }
            Err(e) => {
                if applied_any {
                    let _ = tx.finish();
                    return Err(e.context("earlier packages of this transaction were installed"));
                }
                tx.fail()?;
                return Err(e.context("nothing was changed on the system"));
            }
        }
    }
    tx.apply(pending)?;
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
        let mut out = io::stdout();
        let mut tx = Tx::begin(cfg, &format!("nova install {}", files.join(" ")), &mut out)?;
        tx.set_overwrite(&overwrite)?;
        let ops = files.iter().map(|f| Op::Install { file: PathBuf::from(f), reason, repo: "local-file".into() }).collect();
        tx.apply(ops)?;
        tx.finish()?;
        return Ok(());
    }

    let recipes = Recipes::load(cfg)?;
    let inst = installed(cfg)?;
    let planner = Planner {
        cfg,
        recipes: &recipes,
        installed: &inst,
        assume: flags.assume_installed.iter().cloned().collect(),
        cli_options: cli_options(&recipes, &names, &flags.options)?,
        rebuild,
        run_checks: !flags.nocheck && (flags.check || cfg.nova.build.run_checks),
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
    if ctx.dry_run || !confirm(ctx, "Proceed?")? {
        return Ok(());
    }
    build_and_apply(ctx, items, &flags, &format!("nova install {}", names.join(" ")), &overwrite)
}

fn cmd_upgrade(ctx: &Ctx, flags: BuildFlags, exclude: Vec<String>) -> Result<()> {
    let cfg = &ctx.cfg;
    let recipes = Recipes::load(cfg)?;
    let inst = installed(cfg)?;
    let mut planner = Planner {
        cfg,
        recipes: &recipes,
        installed: &inst,
        assume: flags.assume_installed.iter().cloned().collect(),
        cli_options: BTreeMap::new(),
        rebuild: false,
        run_checks: !flags.nocheck && (flags.check || cfg.nova.build.run_checks),
    };
    let names: Vec<String> = planner.upgradable().into_iter().filter(|n| !exclude.contains(n)).collect();
    if names.is_empty() {
        println!(":: everything is up to date");
        return Ok(());
    }
    planner.cli_options = cli_options(&recipes, &names, &flags.options)?;
    let (items, _) = planner.plan(&names, Reason::Dependency)?;
    println!(":: Packages ({}):", items.len());
    print_plan(&items);
    if ctx.dry_run || !confirm(ctx, "Proceed?")? {
        return Ok(());
    }
    build_and_apply(ctx, items, &flags, "nova upgrade", &[])
}

fn cmd_remove(ctx: &Ctx, packages: Vec<String>, cascade: bool, nosave: bool) -> Result<()> {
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
    let keys: Vec<&Installed> = inst.iter().filter(|i| names.contains(i.name()) || names.contains(&i.key)).collect();
    println!(":: Remove ({}):", keys.len());
    for i in &keys {
        println!("   remove  {} {}", i.name(), i.manifest.full_version());
    }
    if ctx.dry_run || !confirm(ctx, "Proceed?")? {
        return Ok(());
    }
    let mut out = io::stdout();
    let mut tx = Tx::begin(cfg, &format!("nova remove {}", packages.join(" ")), &mut out)?;
    let id = tx.id();
    tx.apply(keys.iter().map(|i| Op::Remove { key: i.key.clone(), nosave }).collect())?;
    tx.finish()?;
    println!(":: transaction {id} done");
    Ok(())
}

fn cmd_build(ctx: &Ctx, package: String, flags: BuildFlags, output: Option<PathBuf>) -> Result<()> {
    let cfg = &ctx.cfg;
    let recipes = Recipes::load(cfg)?;
    let Some(found) = recipes.lookup(&package) else { bail!("no recipe for {package}") };
    let inst = installed(cfg)?;
    let planner = Planner {
        cfg,
        recipes: &recipes,
        installed: &inst,
        assume: flags.assume_installed.iter().cloned().collect(),
        cli_options: cli_options(&recipes, std::slice::from_ref(&package), &flags.options)?,
        rebuild: true,
        run_checks: false,
    };
    // Reuse the planner for options and dependency lists; missing build deps are only reported.
    let (items, _) = planner.plan(std::slice::from_ref(&package), Reason::Explicit).or_else(|e| {
        println!("warning: {e:#}");
        Ok::<_, anyhow::Error>((vec![], vec![]))
    })?;
    let item = items.into_iter().find(|i| i.name == found.package_name());
    let (options, runtime_deps) = match &item {
        Some(i) => (i.options.clone(), i.runtime_deps.clone()),
        None => (
            nova_core::options::resolve(&found.entry.recipe, cfg, &BTreeMap::new(), None)?,
            found.entry.recipe.dependencies.runtime.clone(),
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
    };
    let file = build::build(cfg, &req, &mut io::stdout())?;
    println!(":: {}", file.display());
    if let Some(dir) = output {
        std::fs::create_dir_all(&dir)?;
        let dest = dir.join(file.file_name().context("file name")?);
        std::fs::copy(&file, &dest)?;
        println!(":: copied to {}", dest.display());
    }
    Ok(())
}

fn cmd_list(cfg: &Config, explicit: bool, deps: bool) -> Result<()> {
    for i in installed(cfg)? {
        if (explicit && i.state.reason != Reason::Explicit) || (deps && i.state.reason == Reason::Explicit) {
            continue;
        }
        println!("{} {}", i.name(), i.manifest.full_version());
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
        for s in &r.service {
            println!("Service      : {} (runlevel {})", s.name, s.runlevel.as_deref().unwrap_or("default"));
        }
    }
    if let Some(i) = inst {
        println!("Installed    : {} ({:?}, tx {}, origin {})", i.manifest.full_version(), i.state.reason, i.state.transaction, i.state.origin);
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
                let info = pr == "modified (config)";
                println!("{}: /{}: {pr}", i.name(), f.path);
                ok &= info;
            }
        }
    }
    Ok(ok)
}

fn cmd_history(cfg: &Config, txid: Option<u64>) -> Result<()> {
    if let Some(id) = txid {
        print!("{}", toml::to_string(&tx::load_record(cfg, id)?)?);
        return Ok(());
    }
    for r in tx::history(cfg)? {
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

fn run(cli: Cli) -> Result<bool> {
    if let Command::Lint { paths, strict } = cli.command {
        return cmd_lint(paths, strict);
    }
    let root = std::path::absolute(&cli.root)?;
    let mut cfg = Config::load(&root, cli.config.as_deref())?;
    if let Some(j) = cli.jobs {
        cfg.nova.build.jobs = j;
    }
    let ctx = Ctx { cfg, yes: cli.yes, dry_run: cli.dry_run };
    let cfg = &ctx.cfg;
    match cli.command {
        Command::Install { packages, flags, asdeps, rebuild, overwrite } => cmd_install(&ctx, packages, flags, asdeps, rebuild, overwrite)?,
        Command::Remove { packages, cascade, nosave } => cmd_remove(&ctx, packages, cascade, nosave)?,
        Command::Upgrade { flags, exclude } => cmd_upgrade(&ctx, flags, exclude)?,
        Command::Build { package, flags, output } => cmd_build(&ctx, package, flags, output)?,
        Command::List { explicit, deps } => cmd_list(cfg, explicit, deps)?,
        Command::Files { package } => cmd_files(cfg, &package)?,
        Command::Owns { path } => cmd_owns(cfg, &path)?,
        Command::Info { package } => cmd_info(cfg, &package)?,
        Command::Verify { packages } => return cmd_verify(cfg, packages),
        Command::History { txid } => cmd_history(cfg, txid)?,
        Command::Rollback { txid } => {
            let rec = tx::load_record(cfg, txid)?;
            println!(":: rolling back transaction {txid} ({})", rec.command);
            if ctx.dry_run || !confirm(&ctx, "Proceed?")? {
                return Ok(true);
            }
            let id = tx::rollback(cfg, txid, &mut io::stdout())?;
            println!(":: transaction {id} done");
        }
        Command::Recover { rollback } => {
            tx::recover(cfg, rollback, &mut io::stdout())?;
        }
        Command::Lint { .. } => unreachable!(),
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
