//! Recipe sources and the v1 resolver (docs/nova-cli.md §5).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;

use anyhow::{Context, Result};
use nova_recipe::version::{Dependency, Version, compare_full};
use nova_recipe::{RecipeEntry, RepoIndex};

use crate::build::Variant;
use crate::config::Config;
use crate::db::{Installed, Reason};
use crate::error::Failure;
use crate::options::{self, OptionSet};

/// One recipe tree (local recipes or a synced repository).
#[derive(Debug)]
pub struct Source {
    pub name: String,
    pub priority: i32,
    pub index: RepoIndex,
    /// `trust = "unsigned"`: commits were not verified.
    pub unsigned: bool,
}

impl Source {
    pub fn keys_dir(&self) -> PathBuf {
        self.index.root.join("keys/pgp")
    }
}

/// A recipe found for a package name.
#[derive(Debug, Clone, Copy)]
pub struct Found<'a> {
    pub entry: &'a RecipeEntry,
    pub source: &'a Source,
    pub variant: Variant,
}

impl Found<'_> {
    pub fn package_name(&self) -> String {
        self.variant.package_name(&self.entry.recipe.package.name)
    }

    pub fn full_version(&self) -> String {
        self.entry.recipe.full_version()
    }
}

#[derive(Debug, Default)]
pub struct Recipes {
    /// Highest priority first.
    pub sources: Vec<Source>,
    /// Local recipes that were dropped because lint found errors.
    pub problems: Vec<String>,
}

impl Recipes {
    /// Local recipes (priority 1000) and checked-out repositories.
    pub fn load(cfg: &Config) -> Result<Self> {
        let mut sources = Vec::new();
        let mut problems = Vec::new();
        let local = cfg.local_recipes();
        if local.is_dir() {
            let mut index = RepoIndex::load(&local).with_context(|| format!("loading {}", local.display()))?;
            // Local recipes are not reviewed by anyone else: lint errors make them
            // unavailable (dependencies may live in other repos, so E020 is ignored).
            for f in index.failures.drain(..) {
                problems.push(f.to_string());
            }
            let root = index.root.clone();
            index.recipes.retain(|e| {
                let ctx = nova_recipe::LintContext { recipe_dir: Some(&e.dir), repo_root: Some(&root), known_packages: None };
                let errors: Vec<String> = nova_recipe::lint_recipe(&e.recipe, &ctx)
                    .into_iter()
                    .filter(|d| d.level == nova_recipe::Level::Error)
                    .map(|d| d.with_file(&e.path).to_string())
                    .collect();
                problems.extend(errors.iter().cloned());
                errors.is_empty()
            });
            sources.push(Source { name: "local".into(), priority: 1000, index, unsigned: false });
        }
        for r in &cfg.nova.repo {
            let dir = cfg.paths.repos.join(&r.name);
            if dir.is_dir() {
                let index = RepoIndex::load(&dir).with_context(|| format!("loading {}", dir.display()))?;
                let unsigned = r.trust.as_deref() == Some("unsigned");
                sources.push(Source { name: r.name.clone(), priority: r.priority, index, unsigned });
            }
        }
        sources.sort_by(|a, b| b.priority.cmp(&a.priority));
        Ok(Self { sources, problems })
    }

    pub fn is_empty(&self) -> bool {
        self.sources.iter().all(|s| s.index.recipes.is_empty())
    }

    /// Highest priority, then highest version.
    fn best<'a>(&'a self, mut pred: impl FnMut(&RecipeEntry) -> bool) -> Option<(&'a RecipeEntry, &'a Source)> {
        let mut best: Option<(&RecipeEntry, &Source)> = None;
        for s in &self.sources {
            for e in s.index.recipes.iter().filter(|e| pred(e)) {
                best = match best {
                    None => Some((e, s)),
                    Some((be, bs)) if bs.priority == s.priority
                        && compare_full(&e.recipe.full_version(), &be.recipe.full_version()).is_gt() => Some((e, s)),
                    keep => keep,
                };
            }
            if best.is_some() {
                break;
            }
        }
        best
    }

    /// Find a recipe by package name, `<name>-32`, or `provides`.
    pub fn lookup(&self, name: &str) -> Option<Found<'_>> {
        if let Some((entry, source)) = self.best(|e| e.recipe.package.name == name) {
            return Some(Found { entry, source, variant: Variant::Native });
        }
        if let Some(base) = name.strip_suffix("-32") {
            if let Some((entry, source)) = self.best(|e| e.recipe.package.name == base && e.recipe.multilib_enabled()) {
                return Some(Found { entry, source, variant: Variant::Multilib });
            }
            if let Some((entry, source)) = self.best(|e| e.recipe.multilib_enabled() && e.recipe.package.provides.iter().any(|p| p == base)) {
                return Some(Found { entry, source, variant: Variant::Multilib });
            }
        }
        self.best(|e| e.recipe.package.provides.iter().any(|p| p == name))
            .map(|(entry, source)| Found { entry, source, variant: Variant::Native })
    }
}

/// One package to build and install.
#[derive(Debug, Clone)]
pub struct PlanItem<'a> {
    pub found: Found<'a>,
    pub name: String,
    pub options: OptionSet,
    pub reason: Reason,
    pub runtime_deps: Vec<String>,
    pub build_deps: Vec<String>,
    /// Installed version being replaced, if any.
    pub installed: Option<String>,
}

pub struct Planner<'a> {
    pub cfg: &'a Config,
    pub recipes: &'a Recipes,
    pub installed: &'a [Installed],
    /// Names treated as installed (`--assume-installed`).
    pub assume: HashSet<String>,
    /// CLI `-o` values per package.
    pub cli_options: BTreeMap<String, OptionSet>,
    /// Reinstall requested packages even if up to date.
    pub rebuild: bool,
    pub run_checks: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mark {
    Visiting,
    Done,
}

struct Walk<'a> {
    items: Vec<PlanItem<'a>>,
    marks: HashMap<String, Mark>,
    stack: Vec<String>,
    unresolved: Vec<String>,
    notes: Vec<String>,
}

impl<'a> Planner<'a> {
    fn installed_named(&self, name: &str) -> Option<&'a Installed> {
        self.installed.iter().find(|i| i.name() == name)
    }

    /// Satisfied by something installed (name or provides) or assumed.
    fn satisfied(&self, dep: &Dependency) -> bool {
        if self.assume.contains(&dep.name) {
            return true;
        }
        self.installed.iter().any(|i| {
            let m = &i.manifest.package;
            (m.name == dep.name && dep.satisfied_by(&i.manifest.full_version().parse().unwrap_or_else(|_| Version::new(0, "0", None))))
                || m.provides.iter().any(|p| p == &dep.name)
        })
    }

    /// Runtime/build dependencies of a recipe variant with `opts`.
    fn deps_of(&self, f: &Found<'a>, opts: &OptionSet) -> (Vec<String>, Vec<String>) {
        let r = &f.entry.recipe;
        let (ob, or) = options::option_deps(r, opts);
        let mut build: Vec<String> = r.dependencies.build.iter().cloned().chain(ob).collect();
        if self.run_checks && r.build.check {
            build.extend(r.dependencies.check.iter().cloned());
        }
        let runtime: Vec<String> = r.dependencies.runtime.iter().cloned().chain(or).collect();
        match f.variant {
            Variant::Native => (runtime, build),
            Variant::Multilib => {
                // <name>-32 needs <name> and the -32 variants of multilib-enabled deps.
                let mut rt = vec![format!("{}={}", r.package.name, r.full_version())];
                for d in &runtime {
                    let Ok(dep) = d.parse::<Dependency>() else { continue };
                    if self.recipes.lookup(&format!("{}-32", dep.name)).is_some() {
                        rt.push(format!("{}-32", dep.name));
                    }
                }
                (rt, build)
            }
        }
    }

    fn visit(&self, w: &mut Walk<'a>, dep_str: &str, requested: bool, reason: Reason, via_build: bool) -> Result<()> {
        let dep: Dependency = dep_str.parse().map_err(|e| Failure::Resolve(format!("{e}")))?;
        if !requested && self.satisfied(&dep) {
            return Ok(());
        }
        let Some(found) = self.recipes.lookup(&dep.name) else {
            if requested || !self.satisfied(&dep) {
                let via = w.stack.last().map(|s| format!(" (required by {s})")).unwrap_or_default();
                w.unresolved.push(format!("{}{via}", dep.name));
            }
            return Ok(());
        };
        let pkg = found.package_name();
        if let Some((op, want)) = &dep.constraint {
            let have: Version = found.full_version().parse().unwrap_or_else(|_| Version::new(0, "0", None));
            if !op.matches(have.cmp(want)) {
                return Err(Failure::Resolve(format!("{dep} required, but the repository has {pkg} {}", found.full_version())).into());
            }
        }
        match w.marks.get(&pkg) {
            Some(Mark::Done) => return Ok(()),
            Some(Mark::Visiting) => {
                if via_build {
                    let start = w.stack.iter().position(|s| s == &pkg).unwrap_or(0);
                    let mut cycle = w.stack[start..].to_vec();
                    cycle.push(pkg);
                    return Err(Failure::Resolve(format!("build dependency cycle: {}", cycle.join(" -> "))).into());
                }
                return Ok(()); // runtime cycles are installed in one step
            }
            None => {}
        }
        let installed = self.installed_named(&pkg);
        if requested {
            if let Some(i) = installed {
                if i.manifest.full_version() == found.full_version() && !self.rebuild {
                    w.notes.push(format!("{pkg} {} is up to date", found.full_version()));
                    w.marks.insert(pkg, Mark::Done);
                    return Ok(());
                }
            }
        }
        w.marks.insert(pkg.clone(), Mark::Visiting);
        w.stack.push(pkg.clone());
        let cli = self.cli_options.get(&pkg).or_else(|| self.cli_options.get(&found.entry.recipe.package.name)).cloned().unwrap_or_default();
        let opts = options::resolve(&found.entry.recipe, self.cfg, &cli, installed.map(|i| &i.state.options))
            .map_err(|e| Failure::Resolve(format!("{e:#}")))?;
        let (runtime, build) = self.deps_of(&found, &opts);
        for d in &build {
            self.visit(w, d, false, Reason::Build, true)?;
        }
        for d in &runtime {
            self.visit(w, d, false, Reason::Dependency, false)?;
        }
        w.stack.pop();
        w.marks.insert(pkg.clone(), Mark::Done);
        w.items.push(PlanItem {
            found,
            name: pkg,
            options: opts,
            reason,
            runtime_deps: runtime,
            build_deps: build,
            installed: installed.map(|i| i.manifest.full_version()),
        });
        Ok(())
    }

    /// Plan `requested` packages with their missing dependencies, dependencies first.
    /// Returns the items and informational notes.
    pub fn plan(&self, requested: &[String], reason: Reason) -> Result<(Vec<PlanItem<'a>>, Vec<String>)> {
        let mut w = Walk { items: vec![], marks: HashMap::new(), stack: vec![], unresolved: vec![], notes: vec![] };
        for r in requested {
            self.visit(&mut w, r, true, reason, false)?;
        }
        if !w.unresolved.is_empty() {
            w.unresolved.dedup();
            return Err(Failure::Resolve(format!(
                "no recipe for: {}\nhint: run `nova sync`, add a local recipe, or pass --assume-installed <pkg> for packages provided by the host",
                w.unresolved.join(", ")
            ))
            .into());
        }
        Ok((w.items, w.notes))
    }

    /// Installed packages that have a newer recipe (pinned ones excluded).
    pub fn upgradable(&self) -> Vec<String> {
        self.installed
            .iter()
            .filter(|i| !i.state.pinned && !i.manifest.package.installonly)
            .filter(|i| {
                self.recipes.lookup(i.name()).is_some_and(|f| compare_full(&f.full_version(), &i.manifest.full_version()).is_gt())
            })
            .map(|i| i.name().to_owned())
            .collect()
    }
}

/// Installed packages that depend on any of `names` (by name or provides).
pub fn reverse_deps<'a>(installed: &'a [Installed], names: &HashSet<String>) -> Vec<&'a Installed> {
    let provided: HashSet<String> = installed
        .iter()
        .filter(|i| names.contains(i.name()))
        .flat_map(|i| std::iter::once(i.name().to_owned()).chain(i.manifest.package.provides.iter().cloned()))
        .collect();
    installed
        .iter()
        .filter(|i| !names.contains(i.name()))
        .filter(|i| {
            i.manifest.dependencies.runtime.iter().any(|d| d.parse::<Dependency>().is_ok_and(|d| provided.contains(&d.name)))
        })
        .collect()
}
