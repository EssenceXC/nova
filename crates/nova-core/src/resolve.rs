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
        // `--profile`: recipes are planned and built with their [profile.<x>] overrides.
        if let Some(rp) = cfg.active_profile().and_then(|p| p.recipe_profile.as_deref()) {
            for s in &mut sources {
                for e in &mut s.index.recipes {
                    e.recipe = e.recipe.with_profile(rp);
                }
            }
        }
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
    /// Use the recipe's `[binary]` (upstream binary) instead of building.
    pub binary: bool,
    /// Options set with `-o` for this package (persisted in the state).
    pub cli_options: OptionSet,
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
    /// `--binary` (`Some(true)`) / `--source` (`Some(false)`) for the
    /// requested packages; `None` follows nova.toml/package.toml and the
    /// installed origin.
    pub binary_cli: Option<bool>,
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
    /// The requested packages and their reason: planned as requested even
    /// when they are first met as a dependency.
    requested: HashMap<String, Reason>,
}

impl<'a> Planner<'a> {
    fn installed_named(&self, name: &str) -> Option<&'a Installed> {
        // installonly packages: the newest of the installed versions
        self.installed
            .iter()
            .filter(|i| i.name() == name)
            .max_by(|a, b| compare_full(&a.manifest.full_version(), &b.manifest.full_version()))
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

    /// Whether `f` should come from its `[binary]` section. Notes why not
    /// when a binary was asked for but cannot be used.
    fn wants_binary(&self, f: &Found<'a>, requested: bool, installed: Option<&Installed>, notes: &mut Vec<String>) -> bool {
        let r = &f.entry.recipe;
        let base = &r.package.name;
        let want = match (requested, self.binary_cli) {
            (true, Some(b)) => b,
            _ => self
                .cfg
                .packages
                .get(base)
                .and_then(|p| p.binary)
                .unwrap_or_else(|| {
                    self.cfg.nova.binary.prefer_binary.iter().any(|p| p == base)
                        || installed.is_some_and(|i| i.state.origin == crate::manifest::Origin::UpstreamBinary)
                }),
        };
        if !want {
            return false;
        }
        let pkg = f.package_name();
        let Some(b) = &r.binary else {
            if requested && self.binary_cli == Some(true) {
                notes.push(format!("{pkg} has no upstream binary, building from source"));
            }
            return false;
        };
        if f.variant != Variant::Native {
            return false;
        }
        if let Some(v) = &b.version {
            if v != &r.package.version {
                notes.push(format!("{pkg}: upstream binary is still at {v}, building {} from source", r.package.version));
                return false;
            }
        }
        true
    }

    /// Runtime/build dependencies of a recipe variant with `opts`.
    fn deps_of(&self, f: &Found<'a>, opts: &OptionSet) -> (Vec<String>, Vec<String>) {
        let r = &f.entry.recipe;
        let (ob, or) = options::option_deps(r, opts);
        let mut build: Vec<String> = r.dependencies.build.iter().cloned().chain(ob).collect();
        if self.run_checks && r.build.check {
            build.extend(r.dependencies.check.iter().cloned());
        }
        let mut runtime: Vec<String> = r.dependencies.runtime.iter().cloned().chain(or).collect();
        if !r.build.order.is_empty() {
            // Depth-first planning installs dependencies in visiting order:
            // visit the ordered ones first.
            let pos = |d: &String| r.build.order.iter().position(|o| d.split(['<', '>', '=']).next().unwrap_or(d).trim() == o);
            runtime.sort_by_key(|d| pos(d).unwrap_or(usize::MAX));
        }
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
        // A package that is installed but itself requested (an upgrade of a
        // library and a program using it) goes before what needs it.
        let (requested, reason) = match w.requested.get(&dep.name) {
            Some(r) => (true, *r),
            None => (requested, reason),
        };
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
        let opts = options::resolve(&found.entry.recipe, self.cfg, &cli, installed.map(|i| &i.state.cli_options))
            .map_err(|e| Failure::Resolve(format!("{e:#}")))?;
        let binary = self.wants_binary(&found, requested, installed, &mut w.notes);
        let (runtime, build) = if binary {
            (found.entry.recipe.binary.as_ref().map(|b| b.runtime.clone()).unwrap_or_default(), vec![])
        } else {
            self.deps_of(&found, &opts)
        };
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
            binary,
            cli_options: cli,
        });
        Ok(())
    }

    /// Plan `requested` packages with their missing dependencies, dependencies first.
    /// Returns the items and informational notes.
    pub fn plan(&self, requested: &[String], reason: Reason) -> Result<(Vec<PlanItem<'a>>, Vec<String>)> {
        let mut w = Walk {
            items: vec![],
            marks: HashMap::new(),
            stack: vec![],
            unresolved: vec![],
            notes: vec![],
            requested: requested.iter().map(|r| (r.split(['<', '>', '=']).next().unwrap_or(r).trim().to_owned(), reason)).collect(),
        };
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
    /// Of an installonly package only the newest version counts.
    pub fn upgradable(&self) -> Vec<String> {
        self.installed
            .iter()
            .filter(|i| !i.state.pinned)
            .filter(|i| !i.manifest.package.installonly || self.installed_named(i.name()).is_some_and(|n| n.key == i.key))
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn entry(name: &str, runtime: &[&str], binary: Option<&str>) -> RecipeEntry {
        let build: &[&str] = if name == "cmake" { &[] } else { &["cmake"] };
        let bin = binary.map_or(String::new(), |b| {
            format!("[binary]\nurl = \"https://e.org/{name}-bin.tar.gz\"\nsha256 = \"{}\"\nruntime = [\"bin-dep\"]\n{b}\n", "1".repeat(64))
        });
        let text = format!(
            "[package]\nname = \"{name}\"\nversion = \"1.0\"\nrelease = 1\ndescription = \"d\"\nlicense = \"MIT\"\n\
             [[source]]\nurl = \"https://e.org/{name}.tar.gz\"\nsha256 = \"{}\"\n[dependencies]\nruntime = {runtime:?}\nbuild = {build:?}\n\
             [build]\nsystem = \"cmake\"\n{bin}",
            "0".repeat(64)
        );
        RecipeEntry { path: format!("/r/{name}/recipe.toml").into(), dir: format!("/r/{name}").into(), recipe: nova_recipe::parse_recipe(&text).unwrap() }
    }

    fn recipes(entries: Vec<RecipeEntry>) -> Recipes {
        Recipes {
            sources: vec![Source { name: "t".into(), priority: 100, index: RepoIndex { root: "/r".into(), recipes: entries, failures: vec![] }, unsigned: false }],
            problems: vec![],
        }
    }

    fn planner<'a>(cfg: &'a Config, r: &'a Recipes, binary_cli: Option<bool>) -> Planner<'a> {
        Planner {
            cfg,
            recipes: r,
            installed: &[],
            assume: ["glibc".to_owned()].into(),
            cli_options: BTreeMap::new(),
            rebuild: false,
            run_checks: false,
            binary_cli,
        }
    }

    fn config() -> Config {
        Config::load(Path::new("/nonexistent-root"), Some(Path::new("/nonexistent.toml"))).unwrap()
    }

    #[test]
    fn meta_build_order_comes_first() {
        let text = "[package]\nname = \"base\"\nversion = \"1\"\nrelease = 1\ndescription = \"d\"\nlicense = \"MIT\"\n\
                    [dependencies]\nruntime = [\"c\", \"a\", \"b>=1.0\"]\n[build]\nsystem = \"meta\"\norder = [\"b\", \"a\"]\n";
        let base = RecipeEntry { path: "/r/base/recipe.toml".into(), dir: "/r/base".into(), recipe: nova_recipe::parse_recipe(text).unwrap() };
        let r = recipes(vec![base, entry("a", &[], None), entry("b", &[], None), entry("c", &[], None), entry("cmake", &[], None)]);
        let cfg = config();
        let (items, _) = planner(&cfg, &r, None).plan(&["base".into()], Reason::Explicit).unwrap();
        let names: Vec<&str> = items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["cmake", "b", "a", "c", "base"]);
    }

    #[test]
    fn dependencies_come_first() {
        let r = recipes(vec![entry("app", &["lib"], None), entry("lib", &[], None), entry("cmake", &[], None)]);
        let cfg = config();
        let (items, _) = planner(&cfg, &r, None).plan(&["app".into()], Reason::Explicit).unwrap();
        let names: Vec<&str> = items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["cmake", "lib", "app"]);
        assert_eq!(items[2].reason, Reason::Explicit);
        assert_eq!(items[0].reason, Reason::Build);
        assert!(planner(&cfg, &r, None).plan(&["nope".into()], Reason::Explicit).is_err());
    }

    #[test]
    fn requested_packages_come_before_what_needs_them() {
        // lib is installed (here: assumed), app and lib are upgraded together.
        let r = recipes(vec![entry("app", &["lib"], None), entry("lib", &[], None), entry("cmake", &[], None)]);
        let cfg = config();
        let mut p = planner(&cfg, &r, None);
        p.assume.insert("lib".into());
        let (items, _) = p.plan(&["app".into(), "lib".into()], Reason::Dependency).unwrap();
        let names: Vec<&str> = items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["cmake", "lib", "app"]);
        // Not requested, it is left alone.
        let (items, _) = p.plan(&["app".into()], Reason::Dependency).unwrap();
        let names: Vec<&str> = items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["cmake", "app"]);
    }

    #[test]
    fn binary_selection() {
        let r = recipes(vec![entry("ff", &["gtk"], Some("")), entry("bin-dep", &[], None), entry("gtk", &[], None), entry("cmake", &[], None)]);
        let mut cfg = config();

        // --binary: [binary] runtime deps only, no build deps of its own
        // (bin-dep is a source build and still needs cmake)
        let (items, _) = planner(&cfg, &r, Some(true)).plan(&["ff".into()], Reason::Explicit).unwrap();
        let names: Vec<&str> = items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["cmake", "bin-dep", "ff"]);
        assert!(items[2].binary && !items[1].binary);
        assert!(items[2].build_deps.is_empty() && items[2].runtime_deps == ["bin-dep"]);

        // default: source
        let (items, _) = planner(&cfg, &r, None).plan(&["ff".into()], Reason::Explicit).unwrap();
        assert!(!items.last().unwrap().binary);

        // prefer_binary, overridden by --source
        cfg.nova.binary.prefer_binary = vec!["ff".into()];
        assert!(planner(&cfg, &r, None).plan(&["ff".into()], Reason::Explicit).unwrap().0.last().unwrap().binary);
        assert!(!planner(&cfg, &r, Some(false)).plan(&["ff".into()], Reason::Explicit).unwrap().0.last().unwrap().binary);

        // no [binary]: source build with a note
        let (items, notes) = planner(&cfg, &r, Some(true)).plan(&["gtk".into()], Reason::Explicit).unwrap();
        assert!(!items[0].binary);
        assert!(notes[0].contains("no upstream binary"), "{notes:?}");
    }

    #[test]
    fn lagging_binary_falls_back_to_source() {
        let r = recipes(vec![entry("ff", &[], Some("version = \"0.9\"")), entry("cmake", &[], None)]);
        let cfg = config();
        let (items, notes) = planner(&cfg, &r, Some(true)).plan(&["ff".into()], Reason::Explicit).unwrap();
        assert!(!items.last().unwrap().binary);
        assert!(notes.iter().any(|n| n.contains("still at 0.9")), "{notes:?}");
    }
}
