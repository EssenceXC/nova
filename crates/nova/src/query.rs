//! Repository queries and recipe tooling: search, recipe, deps, rebuild,
//! checksum, new.

use std::collections::{BTreeSet, HashSet};
use std::fs;

use nova_core::scaffold;
use nova_recipe::Dependency;
use nova_recipe::vars::{BuildEnv, Vars};

use super::*;

fn dep_name(d: &str) -> String {
    d.parse::<Dependency>().map(|d| d.name).unwrap_or_else(|_| d.to_owned())
}

pub(crate) fn cmd_search(cfg: &Config, pattern: &str, installed_only: bool, repo: Option<&str>) -> Result<bool> {
    let re = regex::RegexBuilder::new(pattern).case_insensitive(true).build().with_context(|| format!("bad regex `{pattern}`"))?;
    let inst = installed(cfg)?;
    let mut hits = 0;
    if installed_only {
        for i in &inst {
            let p = &i.manifest.package;
            if re.is_match(&p.name) || re.is_match(&p.description) {
                println!("{} {}\n    {}", p.name, i.manifest.full_version(), p.description);
                hits += 1;
            }
        }
        return Ok(hits > 0);
    }
    let recipes = Recipes::load(cfg)?;
    let mut seen = HashSet::new();
    for s in recipes.sources.iter().filter(|s| repo.is_none_or(|r| r == s.name)) {
        for e in &s.index.recipes {
            let p = &e.recipe.package;
            if !(re.is_match(&p.name) || re.is_match(&p.description)) || !seen.insert((s.name.clone(), p.name.clone())) {
                continue;
            }
            let tag = inst
                .iter()
                .find(|i| i.name() == p.name)
                .map(|i| if i.manifest.full_version() == e.recipe.full_version() { " [installed]".to_owned() } else { format!(" [installed: {}]", i.manifest.full_version()) })
                .unwrap_or_default();
            println!("{}/{} {}{tag}\n    {}", s.name, p.name, e.recipe.full_version(), p.description);
            hits += 1;
        }
    }
    Ok(hits > 0)
}

pub(crate) fn cmd_recipe(cfg: &Config, name: &str, path_only: bool) -> Result<()> {
    let recipes = Recipes::load(cfg)?;
    let f = recipes.lookup(name).with_context(|| format!("{name}: no recipe"))?;
    if path_only {
        println!("{}", f.entry.path.display());
    } else {
        print!("{}", fs::read_to_string(&f.entry.path)?);
    }
    Ok(())
}

fn direct_deps(recipes: &Recipes, f: &nova_core::resolve::Found<'_>, build: bool) -> Vec<String> {
    let d = &f.entry.recipe.dependencies;
    let mut v: Vec<String> = match f.variant {
        nova_core::build::Variant::Native => d.runtime.clone(),
        // <name>-32 needs <name> and the -32 variants of multilib-enabled deps.
        nova_core::build::Variant::Multilib => std::iter::once(f.entry.recipe.package.name.clone())
            .chain(d.runtime.iter().map(|r| format!("{}-32", dep_name(r))).filter(|n| recipes.lookup(n).is_some()))
            .collect(),
    };
    if build {
        v.extend(d.build.iter().map(|b| format!("{b} (build)")));
        v.extend(d.check.iter().map(|b| format!("{b} (check)")));
    }
    v
}

pub(crate) fn cmd_deps(cfg: &Config, name: &str, reverse: bool, build: bool, depth: usize) -> Result<()> {
    let recipes = Recipes::load(cfg)?;
    let root = recipes.lookup(name).with_context(|| format!("{name}: no recipe"))?;
    let inst: HashSet<String> = installed(cfg)?.iter().map(|i| i.name().to_owned()).collect();
    let mark = |n: &str| if inst.contains(n) { " [installed]" } else { "" };
    println!("{} {}{}", root.package_name(), root.full_version(), mark(&root.package_name()));

    if reverse {
        // Every recipe whose dependencies name the package (or something it provides).
        let mut names: BTreeSet<String> = root.entry.recipe.package.provides.iter().cloned().collect();
        names.insert(root.entry.recipe.package.name.clone());
        let mut seen = HashSet::new();
        fn walk(recipes: &Recipes, targets: &BTreeSet<String>, build: bool, depth: usize, max: usize, seen: &mut HashSet<String>, mark: &dyn Fn(&str) -> &'static str) {
            if depth > max {
                return;
            }
            let mut users = BTreeSet::new();
            for s in &recipes.sources {
                for e in &s.index.recipes {
                    let d = &e.recipe.dependencies;
                    let mut all: Vec<(&String, &str)> = d.runtime.iter().map(|x| (x, "")).collect();
                    if build {
                        all.extend(d.build.iter().map(|x| (x, " (build)")));
                        all.extend(d.check.iter().map(|x| (x, " (check)")));
                    }
                    if let Some((_, kind)) = all.iter().find(|(x, _)| targets.contains(&dep_name(x))) {
                        users.insert((e.recipe.package.name.clone(), *kind));
                    }
                }
            }
            for (u, kind) in users {
                let again = !seen.insert(u.clone());
                println!("{}{u}{kind}{}{}", "  ".repeat(depth), mark(&u), if again { " …" } else { "" });
                if !again {
                    let next: BTreeSet<String> = [u].into();
                    walk(recipes, &next, build, depth + 1, max, seen, mark);
                }
            }
        }
        walk(&recipes, &names, build, 1, depth, &mut seen, &mark);
        return Ok(());
    }

    let mut seen: HashSet<String> = [root.package_name()].into();
    fn walk(recipes: &Recipes, f: &nova_core::resolve::Found<'_>, build: bool, depth: usize, max: usize, seen: &mut HashSet<String>, mark: &dyn Fn(&str) -> &'static str) {
        if depth > max {
            return;
        }
        for d in direct_deps(recipes, f, build) {
            let n = dep_name(d.split(' ').next().unwrap_or(&d));
            let indent = "  ".repeat(depth);
            match recipes.lookup(&n) {
                None => println!("{indent}{d} [no recipe]{}", mark(&n)),
                Some(c) => {
                    let pkg = c.package_name();
                    let again = !seen.insert(pkg.clone());
                    println!("{indent}{d}{}{}", mark(&pkg), if again { " …" } else { "" });
                    if !again {
                        walk(recipes, &c, build, depth + 1, max, seen, mark);
                    }
                }
            }
        }
    }
    walk(&recipes, &root, build, 1, depth, &mut seen, &mark);
    Ok(())
}

pub(crate) fn cmd_rebuild(ctx: &Ctx, packages: Vec<String>, flags: BuildFlags) -> Result<()> {
    if packages.is_empty() {
        bail!("no packages given");
    }
    let cfg = &ctx.cfg;
    let inst = installed(cfg)?;
    for p in &packages {
        if !inst.iter().any(|i| i.name() == p) {
            bail!("{p} is not installed");
        }
    }
    let recipes = Recipes::load(cfg)?;
    print_problems(&recipes);
    let planner = Planner {
        cfg,
        recipes: &recipes,
        installed: &inst,
        assume: flags.assume_installed.iter().cloned().collect(),
        cli_options: cli_options(&recipes, &packages, &flags.options)?,
        rebuild: true,
        run_checks: !flags.nocheck && (flags.check || cfg.nova.build.run_checks),
        binary_cli: flags.binary_choice(),
    };
    // Reason::Dependency keeps each package's current install reason.
    let (items, notes) = planner.plan(&packages, Reason::Dependency)?;
    for n in &notes {
        println!(":: {n}");
    }
    for i in &items {
        if let (Some(have), true) = (&i.installed, packages.contains(&i.name)) {
            if have != &i.found.full_version() {
                println!("note: {} changes version {have} -> {} (recipe differs from installed)", i.name, i.found.full_version());
            }
        }
    }
    if items.is_empty() {
        return Ok(());
    }
    println!(":: Packages ({}):", items.len());
    print_plan(&items);
    if ctx.dry_run || !confirm(ctx, "Proceed?")? || !check_unsigned(&items, &flags)? {
        return Ok(());
    }
    build_and_apply(ctx, &recipes, items, &flags, &format!("nova rebuild {}", packages.join(" ")), &[])
}

pub(crate) fn cmd_checksum(cfg: &Config, name: &str) -> Result<()> {
    let recipes = Recipes::load(cfg)?;
    let f = recipes.lookup(name).with_context(|| format!("{name}: no recipe"))?;
    let r = &f.entry.recipe;
    let vars = Vars::for_recipe(r, &BuildEnv::default());
    let tmp = cfg.paths.build_dir.join(format!(".checksum-{}", std::process::id()));
    fs::create_dir_all(&tmp)?;
    let mut ok = true;
    let res = (|| -> Result<()> {
        for (n, s) in r.source.iter().enumerate() {
            if let Some(git) = &s.git {
                println!("{}  (git, commit pinned)  {}", s.commit.as_deref().unwrap_or("?"), vars.substitute(git)?);
                continue;
            }
            let url = vars.substitute(s.url.as_deref().context("source without url")?)?;
            let got = nova_core::fetch::download_file(&url, &tmp.join(format!("src{n}")), &mut io::stderr())?;
            let state = match s.sha256.as_deref() {
                Some(w) if w == got => "matches recipe",
                Some(_) => {
                    ok = false;
                    "DIFFERS from recipe"
                }
                None => "not in recipe",
            };
            println!("{got}  {url}  ({state})");
        }
        Ok(())
    })();
    let _ = util::remove_dir_all_if_exists(&tmp);
    res?;
    if !ok {
        println!(":: update sha256 in {}", f.entry.path.display());
    }
    Ok(())
}

pub(crate) fn cmd_new(cfg: &Config, name: &str, url: &str, system: Option<&str>, category: &str, dir: Option<PathBuf>) -> Result<()> {
    const SYSTEMS: &[&str] = &["autotools", "cmake", "meson", "make", "cargo", "go", "python", "custom"];
    if let Some(s) = system {
        if !SYSTEMS.contains(&s) {
            bail!("unknown build system `{s}` (one of {})", SYSTEMS.join(", "));
        }
    }
    let dir = dir.unwrap_or_else(|| cfg.local_recipes());
    let tmp = cfg.paths.build_dir.join(format!(".new-{}", std::process::id()));
    let res = scaffold::inspect(name, url, system, &tmp, &mut io::stderr());
    let _ = util::remove_dir_all_if_exists(&tmp);
    let s = res?;
    let path = scaffold::write(&dir, category, &s)?;
    println!(":: wrote {}", path.display());
    println!("   version {}  system {}  sha256 {}", s.version, s.system, s.sha256);
    match &s.signer {
        Some(fpr) => println!("   signed by {fpr} (possibly a subkey): verify the key out of band, put the primary fingerprint in pgp_keys and add keys/pgp/<primary>.asc"),
        None => println!("   no detached signature found: look for checksums_signed or document why in the recipe"),
    }
    println!("   fill in the TODO fields, then run `nova lint {}`", path.parent().unwrap_or(&path).display());
    Ok(())
}
