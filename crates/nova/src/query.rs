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

/// Values at a dotted `path` in `v` (arrays fan out unless indexed).
fn field_values<'a>(v: &'a toml::Value, path: &[&str], out: &mut Vec<&'a toml::Value>) {
    let Some((head, rest)) = path.split_first() else {
        match v {
            toml::Value::Array(a) => out.extend(a.iter()),
            _ => out.push(v),
        }
        return;
    };
    match v {
        toml::Value::Table(t) => {
            if let Some(x) = t.get(*head) {
                field_values(x, rest, out);
            }
        }
        toml::Value::Array(a) => match head.parse::<usize>() {
            Ok(i) => {
                if let Some(x) = a.get(i) {
                    field_values(x, rest, out);
                }
            }
            Err(_) => a.iter().for_each(|x| field_values(x, path, out)),
        },
        _ => {}
    }
}

pub(crate) fn cmd_recipe(cfg: &Config, name: &str, path_only: bool, field: Option<&str>) -> Result<()> {
    let recipes = Recipes::load(cfg)?;
    let f = recipes.lookup(name).with_context(|| format!("{name}: no recipe"))?;
    if let Some(field) = field {
        let doc: toml::Value = toml::from_str(&fs::read_to_string(&f.entry.path)?)?;
        let vars = Vars::for_recipe(&f.entry.recipe, &BuildEnv::default());
        let mut vals = Vec::new();
        field_values(&doc, &field.split('.').collect::<Vec<_>>(), &mut vals);
        if vals.is_empty() {
            bail!("{name}: no value at `{field}`");
        }
        for v in vals {
            match v {
                toml::Value::String(s) => println!("{}", vars.substitute(s)?),
                toml::Value::Table(_) | toml::Value::Array(_) => print!("{}", toml::to_string(v).unwrap_or_else(|_| format!("{v}\n"))),
                other => println!("{other}"),
            }
        }
    } else if path_only {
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

/// `names` ordered so that build and runtime dependencies (within `names`)
/// come first; cycles keep their alphabetical order.
fn dependency_order(recipes: &Recipes, names: &[String]) -> Vec<String> {
    let set: HashSet<&str> = names.iter().map(String::as_str).collect();
    let mut deps: std::collections::BTreeMap<&str, BTreeSet<String>> = std::collections::BTreeMap::new();
    for n in names {
        let d = recipes.lookup(n).map(|f| {
            let r = &f.entry.recipe.dependencies;
            r.build.iter().chain(&r.runtime).map(|x| dep_name(x)).filter(|x| set.contains(x.as_str()) && x != n).collect()
        });
        let mut d: BTreeSet<String> = d.unwrap_or_default();
        // <name>-32 needs <name> and the -32 variants of its deps
        if let Some(base) = n.strip_suffix("-32") {
            let base_deps: Vec<String> = d.iter().map(|x| format!("{x}-32")).filter(|x| set.contains(x.as_str())).collect();
            d.retain(|_| false);
            d.extend(base_deps);
            if set.contains(base) {
                d.insert(base.to_owned());
            }
        }
        deps.insert(n, d);
    }
    let mut out: Vec<String> = Vec::new();
    let mut done: HashSet<String> = HashSet::new();
    while out.len() < names.len() {
        let ready: Vec<&str> = deps.iter().filter(|(n, d)| !done.contains(**n) && d.iter().all(|x| done.contains(x))).map(|(n, _)| *n).collect();
        let pick: Vec<&str> = if ready.is_empty() {
            // cycle: take the first remaining one
            deps.keys().filter(|n| !done.contains(**n)).take(1).copied().collect()
        } else {
            ready
        };
        for n in pick {
            done.insert(n.to_owned());
            out.push(n.to_owned());
        }
    }
    out
}

pub(crate) fn cmd_rebuild(ctx: &Ctx, packages: Vec<String>, all: bool, exclude: &[String], flags: BuildFlags) -> Result<()> {
    let cfg = &ctx.cfg;
    let inst = installed(cfg)?;
    let packages = if all {
        let recipes = Recipes::load(cfg)?;
        let names: Vec<String> = inst
            .iter()
            .filter(|i| i.state.origin == nova_core::manifest::Origin::Source && recipes.lookup(i.name()).is_some())
            .map(|i| i.name().to_owned())
            .filter(|n| !exclude.contains(n))
            .collect::<std::collections::BTreeSet<_>>() // a kernel counts once
            .into_iter()
            .collect();
        for i in inst.iter().filter(|i| recipes.lookup(i.name()).is_none()) {
            println!("note: {} has no recipe, not rebuilt", i.name());
        }
        dependency_order(&recipes, &names)
    } else {
        packages
    };
    if packages.is_empty() {
        bail!("no packages given");
    }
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
        assume: cfg.assumed(&flags.assume_installed),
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

pub(crate) fn cmd_fetch(cfg: &Config, names: &[String]) -> Result<()> {
    let recipes = Recipes::load(cfg)?;
    for name in names {
        let f = recipes.lookup(name).with_context(|| format!("{name}: no recipe"))?;
        let vars = Vars::for_recipe(&f.entry.recipe, &BuildEnv::default());
        let keys = f.source.keys_dir();
        let ctx = nova_core::fetch::FetchContext { vars: &vars, sources_dir: &cfg.paths.sources, keys_dir: Some(&keys) };
        for s in nova_core::fetch::fetch_all(&f.entry.recipe.source, &ctx, &mut io::stderr())? {
            match s {
                nova_core::fetch::Fetched::File { path, filename, .. } => println!("{}\t{filename}", path.display()),
                other => println!("{}", other.sha256_or_commit()),
            }
        }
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
