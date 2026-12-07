//! Effective option values (docs/recipe-format.md §9).
//!
//! Precedence: CLI `-o` → package.toml `[<pkg>]` → nova.toml `[options]` →
//! recipe default.

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use nova_recipe::Recipe;

use crate::config::Config;

pub type OptionSet = BTreeMap<String, bool>;

/// Parse `name=on|off` (also `true/false/yes/no/1/0`).
pub fn parse_cli_option(s: &str) -> Result<(String, bool)> {
    let Some((k, v)) = s.split_once('=') else {
        bail!("option `{s}`: expected name=on|off");
    };
    let v = match v {
        "on" | "true" | "yes" | "1" => true,
        "off" | "false" | "no" | "0" => false,
        _ => bail!("option `{s}`: value must be on or off"),
    };
    Ok((k.to_owned(), v))
}

/// Resolve the options of `recipe`. `cli` overrides only apply to options the
/// recipe defines; unknown CLI options are an error. `previous` are the `-o`
/// choices recorded in the install DB, so `nova upgrade` keeps them; they
/// rank below package.toml and above the global `[options]`.
pub fn resolve(
    recipe: &Recipe,
    cfg: &Config,
    cli: &OptionSet,
    previous: Option<&OptionSet>,
) -> Result<OptionSet> {
    let name = &recipe.package.name;
    for k in cli.keys() {
        if !recipe.options.contains_key(k) {
            bail!("{name} has no option `{k}`");
        }
    }
    let pkg = cfg.packages.get(name);
    let mut out = OptionSet::new();
    for (opt, def) in &recipe.options {
        let v = cli
            .get(opt)
            .or_else(|| pkg.and_then(|p| p.options.get(opt)))
            .or_else(|| previous.and_then(|p| p.get(opt)))
            .or_else(|| cfg.nova.options.get(opt))
            .copied()
            .unwrap_or(def.default.unwrap_or(false));
        out.insert(opt.clone(), v);
    }
    for (opt, def) in &recipe.options {
        if !out[opt] {
            continue;
        }
        for r in &def.requires {
            if !out.get(r).copied().unwrap_or(false) {
                bail!("{name}: option `{opt}` requires option `{r}` to be on");
            }
        }
        for c in &def.conflicts {
            if out.get(c).copied().unwrap_or(false) {
                bail!("{name}: options `{opt}` and `{c}` conflict");
            }
        }
    }
    Ok(out)
}

/// Does a `options = { a = true }` condition hold?
pub fn condition_holds(cond: &BTreeMap<String, bool>, set: &OptionSet) -> bool {
    cond.iter().all(|(k, v)| set.get(k) == Some(v))
}

/// Runtime/build dependencies contributed by enabled options.
pub fn option_deps(recipe: &Recipe, set: &OptionSet) -> (Vec<String>, Vec<String>) {
    let mut build = Vec::new();
    let mut runtime = Vec::new();
    for (name, def) in &recipe.options {
        if set.get(name).copied().unwrap_or(false) {
            build.extend(def.dependencies.build.iter().cloned());
            runtime.extend(def.dependencies.runtime.iter().cloned());
        }
    }
    (build, runtime)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recipe() -> Recipe {
        nova_recipe::parse_recipe(&format!(
            "[package]\nname = \"ff\"\nversion = \"1\"\nrelease = 1\ndescription = \"d\"\nlicense = \"MIT\"\n\
             [[source]]\nurl = \"https://e.org/a.tar.gz\"\nsha256 = \"{}\"\n[build]\nsystem = \"make\"\n\
             [options.x]\ndefault = false\ndescription = \"x\"\n[options.gpl]\ndefault = true\ndescription = \"g\"\n\
             [options.y]\ndefault = false\ndescription = \"y\"\nrequires = [\"gpl\"]\n",
            "0".repeat(64)
        ))
        .unwrap()
    }

    #[test]
    fn precedence() {
        let r = recipe();
        let mut cfg = Config::load(std::path::Path::new("/nonexistent-root"), Some(std::path::Path::new("/nonexistent.toml"))).unwrap();
        let none = OptionSet::new();
        let set = |pairs: &[(&str, bool)]| pairs.iter().map(|(k, v)| ((*k).to_owned(), *v)).collect::<OptionSet>();

        assert_eq!(resolve(&r, &cfg, &none, None).unwrap()["x"], false, "recipe default");
        cfg.nova.options.insert("x".into(), true);
        assert_eq!(resolve(&r, &cfg, &none, None).unwrap()["x"], true, "global beats default");
        let remembered = set(&[("x", false)]);
        assert_eq!(resolve(&r, &cfg, &none, Some(&remembered)).unwrap()["x"], false, "remembered -o beats global");
        cfg.packages.entry("ff".into()).or_default().options.insert("x".into(), true);
        assert_eq!(resolve(&r, &cfg, &none, Some(&remembered)).unwrap()["x"], true, "package.toml beats remembered -o");
        assert_eq!(resolve(&r, &cfg, &set(&[("x", false)]), None).unwrap()["x"], false, "CLI beats everything");

        assert!(resolve(&r, &cfg, &set(&[("nope", true)]), None).is_err());
        assert!(resolve(&r, &cfg, &set(&[("y", true), ("gpl", false)]), None).is_err(), "requires");
    }
}
