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
/// recipe defines; unknown CLI options are an error. `previous` (from the
/// install DB) is used where neither CLI nor config say anything, so
/// `nova upgrade` keeps earlier `-o` choices.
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
