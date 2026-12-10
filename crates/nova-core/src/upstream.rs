//! Upstream versions from the `[update]` table (docs/recipe-format.md §17,
//! docs/updater.md §3). Used by `nova outdated` and the updater.

use std::collections::BTreeSet;
use std::process::Command;

use anyhow::{Context, Result, bail};
use nova_recipe::Recipe;
use nova_recipe::schema::{KernelChannel, Provider, Track, Update};
use nova_recipe::vars::{BuildEnv, Vars, version_parts};
use nova_recipe::version::vercmp;
use regex::Regex;
use serde_json::Value;

use crate::fetch::download_bytes;

/// Upstream's version of one recipe.
#[derive(Debug, Clone, PartialEq)]
pub struct Found {
    /// The newest version the rules allow, also if it is the current one.
    pub newest: String,
    /// Newer than the recipe.
    pub outdated: bool,
}

type Get<'a> = dyn Fn(&str) -> Result<Vec<u8>> + 'a;

/// Check `recipe`. `None`: it has no `[update]`, or it is disabled.
pub fn check(recipe: &Recipe) -> Result<Option<Found>> {
    check_except(recipe, &|_| false)
}

/// Like [`check`], without the versions `skip` is true for.
pub fn check_except(recipe: &Recipe, skip: &dyn Fn(&str) -> bool) -> Result<Option<Found>> {
    let Some(u) = recipe.update.as_ref().filter(|u| !u.disabled && u.provider != Provider::None) else { return Ok(None) };
    let mut candidates = candidates(recipe, u, &|url| download_bytes(url))?;
    candidates.retain(|v| !skip(v));
    let newest = choose(u, &recipe.package.version, candidates).with_context(|| format!("no version found at {}", source(recipe, u)))?;
    let outdated = vercmp(&newest, &recipe.package.version).is_gt();
    Ok(Some(Found { newest, outdated }))
}

fn source(recipe: &Recipe, u: &Update) -> String {
    [&u.url, &u.repo, &u.project, &u.git, &u.package, &u.crate_name].into_iter().flatten().next().cloned().unwrap_or_else(|| recipe.package.name.clone())
}

/// Versions with these are no releases, unless the recipe has its own `ignore`.
fn prerelease(v: &str) -> bool {
    let v = v.to_lowercase();
    ["rc", "beta", "alpha", "pre", "dev", "snapshot", "test"].iter().any(|w| v.contains(w))
}

fn choose(u: &Update, current: &str, candidates: BTreeSet<String>) -> Option<String> {
    let cur = version_parts(current);
    let ignore: Vec<glob::Pattern> = u.ignore.iter().filter_map(|g| glob::Pattern::new(g).ok()).collect();
    candidates
        .into_iter()
        .filter(|v| if ignore.is_empty() { !prerelease(v) } else { !ignore.iter().any(|g| g.matches(v)) })
        .filter(|v| {
            let p = version_parts(v);
            match u.track {
                Track::Latest => true,
                Track::SameMajor => p[0] == cur[0],
                Track::SameMinor => p[..2] == cur[..2],
            }
        })
        .filter(|v| {
            let p = version_parts(v);
            p[..2] == cur[..2] || p[2].parse().unwrap_or(0) >= u.min_patch
        })
        .max_by(|a, b| vercmp(a, b))
}

/// `re` on `text`, every match, with `version_template` applied.
fn extract(re: &Regex, template: Option<&str>, text: &str) -> BTreeSet<String> {
    re.captures_iter(text)
        .filter_map(|c| match template {
            Some(t) => {
                let mut s = String::new();
                c.expand(t, &mut s);
                Some(s)
            }
            None => c.get(1).map(|m| m.as_str().to_owned()),
        })
        .filter(|v| v.starts_with(|c: char| c.is_ascii_digit()))
        .map(|v| v.trim_end_matches('.').to_owned())
        .collect()
}

/// `v1.2`, `1.2`, `name-1.2`, `name-v1.2`, `release-1.2`.
const DEFAULT_TAG: &str = r"^(?:[A-Za-z][A-Za-z0-9+_.]*?[-_/])*v?(\d+(?:\.\d+)*[A-Za-z0-9.+~-]*)$";

fn from_tags(u: &Update, tags: impl Iterator<Item = String>) -> Result<BTreeSet<String>> {
    let re = Regex::new(u.tag_regex.as_deref().unwrap_or(DEFAULT_TAG))?;
    Ok(tags.flat_map(|t| extract(&re, u.version_template.as_deref(), &t)).collect())
}

/// Small servers drop connections when several come at once: tried again.
fn git_tags(url: &str) -> Result<Vec<String>> {
    let mut delays = [3, 15].iter();
    loop {
        let o = Command::new("git").args(["ls-remote", "--tags", "--refs", "--", url]).env("GIT_TERMINAL_PROMPT", "0").env("LC_ALL", "C").output().context("starting git")?;
        if o.status.success() {
            return Ok(String::from_utf8_lossy(&o.stdout).lines().filter_map(|l| l.split_once("refs/tags/")).map(|(_, t)| t.to_owned()).collect());
        }
        let Some(s) = delays.next() else {
            bail!("git ls-remote {url}: {}", String::from_utf8_lossy(&o.stderr).split_whitespace().collect::<Vec<_>>().join(" "));
        };
        std::thread::sleep(std::time::Duration::from_secs(*s));
    }
}

/// The strings at `key` of every object in the array `v`.
fn strings(v: &Value, key: &str) -> Vec<String> {
    v.as_array().into_iter().flatten().filter_map(|o| o[key].as_str()).map(str::to_owned).collect()
}

fn need<'a>(v: &'a Option<String>, field: &str) -> Result<&'a str> {
    v.as_deref().with_context(|| format!("[update] needs `{field}`"))
}

fn candidates(recipe: &Recipe, u: &Update, get: &Get<'_>) -> Result<BTreeSet<String>> {
    let json = |url: &str| -> Result<Value> { serde_json::from_slice(&get(url)?).with_context(|| format!("{url}: no JSON")) };
    Ok(match u.provider {
        // Tags over git need no API token and have no rate limit; releases
        // marked as prerelease are recognised by their names.
        Provider::Github => from_tags(u, git_tags(&format!("https://github.com/{}", need(&u.repo, "repo")?))?.into_iter())?,
        Provider::GitTags => from_tags(u, git_tags(need(&u.git, "git")?)?.into_iter())?,
        Provider::Gitlab => {
            let host = u.host.as_deref().unwrap_or("gitlab.com");
            from_tags(u, git_tags(&format!("https://{host}/{}.git", need(&u.project, "project")?))?.into_iter())?
        }
        Provider::Gitea => from_tags(u, git_tags(&format!("https://{}/{}.git", need(&u.host, "host")?, need(&u.repo, "repo")?))?.into_iter())?,
        Provider::Pypi => {
            let j = json(&format!("https://pypi.org/pypi/{}/json", need(&u.project, "project")?))?;
            let files_ok = |f: &Value| f.as_array().is_some_and(|a| a.iter().any(|x| x["yanked"] != Value::Bool(true)));
            j["releases"].as_object().into_iter().flatten().filter(|(_, f)| files_ok(f)).map(|(v, _)| v.clone()).collect()
        }
        Provider::Crates => {
            let mut j = json(&format!("https://crates.io/api/v1/crates/{}", need(&u.crate_name, "crate")?))?;
            if let Some(a) = j["versions"].as_array_mut() {
                a.retain(|v| v["yanked"] != Value::Bool(true));
            }
            strings(&j["versions"], "num").into_iter().collect()
        }
        Provider::Npm => {
            let j = json(&format!("https://registry.npmjs.org/{}", need(&u.package, "package")?))?;
            j["versions"].as_object().into_iter().flatten().map(|(v, _)| v.clone()).collect()
        }
        Provider::Anitya => {
            let id = u.project_id.context("[update] needs `project_id`")?;
            let j = json(&format!("https://release-monitoring.org/api/v2/versions/?project_id={id}"))?;
            j["stable_versions"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_owned).collect()
        }
        Provider::Kernel => kernel_versions(&json("https://www.kernel.org/releases.json")?, u.channel.unwrap_or(KernelChannel::Stable)),
        Provider::Html | Provider::FtpListing => {
            let re = Regex::new(need(&u.regex, "regex")?)?;
            let mut out = BTreeSet::new();
            let pages = pages(recipe, need(&u.url, "url")?, get)?;
            for (i, page) in pages.iter().enumerate() {
                match get(page) {
                    Ok(b) => out.extend(extract(&re, u.version_template.as_deref(), &String::from_utf8_lossy(&b))),
                    // A newer directory may still be without a release.
                    Err(_) if i > 0 => {}
                    Err(e) => return Err(e),
                }
            }
            out
        }
        Provider::None => BTreeSet::new(),
    })
}

fn kernel_versions(j: &Value, channel: KernelChannel) -> BTreeSet<String> {
    let want = if channel == KernelChannel::Stable { "stable" } else { "longterm" };
    let mut v: Vec<&Value> = j["releases"].as_array().into_iter().flatten().filter(|r| r["moniker"] == want).collect();
    // An end-of-life branch is never a target, the newest branch may be.
    v.retain(|r| r["iseol"] != Value::Bool(true));
    v.iter().filter_map(|r| r["version"].as_str()).map(str::to_owned).collect()
}

/// The pages to read: `url` for the current version, and if a directory in it
/// is named after the version (`…/v${version_mm}/`), the newer ones next to it.
fn pages(recipe: &Recipe, url: &str, get: &Get<'_>) -> Result<Vec<String>> {
    let vars = Vars::for_recipe(recipe, &BuildEnv::default());
    let mut out = vec![vars.substitute(url)?];
    let Some(at) = url.find("${version_mm}") else { return Ok(out) };
    let start = url[..at].rfind('/').context("url without a path")? + 1;
    let after = at + "${version_mm}".len();
    let (parent, prefix) = (vars.substitute(&url[..start])?, &url[start..at]);
    let re = Regex::new(&format!(r#"href="(?:[^"]*/)?{}(\d+\.\d+)/?""#, regex::escape(prefix)))?;
    let current = version_parts(&recipe.package.version)[..2].join(".");
    let mut newer: Vec<String> = extract(&re, None, &String::from_utf8_lossy(&get(&parent)?)).into_iter().filter(|v| vercmp(v, &current).is_gt()).collect();
    newer.sort_by(|a, b| vercmp(b, a));
    out.extend(newer.into_iter().take(3).map(|v| format!("{parent}{prefix}{v}{}", &url[after..])));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recipe(version: &str, update: &str) -> Recipe {
        toml::from_str(&format!("[package]\nname = \"x\"\nversion = \"{version}\"\nrelease = 1\ndescription = \"x\"\nlicense = \"MIT\"\n[build]\nsystem = \"meta\"\n[update]\n{update}\n")).unwrap()
    }
    fn pick(version: &str, update: &str, candidates: &[&str]) -> Option<String> {
        choose(recipe(version, update).update.as_ref().unwrap(), version, candidates.iter().map(|s| (*s).to_owned()).collect())
    }

    #[test]
    fn choosing() {
        let u = "provider = \"github\"\nrepo = \"a/b\"";
        assert_eq!(pick("1.2", u, &["1.2", "1.10", "1.9", "2.0-rc1", "2.0beta"]).unwrap(), "1.10");
        assert_eq!(pick("1.2.0", &format!("{u}\ntrack = \"same-major\""), &["1.3.0", "2.0.0"]).unwrap(), "1.3.0");
        assert_eq!(pick("1.2.0", &format!("{u}\ntrack = \"same-minor\""), &["1.3.0", "1.2.4"]).unwrap(), "1.2.4");
        assert_eq!(pick("1.2", &format!("{u}\nignore = [\"9*\"]"), &["1.3", "20", "99"]).unwrap(), "20");
        // a new kernel branch only from x.y.<min_patch>, the own one always
        let k = "provider = \"kernel\"\nchannel = \"stable\"\nmin_patch = 3";
        assert_eq!(pick("7.3.8", k, &["7.4.2", "7.3.9"]).unwrap(), "7.3.9");
        assert_eq!(pick("7.3.8", k, &["7.4.3", "7.3.9"]).unwrap(), "7.4.3");
        assert_eq!(pick("1", u, &[]), None);
    }

    #[test]
    fn tags() {
        let t = |extra: &str, tags: &[&str]| -> Vec<String> {
            from_tags(recipe("1", &format!("provider = \"github\"\nrepo = \"a/b\"\n{extra}")).update.as_ref().unwrap(), tags.iter().map(|s| (*s).to_owned())).unwrap().into_iter().collect()
        };
        assert_eq!(t("", &["v1.2.3", "lib-1.3", "release-1.4", "nightly", "1.5"]), ["1.2.3", "1.3", "1.4", "1.5"]);
        assert_eq!(t("tag_regex = '^V_(\\d+)_(\\d+)_P(\\d+)$'\nversion_template = \"${1}.${2}p${3}\"", &["V_10_6_P2", "V_9_9", "x"]), ["10.6p2"]);
    }

    #[test]
    fn version_directories() {
        let r = recipe("2.8.9", "provider = \"html\"\nurl = \"https://h/c/v${version_mm}/\"\nregex = 'c-([0-9.]+)\\.tar'");
        let get = |url: &str| -> Result<Vec<u8>> {
            Ok(match url {
                "https://h/c/" => r#"<a href="v2.7/"> <a href="v2.8/"> <a href="/c/v2.10/"> <a href="v3.0/">"#,
                "https://h/c/v2.8/" => "c-2.8.9.tar c-2.8.10.tar.xz",
                "https://h/c/v2.10/" => "c-2.10.0.tar",
                _ => bail!("404"),
            }
            .into())
        };
        let c: Vec<_> = candidates(&r, r.update.as_ref().unwrap(), &get).unwrap().into_iter().collect();
        assert_eq!(c, ["2.10.0", "2.8.10", "2.8.9"]);
    }

    #[test]
    fn kernels() {
        let j: Value = serde_json::from_str(r#"{"releases":[{"moniker":"mainline","version":"7.4-rc3","iseol":false},{"moniker":"stable","version":"7.3.9","iseol":false},{"moniker":"stable","version":"7.2.16","iseol":true},{"moniker":"longterm","version":"6.18.30","iseol":false}]}"#).unwrap();
        assert_eq!(kernel_versions(&j, KernelChannel::Stable).into_iter().collect::<Vec<_>>(), ["7.3.9"]);
        assert_eq!(kernel_versions(&j, KernelChannel::Longterm).into_iter().collect::<Vec<_>>(), ["6.18.30"]);
    }
}
