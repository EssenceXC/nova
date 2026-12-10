//! Put a new upstream version into a recipe (docs/updater.md §4): new
//! checksums, verified signatures, formatting and comments untouched.

use std::io::Write;
use std::path::Path;

use anyhow::{Result, bail};
use nova_recipe::Recipe;
use nova_recipe::vars::{BuildEnv, Vars};

use crate::fetch::{self, FetchContext, Fetched};

/// `(start, end)` of the quoted value of `key = "…"` on this line.
fn value_span(line: &str, key: &str) -> Option<(usize, usize)> {
    let rest = line.trim_start().strip_prefix(key)?.trim_start().strip_prefix('=')?.trim_start();
    let quote = rest.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    let start = line.len() - rest.len() + 1;
    Some((start, start + line[start..].find(quote)?))
}

/// Change only `[package] version` and `release` and the `sha256` of the
/// `[[source]]` tables, in order (`None`: leave it).
fn edit(text: &str, version: &str, sha256: &[Option<String>]) -> String {
    let (mut table, mut source, mut out) = (String::new(), 0usize, String::new());
    for line in text.split_inclusive('\n') {
        let t = line.trim();
        if t.starts_with('[') && !t.contains('=') {
            table = t.split('#').next().unwrap_or(t).trim().to_owned();
            source += usize::from(table == "[[source]]");
        }
        let mut new = line.to_owned();
        if table == "[package]" {
            if let Some((a, b)) = value_span(line, "version") {
                new.replace_range(a..b, version);
            } else if let Some((key, rest)) = line.split_once('=').filter(|(k, _)| k.trim() == "release") {
                let digits = rest.trim_start().chars().take_while(char::is_ascii_digit).count();
                let at = key.len() + 1 + rest.len() - rest.trim_start().len();
                new.replace_range(at..at + digits, "1");
            }
        } else if let ("[[source]]", Some((a, b)), Some(Some(h))) = (table.as_str(), value_span(line, "sha256"), sha256.get(source.wrapping_sub(1))) {
            new.replace_range(a..b, h);
        }
        out += &new;
    }
    out
}

/// What was found out about one `[[source]]`.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SourceReport {
    pub url: String,
    pub sha256: String,
    /// The same file as in the old version.
    pub unchanged: bool,
    pub signed: bool,
    /// Who signed it; `None` with `signed`: the signature is not valid.
    pub signer: Option<String>,
}

/// A recipe with a new version.
#[derive(Debug, Clone)]
pub struct Draft {
    pub text: String,
    pub sources: Vec<SourceReport>,
    /// Why it must not be used as it is.
    pub problem: Option<String>,
}

/// The recipe `text` for `version`. Downloads every source whose URL depends
/// on the version. `Err`: a download failed, trying again may help.
pub fn draft(text: &str, version: &str, sources_dir: &Path, keys_dir: Option<&Path>, log: &mut dyn Write) -> Result<Draft> {
    let old: Recipe = toml::from_str(text)?;
    let edited = edit(text, version, &[]);
    let by_hand = |problem: String| Ok(Draft { text: edited.clone(), sources: Vec::new(), problem: Some(format!("{problem}, edit the recipe by hand")) });
    let new: Recipe = match toml::from_str(&edited) {
        Ok(r) => r,
        Err(e) => return by_hand(format!("the edited recipe is not valid: {e}")),
    };
    if new.package.version != version || new.package.release != 1 {
        return by_hand("cannot find version and release in [package]".into());
    }
    if new.binary.is_some() {
        return by_hand("[binary] needs its own checksum".into());
    }
    let (old_vars, vars) = (Vars::for_recipe(&old, &BuildEnv::default()), Vars::for_recipe(&new, &BuildEnv::default()));
    let mut urls = Vec::new();
    for s in &new.source {
        let Some(raw) = s.url.as_deref() else {
            return by_hand("git sources need a commit".into());
        };
        let url = vars.substitute(raw)?;
        urls.push((url != old_vars.substitute(raw)?).then_some(url)); // `None`: the same file as before
    }
    if urls.iter().all(Option::is_none) {
        return by_hand("no source URL contains the version".into());
    }
    std::fs::create_dir_all(sources_dir)?;
    let mut hashes = Vec::new();
    for url in urls {
        let Some(url) = url else {
            hashes.push(None);
            continue;
        };
        let tmp = sources_dir.join(format!("bump-{}-{:?}", std::process::id(), std::thread::current().id()));
        let r = fetch::download_file(&url, &tmp, log).and_then(|sha| {
            std::fs::rename(&tmp, sources_dir.join(&sha))?;
            Ok(sha)
        });
        let _ = std::fs::remove_file(&tmp);
        hashes.push(Some(r?));
    }
    let out = edit(text, version, &hashes);
    let new: Recipe = toml::from_str(&out)?;
    if !new.source.iter().zip(&hashes).all(|(s, h)| h.is_none() || s.sha256 == *h) {
        return by_hand("cannot find the sha256 lines of the sources".into());
    }
    let mut d = verify(&out, sources_dir, keys_dir, log)?;
    for (s, h) in d.sources.iter_mut().zip(&hashes) {
        s.unchanged = h.is_none();
    }
    if d.problem.is_some() {
        for h in hashes.iter().flatten() {
            let _ = std::fs::remove_file(sources_dir.join(h));
        }
    }
    Ok(d)
}

/// Fetch and verify the sources of a recipe as it is.
pub fn verify(text: &str, sources_dir: &Path, keys_dir: Option<&Path>, log: &mut dyn Write) -> Result<Draft> {
    let recipe: Recipe = toml::from_str(text)?;
    let vars = Vars::for_recipe(&recipe, &BuildEnv::default());
    let (mut sources, mut problems) = (Vec::new(), Vec::new());
    for s in &recipe.source {
        let mut report = SourceReport {
            url: vars.substitute(s.url.as_deref().or(s.git.as_deref()).unwrap_or_default())?,
            sha256: s.sha256.clone().or_else(|| s.commit.clone()).unwrap_or_default(),
            unchanged: false,
            signed: s.signature.is_some() || s.checksums_signed.is_some(),
            signer: None,
        };
        match fetch::fetch_all(std::slice::from_ref(s), &FetchContext { vars: &vars, sources_dir, keys_dir }, log) {
            Ok(f) => {
                if let Some(Fetched::File { signer, .. }) = f.into_iter().next() {
                    report.signer = signer;
                }
            }
            Err(e) if fetch::temporary(&e) => return Err(e),
            Err(e) => problems.push(format!("{e:#}")),
        }
        sources.push(report);
    }
    Ok(Draft { text: text.to_owned(), sources, problem: (!problems.is_empty()).then(|| problems.join("; ")) })
}

/// [`draft`] for the command line: any problem is an error.
pub fn bump(text: &str, version: &str, sources_dir: &Path, keys_dir: Option<&Path>, log: &mut dyn Write) -> Result<String> {
    let d = draft(text, version, sources_dir, keys_dir, log)?;
    match d.problem {
        Some(p) => bail!("{p}"),
        None => Ok(d.text),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_values_change() {
        let t = "# c\n[package]\nname = \"x\"\nversion     = \"1.0\"  # v\nrelease     = 3 # r\n\n[[source]]\nurl = \"u\"\nsha256    = \"aa\"\n[[source]] # second\nsha256 = 'bb'\n[[patch]]\nsha256 = \"cc\"\n[binary]\nversion = \"1.0\"\n";
        let new = edit(t, "2.0", &[Some("11".into()), None]);
        assert_eq!(new, t.replacen("\"1.0\"  # v", "\"2.0\"  # v", 1).replace("= 3 # r", "= 1 # r").replace("\"aa\"", "\"11\""));
        assert!(edit(t, "2.0", &[None, Some("22".into())]).contains("sha256 = '22'"));
    }
}
