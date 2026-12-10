//! `nova new`: scaffold a recipe from a tarball URL.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::fetch;

/// What `nova new` found out about a tarball.
#[derive(Debug, Clone)]
pub struct Scaffold {
    pub name: String,
    pub version: String,
    /// URL with the version replaced by `${version}`.
    pub url_template: String,
    pub sha256: String,
    pub system: String,
    pub top_dir: Option<String>,
    pub signature: Option<String>,
    pub signer: Option<String>,
    pub update: Option<(String, String)>,
}

/// Guess the version from `<name>-<version>.<ext>` (or `v<version>`).
pub fn guess_version(name: &str, url: &str) -> Option<String> {
    let file = url.rsplit('/').next()?;
    let exts = [".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst", ".tar.lz", ".tgz", ".txz", ".zip", ".tar"];
    let stem = exts.iter().find_map(|e| file.strip_suffix(e))?;
    let rest = stem.strip_prefix(name).and_then(|r| r.strip_prefix(['-', '_'])).unwrap_or(stem);
    let v = rest.trim_start_matches('v');
    (!v.is_empty() && v.chars().next()?.is_ascii_digit() && nova_recipe::name::is_valid_upstream_version(v)).then(|| v.to_owned())
}

/// Guess the build system from the archive's file list.
pub fn guess_system(files: &[String]) -> &'static str {
    let top = |f: &str| files.iter().any(|p| p == f || p.split_once('/').is_some_and(|(_, rest)| rest == f));
    if top("meson.build") {
        "meson"
    } else if top("CMakeLists.txt") && !top("configure") {
        "cmake"
    } else if top("configure") {
        "autotools"
    } else if top("Cargo.toml") {
        "cargo"
    } else if top("go.mod") {
        "go"
    } else if top("pyproject.toml") || top("setup.py") {
        "python"
    } else if top("Makefile") || top("makefile") || top("GNUmakefile") {
        "make"
    } else {
        "custom"
    }
}

fn list_archive(path: &Path, filename: &str) -> Result<Vec<String>> {
    let tmp = path.with_extension("scaffold-list");
    crate::util::remove_dir_all_if_exists(&tmp)?;
    fs::create_dir_all(&tmp)?;
    let src = crate::fetch::Fetched::File {
        path: path.to_path_buf(),
        filename: filename.to_owned(),
        sha256: String::new(),
        extract: true,
        dest: String::new(),
        signer: None,
    };
    crate::extract::extract(&src, &tmp)?;
    let mut out = Vec::new();
    fn walk(base: &Path, d: &Path, out: &mut Vec<String>, depth: u32) {
        if depth > 2 {
            return;
        }
        let Ok(rd) = fs::read_dir(d) else { return };
        for e in rd.flatten() {
            let p = e.path();
            out.push(p.strip_prefix(base).unwrap_or(&p).to_string_lossy().into_owned());
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                walk(base, &p, out, depth + 1);
            }
        }
    }
    walk(&tmp, &tmp, &mut out, 0);
    crate::util::remove_dir_all_if_exists(&tmp)?;
    Ok(out)
}

/// `github.com/<owner>/<repo>/…` → `("github", "<owner>/<repo>")`.
fn guess_update(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("https://github.com/")?;
    let mut it = rest.split('/');
    Some(("github".into(), format!("{}/{}", it.next()?, it.next()?)))
}

/// Download `url` into `work`, hash it, look for a detached signature.
pub fn inspect(name: &str, url: &str, system: Option<&str>, work: &Path, out: &mut dyn Write) -> Result<Scaffold> {
    if !nova_recipe::name::is_valid_package_name(name) {
        bail!("invalid package name `{name}`");
    }
    if !url.starts_with("https://") {
        bail!("only https:// URLs are supported");
    }
    let version = guess_version(name, url).with_context(|| format!("cannot guess the version from {url}"))?;
    fs::create_dir_all(work)?;
    let filename = url.rsplit('/').next().unwrap_or("source").to_owned();
    let file = work.join(&filename);
    let sha256 = fetch::download_file(url, &file, out)?;
    let files = list_archive(&file, &filename)?;
    let tops: std::collections::BTreeSet<&str> = files.iter().map(|f| f.split('/').next().unwrap_or("")).collect();
    let top_dir = (tops.len() == 1).then(|| tops.iter().next().map(|s| (*s).to_owned())).flatten();
    let system = system.map(str::to_owned).unwrap_or_else(|| guess_system(&files).to_owned());

    let mut signature = None;
    let mut signer = None;
    for ext in [".sig", ".asc", ".sign"] {
        let sig_url = format!("{url}{ext}");
        if let Ok(bytes) = fetch::download_bytes(&sig_url) {
            if let Some(fpr) = crate::pgp::signature_issuers(&bytes).into_iter().next() {
                signature = Some(sig_url);
                signer = Some(fpr);
                break;
            }
        }
    }
    Ok(Scaffold {
        name: name.into(),
        url_template: url.replace(&version, "${version}"),
        version,
        sha256,
        system,
        top_dir,
        signature: signature.map(|s| s.replace(&guess_version(name, url).unwrap_or_default(), "${version}")),
        signer,
        update: guess_update(url),
    })
}

/// Render the recipe text.
pub fn render(s: &Scaffold) -> String {
    let mut r = String::new();
    let w = &mut r;
    use std::fmt::Write as _;
    let _ = writeln!(w, "[package]\nname        = \"{}\"\nversion     = \"{}\"\nrelease     = 1", s.name, s.version);
    let _ = writeln!(w, "description = \"TODO: one line, no trailing period\"\nlicense     = \"TODO: SPDX id\"\nhomepage    = \"TODO\"\n");
    let _ = writeln!(w, "[[source]]\nurl       = \"{}\"\nsha256    = \"{}\"", s.url_template, s.sha256);
    match (&s.signature, &s.signer) {
        (Some(sig), Some(fpr)) => {
            let _ = writeln!(w, "signature = \"{sig}\"\n# TODO: {fpr} issued the signature; it may be a signing subkey. pgp_keys needs the\n# PRIMARY fingerprint, and keys/pgp/<primary>.asc a full key with user IDs (keys.openpgp.org strips unverified ones).\npgp_keys  = [\"{fpr}\"]");
        }
        _ => {
            let _ = writeln!(w, "# no detached signature found next to the tarball; check upstream");
        }
    }
    if let Some(d) = &s.top_dir {
        let templ = d.replace(&s.version, "${version}");
        if templ != format!("{}-${{version}}", s.name) {
            let _ = writeln!(w, "\n# top-level directory of the archive\n# (build.dir defaults to the single top-level directory)\n# dir = \"{templ}\"");
        }
    }
    let _ = writeln!(w, "\n[dependencies]\nbuild   = []\nruntime = [\"glibc\"]\n");
    let _ = writeln!(w, "[build]\nsystem = \"{}\"", s.system);
    if s.system == "custom" {
        let _ = writeln!(w, "\n[[build.steps]]\nphase = \"build\"\ncmd   = [\"make\", \"-j${{jobs}}\"]\n\n[[build.steps]]\nphase = \"install\"\ncmd   = [\"make\", \"DESTDIR=${{destdir}}\", \"install\"]");
    }
    match &s.update {
        Some((provider, repo)) => {
            let _ = writeln!(w, "\n[update]\nprovider  = \"{provider}\"\nrepo      = \"{repo}\"\ntag_regex = '^v?([0-9.]+)$'");
        }
        None => {
            let _ = writeln!(w, "\n[update]\nprovider = \"html\"\nurl      = \"TODO: page listing releases\"\nregex    = '{}-([0-9.]+)\\.tar'", regex_escape(&s.name));
        }
    }
    r
}

fn regex_escape(s: &str) -> String {
    s.chars().flat_map(|c| if "\\.+*?()|[]{}^$".contains(c) { vec!['\\', c] } else { vec![c] }).collect()
}

/// Write `<dir>/<category>/<name>/recipe.toml` (refuses to overwrite).
pub fn write(dir: &Path, category: &str, s: &Scaffold) -> Result<PathBuf> {
    let d = dir.join(category).join(&s.name);
    let p = d.join("recipe.toml");
    if p.exists() {
        bail!("{} already exists", p.display());
    }
    fs::create_dir_all(&d)?;
    fs::write(&p, render(s))?;
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(guess_version("zlib", "https://zlib.net/zlib-1.3.1.tar.xz").as_deref(), Some("1.3.1"));
        assert_eq!(guess_version("xz", "https://x/v5.8.5/xz-5.8.5.tar.gz").as_deref(), Some("5.8.5"));
        assert_eq!(guess_version("foo", "https://x/v2.0.tar.gz").as_deref(), Some("2.0"));
        assert_eq!(guess_version("openssh", "https://x/openssh-9.9p1.tar.gz").as_deref(), Some("9.9p1"));
        assert_eq!(guess_version("foo", "https://x/foo.tar.gz"), None);
    }

    #[test]
    fn systems() {
        let l = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(guess_system(&l(&["a-1", "a-1/configure", "a-1/Makefile.in"])), "autotools");
        assert_eq!(guess_system(&l(&["a-1", "a-1/meson.build", "a-1/configure"])), "meson");
        assert_eq!(guess_system(&l(&["a-1", "a-1/CMakeLists.txt"])), "cmake");
        assert_eq!(guess_system(&l(&["a-1", "a-1/Cargo.toml"])), "cargo");
        assert_eq!(guess_system(&l(&["a-1", "a-1/Makefile"])), "make");
        assert_eq!(guess_system(&l(&["a-1", "a-1/README"])), "custom");
    }

    #[test]
    fn rendered_recipe_parses() {
        let s = Scaffold {
            name: "foo".into(),
            version: "1.2".into(),
            url_template: "https://github.com/o/foo/releases/download/v${version}/foo-${version}.tar.gz".into(),
            sha256: "0".repeat(64),
            system: "custom".into(),
            top_dir: Some("foo-1.2".into()),
            signature: None,
            signer: None,
            update: Some(("github".into(), "o/foo".into())),
        };
        let r = nova_recipe::parse_recipe(&render(&s)).unwrap();
        assert_eq!(r.package.version, "1.2");
        assert_eq!(r.build.steps.len(), 2);

        let signed = Scaffold {
            system: "autotools".into(),
            signature: Some("https://e.org/foo-${version}.tar.gz.sig".into()),
            signer: Some("EC3CFE88F6CA0788774F5C1D1AA44BE649DE760A".into()),
            update: None,
            ..s
        };
        let r = nova_recipe::parse_recipe(&render(&signed)).unwrap();
        assert_eq!(r.source[0].pgp_keys, ["EC3CFE88F6CA0788774F5C1D1AA44BE649DE760A"]);
        assert!(r.build.steps.is_empty());
    }
}
