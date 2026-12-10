//! `nova sync`: fetch recipe repositories and verify every new commit
//! (docs/repository.md §3).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use ssh_key::{PublicKey, SshSig};

use crate::config::{Config, RepoConfig};
use crate::error::fail;
use crate::util::{self, atomic_write};

/// Namespace git uses for SSH commit signatures.
const GIT_NAMESPACE: &str = "git";
const INCOMING: &str = "refs/nova/incoming";

fn git(git_dir: &Path, args: &[&str]) -> Result<String> {
    let o = Command::new("git")
        .arg("--git-dir")
        .arg(git_dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .output()
        .context("running git (is it installed?)")?;
    if !o.status.success() {
        bail!("git {} failed: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

fn git_bytes(git_dir: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let o = Command::new("git").arg("--git-dir").arg(git_dir).args(args).stdin(Stdio::null()).output()?;
    if !o.status.success() {
        bail!("git {} failed: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim());
    }
    Ok(o.stdout)
}

/// Split a raw commit object into (signed payload, armored signature).
/// The payload is the commit without the `gpgsig` header and its
/// continuation lines, exactly what git signs.
pub fn split_commit_signature(raw: &[u8]) -> Option<(Vec<u8>, String)> {
    let text = std::str::from_utf8(raw).ok()?;
    let (headers, body) = text.split_once("\n\n").unwrap_or((text, ""));
    let mut payload = String::new();
    let mut sig: Option<String> = None;
    let mut in_sig = false;
    for line in headers.split('\n') {
        if let Some(rest) = line.strip_prefix("gpgsig ") {
            sig = Some(format!("{rest}\n"));
            in_sig = true;
            continue;
        }
        if in_sig {
            if let Some(cont) = line.strip_prefix(' ') {
                sig.as_mut()?.push_str(cont);
                sig.as_mut()?.push('\n');
                continue;
            }
            in_sig = false;
        }
        payload.push_str(line);
        payload.push('\n');
    }
    payload.push('\n');
    payload.push_str(body);
    Some((payload.into_bytes(), sig?))
}

/// Expand glob patterns in `trusted_keys` (`/etc/nova/keys/*.pub`, so that a
/// keyring update adds or removes keys without a config change). A pattern
/// that matches nothing is an error: it would silently trust fewer keys.
pub fn expand_key_files(paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for p in paths {
        let s = p.to_string_lossy();
        if !s.contains(['*', '?', '[']) {
            out.push(p.clone());
            continue;
        }
        let mut hits: Vec<PathBuf> = glob::glob(&s)
            .with_context(|| format!("invalid trusted_keys pattern {s}"))?
            .filter_map(Result::ok)
            .filter(|f| f.is_file())
            .collect();
        if hits.is_empty() {
            bail!("trusted_keys pattern {s} matches no key file (is favor-keyring installed?)");
        }
        hits.sort();
        out.extend(hits);
    }
    Ok(out)
}

/// Read trusted OpenSSH public keys (one or more per file, `#` comments allowed).
pub fn load_trusted_keys(files: &[PathBuf]) -> Result<Vec<PublicKey>> {
    let mut keys = Vec::new();
    for f in files {
        let text = fs::read_to_string(f).with_context(|| format!("reading trusted key {}", f.display()))?;
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            keys.push(PublicKey::from_openssh(line).with_context(|| format!("parsing key in {}", f.display()))?);
        }
    }
    Ok(keys)
}

/// Verify the SSH signature of one commit; returns the matching key's fingerprint.
pub fn verify_commit(git_dir: &Path, commit: &str, keys: &[PublicKey]) -> Result<String> {
    let raw = git_bytes(git_dir, &["cat-file", "commit", commit])?;
    let parents = String::from_utf8_lossy(&raw).lines().take_while(|l| !l.is_empty()).filter(|l| l.starts_with("parent ")).count();
    if parents > 1 {
        return Err(fail!(Verify, "commit {commit} is a merge commit (main must be linear)"));
    }
    let Some((payload, armored)) = split_commit_signature(&raw) else {
        return Err(fail!(Verify, "commit {commit} is not signed"));
    };
    if !armored.starts_with("-----BEGIN SSH SIGNATURE-----") {
        return Err(fail!(Verify, "commit {commit} has a non-SSH signature"));
    }
    let sig = SshSig::from_pem(armored.as_bytes()).map_err(|e| fail!(Verify, "commit {commit}: bad signature: {e}"))?;
    for k in keys {
        if k.verify(GIT_NAMESPACE, &payload, &sig).is_ok() {
            return Ok(k.fingerprint(Default::default()).to_string());
        }
    }
    Err(fail!(Verify, "commit {commit} is not signed by a trusted key"))
}

/// Paths of one repository's sync state.
pub struct RepoPaths {
    pub bare: PathBuf,
    pub checkout: PathBuf,
    pub verified: PathBuf,
}

pub fn repo_paths(cfg: &Config, name: &str) -> RepoPaths {
    let base = &cfg.paths.repos;
    RepoPaths {
        bare: base.join(format!("{name}.git")),
        checkout: base.join(name),
        verified: base.join(format!("{name}.verified")),
    }
}

/// `6h`, `7d`, `30m` → seconds.
pub fn parse_duration(s: &str) -> Option<u64> {
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit())?);
    let n: u64 = num.parse().ok()?;
    Some(n * match unit {
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => return None,
    })
}

/// Age of the heartbeat in the checkout, in seconds (None if missing/invalid).
pub fn heartbeat_age(checkout: &Path) -> Option<i64> {
    let text = fs::read_to_string(checkout.join(".nova/heartbeat")).ok()?;
    let ts: jiff::Timestamp = text.trim().parse().ok()?;
    Some(jiff::Timestamp::now().as_second() - ts.as_second())
}

/// Heartbeat older than `max_age` (default 7 days)?
pub fn is_stale(cfg: &Config, repo: &RepoConfig) -> Option<String> {
    let max = repo.max_age.as_deref().and_then(parse_duration).unwrap_or(7 * 86400) as i64;
    let p = repo_paths(cfg, &repo.name);
    match heartbeat_age(&p.checkout) {
        None => Some(format!("{}: no valid .nova/heartbeat", repo.name)),
        Some(age) if age > max => Some(format!(
            "{}: heartbeat is {} days old; the repository may be frozen or the server is down",
            repo.name,
            age / 86400
        )),
        Some(_) => None,
    }
}

fn unsigned(repo: &RepoConfig) -> bool {
    repo.trust.as_deref() == Some("unsigned")
}

/// Extract the files of `commit` into the existing directory `dir`.
pub fn export(git_dir: &Path, commit: &str, dir: &Path) -> Result<()> {
    let tar_bytes = git_bytes(git_dir, &["archive", "--format=tar", commit])?;
    let mut ar = tar::Archive::new(std::io::Cursor::new(tar_bytes));
    ar.set_preserve_permissions(true);
    ar.unpack(dir).context("extracting repository checkout")
}

/// Extract `commit` into a fresh directory and swap it in atomically-ish
/// (`<name>.new` → `<name>`).
fn checkout(p: &RepoPaths, commit: &str) -> Result<()> {
    let new = util::tmp_sibling(&p.checkout, ".new");
    let old = util::tmp_sibling(&p.checkout, ".old");
    util::remove_dir_all_if_exists(&new)?;
    util::remove_dir_all_if_exists(&old)?;
    fs::create_dir_all(&new)?;
    export(&p.bare, commit, &new)?;
    if p.checkout.exists() {
        fs::rename(&p.checkout, &old)?;
    }
    fs::rename(&new, &p.checkout)?;
    util::remove_dir_all_if_exists(&old)?;
    Ok(())
}

/// Result of syncing one repository.
#[derive(Debug)]
pub struct SyncResult {
    pub name: String,
    pub old: Option<String>,
    pub new: String,
    pub verified_commits: usize,
}

/// Sync one repository. On any verification failure the previous state stays.
pub fn sync_repo(cfg: &Config, repo: &RepoConfig, out: &mut dyn Write) -> Result<SyncResult> {
    let p = repo_paths(cfg, &repo.name);
    fs::create_dir_all(&cfg.paths.repos)?;
    if !p.bare.join("HEAD").is_file() {
        fs::create_dir_all(&p.bare)?;
        git(&p.bare, &["init", "--bare", "--quiet"])?;
    }
    if !(repo.url.starts_with("https://") || unsigned(repo)) && !Path::new(&repo.url).exists() && !repo.url.starts_with("file://") {
        bail!("{}: only https:// repository URLs are supported", repo.name);
    }
    writeln!(out, ":: {}: fetching {} ({})", repo.name, repo.url, repo.branch)?;
    git(&p.bare, &["fetch", "--quiet", "--no-tags", &repo.url, &format!("+refs/heads/{}:{INCOMING}", repo.branch)])?;
    let new = git(&p.bare, &["rev-parse", INCOMING])?.trim().to_owned();
    let old = fs::read_to_string(&p.verified).ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());

    if old.as_deref() == Some(new.as_str()) && p.checkout.is_dir() {
        writeln!(out, ":: {}: up to date ({})", repo.name, &new[..12.min(new.len())])?;
        return Ok(SyncResult { name: repo.name.clone(), old, new, verified_commits: 0 });
    }

    if let Some(o) = &old {
        let st = Command::new("git").arg("--git-dir").arg(&p.bare).args(["merge-base", "--is-ancestor", o, &new]).status()?;
        if !st.success() {
            return Err(fail!(
                Verify,
                "{}: fetched {} does not descend from the last verified commit {o} (history rewrite or rollback attack)",
                repo.name,
                &new[..12.min(new.len())]
            ));
        }
    }

    let range = match &old {
        Some(o) => format!("{o}..{new}"),
        None => new.clone(),
    };
    let commits: Vec<String> = git(&p.bare, &["rev-list", "--reverse", &range])?.lines().map(str::to_owned).collect();
    if unsigned(repo) {
        writeln!(out, "warning: {}: trust = \"unsigned\", {} commit(s) NOT verified", repo.name, commits.len())?;
    } else {
        if repo.trusted_keys.is_empty() {
            bail!("{}: no trusted_keys configured (or set trust = \"unsigned\")", repo.name);
        }
        let key_files: Vec<PathBuf> = repo
            .trusted_keys
            .iter()
            .map(|k| if k.is_absolute() && cfg.paths.root != Path::new("/") { cfg.paths.root.join(k.strip_prefix("/").unwrap_or(k)) } else { k.clone() })
            .collect();
        let keys = load_trusted_keys(&expand_key_files(&key_files)?)?;
        for c in &commits {
            verify_commit(&p.bare, c, &keys)?;
        }
        writeln!(out, ":: {}: {} new commit(s), all signatures valid", repo.name, commits.len())?;
    }

    // repo.toml: min_nova_version
    if let Ok(text) = git(&p.bare, &["show", &format!("{new}:repo.toml")]) {
        #[derive(serde::Deserialize)]
        struct RepoToml {
            min_nova_version: Option<String>,
        }
        if let Ok(rt) = toml::from_str::<RepoToml>(&text) {
            if let Some(min) = rt.min_nova_version {
                if nova_recipe::vercmp(env!("CARGO_PKG_VERSION"), &min).is_lt() {
                    bail!("{} requires nova >= {min} (this is {}); upgrade nova first", repo.name, env!("CARGO_PKG_VERSION"));
                }
            }
        }
    }

    checkout(&p, &new)?;
    atomic_write(&p.verified, format!("{new}\n").as_bytes())?;
    if let Some(w) = is_stale(cfg, repo) {
        writeln!(out, "warning: {w}")?;
    }
    Ok(SyncResult { name: repo.name.clone(), old, new, verified_commits: commits.len() })
}

#[cfg(test)]
mod tests {
    #[test]
    fn trusted_key_globs_expand_sorted_and_must_match() {
        let tmp = tempfile::tempdir().unwrap();
        let keys = tmp.path().join("keys");
        fs::create_dir(&keys).unwrap();
        for f in ["b.pub", "a.pub", "notes.txt"] {
            fs::write(keys.join(f), "").unwrap();
        }
        let plain = tmp.path().join("other.pub");
        let got = super::expand_key_files(&[keys.join("*.pub"), plain.clone()]).unwrap();
        assert_eq!(got, [keys.join("a.pub"), keys.join("b.pub"), plain]);
        assert!(super::expand_key_files(&[tmp.path().join("none/*.pub")]).is_err());
    }

    use super::*;

    #[test]
    fn split_signature() {
        let raw = b"tree abc\nparent def\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\ngpgsig -----BEGIN SSH SIGNATURE-----\n U1NIU0lH\n -----END SSH SIGNATURE-----\n\nmsg\n";
        let (payload, sig) = split_commit_signature(raw).unwrap();
        assert_eq!(String::from_utf8(payload).unwrap(), "tree abc\nparent def\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\n\nmsg\n");
        assert_eq!(sig, "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n");
        assert!(split_commit_signature(b"tree abc\n\nmsg\n").is_none());
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("7d"), Some(604800));
        assert_eq!(parse_duration("6h"), Some(21600));
        assert_eq!(parse_duration("x"), None);
    }
}
