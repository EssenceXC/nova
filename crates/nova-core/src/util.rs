//! Small filesystem and hashing helpers.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

/// sha256 of a file, lowercase hex.
pub fn sha256_file(path: &Path) -> Result<String> {
    let mut f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    sha256_reader(&mut f)
}

pub fn sha256_reader(r: &mut dyn Read) -> Result<String> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

pub fn sha256_bytes(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

/// fsync a directory so that renames inside it are durable.
pub fn fsync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// Atomic write: `<path>.tmp`, fsync, rename, fsync dir.
pub fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().context("path without parent")?;
    fs::create_dir_all(dir)?;
    let tmp = tmp_sibling(path, ".tmp");
    {
        let mut f = File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path).with_context(|| format!("renaming to {}", path.display()))?;
    fsync_dir(dir)?;
    Ok(())
}

/// `<path><suffix>` in the same directory.
pub fn tmp_sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// Join a package-relative path (`usr/bin/foo`) below `root`, refusing
/// anything that could escape it.
pub fn join_under(root: &Path, rel: &str) -> Result<PathBuf> {
    let rel = rel.trim_start_matches('/');
    let p = Path::new(rel);
    for c in p.components() {
        match c {
            Component::Normal(_) | Component::CurDir => {}
            _ => anyhow::bail!("unsafe path `{rel}`"),
        }
    }
    Ok(root.join(p))
}

/// Path relative to `/`, normalised (no leading slash, no `.`/`..`).
pub fn normalize_rel(path: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            c => parts.push(c),
        }
    }
    Some(parts.join("/"))
}

pub fn now_rfc3339() -> String {
    jiff::Timestamp::now().round(jiff::Unit::Second).unwrap_or(jiff::Timestamp::now()).to_string()
}

pub fn toml_datetime_now() -> toml::value::Datetime {
    now_rfc3339().parse().expect("RFC 3339 is a TOML datetime")
}

pub fn is_root_user() -> bool {
    rustix::process::geteuid().is_root()
}

/// Root with real privileges: euid 0 and more than a single id mapped. Under
/// a rootless `bwrap --unshare-user --uid 0` (bootstrap stage 3 without root,
/// docs/bootstrap.md) euid is 0 but only one id exists: there is nobody to
/// chown to or to drop privileges to.
pub fn is_real_root() -> bool {
    is_root_user() && std::fs::read_to_string("/proc/self/uid_map").map_or(true, |m| mapped_ids(&m) > 1)
}

/// Number of ids covered by a `/proc/<pid>/uid_map`.
fn mapped_ids(map: &str) -> u64 {
    map.lines().filter_map(|l| l.split_whitespace().nth(2)?.parse::<u64>().ok()).sum()
}

#[cfg(test)]
mod id_map_tests {
    #[test]
    fn mapped_ids() {
        assert_eq!(super::mapped_ids("         0          0 4294967295\n"), 4294967295);
        assert_eq!(super::mapped_ids("         0       1000          1\n"), 1);
        assert_eq!(super::mapped_ids("0 1000 1\n1 100000 65536\n"), 65537);
    }
}

/// Remove a directory tree if it exists.
pub fn remove_dir_all_if_exists(p: &Path) -> io::Result<()> {
    match fs::remove_dir_all(p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

/// Executable lookup in PATH.
pub fn which(cmd: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join(cmd)).find(|p| p.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize() {
        assert_eq!(normalize_rel("/usr/./lib//x").unwrap(), "usr/lib/x");
        assert_eq!(normalize_rel("usr/lib/../bin").unwrap(), "usr/bin");
        assert!(normalize_rel("../etc").is_none());
        assert!(join_under(Path::new("/r"), "usr/../../etc").is_err());
        assert_eq!(join_under(Path::new("/r"), "/usr/bin").unwrap(), Path::new("/r/usr/bin"));
    }
}
