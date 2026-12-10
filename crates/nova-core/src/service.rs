//! OpenRC services of installed packages (`nova service`).
//!
//! Enabling is a link `/etc/runlevels/<runlevel>/<name>` → `/etc/init.d/<name>`,
//! exactly what `rc-update` creates. Nova writes it itself, so that it also
//! works with `--root`.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::db::Installed;
use crate::manifest::{FileEntry, FileType};

pub const RUNLEVELS: &str = "etc/runlevels";
const INITD: &str = "etc/init.d/";

/// A runlevel link that a package ships (`openrc` does). It is the user's
/// choice like a config file: once removed, upgrades do not bring it back.
pub fn is_runlevel_link(f: &FileEntry) -> bool {
    f.ty == FileType::Link && f.path.strip_prefix(RUNLEVELS).is_some_and(|r| r.starts_with('/'))
}

#[derive(Debug, PartialEq)]
pub struct Service {
    pub name: String,
    pub package: String,
    /// Runlevels it is enabled in.
    pub enabled: Vec<String>,
    /// From the manifest or the package's own runlevel links.
    pub suggested: Option<String>,
}

/// Runlevels `name` is enabled in, sorted.
fn enabled_in(root: &Path, name: &str) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(root.join(RUNLEVELS))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| fs::symlink_metadata(e.path().join(name)).is_ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

/// All services of installed packages, by name.
pub fn list(root: &Path, installed: &[Installed]) -> Vec<Service> {
    let mut out = Vec::new();
    for i in installed {
        for f in i.files.iter().filter(|f| f.ty != FileType::Dir) {
            let Some(name) = f.path.strip_prefix(INITD).filter(|n| !n.contains('/') && !n.ends_with(".sh")) else { continue };
            let own_link = || {
                i.files.iter().filter(|l| is_runlevel_link(l)).find_map(|l| {
                    let (level, n) = l.path.strip_prefix(RUNLEVELS)?.trim_start_matches('/').split_once('/')?;
                    (n == name).then(|| level.to_owned())
                })
            };
            out.push(Service {
                name: name.to_owned(),
                package: i.name().to_owned(),
                enabled: enabled_in(root, name),
                suggested: i.manifest.services.runlevels.get(name).cloned().or_else(own_link),
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn check_name(what: &str, name: &str) -> Result<()> {
    if name.is_empty() || name.contains('/') || name.starts_with('.') {
        bail!("invalid {what} `{name}`");
    }
    Ok(())
}

/// Returns false if it was enabled there already.
pub fn enable(root: &Path, name: &str, runlevel: &str) -> Result<bool> {
    check_name("service name", name)?;
    check_name("runlevel", runlevel)?;
    if !root.join(INITD).join(name).is_file() {
        bail!("no service `{name}` in /etc/init.d (see `nova service list`)");
    }
    let dir = root.join(RUNLEVELS).join(runlevel);
    if !dir.is_dir() {
        bail!("no runlevel `{runlevel}`");
    }
    let link = dir.join(name);
    if fs::symlink_metadata(&link).is_ok() {
        return Ok(false);
    }
    symlink(format!("/{INITD}{name}"), &link).with_context(|| format!("creating {}", link.display()))?;
    Ok(true)
}

/// Remove `name` from `runlevel`, or from all. Returns where it was enabled.
pub fn disable(root: &Path, name: &str, runlevel: Option<&str>) -> Result<Vec<String>> {
    check_name("service name", name)?;
    let mut levels = enabled_in(root, name);
    levels.retain(|l| runlevel.is_none_or(|r| r == l));
    for l in &levels {
        let link = root.join(RUNLEVELS).join(l).join(name);
        fs::remove_file(&link).with_context(|| format!("removing {}", link.display()))?;
    }
    Ok(levels)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enable_and_disable() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path();
        for d in ["etc/init.d", "etc/runlevels/default", "etc/runlevels/boot"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        fs::write(root.join("etc/init.d/sshd"), "").unwrap();
        assert!(enable(root, "sshd", "default").unwrap());
        assert!(!enable(root, "sshd", "default").unwrap(), "already enabled");
        assert_eq!(fs::read_link(root.join("etc/runlevels/default/sshd")).unwrap(), Path::new("/etc/init.d/sshd"));
        assert!(enable(root, "sshd", "boot").unwrap());
        assert!(enable(root, "nope", "default").is_err());
        assert!(enable(root, "sshd", "nope").is_err());
        assert!(enable(root, "../init.d/sshd", "default").is_err());
        assert_eq!(disable(root, "sshd", Some("boot")).unwrap(), ["boot"]);
        // also after the package is gone
        fs::remove_file(root.join("etc/init.d/sshd")).unwrap();
        assert_eq!(disable(root, "sshd", None).unwrap(), ["default"]);
        assert!(disable(root, "sshd", None).unwrap().is_empty());
    }
}
