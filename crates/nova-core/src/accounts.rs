//! System users and groups of a target root.

use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};
use nova_recipe::schema::{Group, User};

fn lookup(file: &Path, name: &str, id_field: usize) -> Result<Option<Vec<String>>> {
    let text = match std::fs::read_to_string(file) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", file.display())),
    };
    Ok(text
        .lines()
        .map(|l| l.split(':').map(str::to_owned).collect::<Vec<_>>())
        .find(|f| f.len() > id_field && f[0] == name))
}

/// `(uid, gid)` of `name` in `<root>/etc/passwd`.
pub fn lookup_user(root: &Path, name: &str) -> Result<Option<(u32, u32)>> {
    Ok(lookup(&root.join("etc/passwd"), name, 3)?.and_then(|f| Some((f[2].parse().ok()?, f[3].parse().ok()?))))
}

/// gid of `name` in `<root>/etc/group`.
pub fn lookup_group(root: &Path, name: &str) -> Result<Option<u32>> {
    Ok(lookup(&root.join("etc/group"), name, 2)?.and_then(|f| f[2].parse().ok()))
}

/// Resolve an owner field of `.NOVA/files` (`0` or a name).
pub fn resolve_uid(root: &Path, owner: &str) -> Result<u32> {
    if let Ok(n) = owner.parse() {
        return Ok(n);
    }
    lookup_user(root, owner)?.map(|(u, _)| u).with_context(|| format!("unknown user `{owner}` in {}", root.display()))
}

pub fn resolve_gid(root: &Path, group: &str) -> Result<u32> {
    if let Ok(n) = group.parse() {
        return Ok(n);
    }
    lookup_group(root, group)?.with_context(|| format!("unknown group `{group}` in {}", root.display()))
}

fn run(mut c: Command) -> Result<()> {
    let st = c.status().with_context(|| format!("running {c:?}"))?;
    if !st.success() {
        bail!("{c:?} failed ({st})");
    }
    Ok(())
}

/// Create missing groups and users (never deletes or changes existing ones).
pub fn ensure(root: &Path, groups: &[Group], users: &[User]) -> Result<()> {
    let root_arg = |c: &mut Command| {
        if root != Path::new("/") {
            c.arg("--root").arg(root);
        }
    };
    for g in groups {
        if lookup_group(root, &g.name)?.is_some() {
            continue;
        }
        let mut c = Command::new("groupadd");
        root_arg(&mut c);
        if g.system {
            c.arg("--system");
        }
        if let Some(gid) = g.gid {
            c.arg("--gid").arg(gid.to_string());
        }
        c.arg(&g.name);
        run(c)?;
    }
    for u in users {
        if lookup_user(root, &u.name)?.is_some() {
            continue;
        }
        let mut c = Command::new("useradd");
        root_arg(&mut c);
        if u.system {
            c.arg("--system");
        }
        if let Some(uid) = u.uid {
            c.arg("--uid").arg(uid.to_string());
        }
        match &u.group {
            Some(g) => {
                c.arg("--gid").arg(g);
            }
            None => {
                c.arg("--user-group");
            }
        }
        if !u.groups.is_empty() {
            c.arg("--groups").arg(u.groups.join(","));
        }
        c.arg("--home-dir").arg(u.home.as_deref().unwrap_or("/"));
        c.arg("--no-create-home");
        c.arg("--shell").arg(u.shell.as_deref().unwrap_or("/usr/bin/nologin"));
        if let Some(cm) = &u.comment {
            c.arg("--comment").arg(cm);
        }
        c.arg(&u.name);
        run(c)?;
    }
    Ok(())
}
