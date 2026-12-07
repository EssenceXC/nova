//! Reading `.nova` package files.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use nova_recipe::schema::Hooks;

use crate::manifest::{FileEntry, Manifest, parse_files};

/// Metadata of a package file.
#[derive(Debug, Clone)]
pub struct PackageFile {
    pub path: PathBuf,
    pub manifest: Manifest,
    pub files: Vec<FileEntry>,
    pub hooks: Option<Hooks>,
}

fn open(path: &Path) -> Result<tar::Archive<zstd::Decoder<'static, BufReader<File>>>> {
    let f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    Ok(tar::Archive::new(zstd::Decoder::new(f)?))
}

/// Read `.NOVA/*` (stops at the first payload entry).
pub fn read_meta(path: &Path) -> Result<PackageFile> {
    let mut ar = open(path)?;
    let (mut manifest, mut files, mut hooks) = (None, None, None);
    for e in ar.entries()? {
        let mut e = e?;
        let name = e.path()?.to_string_lossy().into_owned();
        if !name.starts_with(".NOVA/") {
            break;
        }
        let mut s = String::new();
        e.read_to_string(&mut s)?;
        match name.as_str() {
            ".NOVA/manifest.toml" => manifest = Some(Manifest::from_toml(&s)?),
            ".NOVA/files" => files = Some(parse_files(&s)?),
            ".NOVA/hooks.toml" => hooks = Some(toml::from_str(&s).context("parsing hooks.toml")?),
            _ => {}
        }
    }
    let Some(manifest) = manifest else { bail!("{}: no .NOVA/manifest.toml", path.display()) };
    let Some(files) = files else { bail!("{}: no .NOVA/files", path.display()) };
    Ok(PackageFile { path: path.to_path_buf(), manifest, files, hooks })
}

/// Call `f(relative path, entry)` for every payload entry.
pub fn for_each_payload(path: &Path, mut f: impl FnMut(&str, &mut dyn Read) -> Result<()>) -> Result<()> {
    let mut ar = open(path)?;
    for e in ar.entries()? {
        let mut e = e?;
        let name = e.path()?.to_string_lossy().trim_end_matches('/').to_owned();
        if name.starts_with(".NOVA/") || name.is_empty() {
            continue;
        }
        f(&name, &mut e)?;
    }
    Ok(())
}

/// Unpack a package into `dest` (plain files, no owners, no hooks) for use as
/// a build overlay: dependants are rebuilt against it before anything is
/// installed (docs/package-format.md §8).
pub fn stage(path: &Path, dest: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = read_meta(path)?;
    for e in &meta.files {
        let p = crate::util::join_under(dest, &e.path)?;
        match e.ty {
            crate::manifest::FileType::Dir => std::fs::create_dir_all(&p)?,
            crate::manifest::FileType::Link => {
                if let Some(parent) = p.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let _ = std::fs::remove_file(&p);
                std::os::unix::fs::symlink(&e.data, &p).with_context(|| format!("staging {}", p.display()))?;
            }
            _ => {}
        }
    }
    let modes: std::collections::HashMap<&str, u32> = meta.files.iter().map(|e| (e.path.as_str(), e.mode)).collect();
    for_each_payload(path, |name, r| {
        let Some(mode) = modes.get(name.trim_start_matches('/')).copied() else { return Ok(()) };
        let p = crate::util::join_under(dest, name)?;
        if p.is_dir() || std::fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink()) {
            return Ok(());
        }
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut f = File::create(&p).with_context(|| format!("staging {}", p.display()))?;
        std::io::copy(r, &mut f)?;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode & 0o777))?;
        Ok(())
    })
}
