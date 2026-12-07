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
