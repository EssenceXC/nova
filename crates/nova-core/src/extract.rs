//! Safe extraction of sources into `${srcdir}`.
//!
//! Rejects absolute paths, `..`, and links pointing outside the target.

use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};

use crate::fetch::Fetched;
use crate::util::normalize_rel;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Tar(Comp),
    Single(Comp),
    Zip,
    Plain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Comp {
    None,
    Gz,
    Bz2,
    Xz,
    Zst,
}

fn kind(name: &str) -> Kind {
    let n = name.to_ascii_lowercase();
    let tar = [
        (".tar", Comp::None),
        (".tar.gz", Comp::Gz),
        (".tgz", Comp::Gz),
        (".tar.bz2", Comp::Bz2),
        (".tbz2", Comp::Bz2),
        (".tar.xz", Comp::Xz),
        (".txz", Comp::Xz),
        (".tar.zst", Comp::Zst),
    ];
    if let Some((_, c)) = tar.iter().find(|(ext, _)| n.ends_with(ext)) {
        return Kind::Tar(*c);
    }
    if n.ends_with(".zip") {
        return Kind::Zip;
    }
    for (ext, c) in [(".gz", Comp::Gz), (".bz2", Comp::Bz2), (".xz", Comp::Xz), (".zst", Comp::Zst)] {
        if n.ends_with(ext) {
            return Kind::Single(c);
        }
    }
    Kind::Plain
}

fn decoder(comp: Comp, f: File) -> Result<Box<dyn Read>> {
    let f = BufReader::new(f);
    Ok(match comp {
        Comp::None => Box::new(f),
        Comp::Gz => Box::new(flate2::read::MultiGzDecoder::new(f)),
        Comp::Bz2 => Box::new(bzip2::read::MultiBzDecoder::new(f)),
        Comp::Xz => Box::new(xz2::read::XzDecoder::new_multi_decoder(f)),
        Comp::Zst => Box::new(zstd::stream::read::Decoder::new(f)?),
    })
}

/// Check that a link at `entry` (relative) with `target` stays inside the tree.
fn link_stays_inside(entry: &str, target: &Path) -> bool {
    let target = target.to_string_lossy();
    if target.starts_with('/') {
        return false;
    }
    let parent = entry.rsplit_once('/').map_or("", |(p, _)| p);
    normalize_rel(&format!("{parent}/{target}")).is_some()
}

fn safe_entry_path(raw: &Path) -> Result<String> {
    let s = raw.to_string_lossy();
    if s.starts_with('/') {
        bail!("archive entry with absolute path `{s}`");
    }
    if raw.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        bail!("archive entry with `..`: `{s}`");
    }
    Ok(normalize_rel(&s).unwrap_or_default())
}

fn extract_tar(r: Box<dyn Read>, dest: &Path) -> Result<()> {
    let mut ar = tar::Archive::new(r);
    ar.set_preserve_permissions(true);
    ar.set_preserve_ownerships(false);
    ar.set_unpack_xattrs(false);
    ar.set_overwrite(true);
    for entry in ar.entries()? {
        let mut entry = entry?;
        let path = safe_entry_path(&entry.path()?)?;
        if path.is_empty() {
            continue;
        }
        let ty = entry.header().entry_type();
        if ty.is_symlink() || ty.is_hard_link() {
            let target = entry.link_name()?.context("link without target")?.into_owned();
            let ok = if ty.is_hard_link() {
                safe_entry_path(&target).is_ok()
            } else {
                link_stays_inside(&path, &target)
            };
            if !ok {
                bail!("archive link `{path}` -> `{}` leaves the source tree", target.display());
            }
        }
        if matches!(ty, tar::EntryType::XGlobalHeader | tar::EntryType::XHeader) {
            continue;
        }
        if !entry.unpack_in(dest)? {
            bail!("refused to unpack `{path}`");
        }
    }
    Ok(())
}

fn extract_zip(file: File, dest: &Path) -> Result<()> {
    let mut z = zip::ZipArchive::new(file)?;
    for i in 0..z.len() {
        let mut f = z.by_index(i)?;
        let Some(rel) = f.enclosed_name() else {
            bail!("zip entry with unsafe path `{}`", f.name());
        };
        let out = dest.join(rel);
        if f.is_dir() {
            fs::create_dir_all(&out)?;
            continue;
        }
        if let Some(p) = out.parent() {
            fs::create_dir_all(p)?;
        }
        let mut o = File::create(&out)?;
        io::copy(&mut f, &mut o)?;
        if let Some(mode) = f.unix_mode() {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&out, fs::Permissions::from_mode(mode & 0o777))?;
        }
    }
    Ok(())
}

/// Extract (or copy) one fetched source into `srcdir`.
pub fn extract(src: &Fetched, srcdir: &Path) -> Result<()> {
    match src {
        Fetched::Git { mirror, commit, name, dest } => {
            let target = srcdir.join(dest).join(name);
            fs::create_dir_all(target.parent().unwrap_or(srcdir))?;
            let st = Command::new("git")
                .args(["clone", "--quiet", "--shared", "--no-checkout"])
                .arg(mirror)
                .arg(&target)
                .status()?;
            anyhow::ensure!(st.success(), "git clone of {} failed", mirror.display());
            let st = Command::new("git")
                .args(["-c", "advice.detachedHead=false", "checkout", "--quiet", commit])
                .current_dir(&target)
                .status()?;
            anyhow::ensure!(st.success(), "git checkout {commit} failed");
            Ok(())
        }
        Fetched::File { path, filename, extract, dest, .. } => {
            let out = srcdir.join(dest);
            fs::create_dir_all(&out)?;
            let k = if *extract { kind(filename) } else { Kind::Plain };
            let f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
            match k {
                Kind::Tar(c) => extract_tar(decoder(c, f)?, &out),
                Kind::Zip => extract_zip(f, &out),
                Kind::Single(c) => {
                    let stem = filename.rsplit_once('.').map_or(filename.as_str(), |(s, _)| s);
                    let mut o = File::create(out.join(stem))?;
                    io::copy(&mut decoder(c, f)?, &mut o)?;
                    Ok(())
                }
                Kind::Plain => {
                    fs::copy(path, out.join(filename))?;
                    Ok(())
                }
            }
            .with_context(|| format!("extracting {filename}"))
        }
    }
}

/// The default `${builddir}`: the single top-level directory of `srcdir`,
/// or `srcdir` itself.
pub fn default_build_dir(srcdir: &Path) -> Result<PathBuf> {
    let entries: Vec<_> = fs::read_dir(srcdir)?.collect::<io::Result<_>>()?;
    let dirs: Vec<_> = entries.iter().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).collect();
    if dirs.len() == 1 && entries.len() == 1 {
        Ok(dirs[0].path())
    } else {
        Ok(srcdir.to_path_buf())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds() {
        assert_eq!(kind("zlib-1.4.tar.xz"), Kind::Tar(Comp::Xz));
        assert_eq!(kind("a.tgz"), Kind::Tar(Comp::Gz));
        assert_eq!(kind("a.zip"), Kind::Zip);
        assert_eq!(kind("a.patch.gz"), Kind::Single(Comp::Gz));
        assert_eq!(kind("a.patch"), Kind::Plain);
    }

    #[test]
    fn links() {
        assert!(link_stays_inside("a/b/c", Path::new("../d")));
        assert!(!link_stays_inside("a/c", Path::new("../../etc/passwd")));
        assert!(!link_stays_inside("a/c", Path::new("/etc/passwd")));
    }

    #[test]
    fn rejects_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let mut data = Vec::new();
        {
            let mut b = tar::Builder::new(&mut data);
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            h.set_mode(0o777);
            b.append_link(&mut h, "x/evil", "../../outside").unwrap();
            b.finish().unwrap();
        }
        let err = extract_tar(Box::new(io::Cursor::new(data)), dir.path()).unwrap_err();
        assert!(err.to_string().contains("leaves the source tree"), "{err}");
    }
}
