//! Safe extraction of sources into `${srcdir}`.
//!
//! Rejects absolute paths, `..`, and hard links pointing outside the target;
//! symlinks pointing outside are left out.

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
    Lz,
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
        (".tar.lz", Comp::Lz),
    ];
    if let Some((_, c)) = tar.iter().find(|(ext, _)| n.ends_with(ext)) {
        return Kind::Tar(*c);
    }
    if n.ends_with(".zip") {
        return Kind::Zip;
    }
    for (ext, c) in [(".gz", Comp::Gz), (".bz2", Comp::Bz2), (".xz", Comp::Xz), (".zst", Comp::Zst), (".lz", Comp::Lz)] {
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
        Comp::Xz => Box::new(liblzma::read::XzDecoder::new_multi_decoder(f)),
        Comp::Lz => {
            let lzip = liblzma::stream::Stream::new_lzip_decoder(u64::MAX, liblzma::stream::CONCATENATED)?;
            Box::new(liblzma::read::XzDecoder::new_stream(f, lzip))
        }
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
            // Test data of AppStream: a symlink to /nonexistent. A build needs
            // no link out of its sources; a hard link copies a file.
            if !ok && ty.is_symlink() {
                eprintln!(":: not extracted: link `{path}` -> `{}` leaves the source tree", target.display());
                continue;
            }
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

/// Some projects (kernel.org: `mdadm-4.4.tar.sign`) sign the tar archive, not
/// the compressed file: true if `sig_url` signs the contents of `filename`.
pub fn signs_uncompressed(sig_url: &str, filename: &str) -> bool {
    matches!(kind(filename), Kind::Tar(c) if c != Comp::None)
        && [".tar.sign", ".tar.sig", ".tar.asc"].iter().any(|e| sig_url.ends_with(e))
}

/// Decompress the tar archive `file` (called `filename`) to `to`.
pub fn decompress_tar(file: &Path, filename: &str, to: &Path) -> Result<()> {
    let Kind::Tar(comp) = kind(filename) else { bail!("{filename} is not a tar archive") };
    io::copy(&mut decoder(comp, File::open(file)?)?, &mut File::create(to)?)?;
    Ok(())
}

/// Extract (or copy) one fetched source into `srcdir`.
pub fn extract(src: &Fetched, srcdir: &Path) -> Result<()> {
    match src {
        Fetched::Git { mirror, commit, name, dest } => {
            let target = srcdir.join(dest).join(name);
            fs::create_dir_all(target.parent().unwrap_or(srcdir))?;
            // The mirror has no branches (commits are fetched by id), so git
            // warns about an empty repository: show stderr only on failure.
            let out = Command::new("git")
                .args(["clone", "--quiet", "--shared", "--no-checkout"])
                .arg(mirror)
                .arg(&target)
                .output()?;
            anyhow::ensure!(
                out.status.success(),
                "git clone of {} failed: {}",
                mirror.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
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
        assert_eq!(kind("ddrescue-1.30.tar.lz"), Kind::Tar(Comp::Lz));
        assert_eq!(kind("a.zip"), Kind::Zip);
        assert_eq!(kind("a.patch.gz"), Kind::Single(Comp::Gz));
        assert_eq!(kind("a.patch"), Kind::Plain);
    }

    #[test]
    fn signatures_over_the_uncompressed_tar() {
        assert!(signs_uncompressed("https://x/mdadm-4.4.tar.sign", "mdadm-4.4.tar.xz"));
        assert!(!signs_uncompressed("https://x/a-1.tar.xz.sig", "a-1.tar.xz"));
        assert!(!signs_uncompressed("https://x/a-1.tar.sig", "a-1.tar"));
        let dir = tempfile::tempdir().unwrap();
        let (gz, tar) = (dir.path().join("sources-by-hash"), dir.path().join("out"));
        let mut w = flate2::write::GzEncoder::new(File::create(&gz).unwrap(), flate2::Compression::fast());
        io::Write::write_all(&mut w, b"contents").unwrap();
        w.finish().unwrap();
        decompress_tar(&gz, "a-1.tar.gz", &tar).unwrap();
        assert_eq!(fs::read(tar).unwrap(), b"contents");
    }

    #[test]
    fn lzip() {
        // "hello\n" as one lzip member (LZMA stream, CRC32, sizes)
        let data = b"LZIP\x01\x14\x00\x34\x19\x49\xee\x8d\xdd\x3d\x3a\xdf\xff\xff\xdd\x12\x00\x00\x20\x30\x3a\x36\x06\x00\x00\x00\x00\x00\x00\x00\x2a\x00\x00\x00\x00\x00\x00\x00";
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a"), data).unwrap();
        let mut out = String::new();
        decoder(Comp::Lz, File::open(dir.path().join("a")).unwrap()).unwrap().read_to_string(&mut out).unwrap();
        assert_eq!(out, "hello\n");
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
            let mut h = tar::Header::new_gnu();
            h.set_size(1);
            h.set_mode(0o644);
            b.append_data(&mut h, "x/evil/file", &b"x"[..]).unwrap();
            b.finish().unwrap();
        }
        // The link is left out; a file "through" it stays in the tree.
        let dest = dir.path().join("a/b");
        fs::create_dir_all(&dest).unwrap();
        extract_tar(Box::new(io::Cursor::new(data)), &dest).unwrap();
        assert!(dest.join("x/evil").symlink_metadata().unwrap().is_dir());
        assert!(dest.join("x/evil/file").is_file() && !dir.path().join("a/outside").exists() && !dir.path().join("outside").exists());

        let mut data = Vec::new();
        {
            let mut b = tar::Builder::new(&mut data);
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Link);
            h.set_size(0);
            b.append_link(&mut h, "x/evil2", "../../outside").unwrap();
            b.finish().unwrap();
        }
        let err = extract_tar(Box::new(io::Cursor::new(data)), dir.path()).unwrap_err();
        assert!(err.to_string().contains("leaves the source tree"), "{err}");
    }
}
