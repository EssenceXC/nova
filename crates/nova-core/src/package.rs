//! Packaging: turn `${destdir}` into a `.nova` file
//! (docs/package-format.md §2.3).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use nova_recipe::Recipe;
use nova_recipe::vars::Vars;

use crate::build::Variant;
use crate::config::Config;
use crate::manifest::*;
use crate::options::OptionSet;
use crate::util::{self, sha256_file};

pub struct PackageInput<'a> {
    pub cfg: &'a Config,
    pub recipe: &'a Recipe,
    pub recipe_dir: &'a Path,
    pub repo: &'a str,
    pub variant: Variant,
    pub options: &'a OptionSet,
    pub destdir: &'a Path,
    /// Variables with host paths (`${builddir}` etc. point into the work dir).
    pub vars: &'a Vars,
    pub runtime_deps: Vec<String>,
    pub source_hashes: Vec<String>,
    pub source_date_epoch: i64,
    pub origin: Origin,
}

fn parse_mode(m: &str) -> Result<u32> {
    u32::from_str_radix(m, 8).with_context(|| format!("invalid mode `{m}`"))
}

fn dest_path(destdir: &Path, abs: &str) -> Result<PathBuf> {
    util::join_under(destdir, abs)
}

/// `from`: absolute (after substitution) or relative to `${builddir}`.
fn source_path(vars: &Vars, from: &str) -> Result<PathBuf> {
    let f = vars.substitute(from)?;
    if f.starts_with('/') {
        Ok(PathBuf::from(f))
    } else {
        Ok(PathBuf::from(vars.get("builddir").unwrap_or_default()).join(f))
    }
}

fn copy_into(from: &Path, to: &Path, mode: Option<u32>) -> Result<()> {
    if let Some(p) = to.parent() {
        fs::create_dir_all(p)?;
    }
    fs::copy(from, to).with_context(|| format!("copying {} to {}", from.display(), to.display()))?;
    if let Some(m) = mode {
        fs::set_permissions(to, fs::Permissions::from_mode(m))?;
    }
    Ok(())
}

/// Copy a file, symlink or directory tree (modes and symlinks preserved).
fn copy_tree(from: &Path, to: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(from).with_context(|| format!("{} not found", from.display()))?;
    if let Some(p) = to.parent() {
        fs::create_dir_all(p)?;
    }
    if meta.file_type().is_symlink() {
        let _ = fs::remove_file(to);
        symlink(fs::read_link(from)?, to)?;
    } else if meta.is_dir() {
        fs::create_dir_all(to)?;
        fs::set_permissions(to, fs::Permissions::from_mode(meta.permissions().mode() & 0o7777))?;
        for e in fs::read_dir(from)? {
            let e = e?;
            copy_tree(&e.path(), &to.join(e.file_name()))?;
        }
    } else {
        copy_into(from, to, Some(meta.permissions().mode() & 0o7777))?;
    }
    Ok(())
}

/// Step 1 for `origin = upstream-binary`: `[binary]` install/links/files.
/// `install.from = "dir/"` copies the contents of `dir` into `to`.
fn apply_binary(input: &PackageInput<'_>, b: &nova_recipe::schema::Binary) -> Result<()> {
    let d = input.destdir;
    let v = input.vars;
    for i in &b.install {
        let from = source_path(v, &i.from)?;
        let to = dest_path(d, &v.substitute(&i.to)?)?;
        if i.from.ends_with('/') {
            fs::create_dir_all(&to)?;
            for e in fs::read_dir(&from).with_context(|| format!("{} not found", from.display()))? {
                let e = e?;
                copy_tree(&e.path(), &to.join(e.file_name()))?;
            }
        } else {
            copy_tree(&from, &to)?;
        }
    }
    for f in &b.files {
        let mode = f.mode.as_deref().map(parse_mode).transpose()?;
        copy_into(&source_path(v, &f.from)?, &dest_path(d, &v.substitute(&f.to)?)?, mode.or(Some(0o644)))?;
    }
    for l in &b.links {
        let link = dest_path(d, &v.substitute(&l.link)?)?;
        if let Some(p) = link.parent() {
            fs::create_dir_all(p)?;
        }
        let _ = fs::remove_file(&link);
        symlink(v.substitute(&l.target)?, &link)?;
    }
    Ok(())
}

/// Step 1: `[install]` and `[[service]]`.
fn apply_install(input: &PackageInput<'_>) -> Result<()> {
    let r = input.recipe;
    let d = input.destdir;
    let v = input.vars;
    let i = &r.install;
    if input.origin == Origin::UpstreamBinary {
        apply_binary(input, r.binary.as_ref().context("upstream-binary package without [binary]")?)?;
    }
    let none = nova_recipe::schema::Install::default();
    let i = if input.origin == Origin::UpstreamBinary { &none } else { i };
    for f in &i.files {
        let mode = f.mode.as_deref().map(parse_mode).transpose()?;
        copy_into(&source_path(v, &f.from)?, &dest_path(d, &v.substitute(&f.to)?)?, mode)?;
    }
    for l in &i.links {
        let link = dest_path(d, &v.substitute(&l.link)?)?;
        if let Some(p) = link.parent() {
            fs::create_dir_all(p)?;
        }
        let _ = fs::remove_file(&link);
        symlink(v.substitute(&l.target)?, &link)?;
    }
    for dir in &i.dirs {
        let p = dest_path(d, &v.substitute(&dir.path)?)?;
        fs::create_dir_all(&p)?;
        if let Some(m) = &dir.mode {
            fs::set_permissions(&p, fs::Permissions::from_mode(parse_mode(m)?))?;
        }
    }
    for s in &r.service {
        let files = input.recipe_dir.join("files");
        copy_into(&files.join(&s.initd), &d.join("etc/init.d").join(&s.name), Some(0o755))?;
        if let Some(c) = &s.confd {
            copy_into(&files.join(c), &d.join("etc/conf.d").join(&s.name), Some(0o644))?;
        }
    }
    for lic in &i.licenses {
        let src = source_path(v, lic)?;
        let found: Vec<PathBuf> = if lic.contains('*') {
            glob::glob(&src.to_string_lossy())?.flatten().filter(|p| p.is_file()).collect()
        } else {
            vec![src]
        };
        if found.is_empty() {
            bail!("no license file matches {lic}");
        }
        for src in found {
            let name = src.file_name().context("license without file name")?;
            copy_into(&src, &d.join("usr/share/licenses").join(&r.package.name).join(name), Some(0o644))?;
        }
    }
    for pat in &i.remove {
        let pat = v.substitute(pat)?;
        let full = format!("{}/{}", d.display(), pat.trim_start_matches('/'));
        for p in glob::glob(&full)?.flatten() {
            if fs::symlink_metadata(&p)?.is_dir() {
                fs::remove_dir_all(&p)?;
            } else {
                fs::remove_file(&p)?;
            }
        }
    }
    Ok(())
}

/// Move everything below `from` into `to` (both relative to destdir).
fn merge_dir(d: &Path, from: &str, to: &str) -> Result<()> {
    let src = d.join(from);
    let Ok(meta) = fs::symlink_metadata(&src) else { return Ok(()) };
    if meta.file_type().is_symlink() {
        // A package shipping the usr-merge symlink itself (e.g. a filesystem package).
        return Ok(());
    }
    let dst = d.join(to);
    fs::create_dir_all(&dst)?;
    for e in fs::read_dir(&src)? {
        let e = e?;
        let target = dst.join(e.file_name());
        if fs::symlink_metadata(&target).is_ok() {
            if e.file_type()?.is_dir() && target.is_dir() {
                merge_dir(d, &format!("{from}/{}", e.file_name().to_string_lossy()), &format!("{to}/{}", e.file_name().to_string_lossy()))?;
                continue;
            }
            bail!("usr-merge collision: /{from}/{} and /{to}/{}", e.file_name().to_string_lossy(), e.file_name().to_string_lossy());
        }
        fs::rename(e.path(), &target)?;
    }
    fs::remove_dir(&src)?;
    Ok(())
}

/// Step 2.
fn usrmerge(input: &PackageInput<'_>) -> Result<()> {
    let d = input.destdir;
    let moves = [("bin", "usr/bin"), ("sbin", "usr/bin"), ("usr/sbin", "usr/bin"), ("lib", "usr/lib"), ("lib64", "usr/lib"), ("usr/lib64", "usr/lib")];
    for (from, to) in moves {
        let exists = fs::symlink_metadata(d.join(from)).is_ok_and(|m| m.is_dir());
        if !exists {
            continue;
        }
        if !input.recipe.install.usrmerge_fixup {
            bail!("E040: package installs to /{from} (usrmerge_fixup = false)");
        }
        merge_dir(d, from, to)?;
    }
    Ok(())
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<_>>()?;
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let p = e.path();
        out.push(p.clone());
        if e.file_type()?.is_dir() {
            walk(&p, out)?;
        }
    }
    Ok(())
}

fn rel(d: &Path, p: &Path) -> String {
    p.strip_prefix(d).unwrap_or(p).to_string_lossy().into_owned()
}

/// Remove empty directories bottom-up, except `keep`.
fn prune_empty_dirs(d: &Path, keep: &BTreeSet<String>) -> Result<()> {
    let mut all = Vec::new();
    walk(d, &mut all)?;
    for p in all.iter().rev() {
        let m = fs::symlink_metadata(p)?;
        if m.is_dir() && fs::read_dir(p)?.next().is_none() && !keep.contains(&rel(d, p)) {
            fs::remove_dir(p)?;
        }
    }
    Ok(())
}

/// Step 3 (+ multilib `keep` filter).
fn cleanup(input: &PackageInput<'_>) -> Result<()> {
    let d = input.destdir;
    let b = &input.recipe.build;
    let mut all = Vec::new();
    walk(d, &mut all)?;
    let ml_keep: Option<Vec<glob::Pattern>> = (input.variant == Variant::Multilib).then(|| {
        let pats = input.recipe.multilib.as_ref().map(|m| m.keep.clone()).unwrap_or_default();
        let pats = if pats.is_empty() { vec!["usr/lib32/**".to_owned()] } else { pats };
        pats.iter().filter_map(|p| glob::Pattern::new(p).ok()).collect()
    });
    for p in &all {
        let Ok(m) = fs::symlink_metadata(p) else { continue };
        if m.is_dir() {
            continue;
        }
        let r = rel(d, p);
        let drop_la = r.ends_with(".la") && !b.keep_la;
        let junk = r == "usr/share/info/dir" || (r.starts_with("usr/lib/perl5/") && r.ends_with("/perllocal.pod"));
        let not_kept = ml_keep.as_ref().is_some_and(|pats| !pats.iter().any(|pat| pat.matches(&r)));
        if drop_la || junk || not_kept {
            fs::remove_file(p)?;
        }
    }
    let keep: BTreeSet<String> = input
        .recipe
        .install
        .dirs
        .iter()
        .filter_map(|x| input.vars.substitute(&x.path).ok())
        .map(|x| x.trim_start_matches('/').to_owned())
        .collect();
    prune_empty_dirs(d, &keep)
}

const FORBIDDEN: &[&str] = &["home", "root", "tmp", "run", "var/run", "var/lock", "dev", "proc", "sys", "boot/efi"];
const LINK_ROOTS: &[&str] = &["/usr", "/etc", "/opt", "/var"];

/// Step 9.
fn check_forbidden(d: &Path, all: &[PathBuf]) -> Result<()> {
    for p in all {
        let r = rel(d, p);
        if FORBIDDEN.iter().any(|f| r == *f || r.starts_with(&format!("{f}/"))) {
            bail!("package contains forbidden path /{r}");
        }
        let m = fs::symlink_metadata(p)?;
        let ft = m.file_type();
        if ft.is_symlink() {
            let t = fs::read_link(p)?.to_string_lossy().into_owned();
            if t.starts_with('/') && !LINK_ROOTS.iter().any(|root| t == *root || t.starts_with(&format!("{root}/"))) {
                bail!("absolute symlink /{r} -> {t} outside /usr, /etc, /opt, /var");
            }
        } else if !ft.is_dir() && !ft.is_file() {
            bail!("package contains special file /{r}");
        }
    }
    Ok(())
}

fn is_elf(p: &Path) -> bool {
    let mut magic = [0u8; 4];
    File::open(p).and_then(|mut f| f.read_exact(&mut magic)).is_ok() && magic == *b"\x7fELF"
}

/// Step 5.
fn strip_elves(d: &Path, all: &[PathBuf], log: &mut dyn Write) -> Result<()> {
    let Some(strip) = util::which("strip") else {
        writeln!(log, "warning: strip not found, binaries are not stripped")?;
        return Ok(());
    };
    for p in all {
        let m = fs::symlink_metadata(p)?;
        if !m.is_file() || !is_elf(p) {
            continue;
        }
        let bytes = fs::read(p)?;
        let Ok(elf) = goblin::elf::Elf::parse(&bytes) else { continue };
        let flag = match elf.header.e_type {
            goblin::elf::header::ET_EXEC => "--strip-all",
            goblin::elf::header::ET_DYN if elf.interpreter.is_some() => "--strip-all",
            goblin::elf::header::ET_DYN => "--strip-unneeded",
            goblin::elf::header::ET_REL => "--strip-debug",
            _ => continue,
        };
        // strip needs write access; restore the mode afterwards.
        let mode = m.mode() & 0o7777;
        fs::set_permissions(p, fs::Permissions::from_mode(mode | 0o200))?;
        let st = Command::new(&strip).arg(flag).arg(p).stdout(Stdio::null()).stderr(Stdio::null()).status()?;
        fs::set_permissions(p, fs::Permissions::from_mode(mode))?;
        if !st.success() {
            writeln!(log, "warning: strip {flag} /{} failed", rel(d, p))?;
        }
    }
    Ok(())
}

/// Step 6: gzip man pages (fixed mtime), fix symlinks pointing at them.
fn compress_man(d: &Path) -> Result<()> {
    let man = d.join("usr/share/man");
    if !man.is_dir() {
        return Ok(());
    }
    let mut all = Vec::new();
    walk(&man, &mut all)?;
    for p in &all {
        let m = fs::symlink_metadata(p)?;
        let name = p.to_string_lossy();
        if name.ends_with(".gz") || name.ends_with(".xz") || name.ends_with(".zst") || name.ends_with(".bz2") {
            continue;
        }
        if m.file_type().is_symlink() {
            let t = fs::read_link(p)?;
            fs::remove_file(p)?;
            symlink(format!("{}.gz", t.display()), format!("{name}.gz"))?;
        } else if m.is_file() {
            let data = fs::read(p)?;
            let out = File::create(format!("{name}.gz"))?;
            let mut gz = flate2::GzBuilder::new().mtime(0).write(out, flate2::Compression::best());
            gz.write_all(&data)?;
            gz.finish()?;
            fs::set_permissions(format!("{name}.gz"), fs::Permissions::from_mode(m.mode() & 0o7777))?;
            fs::remove_file(p)?;
        }
    }
    Ok(())
}

/// Step 7: SONAMEs provided and needed.
fn scan_sonames(all: &[PathBuf]) -> Result<Sonames> {
    let mut provides = BTreeSet::new();
    let mut needs = BTreeSet::new();
    for p in all {
        let m = fs::symlink_metadata(p)?;
        if !m.is_file() || !is_elf(p) {
            continue;
        }
        let bytes = fs::read(p)?;
        let Ok(elf) = goblin::elf::Elf::parse(&bytes) else { continue };
        if let Some(s) = elf.soname {
            provides.insert(s.to_owned());
        }
        needs.extend(elf.libraries.iter().map(|s| (*s).to_owned()));
    }
    let needs = needs.difference(&provides).cloned().collect();
    Ok(Sonames { provides: provides.into_iter().collect(), needs })
}

/// sha256 over `recipe.toml` and `files/` (sorted `path\0content` records).
pub fn recipe_sha256(dir: &Path) -> Result<String> {
    let mut paths = vec![dir.join("recipe.toml")];
    if dir.join("files").is_dir() {
        walk(&dir.join("files"), &mut paths)?;
    }
    paths.sort();
    let mut buf = Vec::new();
    for p in paths.iter().filter(|p| p.is_file()) {
        buf.extend(rel(dir, p).as_bytes());
        buf.push(0);
        buf.extend(fs::read(p)?);
        buf.push(0);
    }
    Ok(util::sha256_bytes(&buf))
}

fn recipe_commit(dir: &Path) -> Option<String> {
    let o = Command::new("git").args(["rev-parse", "HEAD"]).current_dir(dir).stderr(Stdio::null()).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).trim().to_owned())
}

fn compiler_version(r: &Recipe) -> String {
    let cc = match r.build.compiler {
        nova_recipe::schema::Compiler::Gcc => "gcc",
        nova_recipe::schema::Compiler::Clang => "clang",
    };
    Command::new(cc)
        .arg("-dumpfullversion")
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| format!("{cc} {}", String::from_utf8_lossy(&o.stdout).trim()))
        .unwrap_or_else(|| cc.to_owned())
}

/// Hooks with resolved variables, stored as `.NOVA/hooks.toml`.
fn resolved_hooks(r: &Recipe, vars: &Vars) -> Result<Option<String>> {
    let mut h = r.hooks.clone();
    let mut any = false;
    for list in [&mut h.pre_install, &mut h.post_install, &mut h.pre_upgrade, &mut h.post_upgrade, &mut h.pre_remove, &mut h.post_remove] {
        for hook in list.iter_mut() {
            any = true;
            for a in hook.run.iter_mut() {
                *a = vars.substitute(a)?;
            }
        }
    }
    Ok(if any { Some(toml::to_string(&h)?) } else { None })
}

/// Collect `.NOVA/files` entries from the finished tree.
fn file_entries(input: &PackageInput<'_>, all: &[PathBuf]) -> Result<Vec<FileEntry>> {
    let d = input.destdir;
    let perms: BTreeMap<String, &nova_recipe::schema::Permission> = input
        .recipe
        .install
        .permissions
        .iter()
        .filter_map(|p| Some((input.vars.substitute(&p.path).ok()?.trim_start_matches('/').to_owned(), p)))
        .collect();
    let config: BTreeSet<String> = input.recipe.package.config_files.iter().map(|c| c.trim_start_matches('/').to_owned()).collect();
    let mut out = Vec::new();
    for p in all {
        let r = rel(d, p);
        let m = fs::symlink_metadata(p)?;
        let perm = perms.get(&r);
        let mut mode = m.mode() & 0o7777;
        if perm.and_then(|x| x.mode.as_ref()).is_none() {
            mode &= !0o6000; // setuid/setgid must be explicit
        }
        if let Some(pm) = perm.and_then(|x| x.mode.as_deref()) {
            mode = parse_mode(pm)?;
        }
        let owner = perm.and_then(|x| x.owner.clone()).unwrap_or_else(|| "0".into());
        let group = perm.and_then(|x| x.group.clone()).unwrap_or_else(|| "0".into());
        let ft = m.file_type();
        let (ty, size, data) = if ft.is_symlink() {
            (FileType::Link, fs::read_link(p)?.as_os_str().len() as u64, fs::read_link(p)?.to_string_lossy().into_owned())
        } else if ft.is_dir() {
            (FileType::Dir, 0, "-".into())
        } else {
            let ty = if r.starts_with("etc/") || config.contains(&r) { FileType::Config } else { FileType::File };
            (ty, m.len(), sha256_file(p)?)
        };
        let mode = if ty == FileType::Link { 0o777 } else { mode };
        out.push(FileEntry { ty, path: r, mode, owner, group, size, data });
    }
    for path in perms.keys() {
        // The entries are written for the 64-bit package.
        if input.variant == Variant::Native && !out.iter().any(|e| &e.path == path) {
            bail!("E041: permissions entry for /{path}, which the package does not contain");
        }
    }
    Ok(out)
}

/// Write the archive: metadata first, then payload in path order.
fn write_archive(path: &Path, manifest: &str, files: &str, hooks: Option<&str>, d: &Path, entries: &[FileEntry], mtime: u64) -> Result<()> {
    let tmp = util::tmp_sibling(path, ".tmp");
    let f = File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
    let mut enc = zstd::Encoder::new(f, 19)?;
    enc.multithread(std::thread::available_parallelism().map_or(1, |n| n.get() as u32))?;
    {
        let mut tb = tar::Builder::new(&mut enc);
        tb.mode(tar::HeaderMode::Deterministic);
        let mut meta = |name: &str, data: &[u8]| -> Result<()> {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_mtime(mtime);
            h.set_uid(0);
            h.set_gid(0);
            h.set_entry_type(tar::EntryType::Regular);
            tb.append_data(&mut h, name, data)?;
            Ok(())
        };
        meta(".NOVA/manifest.toml", manifest.as_bytes())?;
        meta(".NOVA/files", files.as_bytes())?;
        if let Some(hk) = hooks {
            meta(".NOVA/hooks.toml", hk.as_bytes())?;
        }
        for e in entries {
            let mut h = tar::Header::new_gnu();
            h.set_mode(e.mode);
            h.set_mtime(mtime);
            h.set_uid(0);
            h.set_gid(0);
            let p = d.join(&e.path);
            match e.ty {
                FileType::Dir => {
                    h.set_entry_type(tar::EntryType::Directory);
                    h.set_size(0);
                    tb.append_data(&mut h, format!("{}/", e.path), std::io::empty())?;
                }
                FileType::Link => {
                    h.set_entry_type(tar::EntryType::Symlink);
                    h.set_size(0);
                    tb.append_link(&mut h, &e.path, &e.data)?;
                }
                FileType::File | FileType::Config => {
                    h.set_entry_type(tar::EntryType::Regular);
                    h.set_size(e.size);
                    tb.append_data(&mut h, &e.path, File::open(&p)?)?;
                }
            }
        }
        tb.finish()?;
    }
    enc.finish()?.sync_all()?;
    fs::rename(&tmp, path)?;
    // Recovery after a power loss needs the cached package.
    if let Some(d) = path.parent() {
        crate::util::fsync_dir(d)?;
    }
    Ok(())
}

/// Run all packaging steps and write the `.nova` file into the package cache.
pub fn create(input: &PackageInput<'_>, log: &mut dyn Write) -> Result<PathBuf> {
    let r = input.recipe;
    let d = input.destdir;
    apply_install(input)?;
    usrmerge(input)?;
    cleanup(input)?;

    let mut all = Vec::new();
    walk(d, &mut all)?;
    check_forbidden(d, &all)?;
    // Upstream binaries (also binary-only packages: firmware contains ELF
    // files for other processors) are shipped as built.
    if r.build.strip && input.origin == Origin::Source {
        strip_elves(d, &all, log)?;
    }
    compress_man(d)?;

    let mut all = Vec::new();
    walk(d, &mut all)?;
    let sonames = scan_sonames(&all)?;
    let entries = file_entries(input, &all)?;
    let installed_size = entries.iter().map(|e| e.size).sum();
    let p = &r.package;
    let name = input.variant.package_name(&p.name);
    let manifest = Manifest {
        format_version: 1,
        config_files: entries.iter().filter(|e| e.ty == FileType::Config).map(|e| e.path.clone()).collect(),
        package: ManifestPackage {
            name,
            epoch: p.epoch.max(0) as u64,
            version: p.version.clone(),
            release: p.release.max(1) as u64,
            arch: "x86_64".into(),
            description: p.description.clone(),
            license: p.license.to_vec(),
            homepage: p.homepage.clone(),
            origin: input.origin,
            installonly: p.installonly,
            provides: match input.variant {
                Variant::Native => p.provides.clone(),
                Variant::Multilib => p.provides.iter().map(|x| format!("{x}-32")).collect(),
            },
            conflicts: p.conflicts.clone(),
            replaces: p.replaces.clone(),
            installed_size,
        },
        dependencies: ManifestDeps { runtime: input.runtime_deps.clone() },
        options: input.options.clone(),
        sonames,
        build: ManifestBuild {
            date: util::toml_datetime_now(),
            host: "favor".into(),
            nova_version: env!("CARGO_PKG_VERSION").into(),
            repo: input.repo.into(),
            recipe_commit: recipe_commit(input.recipe_dir),
            recipe_sha256: recipe_sha256(input.recipe_dir)?,
            cflags: input.cfg.nova.build.cflags.clone(),
            ldflags: input.cfg.nova.build.ldflags.clone(),
            compiler: compiler_version(r),
            sources: input.source_hashes.clone(),
            source_date_epoch: input.source_date_epoch,
        },
        services: if input.variant == Variant::Native {
            Services {
                names: r.service.iter().map(|s| s.name.clone()).collect(),
                runlevels: r.service.iter().map(|s| (s.name.clone(), s.runlevel.clone().unwrap_or_else(|| "default".into()))).collect(),
            }
        } else {
            Services::default()
        },
        users: r.user.clone(),
        groups: r.group.clone(),
    };
    let hooks = if input.variant == Variant::Native { resolved_hooks(r, input.vars)? } else { None };
    fs::create_dir_all(&input.cfg.paths.pkg_cache)?;
    let out = input.cfg.paths.pkg_cache.join(manifest.file_name());
    write_archive(
        &out,
        &manifest.to_toml()?,
        &files_to_string(&entries),
        hooks.as_deref(),
        d,
        &entries,
        input.source_date_epoch.max(0) as u64,
    )?;
    writeln!(log, ":: wrote {}", out.display())?;
    Ok(out)
}
