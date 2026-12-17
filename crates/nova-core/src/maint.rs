//! Maintenance queries: orphans, broken shared libraries, SONAME breakage,
//! leftover config files, health checks.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use nova_recipe::Dependency;

use crate::config::Config;
use crate::db::{Installed, Reason};
use crate::manifest::{FileType, Manifest};
use crate::util::join_under;

/// Packages installed as dependencies (or build deps with `build_deps`) that
/// nothing explicit needs anymore.
pub fn orphans(installed: &[Installed], build_deps: bool) -> Vec<&Installed> {
    let by_name = |n: &str| -> Vec<&Installed> {
        installed
            .iter()
            .filter(|i| i.name() == n || i.manifest.package.provides.iter().any(|p| p == n))
            .collect()
    };
    let mut needed: HashSet<&str> = HashSet::new();
    let mut stack: Vec<&Installed> = installed
        .iter()
        .filter(|i| i.state.reason == Reason::Explicit || (!build_deps && i.state.reason == Reason::Build))
        .collect();
    while let Some(i) = stack.pop() {
        if !needed.insert(&i.key) {
            continue;
        }
        for d in &i.manifest.dependencies.runtime {
            let Ok(d) = d.parse::<Dependency>() else { continue };
            stack.extend(by_name(&d.name));
        }
    }
    installed.iter().filter(|i| !needed.contains(i.key.as_str())).collect()
}

fn ld_so_conf_dirs(root: &Path, file: &Path, out: &mut Vec<String>, depth: u32) {
    if depth > 4 {
        return;
    }
    let Ok(text) = fs::read_to_string(file) else { return };
    for line in text.lines().map(|l| l.split('#').next().unwrap_or("").trim()).filter(|l| !l.is_empty()) {
        if let Some(pat) = line.strip_prefix("include ") {
            let pat = pat.trim();
            let full = if pat.starts_with('/') {
                format!("{}{pat}", root.display())
            } else {
                format!("{}/{pat}", file.parent().unwrap_or(root).display())
            };
            for p in glob::glob(&full).into_iter().flatten().flatten() {
                ld_so_conf_dirs(root, &p, out, depth + 1);
            }
        } else {
            out.push(line.trim_start_matches('/').to_owned());
        }
    }
}

/// A `DT_NEEDED` entry that cannot be resolved inside the root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingLib {
    pub package: String,
    pub file: String,
    pub needed: String,
}

/// Scan every ELF file owned by a package for unresolved libraries.
pub fn check_libs(root: &Path, installed: &[Installed]) -> Result<Vec<MissingLib>> {
    let mut extra = Vec::new();
    ld_so_conf_dirs(root, &root.join("etc/ld.so.conf"), &mut extra, 0);
    let mut out = Vec::new();
    for i in installed {
        // Programs below /opt load their own libraries themselves, without a
        // path in the ELF files (Firefox).
        let bundled: HashSet<&str> =
            i.files.iter().filter_map(|f| f.path.strip_prefix("opt/")?.rsplit_once('/').map(|(_, name)| name)).collect();
        // Plugins of a program may need a private library of the same package
        // that the program itself has loaded already (Discover's backends).
        let mut loaded_by_programs: HashSet<String> = HashSet::new();
        // Modules that need a library next to them, which their program
        // loads first (Wine's x86_64-unix/*.so need ntdll.so and win32u.so).
        let files: HashSet<&str> = i.files.iter().filter(|f| f.is_regular()).map(|f| f.path.as_str()).collect();
        let mut unresolved: Vec<(MissingLib, bool)> = Vec::new();
        for f in i.files.iter().filter(|f| f.is_regular()) {
            let p = join_under(root, &f.path)?;
            let Ok(bytes) = fs::read(&p) else { continue };
            if !bytes.starts_with(b"\x7fELF") {
                continue;
            }
            let Ok(elf) = goblin::elf::Elf::parse(&bytes) else { continue };
            if elf.libraries.is_empty() {
                continue;
            }
            let origin = f.path.rsplit_once('/').map_or("", |(d, _)| d);
            let mut dirs: Vec<String> = Vec::new();
            for rp in elf.runpaths.iter().chain(elf.rpaths.iter()) {
                for d in rp.split(':') {
                    dirs.push(d.replace("$ORIGIN", &format!("/{origin}")).replace("${ORIGIN}", &format!("/{origin}")).trim_start_matches('/').to_owned());
                }
            }
            if elf.is_64 {
                dirs.extend(["usr/lib", "usr/lib64", "lib", "lib64"].map(String::from));
            } else {
                dirs.extend(["usr/lib32", "lib32"].map(String::from));
            }
            dirs.extend(extra.iter().cloned());
            let program = elf.interpreter.is_some();
            for lib in &elf.libraries {
                let found = if lib.contains('/') {
                    join_under(root, lib).is_ok_and(|p| p.exists())
                } else {
                    dirs.iter().any(|d| root.join(d).join(lib).exists()) || (f.path.starts_with("opt/") && bundled.contains(lib))
                };
                if found && program {
                    loaded_by_programs.insert((*lib).to_owned());
                } else if !found && !program && !lib.contains('/') && files.contains(format!("{origin}/{lib}").as_str()) {
                    // a sibling of the module
                } else if !found && !program && !lib.contains('/') && files.iter().any(|p| p.strip_prefix(origin).and_then(|r| r.strip_prefix('/')).is_some_and(|r| r.ends_with(&format!("/{lib}")))) {
                    // below the module's directory: its program loads it by
                    // path first (OpenJDK's lib/*.so need lib/server/libjvm.so)
                } else if !found {
                    unresolved.push((MissingLib { package: i.name().to_owned(), file: f.path.clone(), needed: (*lib).to_owned() }, !program));
                }
            }
        }
        out.extend(unresolved.into_iter().filter(|(m, plugin)| !(*plugin && loaded_by_programs.contains(&m.needed))).map(|(m, _)| m));
    }
    Ok(out)
}

/// SONAMEs dropped by replacing `old` with `new`, and the installed packages
/// (other than those in `replacing`) that still need them.
pub fn soname_breakage(old: &Manifest, new: &Manifest, installed: &[Installed], replacing: &HashSet<String>) -> BTreeMap<String, Vec<String>> {
    let new_provides: BTreeSet<&String> = new.sonames.provides.iter().collect();
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for gone in old.sonames.provides.iter().filter(|s| !new_provides.contains(s)) {
        for i in installed {
            if replacing.contains(i.name()) || i.name() == old.package.name {
                continue;
            }
            if i.manifest.sonames.needs.iter().any(|n| n == gone) {
                out.entry(gone.clone()).or_default().push(i.name().to_owned());
            }
        }
    }
    out
}

/// Caches below /usr that triggers and programs write; not in any package.
const GENERATED: &[&str] = &[
    "**/__pycache__/**",
    "usr/lib/locale/locale-archive",
    "usr/lib/modules/*/modules.*",
    "usr/lib/udev/hwdb.bin",
    "usr/lib*/gio/modules/giomodule.cache",
    "usr/lib*/gdk-pixbuf-2.0/*/loaders.cache",
    "usr/share/applications/mimeinfo.cache",
    "usr/share/applications/intent.cache",
    "usr/share/fonts/**/fonts.dir",
    "usr/share/fonts/**/fonts.scale",
    "usr/share/glib-2.0/schemas/gschemas.compiled",
    "usr/share/icons/*/icon-theme.cache",
    "usr/share/info/dir",
    "usr/share/mime/**",
];

/// Files below `dirs` (relative to `root`) that no package owns and no
/// trigger generates. A directory without any owned or generated content is
/// reported once, with a trailing slash. Links are not followed.
pub fn unowned(root: &Path, installed: &[Installed], dirs: &[String]) -> Result<Vec<String>> {
    struct Ctx<'a> {
        root: &'a Path,
        owned: HashSet<&'a str>,
        generated: Vec<glob::Pattern>,
    }
    /// Findings below `rel`; `true` if nothing below it is known.
    fn walk(c: &Ctx<'_>, rel: &str, out: &mut Vec<String>) -> Result<bool> {
        let dir = c.root.join(rel);
        let mut entries: Vec<(String, bool)> = Vec::new();
        for e in fs::read_dir(&dir).with_context(|| format!("reading {}", dir.display()))? {
            let e = e?;
            entries.push((format!("{rel}/{}", e.file_name().to_string_lossy()), e.file_type()?.is_dir()));
        }
        entries.sort();
        let mut foreign = true;
        for (p, is_dir) in entries {
            let known = c.owned.contains(p.as_str()) || c.generated.iter().any(|g| g.matches(&p));
            if is_dir {
                let mut below = Vec::new();
                if walk(c, &p, &mut below)? && !known {
                    out.push(p + "/");
                    continue;
                }
                out.extend(below);
                foreign = false;
            } else if known {
                foreign = false;
            } else {
                out.push(p);
            }
        }
        Ok(foreign)
    }
    let c = Ctx {
        root,
        owned: installed.iter().flat_map(|i| i.files.iter().map(|f| f.path.as_str())).collect(),
        generated: GENERATED.iter().map(|g| glob::Pattern::new(g).expect("valid pattern")).collect(),
    };
    let mut out = Vec::new();
    for d in dirs {
        let rel = crate::util::normalize_rel(d).with_context(|| format!("invalid path {d}"))?;
        walk(&c, &rel, &mut out)?;
    }
    Ok(out)
}

/// `.novanew` / `.novasave` files below `<root>/etc`.
pub fn pending_configs(root: &Path) -> Vec<PathBuf> {
    fn walk(d: &Path, out: &mut Vec<PathBuf>) {
        let Ok(rd) = fs::read_dir(d) else { return };
        for e in rd.flatten() {
            let p = e.path();
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "novanew" || x == "novasave") {
                out.push(p);
            }
        }
    }
    let mut out = Vec::new();
    walk(&root.join("etc"), &mut out);
    out.sort();
    out
}

/// One `nova doctor` finding.
#[derive(Debug, Clone)]
pub struct Finding {
    pub ok: bool,
    pub check: &'static str,
    pub detail: String,
}

/// Health checks (docs/nova-cli.md `nova doctor`).
pub fn doctor(cfg: &Config) -> Vec<Finding> {
    let mut f = Vec::new();
    let mut push = |ok: bool, check: &'static str, detail: String| f.push(Finding { ok, check, detail });

    push(!cfg.paths.journal.exists(), "journal", if cfg.paths.journal.exists() { "interrupted transaction, run `nova recover`".into() } else { "no interrupted transaction".into() });

    let db = crate::db::Db::new(&cfg.paths.db);
    let installed = match db.load_all() {
        Ok(i) => {
            push(true, "database", format!("{} packages", i.len()));
            i
        }
        Err(e) => {
            push(false, "database", format!("{e:#}"));
            vec![]
        }
    };
    let leftovers: Vec<String> = installed
        .iter()
        .filter(|i| cfg.paths.db.join(&i.key).join("files.prev").exists())
        .map(|i| i.key.clone())
        .collect();
    push(leftovers.is_empty(), "db leftovers", if leftovers.is_empty() { "none".into() } else { format!("files.prev of {}", leftovers.join(", ")) });

    let missing: Vec<String> = installed
        .iter()
        .filter(|i| !cfg.paths.pkg_cache.join(i.manifest.file_name()).is_file())
        .map(|i| format!("{} {}", i.name(), i.manifest.full_version()))
        .collect();
    push(missing.is_empty(), "cache guarantee", if missing.is_empty() { "every installed version is cached".into() } else { format!("not cached (no rollback without rebuild): {}", missing.join(", ")) });

    let mut broken = Vec::new();
    for i in &installed {
        for e in i.files.iter().filter(|e| e.ty == FileType::Link) {
            if let Ok(p) = join_under(&cfg.paths.root, &e.path) {
                let target = if e.data.starts_with('/') { cfg.paths.root.join(e.data.trim_start_matches('/')) } else { p.parent().unwrap_or(&p).join(&e.data) };
                if fs::symlink_metadata(&p).is_ok() && !target.exists() {
                    broken.push(format!("/{} -> {} ({})", e.path, e.data, i.name()));
                }
            }
        }
    }
    push(broken.is_empty(), "symlinks", if broken.is_empty() { "no broken package symlinks".into() } else { broken.join("; ") });

    for r in &cfg.nova.repo {
        let p = crate::repo::repo_paths(cfg, &r.name);
        if !p.checkout.is_dir() {
            push(false, "repository", format!("{}: never synced, run `nova sync`", r.name));
        } else if let Some(w) = crate::repo::is_stale(cfg, r) {
            push(false, "repository", w);
        } else {
            push(true, "repository", format!("{}: heartbeat fresh", r.name));
        }
    }

    // Without a reboot after a panic GRUB never gets to start the old kernel.
    if installed.iter().any(|i| crate::bootstate::kver_of(&i.files).is_some()) {
        let file = crate::bootstate::CMDLINE_FILE;
        let cmdline = fs::read_to_string(cfg.paths.root.join(file)).unwrap_or_default();
        let ok = crate::bootstate::reboots_on_panic(&cmdline);
        push(ok, "kernel fallback", if ok { "the kernel reboots after a panic".into() } else { format!("no `panic=10` in /{file}: after a panic the machine hangs instead of starting the old kernel; add it and run `nova kernel regenerate`") });
    }

    let pend = pending_configs(&cfg.paths.root);
    push(pend.is_empty(), "config files", if pend.is_empty() { "no .novanew/.novasave".into() } else { format!("{} pending, run `nova config-diff`", pend.len()) });
    f
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::State;

    fn pkg(name: &str, reason: Reason, deps: &[&str], provides: &[&str], needs: &[&str]) -> Installed {
        let m = format!(
            "format_version = 1\n[package]\nname = \"{name}\"\nepoch = 0\nversion = \"1\"\nrelease = 1\narch = \"x86_64\"\ndescription = \"d\"\nlicense = [\"MIT\"]\norigin = \"source\"\ninstallonly = false\ninstalled_size = 0\n\
             [dependencies]\nruntime = {deps:?}\n[sonames]\nprovides = {provides:?}\nneeds = {needs:?}\n\
             [build]\ndate = 2026-01-01T00:00:00Z\nhost = \"favor\"\nnova_version = \"0.1.0\"\nrepo = \"t\"\nrecipe_sha256 = \"x\"\ncflags = \"\"\nldflags = \"\"\ncompiler = \"gcc\"\nsources = []\nsource_date_epoch = 0\n"
        );
        Installed {
            key: name.into(),
            manifest: Manifest::from_toml(&m).unwrap(),
            files: vec![],
            hooks: None,
            state: State {
                reason,
                installed_at: "2026-01-01T00:00:00Z".parse().unwrap(),
                transaction: 1,
                options: Default::default(),
                cli_options: Default::default(),
                stage: None,
                origin: crate::manifest::Origin::Source,
                pinned: false,
                repo: "t".into(),
            },
        }
    }

    /// A program with a private library (RUNPATH), a plugin that needs that
    /// library without a RUNPATH of its own, one that needs a library next to
    /// it, and one that needs a library no program of the package loads.
    #[test]
    fn plugins_may_use_the_private_library_of_their_program() {
        let root = tempfile::tempdir().unwrap();
        let r = root.path();
        let cc = |args: &[&str]| assert!(std::process::Command::new("cc").args(args).current_dir(r).status().unwrap().success());
        std::fs::create_dir_all(r.join("usr/lib/app/plugins")).unwrap();
        std::fs::create_dir_all(r.join("usr/bin")).unwrap();
        std::fs::write(r.join("c.c"), "int common(void) { return 1; }\n").unwrap();
        std::fs::write(r.join("o.c"), "int other(void) { return 2; }\n").unwrap();
        std::fs::write(r.join("p.c"), "int common(void); int plugin(void) { return common(); }\n").unwrap();
        std::fs::write(r.join("q.c"), "int other(void); int plugin2(void) { return other(); }\n").unwrap();
        std::fs::write(r.join("m.c"), "int common(void); int main(void) { return common() - 1; }\n").unwrap();
        std::fs::write(r.join("s.c"), "int common(void); int sibling(void) { return common(); }\n").unwrap();
        cc(&["-shared", "-fPIC", "-o", "usr/lib/app/libcommon.so", "c.c"]);
        cc(&["-shared", "-fPIC", "-o", "libother.so", "o.c"]);
        cc(&["-shared", "-fPIC", "-o", "usr/lib/app/plugins/p.so", "p.c", "-Lusr/lib/app", "-lcommon"]);
        cc(&["-shared", "-fPIC", "-o", "usr/lib/app/plugins/q.so", "q.c", "-L.", "-lother"]);
        // needs a library of the same directory, without a RUNPATH
        cc(&["-shared", "-fPIC", "-o", "usr/lib/app/plugins/core.so", "c.c"]);
        cc(&["-shared", "-fPIC", "-o", "usr/lib/app/plugins/s.so", "s.c", "-Lusr/lib/app/plugins", "-l:core.so"]);
        cc(&["-o", "usr/bin/app", "m.c", "-Lusr/lib/app", "-lcommon", "-Wl,-rpath,/usr/lib/app"]);
        std::fs::write(r.join("usr/lib/libc.so.6"), "").unwrap();
        let mut i = pkg("app", Reason::Explicit, &[], &[], &[]);
        for path in ["usr/bin/app", "usr/lib/app/libcommon.so", "usr/lib/app/plugins/p.so", "usr/lib/app/plugins/q.so", "usr/lib/app/plugins/core.so", "usr/lib/app/plugins/s.so"] {
            i.files.push(crate::manifest::FileEntry { ty: crate::manifest::FileType::File, path: path.into(), mode: 0o755, owner: "0".into(), group: "0".into(), size: 0, data: "x".into() });
        }
        let missing = check_libs(r, &[i]).unwrap();
        let missing: Vec<_> = missing.iter().map(|m| (m.file.as_str(), m.needed.as_str())).collect();
        assert_eq!(missing, [("usr/lib/app/plugins/q.so", "libother.so")]);
    }

    /// OpenJDK: java loads lib/server/libjvm.so by path; the modules in lib/
    /// need it without a RUNPATH to it. A library elsewhere still counts as missing.
    #[test]
    fn modules_may_use_a_library_below_their_directory() {
        let root = tempfile::tempdir().unwrap();
        let r = root.path();
        let cc = |args: &[&str]| assert!(std::process::Command::new("cc").args(args).current_dir(r).status().unwrap().success());
        std::fs::create_dir_all(r.join("usr/lib/jvm/j/lib/server")).unwrap();
        std::fs::create_dir_all(r.join("usr/lib/jvm/j/other")).unwrap();
        std::fs::write(r.join("v.c"), "int jvm(void) { return 1; }\n").unwrap();
        std::fs::write(r.join("z.c"), "int jvm(void); int zip(void) { return jvm(); }\n").unwrap();
        cc(&["-shared", "-fPIC", "-Wl,-soname,libjvm.so", "-o", "usr/lib/jvm/j/lib/server/libjvm.so", "v.c"]);
        cc(&["-shared", "-fPIC", "-o", "usr/lib/jvm/j/lib/libzip.so", "z.c", "-Lusr/lib/jvm/j/lib/server", "-ljvm"]);
        cc(&["-shared", "-fPIC", "-o", "usr/lib/jvm/j/other/libx.so", "z.c", "-Lusr/lib/jvm/j/lib/server", "-ljvm"]);
        std::fs::write(r.join("usr/lib/libc.so.6"), "").unwrap();
        let mut i = pkg("jdk", Reason::Explicit, &[], &[], &[]);
        for path in ["usr/lib/jvm/j/lib/server/libjvm.so", "usr/lib/jvm/j/lib/libzip.so", "usr/lib/jvm/j/other/libx.so"] {
            i.files.push(crate::manifest::FileEntry { ty: crate::manifest::FileType::File, path: path.into(), mode: 0o755, owner: "0".into(), group: "0".into(), size: 0, data: "x".into() });
        }
        let missing = check_libs(r, &[i]).unwrap();
        let missing: Vec<_> = missing.iter().map(|m| (m.file.as_str(), m.needed.as_str())).collect();
        assert_eq!(missing, [("usr/lib/jvm/j/other/libx.so", "libjvm.so")]);
    }

    #[test]
    fn orphan_detection() {
        let all = vec![
            pkg("app", Reason::Explicit, &["libfoo>=1"], &[], &[]),
            pkg("libfoo", Reason::Dependency, &["libbar"], &[], &[]),
            pkg("libbar", Reason::Dependency, &[], &[], &[]),
            pkg("old-dep", Reason::Dependency, &[], &[], &[]),
            pkg("meson", Reason::Build, &[], &[], &[]),
        ];
        let names = |v: Vec<&Installed>| v.iter().map(|i| i.name().to_owned()).collect::<Vec<_>>();
        assert_eq!(names(orphans(&all, false)), ["old-dep"]);
        assert_eq!(names(orphans(&all, true)), ["old-dep", "meson"]);
    }

    #[test]
    fn soname_changes() {
        let old = pkg("openssl", Reason::Explicit, &[], &["libssl.so.3", "libcrypto.so.3"], &[]);
        let new = pkg("openssl", Reason::Explicit, &[], &["libssl.so.4", "libcrypto.so.4"], &[]);
        let installed = vec![
            old.clone(),
            pkg("curl", Reason::Explicit, &[], &[], &["libssl.so.3", "libc.so.6"]),
            pkg("python", Reason::Explicit, &[], &[], &["libcrypto.so.3"]),
        ];
        let b = soname_breakage(&old.manifest, &new.manifest, &installed, &HashSet::new());
        assert_eq!(b["libssl.so.3"], ["curl"]);
        assert_eq!(b["libcrypto.so.3"], ["python"]);
        // rebuilt in the same transaction → not broken
        let same_tx: HashSet<String> = ["curl".to_owned(), "python".to_owned()].into();
        assert!(soname_breakage(&old.manifest, &new.manifest, &installed, &same_tx).is_empty());
        assert!(soname_breakage(&old.manifest, &old.manifest, &installed, &HashSet::new()).is_empty());
    }
}
