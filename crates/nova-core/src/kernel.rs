//! `build.system = "kernel"` (docs/kernel-and-boot.md §2.2).
//!
//! The configure/build/install commands run in the sandbox like every other
//! build system ([`plan`]). Config fragments come from the target root and
//! are copied into the build tree first ([`stage_fragments`]); after the
//! sandboxed steps, [`finish`] installs the headers for out-of-tree modules
//! (`usr/lib/modules/<kver>/build`, the file selection of Arch Linux's
//! `linux-headers`) and reports fragment options `olddefconfig` dropped.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use nova_recipe::Recipe;

/// Directory (inside the kernel tree) that holds the copied fragments.
pub const FRAGMENT_DIR: &str = ".nova-config.d";

/// Kernel release string: `6.18.4-favor`; a `x.y` version is `x.y.0`.
pub fn kver(recipe: &Recipe) -> String {
    let v = &recipe.package.version;
    let base = if v.split('.').count() == 2 { format!("{v}.0") } else { v.clone() };
    format!("{base}{}", recipe.build.localversion.as_deref().unwrap_or(""))
}

/// The fragment directories of `root`, in merge order: `config.d/`, and for
/// `*-lts` kernels also `config-lts.d/`.
fn fragment_dirs(root: &Path, package: &str) -> Vec<PathBuf> {
    let base = root.join("etc/nova/kernel");
    let mut dirs = vec![base.join("config.d")];
    if package.ends_with("-lts") {
        dirs.push(base.join("config-lts.d"));
    }
    dirs
}

/// The `*.config` fragments for `package`, in merge order.
fn fragments(root: &Path, package: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for dir in fragment_dirs(root, package) {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        let mut names: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "config") && p.is_file())
            .collect();
        names.sort();
        found.extend(names);
    }
    found
}

/// An option set by the fragments (`nova kernel config`).
#[derive(Debug, PartialEq)]
pub struct FragmentOption {
    pub name: String,
    /// `n` for "is not set".
    pub value: String,
    /// The fragment that decides.
    pub file: PathBuf,
    /// Value in the kernel that is compared, if it is readable.
    pub built: Option<String>,
}

/// What the fragments set for `package`; the last one wins. `built_config` is
/// the `/boot/config-<kver>` to compare with.
pub fn effective_fragments(root: &Path, package: &str, built_config: Option<&Path>) -> Result<Vec<FragmentOption>> {
    let built = built_config.and_then(|p| fs::read_to_string(p).ok()).map(|t| parse_config(&t));
    let mut out: BTreeMap<String, FragmentOption> = BTreeMap::new();
    for file in fragments(root, package) {
        for (name, value) in parse_config(&fs::read_to_string(&file)?) {
            let built = built.as_ref().map(|b| b.get(&name).cloned().unwrap_or_else(|| "n".into()));
            out.insert(name.clone(), FragmentOption { name, value, file: file.clone(), built });
        }
    }
    Ok(out.into_values().collect())
}

/// Copy the `*.config` fragments of the target root into
/// `<builddir>/.nova-config.d/` (lexical order per directory, kept by a
/// numeric prefix) and return their file names in merge order.
pub fn stage_fragments(root: &Path, recipe: &Recipe, builddir: &Path) -> Result<Vec<String>> {
    let found = fragments(root, &recipe.package.name);
    if found.is_empty() {
        return Ok(Vec::new());
    }
    let dst = builddir.join(FRAGMENT_DIR);
    fs::create_dir_all(&dst)?;
    let mut out = Vec::new();
    for (i, src) in found.iter().enumerate() {
        let name = format!("{i:03}-{}", src.file_name().expect("file").to_string_lossy());
        fs::copy(src, dst.join(&name)).with_context(|| format!("copying {}", src.display()))?;
        out.push(name);
    }
    Ok(out)
}

/// Standard steps: (phase index, argv). `destdir`/`filesdir` are sandbox
/// paths, `fragments` the names returned by [`stage_fragments`].
pub fn plan(recipe: &Recipe, destdir: &str, filesdir: &str, fragments: &[String], jobs: u32, epoch: i64) -> Result<Vec<(nova_recipe::schema::Phase, Vec<String>)>> {
    use nova_recipe::schema::Phase;
    let b = &recipe.build;
    let Some(config) = &b.config else { bail!("build.system = \"kernel\" needs `build.config`") };
    let kver = kver(recipe);
    let make = |targets: &[&str]| -> Vec<String> {
        let mut v = vec![
            "make".to_owned(),
            format!("-j{jobs}"),
            format!("LOCALVERSION={}", b.localversion.as_deref().unwrap_or("")),
            "KBUILD_BUILD_USER=nova".into(),
            "KBUILD_BUILD_HOST=favor".into(),
            format!("KBUILD_BUILD_TIMESTAMP=@{epoch}"),
        ];
        v.extend(b.make_args.iter().cloned());
        v.extend(targets.iter().map(|t| (*t).to_owned()));
        v
    };
    let mut steps = vec![
        (Phase::Prepare, vec!["make".into(), "mrproper".into()]),
        (Phase::Configure, vec!["cp".into(), format!("{filesdir}/{config}"), ".config".into()]),
    ];
    if !fragments.is_empty() {
        let mut m = vec!["scripts/kconfig/merge_config.sh".to_owned(), "-m".into(), ".config".into()];
        m.extend(fragments.iter().map(|f| format!("{FRAGMENT_DIR}/{f}")));
        steps.push((Phase::Configure, m));
    }
    steps.push((Phase::Configure, make(&["olddefconfig"])));
    steps.push((Phase::Build, make(&["bzImage", "modules"])));
    let mut mi = make(&["modules_install"]);
    mi.insert(mi.len() - 1, format!("INSTALL_MOD_PATH={destdir}/usr"));
    mi.insert(mi.len() - 1, "INSTALL_MOD_STRIP=1".into());
    steps.push((Phase::Install, mi));
    for (src, dst) in [("arch/x86/boot/bzImage", "vmlinuz"), ("System.map", "System.map"), (".config", "config")] {
        steps.push((Phase::Install, vec!["install".into(), "-Dm644".into(), src.into(), format!("{destdir}/boot/{dst}-{kver}")]));
    }
    Ok(steps)
}

/// Host-side work after the sandboxed steps: check the kernel release,
/// install the `build/` headers, report dropped fragment options.
pub fn finish(recipe: &Recipe, builddir: &Path, destdir: &Path, log: &mut dyn Write, out: &mut dyn Write) -> Result<()> {
    let kver = kver(recipe);
    let release = fs::read_to_string(builddir.join("include/config/kernel.release")).context("reading include/config/kernel.release")?;
    if release.trim() != kver {
        bail!("kernel release is `{}`, expected `{kver}` (version + build.localversion)", release.trim());
    }
    let moddir = destdir.join("usr/lib/modules").join(&kver);
    for l in ["build", "source"] {
        let p = moddir.join(l);
        if fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink()) {
            fs::remove_file(&p)?;
        }
    }
    install_headers(builddir, &moddir.join("build"))?;
    writeln!(log, ":: installed headers to usr/lib/modules/{kver}/build")?;
    for w in dropped_options(builddir)? {
        writeln!(out, "warning: {w}")?;
        writeln!(log, "warning: {w}")?;
    }
    Ok(())
}

/// `CONFIG_X` → value; `# CONFIG_X is not set` → `n`.
fn parse_config(text: &str) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("# ").and_then(|r| r.strip_suffix(" is not set")) {
            if rest.starts_with("CONFIG_") {
                m.insert(rest.to_owned(), "n".to_owned());
            }
        } else if let Some((k, v)) = line.split_once('=') {
            if k.starts_with("CONFIG_") {
                m.insert(k.to_owned(), v.to_owned());
            }
        }
    }
    m
}

/// Fragment options whose value is not in the final `.config`.
fn dropped_options(builddir: &Path) -> Result<Vec<String>> {
    let dir = builddir.join(FRAGMENT_DIR);
    let Ok(rd) = fs::read_dir(&dir) else { return Ok(Vec::new()) };
    let fin = parse_config(&fs::read_to_string(builddir.join(".config"))?);
    let mut names: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    names.sort();
    let mut out = Vec::new();
    for f in names {
        // Strip the ordering prefix ("003-") again for the message.
        let shown = f.file_name().expect("file").to_string_lossy().split_once('-').map_or_else(String::new, |(_, n)| n.to_owned());
        for (k, want) in parse_config(&fs::read_to_string(&f)?) {
            let got = fin.get(&k).map_or("n", String::as_str);
            if got != want {
                out.push(format!("{k}={want} from {shown} was dropped (now {k}={got})"));
            }
        }
    }
    Ok(out)
}

/// Copy a file, keeping its mode; parents are created.
fn copy_file(src: &Path, dst: &Path) -> Result<()> {
    if let Some(p) = dst.parent() {
        fs::create_dir_all(p)?;
    }
    fs::copy(src, dst).with_context(|| format!("copying {}", src.display()))?;
    Ok(())
}

/// Copy a tree; symlinks stay symlinks.
fn copy_tree(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for e in fs::read_dir(src).with_context(|| format!("reading {}", src.display()))? {
        let e = e?;
        let (s, d) = (e.path(), dst.join(e.file_name()));
        let ft = e.file_type()?;
        if ft.is_symlink() {
            let _ = fs::remove_file(&d);
            symlink(fs::read_link(&s)?, &d)?;
        } else if ft.is_dir() {
            copy_tree(&s, &d)?;
        } else {
            copy_file(&s, &d)?;
        }
    }
    Ok(())
}

/// Every file below `dir` (relative paths), skipping `skip` directories.
fn walk(dir: &Path, rel: &Path, skip: &dyn Fn(&Path) -> bool, out: &mut Vec<PathBuf>) -> Result<()> {
    for e in fs::read_dir(dir)? {
        let e = e?;
        let r = rel.join(e.file_name());
        let ft = e.file_type()?;
        if ft.is_dir() {
            if !skip(&r) {
                walk(&e.path(), &r, skip, out)?;
            }
        } else {
            out.push(r);
        }
    }
    Ok(())
}

/// The headers and build files needed to build out-of-tree modules.
fn install_headers(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for f in [".config", "Makefile", "Module.symvers", "System.map", "kernel/Makefile", "arch/x86/Makefile",
              "arch/x86/kernel/asm-offsets.s", "tools/objtool/objtool", "tools/bpf/resolve_btfids/resolve_btfids"] {
        if src.join(f).is_file() {
            copy_file(&src.join(f), &dst.join(f))?;
        }
    }
    for d in ["scripts", "include", "arch/x86/include"] {
        copy_tree(&src.join(d), &dst.join(d))?;
    }
    for pat in ["localversion*", "drivers/md/*.h", "net/mac80211/*.h", "drivers/media/i2c/msp3400-driver.h",
                "drivers/media/usb/dvb-usb/*.h", "drivers/media/dvb-frontends/*.h", "drivers/media/tuners/*.h",
                "drivers/iio/common/hid-sensors/*.h"] {
        for p in glob::glob(&src.join(pat).to_string_lossy())?.flatten() {
            if p.is_file() {
                copy_file(&p, &dst.join(p.strip_prefix(src)?))?;
            }
        }
    }
    // Every Kconfig file, except other architectures and the docs.
    let skip = |r: &Path| {
        r == Path::new("Documentation")
            || r == Path::new(FRAGMENT_DIR)
            || (r.parent() == Some(Path::new("arch")) && r != Path::new("arch/x86"))
    };
    let mut all = Vec::new();
    walk(src, Path::new(""), &skip, &mut all)?;
    for r in all.iter().filter(|r| r.file_name().is_some_and(|n| n.to_string_lossy().starts_with("Kconfig"))) {
        copy_file(&src.join(r), &dst.join(r))?;
    }
    // Object files and dangling links are not needed.
    let mut copied = Vec::new();
    walk(dst, Path::new(""), &|_| false, &mut copied)?;
    for r in copied {
        let p = dst.join(&r);
        let m = fs::symlink_metadata(&p)?;
        let dangling = m.file_type().is_symlink() && fs::metadata(&p).is_err();
        if dangling || r.extension().is_some_and(|x| x == "o") {
            fs::remove_file(&p)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recipe(version: &str, name: &str) -> Recipe {
        let text = format!(
            "[package]\nname = \"{name}\"\nversion = \"{version}\"\nrelease = 1\ndescription = \"x\"\nlicense = \"GPL-2.0-only\"\ninstallonly = true\n\
             [[source]]\nurl = \"https://e.org/linux.tar.xz\"\nsha256 = \"{}\"\n[build]\nsystem = \"kernel\"\nconfig = \"config-x86_64\"\nlocalversion = \"-favor\"\n",
            "0".repeat(64)
        );
        nova_recipe::parse_recipe(&text).unwrap()
    }

    #[test]
    fn kernel_release_string() {
        assert_eq!(kver(&recipe("6.18.4", "linux")), "6.18.4-favor");
        assert_eq!(kver(&recipe("6.19", "linux")), "6.19.0-favor");
    }

    #[test]
    fn steps_merge_fragments_and_install_versioned_files() {
        let r = recipe("6.18.4", "linux");
        let steps = plan(&r, "/build/dest", "/build/files", &["000-50-local.config".into()], 8, 1700000000).unwrap();
        let cmds: Vec<String> = steps.iter().map(|(_, a)| a.join(" ")).collect();
        assert_eq!(cmds[0], "make mrproper");
        assert_eq!(cmds[1], "cp /build/files/config-x86_64 .config");
        assert_eq!(cmds[2], "scripts/kconfig/merge_config.sh -m .config .nova-config.d/000-50-local.config");
        assert!(cmds[3].ends_with("olddefconfig") && cmds[3].contains("LOCALVERSION=-favor"));
        assert!(cmds[4].contains("KBUILD_BUILD_TIMESTAMP=@1700000000") && cmds[4].ends_with("bzImage modules"));
        assert!(cmds[5].contains("INSTALL_MOD_PATH=/build/dest/usr INSTALL_MOD_STRIP=1 modules_install"));
        assert!(cmds.iter().any(|c| c == "install -Dm644 arch/x86/boot/bzImage /build/dest/boot/vmlinuz-6.18.4-favor"));
        let none = plan(&r, "/build/dest", "/build/files", &[], 8, 0).unwrap();
        assert!(!none.iter().any(|(_, a)| a[0].contains("merge_config")));
    }

    #[test]
    fn fragments_are_staged_in_order_and_dropped_options_reported() {
        let t = std::env::temp_dir().join(format!("nova-kernel-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&t);
        let root = t.join("root");
        let tree = t.join("linux");
        fs::create_dir_all(root.join("etc/nova/kernel/config.d")).unwrap();
        fs::create_dir_all(root.join("etc/nova/kernel/config-lts.d")).unwrap();
        fs::create_dir_all(&tree).unwrap();
        fs::write(root.join("etc/nova/kernel/config.d/50-local.config"), "CONFIG_FOO=y\n# CONFIG_BAR is not set\n").unwrap();
        fs::write(root.join("etc/nova/kernel/config.d/10-base.config"), "CONFIG_BAZ=m\n").unwrap();
        fs::write(root.join("etc/nova/kernel/config.d/README"), "x").unwrap();
        fs::write(root.join("etc/nova/kernel/config-lts.d/90-lts.config"), "CONFIG_LTS=y\n").unwrap();

        let names = stage_fragments(&root, &recipe("6.18.4", "linux"), &tree).unwrap();
        assert_eq!(names, ["000-10-base.config", "001-50-local.config"]);
        let lts = t.join("linux-lts");
        fs::create_dir_all(&lts).unwrap();
        assert_eq!(stage_fragments(&root, &recipe("6.12.31", "linux-lts"), &lts).unwrap().len(), 3);

        fs::write(root.join("etc/nova/kernel/config.d/60-more.config"), "CONFIG_BAZ=y\n").unwrap();
        fs::write(t.join("built"), "CONFIG_FOO=y\nCONFIG_BAR=m\n").unwrap();
        let e = effective_fragments(&root, "linux", Some(&t.join("built"))).unwrap();
        let short: Vec<_> = e.iter().map(|o| (o.name.as_str(), o.value.as_str(), o.built.as_deref().unwrap())).collect();
        assert_eq!(short, [("CONFIG_BAR", "n", "m"), ("CONFIG_BAZ", "y", "n"), ("CONFIG_FOO", "y", "y")]);
        assert!(e[1].file.ends_with("60-more.config"), "the last fragment wins");
        assert_eq!(effective_fragments(&root, "linux-lts", None).unwrap().len(), 4);

        fs::write(tree.join(".config"), "CONFIG_FOO=y\nCONFIG_BAR=y\n# CONFIG_BAZ is not set\n").unwrap();
        let d = dropped_options(&tree).unwrap();
        assert_eq!(d, [
            "CONFIG_BAZ=m from 10-base.config was dropped (now CONFIG_BAZ=n)",
            "CONFIG_BAR=n from 50-local.config was dropped (now CONFIG_BAR=y)",
        ]);
        fs::remove_dir_all(&t).unwrap();
    }
}
