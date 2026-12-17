//! Build phase: standard steps per build system, `[[build.steps]]`, and the
//! bubblewrap sandbox (docs/package-format.md §4).

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use nova_recipe::schema::{BuildSystem, Compiler, Phase, Step, StepMode};
use nova_recipe::vars::{BuildEnv, Vars};
use nova_recipe::{Recipe, RecipeEntry};

use crate::config::{Config, KeepBuildDir};
use crate::error::fail;
use crate::extract;
use crate::fetch::{self, FetchContext};
use crate::manifest::Origin;
use crate::options::{OptionSet, condition_holds};
use crate::package::{self, PackageInput};
use crate::util;

/// Native x86_64 build or the additional 32-bit `<name>-32` build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variant {
    Native,
    Multilib,
}

impl Variant {
    pub fn package_name(self, base: &str) -> String {
        match self {
            Variant::Native => base.to_owned(),
            Variant::Multilib => format!("{base}-32"),
        }
    }
}

/// Paths as seen inside the sandbox.
pub const SB_SRC: &str = "/build/src";
pub const SB_DEST: &str = "/build/dest";
pub const SB_HOME: &str = "/build/home";
pub const SB_FILES: &str = "/build/files";

/// One command to run in the sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cmd {
    pub phase: Phase,
    pub argv: Vec<String>,
    /// Working directory inside the sandbox.
    pub cwd: String,
    pub env: BTreeMap<String, String>,
    /// Network access (only `fetch_deps` steps).
    pub net: bool,
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| (*x).to_owned()).collect()
}

/// Inputs for [`plan_steps`].
pub struct StepPlan<'a> {
    pub recipe: &'a Recipe,
    pub options: &'a OptionSet,
    pub variant: Variant,
    /// Variables with sandbox paths.
    pub vars: &'a Vars,
    pub run_checks: bool,
    pub jobs: u32,
    /// SOURCE_DATE_EPOCH (kernel: KBUILD_BUILD_TIMESTAMP).
    pub epoch: i64,
    /// kernel: staged config fragments (`kernel::stage_fragments`).
    pub kernel_fragments: &'a [String],
}

/// Compute every command of the build, in order.
pub fn plan_steps(p: &StepPlan<'_>) -> Result<Vec<Cmd>> {
    let r = p.recipe;
    let b = &r.build;
    let v = p.vars;
    let sub = |x: &str| v.substitute(x).map_err(anyhow::Error::from);
    let subs = |xs: &[String]| xs.iter().map(|x| sub(x)).collect::<Result<Vec<_>>>();
    let builddir = v.get("builddir").unwrap_or(SB_SRC).to_owned();
    let ml = p.variant == Variant::Multilib;
    let jobs = if b.parallel { p.jobs } else { 1 };

    // Option arguments for a given arg family.
    let opt_args = |pick: fn(&nova_recipe::schema::OptionDef) -> &nova_recipe::schema::OnOff| {
        let mut out = Vec::new();
        for (name, def) in &r.options {
            let oo = pick(def);
            out.extend(if p.options.get(name).copied().unwrap_or(false) { &oo.on } else { &oo.off }.iter().cloned());
        }
        out
    };
    let ml_args = |pick: fn(&nova_recipe::schema::Multilib) -> &Vec<String>| -> Vec<String> {
        match (&r.multilib, ml) {
            (Some(m), true) => pick(m).clone(),
            _ => Vec::new(),
        }
    };

    let mut std: BTreeMap<u8, Vec<Vec<String>>> = BTreeMap::new();
    let mut std_env = BTreeMap::new();
    let mut std_cwd = builddir.clone();
    let mut fetch_cmds: Vec<Vec<String>> = Vec::new();
    for m in subs(&b.cargo_fetch)? {
        fetch_cmds.push(s(&["cargo", "fetch", "--locked", "--manifest-path", &m]));
    }
    let phase_idx = |ph: Phase| ph as u8;
    let mut put = |ph: Phase, argv: Vec<String>| std.entry(phase_idx(ph)).or_default().push(argv);

    match b.system {
        BuildSystem::Autotools => {
            let mut conf = vec![if b.out_of_tree { "../configure" } else { "./configure" }.to_owned()];
            conf.extend(s(&["--prefix=/usr", "--sysconfdir=/etc", "--localstatedir=/var"]));
            conf.push(format!("--libdir={}", v.get("libdir").unwrap_or("/usr/lib")));
            let chost = v.get("chost").unwrap_or("x86_64-pc-linux-gnu");
            conf.push(format!("--build={}", v.get("build_triplet").unwrap_or(chost)));
            conf.push(format!("--host={chost}"));
            if !b.static_libs {
                conf.push("--disable-static".into());
            }
            conf.extend(subs(&b.configure_args)?);
            conf.extend(subs(&opt_args(|o| &o.configure_args))?);
            conf.extend(subs(&ml_args(|m| &m.configure_args))?);
            if b.out_of_tree {
                std_cwd = format!("{builddir}/build");
                put(Phase::Prepare, s(&["mkdir", "-p", "build"]));
            }
            put(Phase::Configure, conf);
            let mut mk = vec!["make".to_owned(), format!("-j{jobs}")];
            mk.extend(subs(&b.make_args)?);
            mk.extend(subs(&opt_args(|o| &o.make_args))?);
            mk.extend(subs(&ml_args(|m| &m.make_args))?);
            put(Phase::Build, mk);
            put(Phase::Check, s(&["make", "check"]));
            let mut inst = s(&["make", &format!("DESTDIR={SB_DEST}"), "install"]);
            inst.extend(subs(&b.install_args)?);
            put(Phase::Install, inst);
        }
        BuildSystem::Cmake => {
            let mut conf = s(&[
                "cmake", "-S", ".", "-B", "build", "-G", "Ninja", "-DCMAKE_INSTALL_PREFIX=/usr",
                "-DCMAKE_BUILD_TYPE=None", "-DBUILD_SHARED_LIBS=ON",
            ]);
            conf.push(format!("-DCMAKE_INSTALL_LIBDIR={}", if ml { "lib32" } else { "lib" }));
            conf.extend(subs(&b.cmake_args)?);
            conf.extend(subs(&opt_args(|o| &o.cmake_args))?);
            conf.extend(subs(&ml_args(|m| &m.cmake_args))?);
            put(Phase::Configure, conf);
            put(Phase::Build, vec!["cmake".into(), "--build".into(), "build".into(), "-j".into(), jobs.to_string()]);
            put(Phase::Check, s(&["ctest", "--test-dir", "build", "--output-on-failure"]));
            put(Phase::Install, s(&["env", &format!("DESTDIR={SB_DEST}"), "cmake", "--install", "build"]));
        }
        BuildSystem::Meson => {
            let mut conf = s(&[
                "meson", "setup", "build", "--prefix=/usr", "--buildtype=plain", "--wrap-mode=nodownload",
                "-Db_pie=true",
            ]);
            conf.push(format!("--libdir={}", if ml { "lib32" } else { "lib" }));
            conf.extend(subs(&b.meson_args)?);
            conf.extend(subs(&opt_args(|o| &o.meson_args))?);
            conf.extend(subs(&ml_args(|m| &m.meson_args))?);
            put(Phase::Configure, conf);
            put(Phase::Build, vec!["meson".into(), "compile".into(), "-C".into(), "build".into(), "-j".into(), jobs.to_string()]);
            put(Phase::Check, s(&["meson", "test", "-C", "build", "--print-errorlogs"]));
            put(Phase::Install, s(&["meson", "install", "-C", "build", "--destdir", SB_DEST]));
        }
        BuildSystem::Make => {
            // Without configure, multilib settings are make variables
            // (lib=lib32, CC="gcc -m32") that the install needs as well.
            let ml_make = subs(&ml_args(|m| &m.make_args))?;
            let mut mk = vec!["make".to_owned(), format!("-j{jobs}")];
            mk.extend(subs(&b.make_args)?);
            mk.extend(subs(&opt_args(|o| &o.make_args))?);
            mk.extend(ml_make.iter().cloned());
            put(Phase::Build, mk);
            put(Phase::Check, s(&["make", "check"]));
            let mut inst = s(&["make", &format!("DESTDIR={SB_DEST}"), "PREFIX=/usr", "install"]);
            inst.extend(subs(&b.install_args)?);
            inst.extend(ml_make);
            put(Phase::Install, inst);
        }
        BuildSystem::Cargo => {
            if b.fetch_deps {
                fetch_cmds.push(s(&["cargo", "fetch", "--locked"]));
            }
            let feats = opt_args(|o| &o.cargo_features);
            let mut bld = s(&["cargo", "build", "--release", "--frozen", "-j"]);
            bld.push(jobs.to_string());
            if !feats.is_empty() {
                bld.push("--features".into());
                bld.push(feats.join(","));
            }
            put(Phase::Build, bld);
            put(Phase::Check, s(&["cargo", "test", "--release", "--frozen"]));
            for bin in subs(&b.cargo_bins)? {
                put(Phase::Install, s(&["install", "-Dm755", &format!("target/release/{bin}"), &format!("{SB_DEST}/usr/bin/{bin}")]));
            }
        }
        BuildSystem::Go => {
            if b.fetch_deps {
                fetch_cmds.push(s(&["go", "mod", "download"]));
            }
            let mut bld = s(&["go", "build", "-trimpath", "-mod=readonly", "-buildmode=pie", "-o", "build/"]);
            let pkgs = subs(&b.go_packages)?;
            if pkgs.is_empty() {
                bld.push("./...".into());
            } else {
                bld.extend(pkgs);
            }
            put(Phase::Build, bld);
            put(Phase::Check, s(&["go", "test", "./..."]));
            for bin in subs(&b.go_bins)? {
                put(Phase::Install, s(&["install", "-Dm755", &format!("build/{bin}"), &format!("{SB_DEST}/usr/bin/{bin}")]));
            }
        }
        BuildSystem::Python => {
            put(Phase::Build, s(&["python", "-m", "build", "--wheel", "--no-isolation"]));
            put(Phase::Check, s(&["python", "-m", "pytest"]));
            // The wheel name is unknown before the build; find(1) avoids a shell glob.
            put(Phase::Install, s(&[
                "find", "dist", "-maxdepth", "1", "-name", "*.whl", "-exec", "python", "-m", "installer",
                &format!("--destdir={SB_DEST}"), "{}", "+",
            ]));
        }
        BuildSystem::Kernel => {
            // The kernel brings its own compiler and linker flags.
            for k in ["CFLAGS", "CXXFLAGS", "LDFLAGS"] {
                std_env.insert(k.to_owned(), String::new());
            }
            let dest = v.get("destdir").unwrap_or(SB_DEST);
            let files = v.get("filesdir").unwrap_or(SB_FILES);
            for (ph, argv) in crate::kernel::plan(r, dest, files, p.kernel_fragments, jobs, p.epoch)? {
                put(ph, argv);
            }
        }
        BuildSystem::Binary | BuildSystem::Meta | BuildSystem::Custom => {}
    }

    let base_env = std_env;
    let mut out = Vec::new();
    for argv in fetch_cmds {
        let mut env = base_env.clone();
        env.insert("CARGO_NET_OFFLINE".into(), "false".into());
        out.push(Cmd { phase: Phase::Prepare, argv, cwd: builddir.clone(), env, net: true });
    }
    for ph in [Phase::Prepare, Phase::Configure, Phase::Build, Phase::Check, Phase::Install, Phase::Post] {
        if ph == Phase::Check && !(p.run_checks && b.check) {
            continue;
        }
        let custom: Vec<&Step> = b
            .steps
            .iter()
            .filter(|st| st.phase == ph && condition_holds(&st.options, p.options) && st.multilib.is_none_or(|m| m == ml))
            .collect();
        let mk = |st: &Step| -> Result<Cmd> {
            Ok(Cmd {
                phase: ph,
                argv: subs(&st.cmd)?,
                cwd: match &st.cwd {
                    Some(c) => sub(c)?,
                    None => builddir.clone(),
                },
                env: st.env.iter().map(|(k, val)| Ok((k.clone(), sub(val)?))).collect::<Result<_>>()?,
                net: false,
            })
        };
        let replaced = custom.iter().any(|st| st.mode == StepMode::Replace);
        for st in custom.iter().filter(|st| st.mode == StepMode::Prepend) {
            out.push(mk(st)?);
        }
        if replaced {
            for st in custom.iter().filter(|st| st.mode == StepMode::Replace) {
                out.push(mk(st)?);
            }
        } else if let Some(cmds) = std.get(&phase_idx(ph)) {
            for argv in cmds {
                let cwd = if ph == Phase::Prepare { builddir.clone() } else { std_cwd.clone() };
                out.push(Cmd { phase: ph, argv: argv.clone(), cwd, env: base_env.clone(), net: false });
            }
        }
        for st in custom.iter().filter(|st| st.mode == StepMode::Append) {
            out.push(mk(st)?);
        }
    }
    Ok(out)
}

/// Environment shared by all steps (docs/package-format.md §4.2).
pub fn base_env(cfg: &Config, recipe: &Recipe, variant: Variant, jobs: u32, epoch: i64, vars: &Vars) -> Result<BTreeMap<String, String>> {
    let b = &recipe.build;
    let mut cflags = cfg.nova.build.cflags.clone();
    let extra: Vec<String> = b
        .cflags_append
        .iter()
        .chain(cfg.packages.get(&recipe.package.name).map(|p| p.cflags_append.as_slice()).unwrap_or_default())
        .cloned()
        .collect();
    for f in &extra {
        cflags.push(' ');
        cflags.push_str(f);
    }
    if b.lto {
        cflags.push_str(" -flto=auto");
    }
    if !b.cflags_remove.is_empty() {
        let pats: Vec<glob::Pattern> = b.cflags_remove.iter().map(|p| glob::Pattern::new(p)).collect::<Result<_, _>>()?;
        cflags = cflags.split_whitespace().filter(|f| !pats.iter().any(|p| p.matches(f))).collect::<Vec<_>>().join(" ");
    }
    let cxxflags = cfg.nova.build.cxxflags.replace("${cflags}", &cflags);
    let mut ldflags = cfg.nova.build.ldflags.clone();
    for f in &b.ldflags_append {
        ldflags.push(' ');
        ldflags.push_str(f);
    }
    if b.lto {
        ldflags.push_str(" -flto=auto");
    }
    let (cc, cxx) = match b.compiler {
        Compiler::Gcc => ("gcc", "g++"),
        Compiler::Clang => ("clang", "clang++"),
    };
    let m32 = if variant == Variant::Multilib { " -m32" } else { "" };
    let jobs = if b.parallel { jobs } else { 1 };
    let mut e = BTreeMap::new();
    let mut set = |k: &str, v: String| {
        e.insert(k.to_owned(), v);
    };
    set("CFLAGS", cflags);
    set("CXXFLAGS", cxxflags);
    set("LDFLAGS", ldflags);
    set("RUSTFLAGS", cfg.nova.build.rustflags.clone());
    let mut makeflags = format!("-j{jobs}");
    if cfg.nova.build.load_limit > 0 {
        makeflags.push_str(&format!(" -l{}", cfg.nova.build.load_limit));
    }
    set("MAKEFLAGS", makeflags);
    set("CC", format!("{cc}{m32}"));
    set("CXX", format!("{cxx}{m32}"));
    set("AR", if b.lto && cc == "gcc" { "gcc-ar" } else { "ar" }.into());
    set("NM", if b.lto && cc == "gcc" { "gcc-nm" } else { "nm" }.into());
    set("RANLIB", if b.lto && cc == "gcc" { "gcc-ranlib" } else { "ranlib" }.into());
    if variant == Variant::Multilib {
        set("PKG_CONFIG_LIBDIR", "/usr/lib32/pkgconfig:/usr/share/pkgconfig".into());
    }
    set("SOURCE_DATE_EPOCH", epoch.to_string());
    set("TERM", "dumb".into());
    set("HOME", SB_HOME.into());
    set("PATH", "/usr/bin".into());
    set("LC_ALL", "C.UTF-8".into());
    set("CARGO_HOME", format!("{SB_HOME}/cargo"));
    set("CARGO_NET_OFFLINE", "true".into());
    set("GOPATH", format!("{SB_HOME}/go"));
    set("GOFLAGS", "-modcacherw".into());
    if let Some(p) = cfg.active_profile() {
        for (k, val) in &p.env {
            set(k, vars.substitute(val)?);
        }
    }
    for (k, val) in &b.env {
        set(k, vars.substitute(val)?);
    }
    Ok(e)
}

/// Host-side layout of one build.
#[derive(Debug, Clone)]
pub struct WorkDir {
    pub root: PathBuf,
    pub src: PathBuf,
    pub dest: PathBuf,
    pub home: PathBuf,
}

impl WorkDir {
    fn new(root: PathBuf) -> Self {
        Self { src: root.join("src"), dest: root.join("dest"), home: root.join("home"), root }
    }
}

/// Run one command in bubblewrap.
fn run_sandboxed(cmd: &Cmd, wd: &WorkDir, files_dir: Option<&Path>, toolchain: &Path, overlay: &[PathBuf], binds: &[PathBuf], env: &BTreeMap<String, String>, log: &File) -> Result<()> {
    let bwrap = util::which("bwrap").context("bubblewrap (bwrap) is required for builds")?;
    let mut c = Command::new(bwrap);
    c.env_clear();
    c.arg("--unshare-all");
    if cmd.net {
        c.arg("--share-net");
        c.args(["--ro-bind-try", "/etc/resolv.conf", "/etc/resolv.conf"]);
    }
    c.args(["--die-with-parent", "--new-session", "--uid", "0", "--gid", "0"]);
    let layers: Vec<PathBuf> = overlay.iter().map(|o| o.join("usr")).filter(|u| u.is_dir()).collect();
    if layers.is_empty() {
        c.arg("--ro-bind").arg(toolchain.join("usr")).arg("/usr");
    } else {
        c.arg("--overlay-src").arg(toolchain.join("usr"));
        for l in &layers {
            c.arg("--overlay-src").arg(l);
        }
        c.arg("--ro-overlay").arg("/usr");
    }
    c.arg("--ro-bind").arg(toolchain.join("etc")).arg("/etc");
    for d in ["bin", "sbin", "lib", "lib64", "lib32"] {
        let host = toolchain.join(d);
        match fs::symlink_metadata(&host) {
            Ok(m) if m.file_type().is_symlink() => {
                c.arg("--symlink").arg(fs::read_link(&host)?).arg(format!("/{d}"));
            }
            Ok(m) if m.is_dir() => {
                c.arg("--ro-bind").arg(&host).arg(format!("/{d}"));
            }
            _ => {}
        }
    }
    c.arg("--bind").arg(&wd.src).arg(SB_SRC);
    c.arg("--bind").arg(&wd.dest).arg(SB_DEST);
    c.arg("--bind").arg(&wd.home).arg(SB_HOME);
    if let Some(f) = files_dir.filter(|f| f.is_dir()) {
        c.arg("--ro-bind").arg(f).arg(SB_FILES);
    }
    c.args(["--tmpfs", "/tmp", "--proc", "/proc", "--dev", "/dev"]);
    // After /tmp etc., so that binds below those paths stay visible.
    for b in binds {
        c.arg("--ro-bind").arg(b).arg(b);
    }
    c.arg("--chdir").arg(&cmd.cwd);
    c.arg("--");
    c.args(&cmd.argv);
    c.envs(env);
    c.envs(&cmd.env);
    c.stdin(Stdio::null()).stdout(log.try_clone()?).stderr(log.try_clone()?);

    if util::is_real_root() {
        // Never build as real root: drop to the `nova` user if it exists.
        // (A fake root in a user namespace has no other user to drop to.)
        if let Some((uid, gid)) = crate::accounts::lookup_user(Path::new("/"), "nova")? {
            use std::os::unix::process::CommandExt;
            chown_tree(&wd.root, uid, gid)?;
            c.uid(uid).gid(gid);
        }
    }
    let st = c.status().context("starting bwrap")?;
    if !st.success() {
        bail!("`{}` failed ({st})", cmd.argv.join(" "));
    }
    Ok(())
}

fn chown_tree(dir: &Path, uid: u32, gid: u32) -> Result<()> {
    std::os::unix::fs::lchown(dir, Some(uid), Some(gid))?;
    if fs::symlink_metadata(dir)?.is_dir() {
        for e in fs::read_dir(dir)? {
            chown_tree(&e?.path(), uid, gid)?;
        }
    }
    Ok(())
}

/// `SOURCE_DATE_EPOCH`: date of the last git commit touching the recipe
/// directory, else the mtime of `recipe.toml`.
pub fn source_date_epoch(entry: &RecipeEntry) -> i64 {
    let git = Command::new("git")
        .args(["log", "-1", "--format=%ct", "--", "."])
        .current_dir(&entry.dir)
        .stderr(Stdio::null())
        .output();
    if let Ok(o) = git {
        if let Ok(t) = String::from_utf8_lossy(&o.stdout).trim().parse::<i64>() {
            return t;
        }
    }
    fs::metadata(&entry.path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs() as i64)
}

/// Everything needed to build one package.
pub struct BuildRequest<'a> {
    pub entry: &'a RecipeEntry,
    pub repo: &'a str,
    pub keys_dir: Option<PathBuf>,
    pub options: OptionSet,
    pub variant: Variant,
    pub run_checks: bool,
    /// Runtime dependencies recorded in the manifest (resolved by the caller).
    pub runtime_deps: Vec<String>,
    /// Used in the log file name (`<txid>` or `build`).
    pub tag: String,
    /// Staged package trees laid over the toolchain's `/usr` (last on top):
    /// SONAME rebuilds see the new library without installing it.
    pub overlay: Vec<PathBuf>,
    /// Package the recipe's `[binary]` instead of building (origin
    /// `upstream-binary`).
    pub binary: bool,
    /// Take the cached package of this exact build instead of building
    /// again, if there is one (see [`cached_build`]).
    pub reuse: bool,
}

/// The cached `.nova` that this request would produce again: same name and
/// version, recipe (`recipe.toml` and `files/`), options, origin, compiler
/// and linker flags and runtime dependencies, and every library it needs is
/// present where the loader looks (`/usr/lib`, `/usr/lib32` for `-32`).
/// The inner `Err` says why it cannot be reused.
pub fn cached_build(cfg: &Config, req: &BuildRequest<'_>) -> Result<std::result::Result<PathBuf, String>> {
    let r = &req.entry.recipe;
    let name = req.variant.package_name(&r.package.name);
    let full = r.full_version();
    let prefix = format!("{name}-{full}-");
    let Ok(dir) = fs::read_dir(&cfg.paths.pkg_cache) else { return Ok(Err("not built yet".into())) };
    let Some(file) = dir
        .filter_map(|e| Some(e.ok()?.path()))
        .find(|p| p.file_name().and_then(|f| f.to_str()).is_some_and(|f| f.starts_with(&prefix) && f.ends_with(".nova") && !f[prefix.len()..].contains('-')))
    else {
        return Ok(Err("not built yet".into()));
    };
    if !req.overlay.is_empty() {
        return Ok(Err("built against staged packages".into()));
    }
    let Ok(meta) = crate::archive::read_meta(&file) else { return Ok(Err("unreadable".into())) };
    let m = &meta.manifest;
    let origin = if req.binary {
        Origin::UpstreamBinary
    } else if r.build.system == BuildSystem::Binary {
        Origin::BinaryOnly
    } else {
        Origin::Source
    };
    let mut deps = req.runtime_deps.clone();
    deps.sort();
    let mut had = m.dependencies.runtime.clone();
    had.sort();
    let differs = if m.package.name != name || m.full_version() != full {
        Some("another package")
    } else if m.build.recipe_sha256 != package::recipe_sha256(&req.entry.dir)? {
        Some("the recipe changed")
    } else if m.options != req.options {
        Some("other options")
    } else if m.package.origin != origin {
        Some("another origin")
    } else if m.build.cflags != cfg.nova.build.cflags || m.build.ldflags != cfg.nova.build.ldflags {
        Some("other compiler flags")
    } else if had != deps {
        Some("other runtime dependencies")
    } else {
        None
    };
    if let Some(why) = differs {
        return Ok(Err(why.into()));
    }
    let libdir = cfg.paths.root.join(if req.variant == Variant::Multilib { "usr/lib32" } else { "usr/lib" });
    if let Some(missing) = m.sonames.needs.iter().find(|so| !libdir.join(so).exists()) {
        return Ok(Err(format!("{missing} is missing")));
    }
    Ok(Ok(file))
}

/// The `[binary]` section as a source (same verification rules).
fn binary_source(b: &nova_recipe::schema::Binary) -> nova_recipe::schema::Source {
    nova_recipe::schema::Source {
        url: Some(b.url.clone()),
        git: None,
        commit: None,
        sha256: b.sha256.clone(),
        signature: b.signature.clone(),
        pgp_keys: b.pgp_keys.clone(),
        checksums_signed: b.checksums_signed.clone(),
        filename: None,
        extract: None,
        dest: None,
        allow_insecure_transport: false,
        allow_weak_signature: b.allow_weak_signature,
    }
}

/// Total memory of the machine in GiB (MemTotal), if known.
fn memory_gib() -> Option<u64> {
    let m = fs::read_to_string("/proc/meminfo").ok()?;
    let kib: u64 = m.lines().find_map(|l| l.strip_prefix("MemTotal:"))?.trim().trim_end_matches("kB").trim().parse().ok()?;
    Some(kib / (1024 * 1024))
}

/// `jobs`, but no more than fit into `memory` when each needs `per_job` GiB
/// (at least one).
pub fn jobs_for_memory(jobs: u32, per_job: Option<u32>, memory: Option<u64>) -> u32 {
    match (per_job, memory) {
        (Some(per), Some(mem)) if per > 0 => jobs.min(((mem / u64::from(per)).max(1)).min(u64::from(u32::MAX)) as u32),
        _ => jobs,
    }
}

/// Fetch, build and package. Returns the path of the `.nova` file in the cache.
pub fn build(cfg: &Config, req: &BuildRequest<'_>, out: &mut dyn Write) -> Result<PathBuf> {
    let r = &req.entry.recipe;
    let name = req.variant.package_name(&r.package.name);
    let full = r.full_version();
    let jobs = jobs_for_memory(cfg.jobs(), r.build.job_memory_gib, memory_gib());
    if jobs < cfg.jobs() {
        writeln!(out, ":: {name}: {jobs} parallel jobs ({} GiB each)", r.build.job_memory_gib.unwrap_or(0))?;
    }
    let epoch = source_date_epoch(req.entry);

    fs::create_dir_all(&cfg.paths.build_logs)?;
    let log_path = cfg.paths.build_logs.join(format!("{name}-{full}-{}.log", req.tag));
    let mut log = OpenOptions::new().create(true).truncate(true).write(true).open(&log_path)
        .with_context(|| format!("creating {}", log_path.display()))?;

    if req.reuse {
        match cached_build(cfg, req)? {
            Ok(file) => {
                writeln!(out, ":: {name} {full}: reusing the cached build")?;
                writeln!(log, ":: reused {}", file.display())?;
                return Ok(file);
            }
            Err(why) => writeln!(log, ":: not reusing a cached build: {why}")?,
        }
    }

    let wd = WorkDir::new(cfg.paths.build_dir.join(format!("{name}-{full}")));
    util::remove_dir_all_if_exists(&wd.root)?;
    for d in [&wd.src, &wd.dest, &wd.home] {
        fs::create_dir_all(d).with_context(|| format!("creating {}", d.display()))?;
    }
    let files_dir = req.entry.dir.join("files");

    let env_for = |srcdir: &Path, destdir: &Path, filesdir: &Path| BuildEnv {
        srcdir: srcdir.display().to_string(),
        destdir: destdir.display().to_string(),
        filesdir: filesdir.display().to_string(),
        jobs,
        multilib: req.variant == Variant::Multilib,
        build_triplet: cfg.active_profile().and_then(|p| p.build_triplet.clone()).unwrap_or_else(|| "x86_64-pc-linux-gnu".into()),
        chost: cfg.active_profile().and_then(|p| p.chost.clone()),
        sysroot: cfg.active_profile().and_then(|p| p.sysroot.as_ref()).map_or_else(|| "/".into(), |p| p.display().to_string()),
    };
    let host_vars = Vars::for_recipe(r, &env_for(&wd.src, &wd.dest, &files_dir));

    let result = (|| -> Result<PathBuf> {
        writeln!(out, ":: {name} {full}: fetching")?;
        let binary = match (req.binary, &r.binary) {
            (true, Some(b)) => Some(b),
            (true, None) => bail!("{name}: recipe has no [binary] section"),
            (false, _) => None,
        };
        let binary_sources = binary.map(|b| vec![binary_source(b)]);
        let fetched = fetch::fetch_all(
            binary_sources.as_deref().unwrap_or(&r.source),
            &FetchContext { vars: &host_vars, sources_dir: &cfg.paths.sources, keys_dir: req.keys_dir.as_deref() },
            &mut log,
        )
        .map_err(|e| e.context(format!("{name}: fetch")))?;
        for f in &fetched {
            extract::extract(f, &wd.src)?;
        }

        // builddir: build.dir or the single top-level directory.
        // [binary]: `install.from` paths are relative to ${srcdir}.
        let rel_builddir = match &r.build.dir {
            _ if binary.is_some() => String::new(),
            Some(d) => host_vars.substitute(d)?,
            None => {
                let d = extract::default_build_dir(&wd.src)?;
                d.strip_prefix(&wd.src)?.display().to_string()
            }
        };
        let sb_builddir = if rel_builddir.is_empty() { SB_SRC.to_owned() } else { format!("{SB_SRC}/{rel_builddir}") };
        let host_builddir = wd.src.join(&rel_builddir);
        let mut sb_vars = Vars::for_recipe(r, &env_for(Path::new(SB_SRC), Path::new(SB_DEST), Path::new(SB_FILES)));
        sb_vars.set("builddir", &sb_builddir);
        let mut host_vars = host_vars.clone();
        host_vars.set("builddir", host_builddir.display().to_string());

        let mut cmds = Vec::new();
        for p in r.patch.iter().filter(|_| binary.is_none()) {
            if !condition_holds(&p.options, &req.options) {
                continue;
            }
            let dir = match &p.dir {
                Some(d) => format!("{SB_SRC}/{}", sb_vars.substitute(d)?),
                None => sb_builddir.clone(),
            };
            cmds.push(Cmd {
                phase: Phase::Prepare,
                argv: vec!["patch".into(), format!("-Np{}", p.strip), "-i".into(), format!("{SB_FILES}/{}", sb_vars.substitute(&p.file)?)],
                cwd: dir,
                env: BTreeMap::new(),
                net: false,
            });
        }
        let kernel = binary.is_none() && r.build.system == BuildSystem::Kernel;
        let fragments = if kernel { crate::kernel::stage_fragments(&cfg.paths.root, r, &host_builddir)? } else { Vec::new() };
        if binary.is_none() {
            cmds.extend(plan_steps(&StepPlan {
                recipe: r,
                options: &req.options,
                variant: req.variant,
                vars: &sb_vars,
                run_checks: req.run_checks,
                jobs,
                epoch,
                kernel_fragments: &fragments,
            })?);
        }
        let env = base_env(cfg, r, req.variant, jobs, epoch, &sb_vars)?;
        let toolchain = cfg.toolchain_root();
        let binds: Vec<PathBuf> = cfg.active_profile().map(|p| p.binds.clone()).unwrap_or_default();

        for cmd in &cmds {
            writeln!(out, ":: {name}: {:?} {}", cmd.phase, cmd.argv.join(" "))?;
            writeln!(log, "\n>>> [{:?}] (cd {}) {}", cmd.phase, cmd.cwd, cmd.argv.join(" "))?;
            run_sandboxed(cmd, &wd, Some(&files_dir), &toolchain, &req.overlay, &binds, &env, &log)
                .map_err(|e| fail!(Build, "{name}: {e:#}"))?;
        }
        if kernel {
            crate::kernel::finish(r, &host_builddir, &wd.dest, &mut log, out).map_err(|e| fail!(Build, "{name}: {e:#}"))?;
        }

        writeln!(out, ":: {name}: packaging")?;
        crate::tx::supersede_cached(cfg, &req.tag, &name, &full)?;
        let origin = if binary.is_some() {
            Origin::UpstreamBinary
        } else if r.build.system == BuildSystem::Binary {
            Origin::BinaryOnly
        } else {
            Origin::Source
        };
        let pkg = package::create(&PackageInput {
            cfg,
            recipe: r,
            recipe_dir: &req.entry.dir,
            repo: req.repo,
            variant: req.variant,
            options: &req.options,
            destdir: &wd.dest,
            vars: &host_vars,
            runtime_deps: req.runtime_deps.clone(),
            source_hashes: fetched.iter().map(|f| f.sha256_or_commit().to_owned()).collect(),
            source_date_epoch: epoch,
            origin,
        }, &mut log)?;
        Ok(pkg)
    })();

    let keep = match cfg.nova.build.keep_build_dir {
        KeepBuildDir::Always => true,
        KeepBuildDir::OnFailure => result.is_err(),
        KeepBuildDir::Never => false,
    };
    if !keep {
        let _ = util::remove_dir_all_if_exists(&wd.root);
    }
    if result.is_err() {
        drop(log);
        print_tail(&log_path, 40, out);
        writeln!(out, "build log: {}", log_path.display())?;
        if keep {
            writeln!(out, "build dir kept: {}", wd.root.display())?;
        }
    }
    result
}

fn print_tail(path: &Path, n: usize, out: &mut dyn Write) {
    let Ok(f) = File::open(path) else { return };
    let lines: Vec<String> = BufReader::new(f).lines().map_while(Result::ok).collect();
    for l in &lines[lines.len().saturating_sub(n)..] {
        let _ = writeln!(out, "  | {l}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jobs_fit_into_memory() {
        assert_eq!(jobs_for_memory(16, Some(4), Some(31)), 7);
        assert_eq!(jobs_for_memory(4, Some(4), Some(64)), 4);
        assert_eq!(jobs_for_memory(16, Some(8), Some(4)), 1);
        assert_eq!(jobs_for_memory(16, None, Some(4)), 16);
        assert_eq!(jobs_for_memory(16, Some(4), None), 16);
    }

    fn recipe(extra: &str, system: &str) -> Recipe {
        let text = format!(
            "[package]\nname = \"foo\"\nversion = \"1.0\"\nrelease = 1\ndescription = \"x\"\nlicense = \"MIT\"\n\
             [[source]]\nurl = \"https://e.org/foo.tar.gz\"\nsha256 = \"{}\"\n[build]\nsystem = \"{system}\"\n{extra}",
            "0".repeat(64)
        );
        nova_recipe::parse_recipe(&text).unwrap()
    }

    fn plan(r: &Recipe, opts: &OptionSet, variant: Variant, checks: bool) -> Vec<Cmd> {
        let env = BuildEnv { srcdir: SB_SRC.into(), destdir: SB_DEST.into(), filesdir: SB_FILES.into(), jobs: 4, multilib: variant == Variant::Multilib, build_triplet: "x".into(), chost: None, sysroot: "/".into() };
        let mut vars = Vars::for_recipe(r, &env);
        vars.set("builddir", "/build/src/foo-1.0");
        plan_steps(&StepPlan { recipe: r, options: opts, variant, vars: &vars, run_checks: checks, jobs: 4, epoch: 0, kernel_fragments: &[] }).unwrap()
    }

    #[test]
    fn autotools_defaults_and_options() {
        let r = recipe(
            "configure_args = [\"--with-x\"]\n[options.x264]\ndefault = true\ndescription = \"d\"\nconfigure_args = { on = [\"--enable-x264\"], off = [\"--disable-x264\"] }\n",
            "autotools",
        );
        let mut opts = OptionSet::new();
        opts.insert("x264".into(), false);
        let cmds = plan(&r, &opts, Variant::Native, false);
        let argv: Vec<String> = cmds.iter().map(|c| c.argv.join(" ")).collect();
        assert_eq!(argv[0], "./configure --prefix=/usr --sysconfdir=/etc --localstatedir=/var --libdir=/usr/lib --build=x86_64-pc-linux-gnu --host=x86_64-pc-linux-gnu --disable-static --with-x --disable-x264");
        assert_eq!(argv[1], "make -j4");
        assert_eq!(argv[2], "make DESTDIR=/build/dest install");
        assert_eq!(cmds.len(), 3, "check is skipped without run_checks");
        assert_eq!(plan(&r, &opts, Variant::Native, true).len(), 4);
        assert!(cmds.iter().all(|c| c.cwd == "/build/src/foo-1.0" && !c.net));
    }

    #[test]
    fn cargo_fetch_before_another_build_system() {
        let r = recipe("cargo_fetch = [\"rust/Cargo.toml\"]\n", "cmake");
        let cmds = plan(&r, &OptionSet::new(), Variant::Native, false);
        assert_eq!(cmds[0].argv.join(" "), "cargo fetch --locked --manifest-path rust/Cargo.toml");
        assert!(cmds[0].net && cmds[0].env["CARGO_NET_OFFLINE"] == "false");
        assert!(cmds[1..].iter().all(|c| !c.net), "only the download has network access");
    }

    #[test]
    fn multilib_args() {
        let r = recipe("[multilib]\nenabled = true\nconfigure_args = [\"--disable-xz\"]\n", "autotools");
        let cmds = plan(&r, &OptionSet::new(), Variant::Multilib, false);
        let conf = cmds[0].argv.join(" ");
        assert!(conf.contains("--libdir=/usr/lib32") && conf.contains("--host=i686-pc-linux-gnu") && conf.ends_with("--disable-xz"), "{conf}");
        assert!(conf.contains("--build=i686-pc-linux-gnu"), "multilib is a native build: {conf}");

        // make system: multilib make variables reach build and install
        let r = recipe("make_args = [\"lib=lib\"]\n[multilib]\nenabled = true\nmake_args = [\"lib=lib32\"]\n", "make");
        let argv: Vec<String> = plan(&r, &OptionSet::new(), Variant::Multilib, false).iter().map(|c| c.argv.join(" ")).collect();
        assert_eq!(argv[0], "make -j4 lib=lib lib=lib32");
        assert_eq!(argv[1], "make DESTDIR=/build/dest PREFIX=/usr install lib=lib32");
    }

    #[test]
    fn custom_step_modes() {
        let r = recipe(
            "[[build.steps]]\nphase = \"build\"\nmode = \"replace\"\ncmd = [\"make\", \"all\"]\n\
             [[build.steps]]\nphase = \"build\"\nmode = \"prepend\"\ncmd = [\"echo\", \"${version}\"]\n\
             [[build.steps]]\nphase = \"install\"\ncmd = [\"touch\", \"${destdir}/x\"]\n",
            "make",
        );
        let argv: Vec<String> = plan(&r, &OptionSet::new(), Variant::Native, false).iter().map(|c| c.argv.join(" ")).collect();
        assert_eq!(argv, ["echo 1.0", "make all", "make DESTDIR=/build/dest PREFIX=/usr install", "touch /build/dest/x"]);
    }

    #[test]
    fn variant_conditions_and_cflags_remove() {
        let r = recipe(
            "cflags_remove = [\"-Wp,-D_FORTIFY_SOURCE=*\", \"-fno-plt\"]\n\
             [[build.steps]]\nphase = \"install\"\nmultilib = true\ncmd = [\"only32\"]\n\
             [[build.steps]]\nphase = \"install\"\nmultilib = false\ncmd = [\"only64\"]\n\
             [multilib]\nenabled = true\n",
            "make",
        );
        let argv = |v| plan(&r, &OptionSet::new(), v, false).iter().map(|c| c.argv.join(" ")).collect::<Vec<_>>();
        assert!(argv(Variant::Native).contains(&"only64".to_owned()) && !argv(Variant::Native).contains(&"only32".to_owned()));
        assert!(argv(Variant::Multilib).contains(&"only32".to_owned()) && !argv(Variant::Multilib).contains(&"only64".to_owned()));

        let cfg = Config::load(Path::new("/nonexistent-root"), Some(Path::new("/nonexistent.toml"))).unwrap();
        let env = base_env(&cfg, &r, Variant::Native, 1, 0, &Vars::new()).unwrap();
        assert!(!env["CFLAGS"].contains("FORTIFY") && !env["CFLAGS"].contains("-fno-plt"), "{}", env["CFLAGS"]);
        assert!(env["CFLAGS"].contains("-O2") && !env["CXXFLAGS"].contains("FORTIFY"));
        assert_eq!(base_env(&cfg, &recipe("", "make"), Variant::Multilib, 1, 0, &Vars::new()).unwrap()["CC"], "gcc -m32");
    }
}
