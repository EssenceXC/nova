//! Offline end-to-end: package a staged tree, install, upgrade with config
//! handling, remove, rollback, recovery after a crash.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use nova_core::build::Variant;
use nova_core::config::Config;
use nova_core::db::{Db, Reason};
use nova_core::manifest::{FileType, Origin};
use nova_core::options::OptionSet;
use nova_core::package::{self, PackageInput};
use nova_core::resolve::{Planner, Recipes, Source};
use nova_core::tx::{self, Op, Tx, TxState};
use nova_recipe::vars::{BuildEnv, Vars};

fn recipe(version: &str, extra: &str) -> nova_recipe::Recipe {
    nova_recipe::parse_recipe(&format!(
        "[package]\nname = \"hello\"\nversion = \"{version}\"\nrelease = 1\ndescription = \"Hello\"\nlicense = \"MIT\"\n\
         [[source]]\nurl = \"https://example.org/hello.tar.gz\"\nsha256 = \"{}\"\n[build]\nsystem = \"custom\"\n\
         [[build.steps]]\nphase = \"build\"\ncmd = [\"true\"]\n{extra}",
        "0".repeat(64)
    ))
    .unwrap()
}

/// Stage a tree like `make install` would and package it.
fn make_package(cfg: &Config, work: &Path, version: &str, conf: &str) -> std::path::PathBuf {
    let dest = work.join(format!("dest-{version}"));
    let rdir = work.join("recipe/hello");
    fs::create_dir_all(rdir.join("files")).unwrap();
    fs::write(rdir.join("recipe.toml"), "x").unwrap();
    fs::create_dir_all(dest.join("usr/bin")).unwrap();
    fs::create_dir_all(dest.join("etc")).unwrap();
    fs::create_dir_all(dest.join("lib")).unwrap(); // usr-merge fixup moves this
    fs::write(dest.join("usr/bin/hello"), format!("#!/bin/sh\necho {version}\n")).unwrap();
    fs::set_permissions(dest.join("usr/bin/hello"), fs::Permissions::from_mode(0o4755)).unwrap();
    fs::write(dest.join("lib/libhello.so.1"), version).unwrap();
    symlink("libhello.so.1", dest.join("lib/libhello.so")).unwrap();
    fs::write(dest.join("lib/libhello.la"), "libtool").unwrap();
    fs::write(dest.join("etc/hello.conf"), conf).unwrap();
    fs::create_dir_all(dest.join("etc/init.d")).unwrap();
    fs::create_dir_all(dest.join("etc/runlevels/default")).unwrap();
    for svc in if version == "1.0" { &["greet"][..] } else { &["greet", "greet2"] } {
        fs::write(dest.join("etc/init.d").join(svc), "#!/usr/bin/openrc-run\n").unwrap();
        symlink(format!("/etc/init.d/{svc}"), dest.join("etc/runlevels/default").join(svc)).unwrap();
    }
    if version == "1.0" {
        fs::write(dest.join("usr/bin/only-in-v1"), "x").unwrap();
    }
    let licenses = work.join("LICENSES").exists();
    let r = recipe(version, if licenses { "[install]\nlicenses = [\"LICENSES/*\"]\n" } else { "" });
    let env = BuildEnv { srcdir: work.display().to_string(), destdir: dest.display().to_string(), filesdir: rdir.join("files").display().to_string(), ..BuildEnv::default() };
    let vars = Vars::for_recipe(&r, &env);
    package::create(
        &PackageInput {
            cfg,
            recipe: &r,
            recipe_dir: &rdir,
            repo: "test",
            variant: Variant::Native,
            options: &OptionSet::new(),
            destdir: &dest,
            vars: &vars,
            runtime_deps: vec![],
            source_hashes: vec!["0".repeat(64)],
            source_date_epoch: 1_700_000_000,
            origin: Origin::Source,
        },
        &mut std::io::sink(),
    )
    .unwrap()
}

fn config(tmp: &Path) -> Config {
    let root = tmp.join("root");
    fs::create_dir_all(&root).unwrap();
    let mut cfg = Config::load(&root, Some(&tmp.join("nonexistent.toml"))).unwrap();
    cfg.paths.sources = tmp.join("sources");
    cfg.paths.build_dir = tmp.join("build");
    cfg
}

fn install(cfg: &Config, file: &Path) -> u64 {
    let mut out = Vec::new();
    let mut t = Tx::begin(cfg, "test install", &mut out).unwrap();
    let id = t.id();
    t.apply(vec![Op::Install { file: file.to_path_buf(), reason: Reason::Explicit, repo: "test".into() }]).unwrap();
    t.finish().unwrap();
    id
}

#[test]
fn package_install_upgrade_remove_rollback() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = config(tmp.path());
    let root = cfg.paths.root.clone();
    let v1 = make_package(&cfg, tmp.path(), "1.0", "setting = 1\n");
    let v2 = make_package(&cfg, tmp.path(), "2.0", "setting = 2\n");

    // packaging rules
    let meta = nova_core::archive::read_meta(&v1).unwrap();
    let paths: Vec<&str> = meta.files.iter().map(|f| f.path.as_str()).collect();
    assert!(paths.contains(&"usr/lib/libhello.so.1"), "usr-merge: {paths:?}");
    assert!(!paths.iter().any(|p| p.starts_with("lib") || p.ends_with(".la")), "{paths:?}");
    let bin = meta.files.iter().find(|f| f.path == "usr/bin/hello").unwrap();
    assert_eq!(bin.mode, 0o755, "setuid must be stripped unless listed in permissions");
    assert_eq!(meta.files.iter().find(|f| f.path == "etc/hello.conf").unwrap().ty, FileType::Config);
    assert_eq!(meta.files.iter().find(|f| f.path == "usr/lib/libhello.so").unwrap().data, "libhello.so.1");

    // install v1
    let t1 = install(&cfg, &v1);
    assert_eq!(fs::read_to_string(root.join("usr/bin/hello")).unwrap(), "#!/bin/sh\necho 1.0\n");
    assert!(root.join("usr/bin/only-in-v1").exists());

    // unowned files: single files, whole directories, not the generated ones
    let unowned = || nova_core::maint::unowned(&root, &Db::new(&cfg.paths.db).load_all().unwrap(), &["/usr".into()]).unwrap();
    assert_eq!(unowned(), Vec::<String>::new());
    fs::create_dir_all(root.join("usr/lib/old/sub")).unwrap();
    fs::write(root.join("usr/lib/old/sub/a"), "x").unwrap();
    fs::create_dir_all(root.join("usr/share/info")).unwrap();
    fs::write(root.join("usr/share/info/dir"), "x").unwrap();
    fs::write(root.join("usr/bin/stray"), "x").unwrap();
    assert_eq!(unowned(), ["usr/bin/stray", "usr/lib/old/"]);
    fs::remove_dir_all(root.join("usr/lib/old")).unwrap();
    fs::remove_dir_all(root.join("usr/share")).unwrap();
    fs::remove_file(root.join("usr/bin/stray")).unwrap();

    // user edits the config, then upgrade: edit kept, new version as .novanew
    fs::write(root.join("etc/hello.conf"), "setting = mine\n").unwrap();
    let t2 = install(&cfg, &v2);
    assert_eq!(fs::read_to_string(root.join("etc/hello.conf")).unwrap(), "setting = mine\n");
    assert_eq!(fs::read_to_string(root.join("etc/hello.conf.novanew")).unwrap(), "setting = 2\n");
    assert!(!root.join("usr/bin/only-in-v1").exists(), "files dropped by the new version are removed");
    let rec = tx::load_record(&cfg, t2).unwrap();
    assert_eq!(rec.state, TxState::Done);
    assert_eq!(rec.action[0].from.as_deref(), Some("1.0-1"));

    // rollback of the upgrade restores v1 from the cache
    tx::rollback(&cfg, t2, &mut Vec::new()).unwrap();
    assert_eq!(Db::new(&cfg.paths.db).get("hello").unwrap().unwrap().manifest.package.version, "1.0");
    assert!(root.join("usr/bin/only-in-v1").exists());

    // remove: the modified config is saved, everything else is gone
    let mut out = Vec::new();
    let mut t = Tx::begin(&cfg, "test remove", &mut out).unwrap();
    let t3 = t.id();
    t.apply(vec![Op::Remove { key: "hello".into(), nosave: false }]).unwrap();
    t.finish().unwrap();
    assert!(root.join("etc/hello.conf.novasave").exists());
    assert!(!root.join("usr/bin/hello").exists());
    assert!(!root.join("usr/bin").exists(), "empty directories owned only by the package are removed");
    assert!(Db::new(&cfg.paths.db).get("hello").unwrap().is_none());

    // rollback of the removal reinstalls
    tx::rollback(&cfg, t3, &mut Vec::new()).unwrap();
    assert!(root.join("usr/bin/hello").exists());
    assert!(t1 < t2 && t2 < t3);
    assert_eq!(tx::history(&cfg).unwrap().len(), 5);
}

#[test]
fn license_globs() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = config(tmp.path());
    fs::create_dir_all(tmp.path().join("LICENSES/deprecated")).unwrap();
    for l in ["MIT.txt", "LGPL-2.1-or-later.txt"] {
        fs::write(tmp.path().join("LICENSES").join(l), l).unwrap();
    }
    let meta = nova_core::archive::read_meta(&make_package(&cfg, tmp.path(), "1.0", "")).unwrap();
    let mut found: Vec<&str> = meta.files.iter().filter_map(|f| f.path.strip_prefix("usr/share/licenses/hello/")).collect();
    found.sort();
    assert_eq!(found, ["LGPL-2.1-or-later.txt", "MIT.txt"]);
}

#[test]
fn conflicts_are_refused_and_recorded_as_failed() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = config(tmp.path());
    let v1 = make_package(&cfg, tmp.path(), "1.0", "a\n");
    fs::create_dir_all(cfg.paths.root.join("usr/bin")).unwrap();
    fs::write(cfg.paths.root.join("usr/bin/hello"), "foreign").unwrap();
    let mut out = Vec::new();
    let mut t = Tx::begin(&cfg, "test", &mut out).unwrap();
    let id = t.id();
    let err = t.apply(vec![Op::Install { file: v1, reason: Reason::Explicit, repo: "test".into() }]).unwrap_err();
    assert_eq!(nova_core::exit_code(&err), 7, "{err:#}");
    drop(t);
    assert_eq!(tx::load_record(&cfg, id).unwrap().state, TxState::Failed);
    assert_eq!(fs::read_to_string(cfg.paths.root.join("usr/bin/hello")).unwrap(), "foreign");
}

#[test]
fn identical_unowned_symlink_is_adopted_a_different_one_conflicts() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = config(tmp.path());
    let v1 = make_package(&cfg, tmp.path(), "1.0", "a\n");
    let lib = cfg.paths.root.join("usr/lib");
    fs::create_dir_all(&lib).unwrap();

    symlink("elsewhere.so", lib.join("libhello.so")).unwrap();
    let mut out = Vec::new();
    let mut t = Tx::begin(&cfg, "test", &mut out).unwrap();
    let err = t.apply(vec![Op::Install { file: v1.clone(), reason: Reason::Explicit, repo: "test".into() }]).unwrap_err();
    assert_eq!(nova_core::exit_code(&err), 7, "{err:#}");
    drop(t);

    fs::remove_file(lib.join("libhello.so")).unwrap();
    symlink("libhello.so.1", lib.join("libhello.so")).unwrap();
    install(&cfg, &v1);
    let owners = Db::new(&cfg.paths.db).owners().unwrap();
    assert_eq!(owners.get("usr/lib/libhello.so").map(String::as_str), Some("hello"));
}

#[test]
fn interrupted_transaction_blocks_until_recovered() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = config(tmp.path());
    let v1 = make_package(&cfg, tmp.path(), "1.0", "a\n");
    let v2 = make_package(&cfg, tmp.path(), "2.0", "b\n");
    install(&cfg, &v1);

    // Fake a crash after staging: journal + staged temp files, nothing committed.
    let txid = 99;
    fs::write(cfg.paths.transactions.join("99.toml"), "id = 99\nstarted = 2026-01-01T00:00:00Z\ncommand = \"crash\"\nstate = \"applying\"\n").unwrap();
    fs::write(
        &cfg.paths.journal,
        format!(
            "{{ tx = {txid}, step = \"begin\" }}\n{{ tx = {txid}, pkg = \"hello\", action = \"upgrade\", file = \"{}\", step = \"begin_pkg\" }}\n{{ tx = {txid}, pkg = \"hello\", step = \"files_staged\" }}\n",
            v2.display()
        ),
    )
    .unwrap();
    fs::write(cfg.paths.root.join("usr/bin/hello.nova-tmp"), "partial").unwrap();

    let mut out = Vec::new();
    let err = Tx::begin(&cfg, "next", &mut out).err().unwrap();
    assert_eq!(nova_core::exit_code(&err), 10);

    tx::recover(&cfg, false, &mut Vec::new()).unwrap();
    assert!(!cfg.paths.journal.exists());
    assert!(!cfg.paths.root.join("usr/bin/hello.nova-tmp").exists());
    assert_eq!(Db::new(&cfg.paths.db).get("hello").unwrap().unwrap().manifest.package.version, "2.0");
    assert_eq!(fs::read_to_string(cfg.paths.root.join("usr/bin/hello")).unwrap(), "#!/bin/sh\necho 2.0\n");
    assert_eq!(tx::load_record(&cfg, 99).unwrap().state, TxState::Done);
}

#[test]
fn rollback_of_same_version_rebuild_restores_the_old_build() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = config(tmp.path());
    let root = cfg.paths.root.clone();
    let first = make_package(&cfg, tmp.path(), "1.0", "build = a\n");
    install(&cfg, &first);

    // staging for build overlays
    let stage = tmp.path().join("stage");
    nova_core::archive::stage(&first, &stage).unwrap();
    assert_eq!(fs::read_to_string(stage.join("usr/lib/libhello.so.1")).unwrap(), "1.0");
    assert_eq!(fs::read_link(stage.join("usr/lib/libhello.so")).unwrap(), Path::new("libhello.so.1"));
    assert!(fs::metadata(stage.join("usr/bin/hello")).unwrap().permissions().mode() & 0o111 != 0);

    // rebuild in transaction `id`: the old cache file is kept aside first
    let mut out = Vec::new();
    let mut t = Tx::begin(&cfg, "test rebuild", &mut out).unwrap();
    let id = t.id();
    tx::supersede_cached(&cfg, &id.to_string(), "hello", "1.0-1").unwrap();
    let second = make_package(&cfg, tmp.path().join("b").as_path(), "1.0", "build = b\n");
    assert_eq!(first, second, "same version, same cache file name");
    t.apply(vec![Op::Install { file: second, reason: Reason::Dependency, repo: "test".into() }]).unwrap();
    t.finish().unwrap();
    assert_eq!(fs::read_to_string(root.join("etc/hello.conf")).unwrap(), "build = b\n");

    tx::rollback(&cfg, id, &mut Vec::new()).unwrap();
    assert_eq!(fs::read_to_string(root.join("etc/hello.conf")).unwrap(), "build = a\n");
    let i = Db::new(&cfg.paths.db).get("hello").unwrap().unwrap();
    assert_eq!(i.state.reason, Reason::Explicit, "rebuilds keep the install reason");
}

#[test]
fn rollback_to_reverses_everything_after() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = config(tmp.path());
    let root = cfg.paths.root.clone();
    let v1 = make_package(&cfg, tmp.path(), "1.0", "setting = 1\n");
    let v2 = make_package(&cfg, tmp.path(), "2.0", "setting = 2\n");
    let t1 = install(&cfg, &v1);
    install(&cfg, &v2);
    let mut out = Vec::new();
    let mut t = Tx::begin(&cfg, "test remove", &mut out).unwrap();
    t.apply(vec![Op::Remove { key: "hello".into(), nosave: false }]).unwrap();
    t.finish().unwrap();
    assert!(!root.join("usr/bin/hello").exists());
    assert_eq!(tx::after(&cfg, t1).unwrap().len(), 2);

    // back to right after t1: v1 installed (not v2, the version the remove saw)
    tx::rollback_to(&cfg, t1, &mut Vec::new()).unwrap();
    let i = Db::new(&cfg.paths.db).get("hello").unwrap().unwrap();
    assert_eq!(i.manifest.package.version, "1.0");
    assert!(root.join("usr/bin/only-in-v1").exists());

    // nothing after the newest transaction
    let last = tx::history(&cfg).unwrap().last().unwrap().id;
    assert!(tx::rollback_to(&cfg, last, &mut Vec::new()).is_err());

    // back to before anything was installed: t1 - 1 does not exist, so use
    // a no-op transaction as the anchor
    let mut sink = Vec::new();
    let mut t = Tx::begin(&cfg, "anchor", &mut sink).unwrap();
    let anchor = t.id();
    t.apply(vec![]).unwrap();
    t.finish().unwrap();
    install(&cfg, &v2);
    tx::rollback_to(&cfg, anchor, &mut Vec::new()).unwrap();
    assert_eq!(Db::new(&cfg.paths.db).get("hello").unwrap().unwrap().manifest.package.version, "1.0");
}

/// Package a minimal kernel `version-release` (an installonly package).
fn make_kernel(cfg: &Config, work: &Path, version: &str, release: u32) -> std::path::PathBuf {
    let dest = work.join(format!("kdest-{version}-{release}"));
    let rdir = work.join("recipe/linux");
    fs::create_dir_all(rdir.join("files")).unwrap();
    fs::write(rdir.join("recipe.toml"), "x").unwrap();
    let modules = dest.join(format!("usr/lib/modules/{version}-favor"));
    fs::create_dir_all(dest.join("boot")).unwrap();
    fs::create_dir_all(&modules).unwrap();
    fs::write(dest.join(format!("boot/vmlinuz-{version}-favor")), format!("{version}-{release}")).unwrap();
    fs::write(modules.join("modules.order"), "x").unwrap();
    let r = nova_recipe::parse_recipe(&format!(
        "[package]\nname = \"linux\"\nversion = \"{version}\"\nrelease = {release}\ndescription = \"Kernel\"\nlicense = \"GPL-2.0-only\"\ninstallonly = true\n\
         [[source]]\nurl = \"https://example.org/linux.tar.gz\"\nsha256 = \"{}\"\n[build]\nsystem = \"custom\"\n\
         [[build.steps]]\nphase = \"build\"\ncmd = [\"true\"]\n\
         {}",
        "0".repeat(64),
        if release == 2 { "[[hooks.post_install]]\nrun = [\"/usr/bin/nova-kernel\", \"install\", \"${version}-favor\"]\n" } else { "" }
    ))
    .unwrap();
    let env = BuildEnv { srcdir: work.display().to_string(), destdir: dest.display().to_string(), filesdir: rdir.join("files").display().to_string(), ..BuildEnv::default() };
    let vars = Vars::for_recipe(&r, &env);
    package::create(
        &PackageInput {
            cfg, recipe: &r, recipe_dir: &rdir, repo: "test", variant: Variant::Native, options: &OptionSet::new(), destdir: &dest, vars: &vars,
            runtime_deps: vec![], source_hashes: vec!["0".repeat(64)], source_date_epoch: 1_700_000_000, origin: Origin::Source,
        },
        &mut std::io::sink(),
    )
    .unwrap()
}

#[test]
fn kernels_side_by_side() {
    use nova_core::bootstate::State;
    let tmp = tempfile::tempdir().unwrap();
    let cfg = config(tmp.path());
    let root = cfg.paths.root.clone();
    let keys = || Db::new(&cfg.paths.db).load_all().unwrap().into_iter().map(|i| i.key).collect::<Vec<_>>();
    let image = |v: &str| fs::read_to_string(root.join(format!("boot/vmlinuz-{v}-favor"))).ok();
    let good = |v: &str| {
        // What `nova-kernel` does after a successful boot.
        let mut s = State::load(&root).unwrap();
        s.install(&format!("{v}-favor"), "linux", true, "2026-12-01T00:00:00Z".parse().unwrap());
        s.save(&root).unwrap();
    };

    install(&cfg, &make_kernel(&cfg, tmp.path(), "7.3.8", 1));
    good("7.3.8");
    let fallback = || nova_core::maint::doctor(&cfg).into_iter().find(|f| f.check == "kernel fallback").unwrap().ok;
    assert!(!fallback());
    fs::create_dir_all(root.join("etc/nova/kernel")).unwrap();
    fs::write(root.join("etc/nova/kernel/cmdline"), "root=UUID=x rw panic=10\n").unwrap();
    assert!(fallback());
    let t9 = install(&cfg, &make_kernel(&cfg, tmp.path(), "7.3.9", 1));
    good("7.3.9");
    assert_eq!(keys(), ["linux@7.3.8", "linux@7.3.9"]);

    // A new release of the same version replaces it instead of conflicting.
    // The install hook runs (it fails here: the root has no nova-kernel).
    let mut out = Vec::new();
    let mut t = Tx::begin(&cfg, "test", &mut out).unwrap();
    let rel2 = t.id();
    t.apply(vec![Op::Install { file: make_kernel(&cfg, tmp.path(), "7.3.9", 2), reason: Reason::Explicit, repo: "test".into() }]).unwrap();
    assert!(t.finish().is_err());
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("post_install hook `/usr/bin/nova-kernel install 7.3.9-favor`"), "{out}");
    assert_eq!(keys(), ["linux@7.3.8", "linux@7.3.9"]);
    assert_eq!(image("7.3.9").as_deref(), Some("7.3.9-2"));
    tx::rollback(&cfg, rel2, &mut Vec::new()).unwrap();
    assert_eq!(image("7.3.9").as_deref(), Some("7.3.9-1"));
    assert_eq!(image("7.3.8").as_deref(), Some("7.3.8-1"));

    // The fourth kernel pushes out the oldest; 7.3.10 sorts after 7.3.9.
    install(&cfg, &make_kernel(&cfg, tmp.path(), "7.3.10", 1));
    good("7.3.10");
    let t11 = install(&cfg, &make_kernel(&cfg, tmp.path(), "7.3.11", 1));
    assert_eq!(keys(), ["linux@7.3.10", "linux@7.3.11", "linux@7.3.9"]);
    assert_eq!(image("7.3.8"), None);
    assert!(!root.join("usr/lib/modules/7.3.8-favor").exists());
    assert_eq!(Db::new(&cfg.paths.db).get("linux").unwrap().unwrap().key, "linux@7.3.11", "newest by version");

    // `nova upgrade` compares only the newest version with the recipe.
    let upgradable = |version: &str| {
        let dir = tmp.path().join(format!("repo-{version}/core/linux"));
        fs::create_dir_all(dir.join("files")).unwrap();
        fs::write(dir.join("recipe.toml"), format!(
            "[package]\nname = \"linux\"\nversion = \"{version}\"\nrelease = 1\ndescription = \"Kernel\"\nlicense = \"GPL-2.0-only\"\ninstallonly = true\n\
             [build]\nsystem = \"custom\"\n[[build.steps]]\nphase = \"build\"\ncmd = [\"true\"]\n")).unwrap();
        let index = nova_recipe::RepoIndex::load(&tmp.path().join(format!("repo-{version}"))).unwrap();
        assert_eq!(index.recipes.len(), 1, "{:?}", index.failures);
        let recipes = Recipes { sources: vec![Source { name: "t".into(), priority: 1, index, unsigned: false }], problems: vec![] };
        let installed = Db::new(&cfg.paths.db).load_all().unwrap();
        Planner {
            cfg: &cfg, recipes: &recipes, installed: &installed, assume: Default::default(), cli_options: Default::default(),
            rebuild: false, run_checks: false, binary_cli: None,
        }
        .upgradable()
    };
    assert_eq!(upgradable("7.3.11"), Vec::<String>::new());
    assert_eq!(upgradable("7.3.12"), ["linux"]);

    // Rolling back restores exactly that set, the removed kernel included.
    tx::rollback(&cfg, t11, &mut Vec::new()).unwrap();
    assert_eq!(keys(), ["linux@7.3.10", "linux@7.3.8", "linux@7.3.9"]);
    assert_eq!(image("7.3.8").as_deref(), Some("7.3.8-1"));
    // An older install is rolled back without touching the other versions.
    tx::rollback(&cfg, t9, &mut Vec::new()).unwrap();
    assert_eq!(keys(), ["linux@7.3.10", "linux@7.3.8"]);
}

#[test]
fn disabled_services_stay_disabled() {
    use nova_core::service;
    let tmp = tempfile::tempdir().unwrap();
    let cfg = config(tmp.path());
    let root = cfg.paths.root.clone();
    let list = || service::list(&root, &Db::new(&cfg.paths.db).load_all().unwrap());
    install(&cfg, &make_package(&cfg, tmp.path(), "1.0", ""));
    assert_eq!(list(), [service::Service { name: "greet".into(), package: "hello".into(), enabled: vec!["default".into()], suggested: Some("default".into()) }]);
    service::disable(&root, "greet", None).unwrap();
    install(&cfg, &make_package(&cfg, tmp.path(), "2.0", ""));
    let s = list();
    assert!(s[0].enabled.is_empty(), "{s:?}");
    assert_eq!(s[1].enabled, ["default"], "new services are enabled as shipped");
    assert!(!root.join("etc/runlevels/default/greet.nova-tmp").exists());
    // enabled again: upgrades keep that as well
    service::enable(&root, "greet", "default").unwrap();
    install(&cfg, &make_package(&cfg, tmp.path(), "3.0", ""));
    assert_eq!(list()[0].enabled, ["default"]);
}
