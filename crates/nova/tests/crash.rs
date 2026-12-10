//! Crash recovery of the real binary: exit after every journal step
//! (NOVA_DEBUG_CRASH_AFTER) while two packages are upgraded or removed.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use nova_core::build::Variant;
use nova_core::config::Config;
use nova_core::db::Db;
use nova_core::manifest::Origin;
use nova_core::options::OptionSet;
use nova_core::package::{self, PackageInput};
use nova_recipe::vars::{BuildEnv, Vars};

struct Env {
    tmp: tempfile::TempDir,
    cfg: Config,
}

impl Env {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(tmp.path().join("nova.toml"), "format_version = 1\n").unwrap();
        let cfg = Config::load(&root, Some(&tmp.path().join("nova.toml"))).unwrap();
        Self { tmp, cfg }
    }

    fn root(&self) -> PathBuf {
        self.tmp.path().join("root")
    }

    /// `name version` with one file of its own per version and a hook.
    fn package(&self, name: &str, version: &str) -> String {
        let work = self.tmp.path().join(format!("w-{name}-{version}"));
        let dest = work.join("dest");
        let rdir = work.join(name);
        fs::create_dir_all(rdir.join("files")).unwrap();
        fs::write(rdir.join("recipe.toml"), "x").unwrap();
        fs::create_dir_all(dest.join("usr/share").join(name)).unwrap();
        fs::write(dest.join(format!("usr/share/{name}/version")), version).unwrap();
        fs::write(dest.join(format!("usr/share/{name}/only-{version}")), "x").unwrap();
        let r = nova_recipe::parse_recipe(&format!(
            "[package]\nname = \"{name}\"\nversion = \"{version}\"\nrelease = 1\ndescription = \"d\"\nlicense = \"MIT\"\n\
             [build]\nsystem = \"custom\"\n[[build.steps]]\nphase = \"build\"\ncmd = [\"true\"]\n\
             [[hooks.post_upgrade]]\nrun = [\"/usr/bin/hook-{name}\"]\n"
        ))
        .unwrap();
        let env = BuildEnv { srcdir: work.display().to_string(), destdir: dest.display().to_string(), filesdir: rdir.join("files").display().to_string(), ..BuildEnv::default() };
        let vars = Vars::for_recipe(&r, &env);
        let p = package::create(
            &PackageInput {
                cfg: &self.cfg, recipe: &r, recipe_dir: &rdir, repo: "test", variant: Variant::Native, options: &OptionSet::new(), destdir: &dest, vars: &vars,
                runtime_deps: vec![], source_hashes: vec![], source_date_epoch: 1_700_000_000, origin: Origin::Source,
            },
            &mut std::io::sink(),
        )
        .unwrap();
        p.display().to_string()
    }

    fn nova(&self, args: &[&str], crash: &str) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_nova"));
        c.arg("--root").arg(self.root()).arg("--config").arg(self.tmp.path().join("nova.toml")).arg("-y").args(args);
        if !crash.is_empty() {
            c.env("NOVA_DEBUG_CRASH_AFTER", crash);
        }
        c.output().unwrap()
    }

    fn files(&self) -> Vec<String> {
        fn walk(d: &Path, out: &mut Vec<String>) {
            for e in fs::read_dir(d).into_iter().flatten().flatten() {
                if e.file_type().unwrap().is_dir() { walk(&e.path(), out) } else { out.push(e.file_name().to_string_lossy().into_owned()) }
            }
        }
        let mut out = Vec::new();
        walk(&self.root().join("usr"), &mut out);
        out.sort();
        out
    }
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

#[test]
fn upgrade_is_finished_after_a_crash_at_every_step() {
    for step in ["users_created", "files_staged", "files_committed", "db_updated", "old_files_removed"] {
        let e = Env::new();
        let o = e.nova(&["install", &e.package("aa", "1"), &e.package("bb", "1")], "");
        assert!(o.status.success(), "{}", text(&o));
        let (a, b) = (e.package("aa", "2"), e.package("bb", "2"));
        let o = e.nova(&["install", &a, &b], step);
        assert_eq!(o.status.code(), Some(99), "{step}: {}", text(&o));
        assert_eq!(e.nova(&["install", &a], "").status.code(), Some(10), "{step}: blocked until recovered");

        let out = text(&e.nova(&["recover"], ""));
        assert!(!e.cfg.paths.journal.exists(), "{step}: {out}");
        assert_eq!(e.files(), ["only-2", "only-2", "version", "version"], "{step}: {out}");
        for p in ["aa", "bb"] {
            assert_eq!(Db::new(&e.cfg.paths.db).get(p).unwrap().unwrap().manifest.package.version, "2", "{step}");
            assert!(out.contains(&format!("hook-{p}")), "{step}: the hook of {p} did not run: {out}");
        }
        assert!(e.nova(&["verify"], "").status.success(), "{step}");
        // The transaction record knows both packages: it can be rolled back.
        let o = e.nova(&["rollback", "2"], "");
        assert_eq!(e.files(), ["only-1", "only-1", "version", "version"], "{step}: {}", text(&o));
    }
}

#[test]
fn removal_is_finished_after_a_crash_at_every_step() {
    for step in ["files_removed", "db_removed"] {
        let e = Env::new();
        assert!(e.nova(&["install", &e.package("aa", "1"), &e.package("bb", "1")], "").status.success());
        assert_eq!(e.nova(&["remove", "aa", "bb"], step).status.code(), Some(99), "{step}");
        let o = e.nova(&["recover"], "");
        assert!(o.status.success(), "{step}: {}", text(&o));
        assert_eq!(e.files(), Vec::<String>::new(), "{step}");
        assert!(Db::new(&e.cfg.paths.db).load_all().unwrap().is_empty(), "{step}");
    }
}

#[test]
fn half_written_journal_record_is_ignored() {
    let e = Env::new();
    assert!(e.nova(&["install", &e.package("aa", "1")], "").status.success());
    assert_eq!(e.nova(&["install", &e.package("aa", "2")], "files_staged").status.code(), Some(99));
    let mut j = fs::read_to_string(&e.cfg.paths.journal).unwrap();
    j.push_str("{ tx = 2, pkg = \"a");
    fs::write(&e.cfg.paths.journal, j).unwrap();
    e.nova(&["recover"], "");
    assert_eq!(e.files(), ["only-2", "version"]);
}
