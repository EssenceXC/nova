//! `--reuse`: when a cached package may stand in for a new build.

use std::fs;
use std::path::Path;

use nova_core::build::{BuildRequest, Variant, cached_build};
use nova_core::config::Config;
use nova_core::manifest::Origin;
use nova_core::options::OptionSet;
use nova_core::package::{self, PackageInput};
use nova_recipe::RecipeEntry;
use nova_recipe::vars::{BuildEnv, Vars};

const RECIPE: &str = "[package]\nname = \"foo\"\nversion = \"1.0\"\nrelease = 1\ndescription = \"d\"\nlicense = \"MIT\"\n\
                      [build]\nsystem = \"custom\"\n[[build.steps]]\nphase = \"build\"\ncmd = [\"true\"]\n";

fn entry(dir: &Path) -> RecipeEntry {
    RecipeEntry { path: dir.join("recipe.toml"), dir: dir.to_owned(), recipe: nova_recipe::parse_recipe(&fs::read_to_string(dir.join("recipe.toml")).unwrap()).unwrap() }
}

fn request<'a>(e: &'a RecipeEntry, options: OptionSet, deps: &[&str], variant: Variant) -> BuildRequest<'a> {
    BuildRequest {
        entry: e,
        repo: "test",
        keys_dir: None,
        options,
        variant,
        run_checks: false,
        runtime_deps: deps.iter().map(|d| (*d).to_owned()).collect(),
        tag: "t".into(),
        overlay: vec![],
        binary: false,
        reuse: true,
    }
}

fn why(cfg: &Config, req: &BuildRequest<'_>) -> String {
    match cached_build(cfg, req).unwrap() {
        Ok(_) => "reused".into(),
        Err(why) => why,
    }
}

#[test]
fn a_cached_build_is_reused_only_when_nothing_differs() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    fs::create_dir_all(&root).unwrap();
    fs::write(tmp.path().join("nova.toml"), "format_version = 1\n").unwrap();
    let cfg = Config::load(&root, Some(&tmp.path().join("nova.toml"))).unwrap();

    let rdir = tmp.path().join("recipes/foo");
    fs::create_dir_all(&rdir).unwrap();
    fs::write(rdir.join("recipe.toml"), RECIPE).unwrap();
    let e = entry(&rdir);
    assert_eq!(why(&cfg, &request(&e, OptionSet::new(), &["glibc"], Variant::Native)), "not built yet");

    // A dynamically linked program: it needs libc.so.6.
    let dest = tmp.path().join("dest");
    fs::create_dir_all(dest.join("usr/bin")).unwrap();
    fs::copy("/usr/bin/true", dest.join("usr/bin/foo")).unwrap();
    let env = BuildEnv { srcdir: tmp.path().display().to_string(), destdir: dest.display().to_string(), filesdir: rdir.join("files").display().to_string(), ..BuildEnv::default() };
    let vars = Vars::for_recipe(&e.recipe, &env);
    package::create(
        &PackageInput {
            cfg: &cfg, recipe: &e.recipe, recipe_dir: &rdir, repo: "test", variant: Variant::Native, options: &OptionSet::new(), destdir: &dest, vars: &vars,
            runtime_deps: vec!["glibc".into()], source_hashes: vec![], source_date_epoch: 1_700_000_000, origin: Origin::Source,
        },
        &mut std::io::sink(),
    )
    .unwrap();

    let req = request(&e, OptionSet::new(), &["glibc"], Variant::Native);
    assert_eq!(why(&cfg, &req), "libc.so.6 is missing");
    fs::create_dir_all(root.join("usr/lib")).unwrap();
    fs::write(root.join("usr/lib/libc.so.6"), "").unwrap();
    assert_eq!(why(&cfg, &req), "reused");

    let mut on = OptionSet::new();
    on.insert("x".into(), true);
    assert_eq!(why(&cfg, &request(&e, on, &["glibc"], Variant::Native)), "other options");
    assert_eq!(why(&cfg, &request(&e, OptionSet::new(), &["glibc", "zlib"], Variant::Native)), "other runtime dependencies");
    assert_eq!(why(&cfg, &request(&e, OptionSet::new(), &["glibc"], Variant::Multilib)), "not built yet");
    let mut staged = request(&e, OptionSet::new(), &["glibc"], Variant::Native);
    staged.overlay = vec![tmp.path().join("stage")];
    assert_eq!(why(&cfg, &staged), "built against staged packages");

    // Any change of recipe.toml or files/ means building again.
    fs::create_dir_all(rdir.join("files")).unwrap();
    fs::write(rdir.join("files/extra.conf"), "x").unwrap();
    assert_eq!(why(&cfg, &req), "the recipe changed");
}
