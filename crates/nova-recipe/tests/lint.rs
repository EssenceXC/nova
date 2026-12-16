//! Lint rules against inline recipes and a fixture repository.

use std::path::{Path, PathBuf};

use nova_recipe::{LintContext, RepoIndex, lint_recipe, lint_repo, parse_recipe};

const BASE: &str = r#"
[package]
name = "foo"
version = "1.0"
release = 1
description = "Foo library"
license = "MIT"

[[source]]
url = "https://example.org/foo-${version}.tar.gz"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"

[build]
system = "autotools"

[update]
provider = "html"
url = "https://example.org/"
regex = 'foo-([0-9.]+)\.tar\.gz'
"#;

/// Codes reported for `BASE` with `extra` appended and `replace` applied.
fn codes_with(replace: &[(&str, &str)], extra: &str) -> Vec<&'static str> {
    let mut text = BASE.to_owned();
    for (from, to) in replace {
        assert!(text.contains(from), "fixture does not contain {from:?}");
        text = text.replacen(from, to, 1);
    }
    text.push_str(extra);
    match parse_recipe(&text) {
        Err(d) => vec![d.code],
        Ok(r) => {
            let mut c: Vec<_> = lint_recipe(&r, &LintContext::default()).iter().map(|d| d.code).collect();
            c.sort();
            c.dedup();
            c
        }
    }
}

fn codes(extra: &str) -> Vec<&'static str> {
    codes_with(&[], extra)
}

#[test]
fn base_recipe_is_clean() {
    assert_eq!(codes(""), Vec::<&str>::new());
}

#[test]
fn parse_errors() {
    assert_eq!(codes("[broken"), ["E001"]);
    assert_eq!(codes("\n[security]\nunknown_key = 1\n"), ["E002"]);
    assert_eq!(codes_with(&[("release = 1", "release = \"one\"")], ""), ["E002"]);
    assert_eq!(codes_with(&[("system = \"autotools\"", "system = \"scons\"")], ""), ["E002"]);
}

#[test]
fn package_rules() {
    assert_eq!(codes_with(&[("name = \"foo\"", "name = \"Foo\"")], ""), ["E003"]);
    assert_eq!(codes_with(&[("version = \"1.0\"", "version = \"1.0-2\"")], ""), ["E004"]);
    assert_eq!(codes_with(&[("release = 1", "release = 0")], ""), ["E004"]);
    assert_eq!(codes_with(&[("Foo library", "Foo library.")], ""), ["W010"]);
    assert_eq!(codes_with(&[("Foo library", &"x".repeat(81))], ""), ["W010"]);
}

#[test]
fn source_rules() {
    let h = "sha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"";
    assert_eq!(codes_with(&[(h, "")], ""), ["E010"]);
    assert_eq!(codes_with(&[(h, "sha256 = \"abc\"")], ""), ["E010"]);
    assert_eq!(codes_with(&[("https://example.org/foo-", "http://example.org/foo-")], ""), ["E012"]);
    assert_eq!(
        codes(
            "\n[[source]]\ngit = \"https://example.org/foo.git\"\ncommit = \"v1.0\"\n"
        ),
        ["E011"]
    );
    assert_eq!(
        codes("\n[[source]]\ngit = \"https://example.org/foo.git\"\ncommit = \"0123456789abcdef0123456789abcdef01234567\"\n"),
        Vec::<&str>::new()
    );
    // signature without keys, keys with wrong format
    assert_eq!(
        codes_with(&[(h, &format!("{h}\nsignature = \"https://example.org/x.asc\""))], ""),
        ["E013"]
    );
    assert_eq!(
        codes_with(
            &[(h, &format!("{h}\nsignature = \"https://example.org/x.asc\"\npgp_keys = [\"DEADBEEF\"]"))],
            ""
        ),
        ["E013"]
    );
    // known signing upstream without signature
    assert_eq!(codes_with(&[("https://example.org/foo-", "https://ftp.gnu.org/gnu/foo/foo-")], ""), ["W002"]);
}

#[test]
fn insecure_transport_with_signature_is_allowed() {
    let h = "sha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"";
    let signed = format!(
        "{h}\nsignature = \"https://example.org/x.asc\"\npgp_keys = [\"5ED46A6721D365587791E2AA783FCD8E58BCAFBA\"]\nallow_insecure_transport = true"
    );
    assert_eq!(
        codes_with(&[("https://example.org/foo-", "ftp://example.org/foo-"), (h, &signed)], ""),
        Vec::<&str>::new()
    );
}

#[test]
fn variables() {
    assert_eq!(codes_with(&[("foo-${version}", "foo-${pkgver}")], ""), ["E014"]);
    assert_eq!(codes("\n[install]\nfiles = [{ from = \"a\", to = \"/usr/${nope}\" }]\n"), ["E014"]);
    assert_eq!(codes("\n[install]\nremove = [\"${libdir}/libfoo.a\"]\n"), Vec::<&str>::new());
}

#[test]
fn dependency_syntax() {
    assert_eq!(codes("\n[dependencies]\nruntime = [\"zlib>=1.2.13\", \"glibc\"]\n"), Vec::<&str>::new());
    assert_eq!(codes("\n[dependencies]\nruntime = [\"Zlib\"]\n"), ["E020"]);
}

#[test]
fn option_rules() {
    let ok = "\n[options.x264]\ndefault = true\ndescription = \"H.264\"\nconfigure_args = { on = [\"--enable-x264\"], off = [\"--disable-x264\"] }\n";
    assert_eq!(codes(ok), Vec::<&str>::new());
    assert_eq!(codes("\n[options.x264]\ndescription = \"H.264\"\n"), ["E030"]);
    assert_eq!(codes("\n[options.x264]\ndefault = true\n"), ["E030"]);
    assert_eq!(codes("\n[options.x264]\ndefault = true\ndescription = \"x\"\nrequires = [\"gpl\"]\n"), ["E030"]);
    assert_eq!(
        codes("\n[[build.steps]]\nphase = \"build\"\ncmd = [\"true\"]\noptions = { lto = true }\n"),
        ["E030"]
    );
}

#[test]
fn step_rules() {
    assert_eq!(codes("\n[[build.steps]]\nphase = \"build\"\ncmd = []\n"), ["E031"]);
    assert_eq!(codes("\n[[build.steps]]\nphase = \"build\"\nmode = \"replace\"\ncmd = [\"make\"]\n"), ["W021"]);
    assert_eq!(
        codes("\n[[build.steps]]\nphase = \"prepare\"\ncmd = [\"bash\", \"${filesdir}/gen.sh\"]\n"),
        ["W020"]
    );
    assert_eq!(codes_with(&[("system = \"autotools\"", "system = \"custom\"")], ""), ["E031"]);
    assert_eq!(codes("\n[[hooks.post_install]]\nrun = []\n"), ["E031"]);
}

#[test]
fn install_rules() {
    let bin = "\n[install]\nusrmerge_fixup = false\nfiles = [{ from = \"x\", to = \"/sbin/x\" }]\n";
    assert_eq!(codes(bin), ["E040"]);
    assert_eq!(codes("\n[install]\nfiles = [{ from = \"x\", to = \"/sbin/x\" }]\n"), Vec::<&str>::new());
    assert_eq!(codes("\n[install]\nfiles = [{ from = \"x\", to = \"/usr/bin/x\", mode = \"0988\" }]\n"), ["E002"]);
    assert_eq!(
        codes("\n[install]\npermissions = [{ path = \"/var/lib/foo\", owner = \"foo\" }]\n"),
        ["E041"]
    );
    assert_eq!(
        codes("\n[install]\npermissions = [{ path = \"/var/lib/foo\", owner = \"foo\" }]\n\n[[user]]\nname = \"foo\"\nsystem = true\n"),
        Vec::<&str>::new()
    );
    assert_eq!(
        codes_with(
            &[("license = \"MIT\"", "license = \"MIT\"\ninstallonly = true")],
            "\n[install]\nfiles = [{ from = \"x\", to = \"/boot/vmlinuz\" }]\n"
        ),
        ["E050"]
    );
}

#[test]
fn update_rules() {
    let no_update = BASE.split("[update]").next().unwrap().to_owned();
    let r = parse_recipe(&no_update).unwrap();
    let c: Vec<_> = lint_recipe(&r, &LintContext::default()).iter().map(|d| d.code).collect();
    assert_eq!(c, ["W001"]);

    assert_eq!(codes_with(&[("regex = 'foo-([0-9.]+)\\.tar\\.gz'", "")], ""), ["E070"]);
    assert_eq!(codes_with(&[("regex = 'foo-([0-9.]+)\\.tar\\.gz'", "regex = 'foo-(['")], ""), ["E070"]);
    assert_eq!(codes_with(&[("provider = \"html\"", "provider = \"none\"")], ""), ["W030"]);
    assert_eq!(codes_with(&[("provider = \"html\"", "provider = \"html\"\ninterval = \"30m\"")], ""), ["E070"]);
    assert_eq!(codes_with(&[("provider = \"html\"", "provider = \"html\"\ndisabled = true")], ""), ["E070"]);
}

#[test]
fn profile_rules() {
    assert_eq!(
        codes("\n[profile.cross]\nconfigure_args = [\"--host=${chost}\", \"--build=${build_triplet}\"]\n"),
        Vec::<&str>::new()
    );
    assert_eq!(codes("\n[profile.final]\nconfigure_args = []\n"), ["E002"]);
}

fn fixture_repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/repo")
}

#[test]
fn fixture_repository() {
    let root = fixture_repo();
    assert_eq!(RepoIndex::find_root(&root.join("core/alpha")).unwrap(), root.canonicalize().unwrap());
    let index = RepoIndex::load(&root).unwrap();
    let diags = lint_repo(&index);
    let mut found: Vec<(String, &str)> = diags
        .iter()
        .map(|d| {
            let f = d.file.as_ref().unwrap().strip_prefix(&root).unwrap();
            (f.parent().unwrap().display().to_string(), d.code)
        })
        .collect();
    found.sort();
    let expected = [
        ("core/beta", "E013"),  // key file missing
        ("core/beta", "E020"),  // nosuchpkg
        ("core/beta", "E021"),  // beta -> gamma -> beta (via provides libbeta)
        ("core/beta", "E060"),  // missing.patch
        ("core/broken", "E001"),
        ("core/wrongdir", "E003"),
        ("net/alpha", "E003"),  // duplicate alpha
        ("net/alpha", "E060"),  // fix.patch only exists in core/alpha
    ];
    let expected: Vec<(String, &str)> = expected.iter().map(|(a, b)| (a.to_string(), *b)).collect();
    assert_eq!(found, expected, "{diags:#?}");

    let cycle = diags.iter().find(|d| d.code == "E021").unwrap();
    assert!(cycle.message.ends_with("beta -> gamma -> beta"), "{}", cycle.message);
}

/// Favor's recipe repository: `$FAVOR_RECIPES`, else a `favor-linux`
/// checkout next to this one.
fn favor_recipes() -> Option<std::path::PathBuf> {
    let p = match std::env::var_os("FAVOR_RECIPES") {
        Some(p) => p.into(),
        None => Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../favor-linux/recipes"),
    };
    p.join("repo.toml").is_file().then_some(p)
}

#[test]
fn shipped_recipes_only_have_the_known_warnings() {
    let Some(root) = favor_recipes() else {
        eprintln!("skipped: no Favor recipes (set FAVOR_RECIPES=<favor-linux>/recipes)");
        return;
    };
    let index = RepoIndex::load(&root).unwrap();
    assert!(index.recipes.len() >= 2);
    for d in lint_repo(&index) {
        let in_recipe = |r: &str| d.file.as_ref().is_some_and(|f| f.ends_with(format!("{r}/recipe.toml")));
        // Weak signatures (mostly DSA-1024 keys of the 2000s) need a reason
        // next to the setting.
        let reason = || std::fs::read_to_string(d.file.as_ref().unwrap()).unwrap().lines().filter(|l| l.starts_with("allow_weak_signature")).all(|l| l.contains('#'));
        let expected = (d.code == "W003" && reason())
            // scripts in files/: gcc's toolchain sanity check, tzdata's zic loop,
            // lua's shared library, the catalogs of DocBook, NVIDIA's installer
            // and module builds, 7-Zip's makefiles (they set CFLAGS themselves)
            || (d.code == "W020" && ["gcc", "tzdata", "lua", "docbook-xml", "docbook-xsl", "nvidia-utils", "nvidia-open", "7zip"].iter().any(|r| in_recipe(r)))
            // CPython is signed with Sigstore only, which Nova does not verify yet
            || (d.code == "W002" && ["python", "python3.14"].iter().any(|r| in_recipe(r)))
            // stage 3 gettext installs only three programs; elfutils only libelf/;
            // openssh must not create host keys in the package; device-mapper is
            // only a part of LVM2
            || (d.code == "W021" && ["gettext", "elfutils", "openssh", "device-mapper"].iter().any(|r| in_recipe(r)));
        assert!(expected, "{d}");
    }
}

#[test]
fn defaults_without_tables_match_empty_tables() {
    let r = parse_recipe(BASE).unwrap();
    assert!(r.install.usrmerge_fixup, "usrmerge_fixup defaults to true without [install]");
    assert!(r.build.check && r.build.parallel && r.build.strip);
}
