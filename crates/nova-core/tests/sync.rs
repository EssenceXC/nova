//! `nova sync` against real git repositories signed with real SSH keys.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use nova_core::config::{Config, RepoConfig};
use nova_core::repo::{repo_paths, sync_repo};

fn run(dir: &Path, args: &[&str]) -> String {
    let o = Command::new(args[0]).args(&args[1..]).current_dir(dir).output().unwrap();
    assert!(o.status.success(), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8_lossy(&o.stdout).trim().to_owned()
}

fn keygen(dir: &Path, name: &str) -> PathBuf {
    let k = dir.join(name);
    run(dir, &["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", k.to_str().unwrap()]);
    k
}

struct Upstream {
    dir: PathBuf,
}

impl Upstream {
    fn new(tmp: &Path) -> Self {
        let dir = tmp.join("upstream");
        fs::create_dir_all(&dir).unwrap();
        run(&dir, &["git", "init", "-q", "-b", "main"]);
        run(&dir, &["git", "config", "user.name", "Test"]);
        run(&dir, &["git", "config", "user.email", "test@example.invalid"]);
        run(&dir, &["git", "config", "gpg.format", "ssh"]);
        run(&dir, &["git", "config", "commit.gpgsign", "false"]);
        Self { dir }
    }

    fn commit(&self, file: &str, content: &str, key: Option<&Path>) -> String {
        let p = self.dir.join(file);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, content).unwrap();
        run(&self.dir, &["git", "add", "-A"]);
        let mut args = vec!["git".to_owned()];
        if let Some(k) = key {
            args.extend(["-c".into(), format!("user.signingkey={}", k.display()), "commit".into(), "-q".into(), "-S".into()]);
        } else {
            args.extend(["commit".into(), "-q".into()]);
        }
        args.extend(["-m".into(), format!("update {file}")]);
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        run(&self.dir, &a);
        run(&self.dir, &["git", "rev-parse", "HEAD"])
    }
}

fn setup(tmp: &Path, trusted: &Path) -> (Config, RepoConfig) {
    let root = tmp.join("root");
    fs::create_dir_all(&root).unwrap();
    let cfg = Config::load(&root, Some(&tmp.join("none.toml"))).unwrap();
    // Trusted keys are looked up inside the target root, like /etc/nova/keys.
    fs::create_dir_all(root.join("etc/nova/keys")).unwrap();
    fs::copy(trusted.with_extension("pub"), root.join("etc/nova/keys/favor.pub")).unwrap();
    let repo = RepoConfig {
        name: "favor".into(),
        url: tmp.join("upstream").display().to_string(),
        branch: "main".into(),
        priority: 100,
        trusted_keys: vec![PathBuf::from("/etc/nova/keys/favor.pub")],
        max_age: None,
        trust: None,
    };
    (cfg, repo)
}

fn heartbeat_now() -> String {
    format!("{}\n", jiff::Timestamp::now())
}

#[test]
fn signed_history_syncs_and_attacks_are_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path();
    let good = keygen(t, "good");
    let evil = keygen(t, "evil");
    let up = Upstream::new(t);
    let (cfg, repo) = setup(t, &good);

    up.commit("repo.toml", "format_version = 1\nname = \"favor\"\nmin_nova_version = \"0.1.0\"\n", Some(&good));
    let c2 = up.commit(".nova/heartbeat", &heartbeat_now(), Some(&good));

    let mut out = Vec::new();
    let r = sync_repo(&cfg, &repo, &mut out).unwrap();
    assert_eq!(r.verified_commits, 2);
    assert_eq!(r.new, c2);
    let p = repo_paths(&cfg, "favor");
    assert!(p.checkout.join("repo.toml").is_file());
    assert_eq!(fs::read_to_string(&p.verified).unwrap().trim(), c2);
    let out_s = String::from_utf8_lossy(&out);
    assert!(!out_s.contains("warning"), "{out_s}");

    // incremental: only the new commit is verified
    let c3 = up.commit("core/a/recipe.toml", "x", Some(&good));
    assert_eq!(sync_repo(&cfg, &repo, &mut Vec::new()).unwrap().verified_commits, 1);

    // unsigned commit → rejected, state unchanged
    up.commit("core/a/recipe.toml", "unsigned", None);
    let e = sync_repo(&cfg, &repo, &mut Vec::new()).unwrap_err();
    assert_eq!(nova_core::exit_code(&e), 4, "{e:#}");
    assert!(format!("{e:#}").contains("not signed"));
    assert_eq!(fs::read_to_string(&p.verified).unwrap().trim(), c3);
    assert_eq!(fs::read_to_string(p.checkout.join("core/a/recipe.toml")).unwrap(), "x");

    // signed by an untrusted key → rejected
    run(&up.dir, &["git", "reset", "-q", "--hard", &c3]);
    up.commit("core/a/recipe.toml", "evil", Some(&evil));
    let e = sync_repo(&cfg, &repo, &mut Vec::new()).unwrap_err();
    assert!(format!("{e:#}").contains("not signed by a trusted key"), "{e:#}");

    // history rewrite (validly signed, but not a descendant) → rejected
    run(&up.dir, &["git", "reset", "-q", "--hard", &c2]);
    up.commit("core/b/recipe.toml", "rewritten", Some(&good));
    let e = sync_repo(&cfg, &repo, &mut Vec::new()).unwrap_err();
    assert!(format!("{e:#}").contains("does not descend"), "{e:#}");
    assert_eq!(fs::read_to_string(&p.verified).unwrap().trim(), c3);
}

#[test]
fn stale_heartbeat_warns() {
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path();
    let good = keygen(t, "good");
    let up = Upstream::new(t);
    let (cfg, repo) = setup(t, &good);
    up.commit(".nova/heartbeat", "2020-01-01T00:00:00Z\n", Some(&good));
    let mut out = Vec::new();
    sync_repo(&cfg, &repo, &mut out).unwrap();
    assert!(String::from_utf8_lossy(&out).contains("may be frozen"));
    assert!(nova_core::repo::is_stale(&cfg, &repo).is_some());
}
