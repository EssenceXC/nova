//! The bare recipe repository: read `main`, add signed commits to it.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail, ensure};
use nova_core::repo::{load_trusted_keys, verify_commit};

use crate::config;

pub const MAIN: &str = "refs/heads/main";

pub struct Git {
    pub dir: PathBuf,
    key: PathBuf,
    name: String,
    email: String,
    /// Public part of `key`, as one line.
    pub public_key: String,
}

/// Run git, feed it `stdin`, return its output.
fn run(mut c: Command, stdin: &[u8]) -> Result<Vec<u8>> {
    let what = format!("{:?}", c.get_args().find(|a| !a.to_string_lossy().starts_with('-')).unwrap_or_default());
    let mut child = c
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("starting git")?;
    child.stdin.take().expect("piped").write_all(stdin)?;
    let o = child.wait_with_output()?;
    ensure!(o.status.success(), "git {what} failed: {}", String::from_utf8_lossy(&o.stderr).trim());
    Ok(o.stdout)
}

fn line(out: Vec<u8>) -> String {
    String::from_utf8_lossy(&out).trim().to_owned()
}

impl Git {
    pub fn open(repo: &config::Repo) -> Result<Self> {
        let o = Command::new("ssh-keygen").arg("-y").arg("-P").arg("").arg("-f").arg(&repo.signing_key).output().context("starting ssh-keygen")?;
        ensure!(o.status.success(), "cannot use the signing key {}: {}", repo.signing_key.display(), String::from_utf8_lossy(&o.stderr).trim());
        Ok(Self {
            dir: repo.bare_path.clone(),
            key: repo.signing_key.clone(),
            name: repo.committer_name.clone(),
            email: repo.committer_email.clone(),
            public_key: line(o.stdout),
        })
    }

    fn git(&self, args: &[&str]) -> Command {
        let mut c = Command::new("git");
        // The repository belongs to the git user that takes the pushes.
        c.args(["-c", "safe.directory=*", "-c", "gpg.format=ssh"]).arg("-c").arg(format!("user.signingkey={}", self.key.display())).arg("--git-dir").arg(&self.dir).args(args);
        for who in ["AUTHOR", "COMMITTER"] {
            c.env(format!("GIT_{who}_NAME"), &self.name).env(format!("GIT_{who}_EMAIL"), &self.email);
        }
        c
    }

    /// The commit `main` is at.
    pub fn head(&self) -> Result<String> {
        Ok(line(run(self.git(&["rev-parse", "--verify", "--quiet", "--end-of-options", MAIN]), b"").context("the repository has no branch main (nova-updater admin init-repo)")?))
    }

    /// A signed commit on top of `parent` that replaces one file, and `main`
    /// moved to it. Fails if `main` is not at `parent` any more.
    pub fn commit_files(&self, parent: &str, files: &[(&str, &[u8])], message: &str) -> Result<String> {
        let tmp = TempIndex::new(&self.dir);
        let indexed = |args: &[&str]| {
            let mut c = self.git(args);
            c.env("GIT_INDEX_FILE", &tmp.0);
            c
        };
        run(indexed(&["read-tree", parent]), b"")?;
        for (path, content) in files {
            let blob = line(run(self.git(&["hash-object", "-w", "--stdin"]), content)?);
            run(indexed(&["update-index", "--add", "--cacheinfo", &format!("100644,{blob},{path}")]), b"")?;
        }
        let tree = line(run(indexed(&["write-tree"]), b"")?);
        self.commit_tree(&tree, Some(parent), message)
    }

    /// First commit of a new repository: everything in `seed`.
    pub fn init(&self, seed: &Path) -> Result<String> {
        ensure!(seed.join("repo.toml").is_file(), "{} has no repo.toml", seed.display());
        if !self.dir.join("HEAD").is_file() {
            std::fs::create_dir_all(&self.dir)?;
            run(self.git(&["init", "--quiet", "--bare", "--initial-branch=main"]), b"")?;
        }
        if self.head().is_ok() {
            bail!("{} already has a branch main", self.dir.display());
        }
        let tmp = TempIndex::new(&self.dir);
        let mut add = self.git(&["add", "-A", "."]);
        add.env("GIT_INDEX_FILE", &tmp.0).env("GIT_WORK_TREE", std::fs::canonicalize(seed)?).current_dir(seed);
        run(add, b"")?;
        let mut tree = self.git(&["write-tree"]);
        tree.env("GIT_INDEX_FILE", &tmp.0);
        let tree = line(run(tree, b"")?);
        self.commit_tree(&tree, None, "Import the recipes\n")
    }

    fn commit_tree(&self, tree: &str, parent: Option<&str>, message: &str) -> Result<String> {
        let mut args = vec!["commit-tree", "-S", tree, "-F", "-"];
        if let Some(p) = parent {
            args.extend(["-p", p]);
        }
        let commit = line(run(self.git(&args), message.as_bytes())?);
        // What the clients will check, before they can see it.
        self.verify(&commit)?;
        // Only if it did not move since; all zeros: it must not exist.
        run(self.git(&["update-ref", "-m", "nova-updater", MAIN, &commit, parent.unwrap_or(&"0".repeat(40))]), b"")?;
        Ok(commit)
    }

    /// Send `main` to `url`, only forward.
    pub fn push(&self, url: &str, repo: &config::Repo) -> Result<()> {
        let mut c = self.git(&["push", "--quiet", "--porcelain", "--end-of-options", url, &format!("{MAIN}:{MAIN}")]);
        let mut ssh = "ssh -o BatchMode=yes -o ConnectTimeout=20".to_owned();
        if let Some(k) = &repo.publish_ssh_key {
            ssh += &format!(" -o IdentitiesOnly=yes -i '{}'", k.display());
        }
        if let Some(k) = &repo.publish_known_hosts {
            ssh += &format!(" -o StrictHostKeyChecking=yes -o UserKnownHostsFile='{}'", k.display());
        }
        c.env("GIT_SSH_COMMAND", ssh);
        run(c, b"").map(|_| ())
    }

    /// Is `commit` signed by the updater?
    pub fn verify(&self, commit: &str) -> Result<String> {
        let own = tempfile(&self.dir, "pub");
        std::fs::write(&own.0, format!("{}\n", self.public_key))?;
        verify_commit(&self.dir, commit, &load_trusted_keys(std::slice::from_ref(&own.0))?)
    }
}

/// The `pre-receive` hook: `old new ref` lines. Runs as the user who takes the
/// pushes, without the signing key. Clients verify on their own; this keeps
/// mistakes out (docs/repository.md §2).
pub fn pre_receive(dir: &Path, input: &str, trusted: &[PathBuf]) -> Result<()> {
    let git = |args: &[&str]| {
        let mut c = Command::new("git");
        c.arg("--git-dir").arg(dir).args(args);
        run(c, b"").map(line)
    };
    let keys = load_trusted_keys(trusted)?;
    let zero = |s: &str| s.bytes().all(|b| b == b'0');
    for l in input.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        let [old, new, name] = f[..] else { bail!("unexpected input `{l}`") };
        ensure!(name == MAIN, "only the branch main can be pushed, not {name}");
        ensure!(!zero(new), "main cannot be deleted");
        let range = if zero(old) { new.to_owned() } else { format!("{old}..{new}") };
        if !zero(old) {
            git(&["merge-base", "--is-ancestor", old, new]).map_err(|_| anyhow::anyhow!("main can only move forward"))?;
        }
        for c in git(&["rev-list", "--reverse", &range])?.lines() {
            verify_commit(dir, c, &keys)?;
        }
    }
    Ok(())
}

struct TempIndex(PathBuf);

fn tempfile(dir: &Path, what: &str) -> TempIndex {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    TempIndex(dir.join(format!("updater-{}-{}.{what}", std::process::id(), N.fetch_add(1, Ordering::Relaxed))))
}

impl TempIndex {
    fn new(dir: &Path) -> Self {
        tempfile(dir, "index")
    }
}

impl Drop for TempIndex {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
