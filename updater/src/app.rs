//! What all parts share: configuration, database, Git, the recipes on `main`.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use anyhow::{Context, Result};
use nova_recipe::repo::{RecipeEntry, RepoIndex};
use nova_recipe::schema::Provider;

use crate::config::Config;
use crate::db::{Db, OnMain};
use crate::git::Git;

/// The files of one commit, as long as someone uses them.
pub struct Tree {
    pub commit: String,
    pub dir: PathBuf,
    pub index: RepoIndex,
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Tree {
    /// Path of `recipe.toml` in the repository.
    pub fn path_of(&self, e: &RecipeEntry) -> String {
        e.path.strip_prefix(&self.dir).unwrap_or(&e.path).to_string_lossy().into_owned()
    }
}

pub struct App {
    pub cfg: Config,
    pub db: Db,
    pub git: Git,
    tree: RwLock<Option<Arc<Tree>>>,
    /// One writer to `main` at a time.
    writing: Mutex<()>,
}

impl App {
    pub fn open(cfg: Config) -> Result<Self> {
        let db = Db::open(&cfg.db())?;
        let git = Git::open(&cfg.repo)?;
        Ok(Self { cfg, db, git, tree: RwLock::new(None), writing: Mutex::new(()) })
    }

    pub fn tree(&self) -> Result<Arc<Tree>> {
        self.tree.read().unwrap_or_else(PoisonError::into_inner).clone().context("the recipes are not loaded yet")
    }

    /// Read the recipes again if `main` moved.
    pub fn reload(&self) -> Result<()> {
        let _w = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        self.reload_locked()
    }

    fn reload_locked(&self) -> Result<()> {
        let head = self.git.head()?;
        if self.tree().is_ok_and(|t| t.commit == head) {
            return Ok(());
        }
        let dir = self.cfg.trees().join(&head);
        nova_core::util::remove_dir_all_if_exists(&dir)?;
        std::fs::create_dir_all(&dir)?;
        nova_core::repo::export(&self.git.dir, &head, &dir)?;
        let tree = Tree { commit: head, index: RepoIndex::load(&dir)?, dir };
        for f in &tree.index.failures {
            eprintln!("warning: {f}");
        }
        let mut recipes = Vec::new();
        for e in &tree.index.recipes {
            recipes.push((tree.path_of(e), std::fs::read_to_string(&e.path)?, e));
        }
        self.db.sync_recipes(&recipes.iter().map(|(path, text, e)| on_main(path, text, e)).collect::<Vec<_>>())?;
        *self.tree.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(tree));
        Ok(())
    }

    /// Commit one changed file to `main`. `check` decides, with the text that
    /// is there now, whether that is still right.
    pub fn commit(&self, path: &str, content: &str, message: &str, check: impl FnOnce(Option<&str>) -> Result<()>) -> Result<String> {
        self.commit_files(&[(path, content)], message, |now| check(now[0].as_deref()))
    }

    /// Commit changed files to `main` as one commit. `check` gets the texts
    /// that are there now, in the same order.
    pub fn commit_files(&self, files: &[(&str, &str)], message: &str, check: impl FnOnce(&[Option<String>]) -> Result<()>) -> Result<String> {
        let _w = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        self.reload_locked()?;
        let tree = self.tree()?;
        let now: Vec<Option<String>> = files.iter().map(|(p, _)| std::fs::read_to_string(tree.dir.join(p)).ok()).collect();
        check(&now)?;
        let files: Vec<(&str, &[u8])> = files.iter().map(|(p, c)| (*p, c.as_bytes())).collect();
        self.git.commit_files(&tree.commit, &files, message)
    }
}

pub fn on_main<'a>(path: &'a str, text: &'a str, e: &'a RecipeEntry) -> OnMain<'a> {
    let r = &e.recipe;
    let provider = r.update.as_ref().filter(|u| !u.disabled && u.provider != Provider::None).map(|u| provider_name(u.provider));
    let group = r.update.as_ref().filter(|u| !u.disabled).and_then(|u| u.group.as_deref()).filter(|g| !g.is_empty());
    let leader = r.update.as_ref().is_some_and(|u| u.group_leader);
    OnMain { name: &r.package.name, path, version: &r.package.version, release: r.package.release, provider, text, group, leader }
}

fn provider_name(p: Provider) -> &'static str {
    match p {
        Provider::Github => "GitHub",
        Provider::Gitlab => "GitLab",
        Provider::Gitea => "Gitea",
        Provider::GitTags => "Git tags",
        Provider::Pypi => "PyPI",
        Provider::Crates => "crates.io",
        Provider::Npm => "npm",
        Provider::Anitya => "Anitya",
        Provider::Kernel => "kernel.org",
        Provider::Html => "web page",
        Provider::FtpListing => "file listing",
        Provider::None => "none",
    }
}
