//! Install DB: plain files under `/var/lib/nova/db` (docs/package-format.md §5).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use nova_recipe::schema::Hooks;
use serde::{Deserialize, Serialize};

use crate::manifest::{FileEntry, FileType, Manifest, Origin, files_to_string, parse_files};
use crate::util::{atomic_write, fsync_dir};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Reason {
    Explicit,
    Dependency,
    Build,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub reason: Reason,
    pub installed_at: toml::value::Datetime,
    pub transaction: u64,
    /// Effective options of the installed build.
    #[serde(default)]
    pub options: BTreeMap<String, bool>,
    /// The subset chosen with `-o`: kept across upgrades (between
    /// package.toml and the global `[options]` in precedence).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub cli_options: BTreeMap<String, bool>,
    /// Bootstrap stage the package was built in (`temp`: to be replaced).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    pub origin: Origin,
    #[serde(default)]
    pub pinned: bool,
    pub repo: String,
}

/// One installed package.
#[derive(Debug, Clone)]
pub struct Installed {
    /// Directory name: `<name>` or `<name>@<version>` for installonly packages
    /// (without the release: a new release of the same version has the same
    /// files and replaces it).
    pub key: String,
    pub manifest: Manifest,
    pub files: Vec<FileEntry>,
    pub hooks: Option<Hooks>,
    pub state: State,
}

impl Installed {
    pub fn name(&self) -> &str {
        &self.manifest.package.name
    }

    pub fn file_map(&self) -> HashMap<&str, &FileEntry> {
        self.files.iter().map(|f| (f.path.as_str(), f)).collect()
    }
}

pub fn installonly_key(name: &str, version: &str) -> String {
    format!("{name}@{version}")
}

/// DB key of a package.
pub fn key_for(m: &Manifest) -> String {
    if m.package.installonly { installonly_key(&m.package.name, &m.package.version) } else { m.package.name.clone() }
}

#[derive(Debug, Clone)]
pub struct Db {
    pub dir: PathBuf,
}

impl Db {
    pub fn new(dir: &Path) -> Self {
        Self { dir: dir.to_path_buf() }
    }

    fn ensure(&self) -> Result<()> {
        fs::create_dir_all(&self.dir).with_context(|| format!("creating {}", self.dir.display()))?;
        let fv = self.dir.join("format_version");
        if !fv.exists() {
            atomic_write(&fv, b"1\n")?;
        }
        Ok(())
    }

    pub fn load_key(&self, key: &str) -> Result<Option<Installed>> {
        let d = self.dir.join(key);
        if !d.join("state.toml").is_file() {
            return Ok(None);
        }
        let read = |f: &str| fs::read_to_string(d.join(f)).with_context(|| format!("reading {}/{f}", d.display()));
        let manifest = Manifest::from_toml(&read("manifest.toml")?)?;
        let files = parse_files(&read("files")?)?;
        let state: State = toml::from_str(&read("state.toml")?).context("parsing state.toml")?;
        let hooks = match fs::read_to_string(d.join("hooks.toml")) {
            Ok(t) => Some(toml::from_str(&t).context("parsing hooks.toml")?),
            Err(_) => None,
        };
        Ok(Some(Installed { key: key.to_owned(), manifest, files, hooks, state }))
    }

    /// All installed packages, sorted by key.
    pub fn load_all(&self) -> Result<Vec<Installed>> {
        let mut out = Vec::new();
        let Ok(rd) = fs::read_dir(&self.dir) else { return Ok(out) };
        let mut keys: Vec<String> = rd
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|k| !k.starts_with('.'))
            .collect();
        keys.sort();
        for k in keys {
            if let Some(i) = self.load_key(&k)? {
                out.push(i);
            }
        }
        Ok(out)
    }

    /// The installed (non-installonly) package `name`, or the newest
    /// installonly instance.
    pub fn get(&self, name: &str) -> Result<Option<Installed>> {
        if let Some(i) = self.load_key(name)? {
            return Ok(Some(i));
        }
        let mut all: Vec<Installed> = self.load_all()?.into_iter().filter(|i| i.name() == name).collect();
        all.sort_by(|a, b| nova_recipe::version::compare_full(&a.manifest.full_version(), &b.manifest.full_version()));
        Ok(all.pop())
    }

    /// Write an entry; each file is replaced atomically, state.toml last.
    pub fn write(&self, inst: &Installed) -> Result<()> {
        self.ensure()?;
        let d = self.dir.join(&inst.key);
        fs::create_dir_all(&d)?;
        atomic_write(&d.join("manifest.toml"), inst.manifest.to_toml()?.as_bytes())?;
        atomic_write(&d.join("files"), files_to_string(&inst.files).as_bytes())?;
        match &inst.hooks {
            Some(h) => atomic_write(&d.join("hooks.toml"), toml::to_string(h)?.as_bytes())?,
            None => {
                let _ = fs::remove_file(d.join("hooks.toml"));
            }
        }
        atomic_write(&d.join("state.toml"), toml::to_string(&inst.state)?.as_bytes())?;
        fsync_dir(&self.dir)?;
        Ok(())
    }

    pub fn remove(&self, key: &str) -> Result<()> {
        let d = self.dir.join(key);
        // state.toml first: a half-removed entry is then simply "not installed".
        let _ = fs::remove_file(d.join("state.toml"));
        crate::util::remove_dir_all_if_exists(&d)?;
        if self.dir.is_dir() {
            fsync_dir(&self.dir)?;
        }
        Ok(())
    }

    /// path → key for every non-directory entry.
    pub fn owners(&self) -> Result<HashMap<String, String>> {
        let mut m = HashMap::new();
        for i in self.load_all()? {
            for f in &i.files {
                if f.ty != FileType::Dir {
                    m.insert(f.path.clone(), i.key.clone());
                }
            }
        }
        Ok(m)
    }
}
