//! `/etc/nova/nova.toml`, `/etc/nova/package.toml` and the directory layout.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

fn default_cflags() -> String {
    "-march=native -O2 -pipe -fno-plt -fexceptions -Wp,-D_FORTIFY_SOURCE=3 -fstack-clash-protection -fcf-protection -fstack-protector-strong".into()
}
fn default_cxxflags() -> String {
    "${cflags} -Wp,-D_GLIBCXX_ASSERTIONS".into()
}
fn default_ldflags() -> String {
    "-Wl,-O1,--sort-common,--as-needed,-z,relro,-z,now,-z,pack-relative-relocs".into()
}
fn default_rustflags() -> String {
    "-C target-cpu=native -C opt-level=2".into()
}
fn default_build_dir() -> PathBuf {
    "/var/tmp/nova/build".into()
}
fn default_sources_dir() -> PathBuf {
    "/var/cache/nova/sources".into()
}
fn default_keep_build_dir() -> KeepBuildDir {
    KeepBuildDir::OnFailure
}
fn default_three() -> u32 {
    3
}
fn default_thirty() -> u32 {
    30
}
fn default_ten() -> u32 {
    10
}
fn default_priority() -> i32 {
    100
}
fn default_main() -> String {
    "main".into()
}
fn default_local_path() -> PathBuf {
    "/etc/nova/local".into()
}
fn default_max_build_time() -> String {
    "0".into()
}
fn default_format() -> u32 {
    1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeepBuildDir {
    Never,
    OnFailure,
    Always,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildConfig {
    #[serde(default)]
    pub jobs: u32,
    #[serde(default)]
    pub load_limit: u32,
    #[serde(default = "default_cflags")]
    pub cflags: String,
    #[serde(default = "default_cxxflags")]
    pub cxxflags: String,
    #[serde(default = "default_ldflags")]
    pub ldflags: String,
    #[serde(default = "default_rustflags")]
    pub rustflags: String,
    #[serde(default)]
    pub run_checks: bool,
    #[serde(default = "default_build_dir")]
    pub build_dir: PathBuf,
    #[serde(default = "default_keep_build_dir")]
    pub keep_build_dir: KeepBuildDir,
    #[serde(default = "default_max_build_time")]
    pub max_build_time: String,
    /// Root whose `/usr` and `/etc` the build sandbox uses as toolchain.
    /// Default `/` (the running system), also when `--root` targets another root.
    #[serde(default)]
    pub toolchain_root: Option<PathBuf>,
}

impl Default for BuildConfig {
    fn default() -> Self {
        toml::from_str("").expect("defaults")
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BinaryConfig {
    #[serde(default)]
    pub prefer_binary: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheConfig {
    #[serde(default = "default_three")]
    pub keep_versions: u32,
    #[serde(default = "default_thirty")]
    pub keep_days: u32,
    /// Host source cache (not prefixed by `--root`).
    #[serde(default = "default_sources_dir")]
    pub sources_dir: PathBuf,
}

impl Default for CacheConfig {
    fn default() -> Self {
        toml::from_str("").expect("defaults")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotConfig {
    pub enabled: Option<toml::Value>,
    #[serde(default = "default_ten")]
    pub keep: u32,
    pub subvolume: Option<String>,
    pub snapshot_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelConfig {
    #[serde(default = "default_three")]
    pub keep: u32,
    #[serde(default)]
    pub packages: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoConfig {
    pub name: String,
    pub url: String,
    #[serde(default = "default_main")]
    pub branch: String,
    #[serde(default = "default_priority")]
    pub priority: i32,
    #[serde(default)]
    pub trusted_keys: Vec<PathBuf>,
    pub max_age: Option<String>,
    pub trust: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalConfig {
    #[serde(default = "default_local_path")]
    pub path: PathBuf,
}

impl Default for LocalConfig {
    fn default() -> Self {
        Self { path: default_local_path() }
    }
}

/// `/etc/nova/nova.toml`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NovaConfig {
    #[serde(default = "default_format")]
    pub format_version: u32,
    #[serde(default)]
    pub build: BuildConfig,
    #[serde(default)]
    pub binary: BinaryConfig,
    #[serde(default)]
    pub options: BTreeMap<String, bool>,
    #[serde(default)]
    pub cache: CacheConfig,
    pub snapshots: Option<SnapshotConfig>,
    pub kernel: Option<KernelConfig>,
    #[serde(default)]
    pub repo: Vec<RepoConfig>,
    #[serde(default)]
    pub local: LocalConfig,
    /// Bootstrap profiles, selected with `--profile <name>`.
    #[serde(default)]
    pub profile: BTreeMap<String, ProfileConfig>,
}

/// `[profile.<name>]` of nova.toml (bootstrap, docs/bootstrap.md).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileConfig {
    /// Which recipe `[profile.<x>]` table applies (default: none).
    pub recipe_profile: Option<String>,
    /// `${chost}` and the autotools `--host`, e.g. `x86_64-favor-linux-gnu`.
    pub chost: Option<String>,
    /// `${build_triplet}`, the triplet of the machine running the build.
    pub build_triplet: Option<String>,
    /// Overrides `build.toolchain_root`.
    pub toolchain_root: Option<PathBuf>,
    /// Environment for every build (after the defaults, before recipe `env`).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Host paths bound read-only at the same path in the build sandbox
    /// (the cross toolchain, the sysroot).
    #[serde(default)]
    pub binds: Vec<PathBuf>,
    /// Recorded in the install DB (`stage = "temp"`: replaced later).
    pub stage: Option<String>,
    /// Packages the resolver treats as installed while this profile is
    /// active, like `--assume-installed` (the stage-1 toolchain in $FAVOR,
    /// which is not in the DB).
    #[serde(default)]
    pub assume_installed: Vec<String>,
    /// `${sysroot}` in recipes: the target root (gcc `--with-build-sysroot`).
    pub sysroot: Option<PathBuf>,
}

impl Default for NovaConfig {
    fn default() -> Self {
        toml::from_str("").expect("defaults")
    }
}

/// One `[<pkg>]` table of `/etc/nova/package.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageOverride {
    #[serde(default)]
    pub options: BTreeMap<String, bool>,
    #[serde(default)]
    pub cflags_append: Vec<String>,
    pub run_checks: Option<bool>,
    pub binary: Option<bool>,
    pub pin: Option<bool>,
}

pub type PackageConfig = BTreeMap<String, PackageOverride>;

fn read_toml<T: serde::de::DeserializeOwned + Default>(path: &Path) -> Result<T> {
    match std::fs::read_to_string(path) {
        Ok(text) => toml::from_str(&text).with_context(|| format!("parsing {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// All state locations of one target root.
#[derive(Debug, Clone)]
pub struct Paths {
    pub root: PathBuf,
    pub db: PathBuf,
    pub transactions: PathBuf,
    pub journal: PathBuf,
    pub lock: PathBuf,
    pub pkg_cache: PathBuf,
    pub repos: PathBuf,
    pub logs: PathBuf,
    pub build_logs: PathBuf,
    pub sources: PathBuf,
    pub build_dir: PathBuf,
}

impl Paths {
    pub fn new(root: &Path, cfg: &NovaConfig) -> Self {
        let r = |p: &str| root.join(p);
        Self {
            root: root.to_path_buf(),
            db: r("var/lib/nova/db"),
            transactions: r("var/lib/nova/transactions"),
            journal: r("var/lib/nova/journal"),
            lock: r("var/lib/nova/lock"),
            pkg_cache: r("var/cache/nova/pkgs"),
            repos: r("var/lib/nova/repos"),
            logs: r("var/log/nova"),
            build_logs: r("var/log/nova/build"),
            sources: cfg.cache.sources_dir.clone(),
            build_dir: cfg.build.build_dir.clone(),
        }
    }
}

/// Loaded configuration for one invocation.
#[derive(Debug, Clone)]
pub struct Config {
    pub nova: NovaConfig,
    pub packages: PackageConfig,
    pub paths: Paths,
    /// Directory of nova.toml (package.toml is looked up next to it).
    pub config_dir: PathBuf,
    /// `--profile`: name and settings.
    pub profile: Option<(String, ProfileConfig)>,
}

impl Config {
    /// Load `<root>/etc/nova/nova.toml` (or `config_file`) and `package.toml`
    /// next to it. Missing files mean defaults.
    pub fn load(root: &Path, config_file: Option<&Path>) -> Result<Self> {
        let file = match config_file {
            Some(f) => f.to_path_buf(),
            None => root.join("etc/nova/nova.toml"),
        };
        let nova: NovaConfig = read_toml(&file)?;
        let config_dir = file.parent().map(Path::to_path_buf).unwrap_or_default();
        let packages: PackageConfig = read_toml(&config_dir.join("package.toml"))?;
        let paths = Paths::new(root, &nova);
        Ok(Self { nova, packages, paths, config_dir, profile: None })
    }

    /// Activate `[profile.<name>]` (`--profile`).
    /// `--assume-installed` values plus the active profile's `assume_installed`.
    pub fn assumed(&self, cli: &[String]) -> std::collections::HashSet<String> {
        let profile = self.active_profile().map(|p| p.assume_installed.as_slice()).unwrap_or_default();
        cli.iter().chain(profile).cloned().collect()
    }

    pub fn select_profile(&mut self, name: &str) -> Result<()> {
        let p = self.nova.profile.get(name).cloned().ok_or_else(|| {
            let known: Vec<&str> = self.nova.profile.keys().map(String::as_str).collect();
            anyhow::anyhow!("no [profile.{name}] in nova.toml (defined: {})", if known.is_empty() { "none".into() } else { known.join(", ") })
        })?;
        if let Some(r) = &p.recipe_profile {
            anyhow::ensure!(nova_recipe::schema::PROFILE_NAMES.contains(&r.as_str()), "profile.{name}.recipe_profile: unknown recipe profile `{r}`");
        }
        self.profile = Some((name.to_owned(), p));
        Ok(())
    }

    /// Settings of the active profile, if any.
    pub fn active_profile(&self) -> Option<&ProfileConfig> {
        self.profile.as_ref().map(|(_, p)| p)
    }

    /// Toolchain root for builds (profile, then `build.toolchain_root`, then `/`).
    pub fn toolchain_root(&self) -> PathBuf {
        self.active_profile()
            .and_then(|p| p.toolchain_root.clone())
            .or_else(|| self.nova.build.toolchain_root.clone())
            .unwrap_or_else(|| PathBuf::from("/"))
    }

    /// Effective parallel jobs.
    pub fn jobs(&self) -> u32 {
        match self.nova.build.jobs {
            0 => std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(1),
            n => n,
        }
    }

    /// Path of the local recipe tree, relative paths resolved against the root.
    /// `--no-snapshot`
    pub fn disable_snapshots(&mut self) {
        let off = Some(toml::Value::Boolean(false));
        match &mut self.nova.snapshots {
            Some(s) => s.enabled = off,
            None => self.nova.snapshots = Some(SnapshotConfig { enabled: off, keep: 10, subvolume: None, snapshot_dir: None }),
        }
    }

    pub fn local_recipes(&self) -> PathBuf {
        let p = &self.nova.local.path;
        if p.is_absolute() && self.paths.root != Path::new("/") && self.nova.local.path == default_local_path() {
            self.paths.root.join(p.strip_prefix("/").unwrap_or(p))
        } else {
            p.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_strictness() {
        let c = NovaConfig::default();
        assert_eq!(c.cache.keep_versions, 3);
        assert!(c.build.cflags.contains("-march=native"));
        assert!(toml::from_str::<NovaConfig>("[build]\nfoo = 1\n").is_err());
        let c: NovaConfig = toml::from_str("[options]\nx264 = false\n[[repo]]\nname = \"favor\"\nurl = \"https://repo.essencexc.dev/recipes.git\"\n").unwrap();
        assert_eq!(c.options["x264"], false);
        assert_eq!(c.repo[0].branch, "main");
    }
}
