//! Strict serde schema of `recipe.toml` (see docs/recipe-format.md).
//!
//! Every table uses `deny_unknown_fields`: a typo in a recipe is an error
//! (lint `E002`), never silently ignored. Semantic checks live in
//! [`crate::lint`].

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

fn yes() -> bool {
    true
}

fn one() -> u32 {
    1
}

/// A string or an array of strings (`license = "MIT"` or `license = ["MIT", "ISC"]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    pub fn to_vec(&self) -> Vec<String> {
        match self {
            OneOrMany::One(s) => vec![s.clone()],
            OneOrMany::Many(v) => v.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recipe {
    pub package: Package,
    #[serde(default)]
    pub source: Vec<Source>,
    #[serde(default)]
    pub patch: Vec<Patch>,
    #[serde(default)]
    pub dependencies: Dependencies,
    #[serde(default)]
    pub options: BTreeMap<String, OptionDef>,
    pub build: Build,
    #[serde(default)]
    pub install: Install,
    #[serde(default)]
    pub service: Vec<Service>,
    #[serde(default)]
    pub user: Vec<User>,
    #[serde(default)]
    pub group: Vec<Group>,
    #[serde(default)]
    pub hooks: Hooks,
    pub multilib: Option<Multilib>,
    pub binary: Option<Binary>,
    pub update: Option<Update>,
    pub security: Option<Security>,
    #[serde(default)]
    pub profile: BTreeMap<String, Profile>,
}

// ---------------------------------------------------------------- [package]

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    pub name: String,
    pub version: String,
    /// Signed so that lint can report `release = 0` / negative values as E004.
    pub release: i64,
    #[serde(default)]
    pub epoch: i64,
    pub description: String,
    pub license: OneOrMany,
    pub homepage: Option<String>,
    #[serde(default)]
    pub provides: Vec<String>,
    #[serde(default)]
    pub conflicts: Vec<String>,
    #[serde(default)]
    pub replaces: Vec<String>,
    #[serde(default)]
    pub installonly: bool,
    #[serde(default)]
    pub rebuild_on: Vec<String>,
    #[serde(default)]
    pub config_files: Vec<String>,
    #[serde(default)]
    pub noextract: bool,
}

// ---------------------------------------------------------------- [[source]]

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub url: Option<String>,
    pub git: Option<String>,
    pub commit: Option<String>,
    pub sha256: Option<String>,
    pub signature: Option<String>,
    #[serde(default)]
    pub pgp_keys: Vec<String>,
    pub checksums_signed: Option<ChecksumsSigned>,
    pub filename: Option<String>,
    pub extract: Option<bool>,
    pub dest: Option<String>,
    #[serde(default)]
    pub allow_insecure_transport: bool,    /// Accept SHA-1 / DSA-1024 signatures (old upstream keys). Lint W003.
    #[serde(default)]
    pub allow_weak_signature: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChecksumFormat {
    Sha256sum,
    Sha512sum,
}

/// Upstream signs a checksum file instead of the tarball itself.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChecksumsSigned {
    pub url: String,
    /// Detached signature; absent when the checksum file is clearsigned.
    pub signature: Option<String>,
    pub format: ChecksumFormat,
    #[serde(default)]
    pub clearsigned: bool,
    /// Entry name in the checksum file; default: the source's file name.
    pub entry: Option<String>,
}

// ---------------------------------------------------------------- [[patch]]

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Patch {
    pub file: String,
    #[serde(default = "one")]
    pub strip: u32,
    pub dir: Option<String>,
    #[serde(default)]
    pub options: BTreeMap<String, bool>,
}

// ---------------------------------------------------------------- [dependencies]

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dependencies {
    #[serde(default)]
    pub build: Vec<String>,
    #[serde(default)]
    pub runtime: Vec<String>,
    #[serde(default)]
    pub check: Vec<String>,
    #[serde(default)]
    pub optional: Vec<OptionalDependency>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptionalDependency {
    pub name: String,
    pub reason: String,
}

// ---------------------------------------------------------------- [options.<name>]

/// `{ on = [...], off = [...] }`
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnOff {
    #[serde(default)]
    pub on: Vec<String>,
    #[serde(default)]
    pub off: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptionDependencies {
    #[serde(default)]
    pub build: Vec<String>,
    #[serde(default)]
    pub runtime: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptionDef {
    /// Required; `Option` so that a missing value is lint E030, not a parse error.
    pub default: Option<bool>,
    pub description: Option<String>,
    #[serde(default)]
    pub configure_args: OnOff,
    #[serde(default)]
    pub cmake_args: OnOff,
    #[serde(default)]
    pub meson_args: OnOff,
    #[serde(default)]
    pub make_args: OnOff,
    #[serde(default)]
    pub cargo_features: OnOff,
    #[serde(default)]
    pub dependencies: OptionDependencies,
    #[serde(default)]
    pub requires: Vec<String>,
    #[serde(default)]
    pub conflicts: Vec<String>,
}

// ---------------------------------------------------------------- [build]

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BuildSystem {
    Autotools,
    Cmake,
    Meson,
    Cargo,
    Go,
    Python,
    Make,
    Kernel,
    Binary,
    Meta,
    Custom,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Compiler {
    #[default]
    Gcc,
    Clang,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Build {
    pub system: BuildSystem,
    pub dir: Option<String>,
    #[serde(default)]
    pub out_of_tree: bool,
    #[serde(default)]
    pub configure_args: Vec<String>,
    #[serde(default)]
    pub cmake_args: Vec<String>,
    #[serde(default)]
    pub meson_args: Vec<String>,
    #[serde(default)]
    pub make_args: Vec<String>,
    #[serde(default)]
    pub install_args: Vec<String>,
    #[serde(default = "yes")]
    pub check: bool,
    #[serde(default = "yes")]
    pub parallel: bool,
    /// Memory one build job needs at most (GiB): `${jobs}` is then at most
    /// the machine's memory divided by this (WebKit, Chromium-sized builds).
    #[serde(default)]
    pub job_memory_gib: Option<u32>,
    #[serde(default)]
    pub compiler: Compiler,
    #[serde(default)]
    pub lto: bool,
    #[serde(default)]
    pub cflags_append: Vec<String>,
    /// Flags (glob patterns, e.g. `-Wp,-D_FORTIFY_SOURCE=*`) dropped from the
    /// configured CFLAGS/CXXFLAGS (glibc cannot be built with fortify).
    #[serde(default)]
    pub cflags_remove: Vec<String>,
    #[serde(default)]
    pub ldflags_append: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default = "yes")]
    pub strip: bool,
    #[serde(default)]
    pub fetch_deps: bool,
    /// Manifests (`Cargo.toml`) of Rust code in a project with another build
    /// system: their locked crates are downloaded before the build.
    #[serde(default)]
    pub cargo_fetch: Vec<String>,
    #[serde(default)]
    pub static_libs: bool,
    #[serde(default)]
    pub keep_la: bool,
    /// cargo: binaries copied to /usr/bin.
    #[serde(default)]
    pub cargo_bins: Vec<String>,
    /// go: binaries copied to /usr/bin.
    #[serde(default)]
    pub go_bins: Vec<String>,
    /// go: packages to build instead of `./...`.
    #[serde(default)]
    pub go_packages: Vec<String>,
    /// kernel: base config file in `files/`.
    pub config: Option<String>,
    /// kernel: `LOCALVERSION`, e.g. `-favor`.
    pub localversion: Option<String>,
    /// meta: runtime dependencies installed first, in this order (toolchain
    /// order of `base-system`); the rest follow in dependency order.
    #[serde(default)]
    pub order: Vec<String>,
    #[serde(default)]
    pub steps: Vec<Step>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    Prepare,
    Configure,
    Build,
    Check,
    Install,
    Post,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StepMode {
    #[default]
    Append,
    Prepend,
    Replace,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub phase: Phase,
    #[serde(default)]
    pub mode: StepMode,
    pub cmd: Vec<String>,
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub options: BTreeMap<String, bool>,
    /// Only in the `-32` build (`true`) or only in the native one (`false`).
    pub multilib: Option<bool>,
}

// ---------------------------------------------------------------- [install]

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Install {
    #[serde(default)]
    pub files: Vec<InstallFile>,
    #[serde(default)]
    pub links: Vec<Link>,
    #[serde(default)]
    pub dirs: Vec<Dir>,
    #[serde(default)]
    pub remove: Vec<String>,
    #[serde(default)]
    pub permissions: Vec<Permission>,
    #[serde(default)]
    pub licenses: Vec<String>,
    /// Move files from `/bin`, `/sbin`, `/lib`, … to `/usr` automatically.
    #[serde(default = "yes")]
    pub usrmerge_fixup: bool,
}

impl Default for Install {
    /// Same values as an empty `[install]` table (`usrmerge_fixup = true`).
    fn default() -> Self {
        toml::from_str("").expect("empty [install] parses")
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallFile {
    pub from: String,
    pub to: String,
    pub mode: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    pub link: String,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dir {
    pub path: String,
    pub mode: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permission {
    pub path: String,
    pub mode: Option<String>,
    pub owner: Option<String>,
    pub group: Option<String>,
}

// ---------------------------------------------------------------- services, accounts, hooks

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub name: String,
    pub initd: String,
    pub confd: Option<String>,
    pub runlevel: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub name: String,
    #[serde(default)]
    pub system: bool,
    pub gid: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub name: String,
    #[serde(default)]
    pub system: bool,
    pub group: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    pub home: Option<String>,
    pub shell: Option<String>,
    pub comment: Option<String>,
    pub uid: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hook {
    pub run: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hooks {
    #[serde(default)]
    pub pre_install: Vec<Hook>,
    #[serde(default)]
    pub post_install: Vec<Hook>,
    #[serde(default)]
    pub pre_upgrade: Vec<Hook>,
    #[serde(default)]
    pub post_upgrade: Vec<Hook>,
    #[serde(default)]
    pub pre_remove: Vec<Hook>,
    #[serde(default)]
    pub post_remove: Vec<Hook>,
}

impl Hooks {
    /// All hooks with their event name.
    pub fn all(&self) -> impl Iterator<Item = (&'static str, &Hook)> {
        [
            ("pre_install", &self.pre_install),
            ("post_install", &self.post_install),
            ("pre_upgrade", &self.pre_upgrade),
            ("post_upgrade", &self.post_upgrade),
            ("pre_remove", &self.pre_remove),
            ("post_remove", &self.post_remove),
        ]
        .into_iter()
        .flat_map(|(ev, hooks)| hooks.iter().map(move |h| (ev, h)))
    }
}

// ---------------------------------------------------------------- [multilib], [binary]

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Multilib {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub configure_args: Vec<String>,
    #[serde(default)]
    pub cmake_args: Vec<String>,
    #[serde(default)]
    pub meson_args: Vec<String>,
    #[serde(default)]
    pub make_args: Vec<String>,
    /// Globs of what goes into `<name>-32`; empty means `usr/lib32/**`.
    #[serde(default)]
    pub keep: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BinaryInstall {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binary {
    pub url: String,
    pub sha256: Option<String>,
    pub signature: Option<String>,
    pub checksums_signed: Option<ChecksumsSigned>,
    #[serde(default)]
    pub pgp_keys: Vec<String>,
    #[serde(default)]
    pub allow_weak_signature: bool,
    /// Defaults to `package.version`; differs while upstream lags behind.
    pub version: Option<String>,
    #[serde(default)]
    pub runtime: Vec<String>,
    #[serde(default)]
    pub install: Vec<BinaryInstall>,
    #[serde(default)]
    pub links: Vec<Link>,
    #[serde(default)]
    pub files: Vec<InstallFile>,
}

// ---------------------------------------------------------------- [update]

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Provider {
    Github,
    Gitlab,
    Gitea,
    Pypi,
    Crates,
    Npm,
    Anitya,
    Kernel,
    Html,
    GitTags,
    FtpListing,
    None,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Track {
    #[default]
    Latest,
    SameMajor,
    SameMinor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KernelChannel {
    Stable,
    Longterm,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Update {
    pub provider: Provider,
    pub repo: Option<String>,
    pub host: Option<String>,
    pub project: Option<String>,
    #[serde(rename = "crate")]
    pub crate_name: Option<String>,
    pub package: Option<String>,
    pub project_id: Option<u64>,
    pub channel: Option<KernelChannel>,
    pub url: Option<String>,
    pub regex: Option<String>,
    pub git: Option<String>,
    pub tag_regex: Option<String>,
    pub version_template: Option<String>,
    #[serde(default)]
    pub ignore: Vec<String>,
    #[serde(default)]
    pub track: Track,
    #[serde(default)]
    pub min_patch: u32,
    pub interval: Option<String>,
    pub changelog: Option<String>,
    pub group: Option<String>,
    #[serde(default)]
    pub group_leader: bool,
    #[serde(default)]
    pub disabled: bool,
    pub reason: Option<String>,
}

// ---------------------------------------------------------------- [security], [profile]

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsvPackage {
    pub ecosystem: String,
    pub name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Security {
    #[serde(default)]
    pub cpe: Vec<String>,
    #[serde(default)]
    pub osv: Vec<OsvPackage>,
    pub upstream_name: Option<String>,
}

/// Bootstrap-only overrides (`[profile.cross]`, `[profile.temp]`). Present
/// values replace the normal ones.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub configure_args: Option<Vec<String>>,
    pub cmake_args: Option<Vec<String>>,
    pub meson_args: Option<Vec<String>>,
    pub make_args: Option<Vec<String>>,
    pub install_args: Option<Vec<String>>,
    pub env: Option<BTreeMap<String, String>>,
    pub dependencies: Option<Dependencies>,
    pub steps: Option<Vec<Step>>,
}

/// Profile names accepted by lint.
pub const PROFILE_NAMES: &[&str] = &["cross", "temp"];

impl Recipe {
    /// The recipe with `[profile.<name>]` applied: present values replace the
    /// normal ones (`steps` replace all `[[build.steps]]`). Without such a
    /// table the recipe is unchanged.
    pub fn with_profile(&self, name: &str) -> Recipe {
        let mut r = self.clone();
        let Some(p) = self.profile.get(name) else { return r };
        let b = &mut r.build;
        if let Some(v) = &p.configure_args {
            b.configure_args = v.clone();
        }
        if let Some(v) = &p.cmake_args {
            b.cmake_args = v.clone();
        }
        if let Some(v) = &p.meson_args {
            b.meson_args = v.clone();
        }
        if let Some(v) = &p.make_args {
            b.make_args = v.clone();
        }
        if let Some(v) = &p.install_args {
            b.install_args = v.clone();
        }
        if let Some(v) = &p.env {
            b.env = v.clone();
        }
        if let Some(v) = &p.steps {
            b.steps = v.clone();
        }
        if let Some(d) = &p.dependencies {
            r.dependencies = d.clone();
        }
        r
    }
}

impl Recipe {
    /// Parse a recipe from TOML text (schema only, no semantic checks).
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }

    /// Full version string `[epoch:]version-release`.
    pub fn full_version(&self) -> String {
        let p = &self.package;
        if p.epoch > 0 {
            format!("{}:{}-{}", p.epoch, p.version, p.release)
        } else {
            format!("{}-{}", p.version, p.release)
        }
    }

    pub fn multilib_enabled(&self) -> bool {
        self.multilib.as_ref().is_some_and(|m| m.enabled)
    }

    /// Names this recipe makes available to dependency resolution:
    /// the package, its `provides`, and `<name>-32` with multilib.
    pub fn provided_names(&self) -> Vec<String> {
        let mut v = vec![self.package.name.clone()];
        v.extend(self.package.provides.iter().cloned());
        if self.multilib_enabled() {
            v.push(format!("{}-32", self.package.name));
        }
        v
    }
}
