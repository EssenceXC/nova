//! `.NOVA/manifest.toml` and `.NOVA/files` (docs/package-format.md §2).

use std::collections::BTreeMap;
use std::fmt;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Origin {
    Source,
    UpstreamBinary,
    BinaryOnly,
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Origin::Source => "source",
            Origin::UpstreamBinary => "upstream-binary",
            Origin::BinaryOnly => "binary-only",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestPackage {
    pub name: String,
    pub epoch: u64,
    pub version: String,
    pub release: u64,
    pub arch: String,
    pub description: String,
    pub license: Vec<String>,
    pub homepage: Option<String>,
    pub origin: Origin,
    pub installonly: bool,
    #[serde(default)]
    pub provides: Vec<String>,
    #[serde(default)]
    pub conflicts: Vec<String>,
    #[serde(default)]
    pub replaces: Vec<String>,
    pub installed_size: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestDeps {
    #[serde(default)]
    pub runtime: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sonames {
    #[serde(default)]
    pub provides: Vec<String>,
    #[serde(default)]
    pub needs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestBuild {
    pub date: toml::value::Datetime,
    pub host: String,
    pub nova_version: String,
    pub repo: String,
    pub recipe_commit: Option<String>,
    pub recipe_sha256: String,
    pub cflags: String,
    pub ldflags: String,
    pub compiler: String,
    pub sources: Vec<String>,
    pub source_date_epoch: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Services {
    #[serde(default)]
    pub names: Vec<String>,
    /// Suggested runlevel of each.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub runlevels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format_version: u32,
    #[serde(default)]
    pub config_files: Vec<String>,
    pub package: ManifestPackage,
    #[serde(default)]
    pub dependencies: ManifestDeps,
    #[serde(default)]
    pub options: BTreeMap<String, bool>,
    #[serde(default)]
    pub sonames: Sonames,
    pub build: ManifestBuild,
    #[serde(default)]
    pub services: Services,
    #[serde(default)]
    pub users: Vec<nova_recipe::schema::User>,
    #[serde(default)]
    pub groups: Vec<nova_recipe::schema::Group>,
}

impl Manifest {
    /// `[epoch:]version-release`
    pub fn full_version(&self) -> String {
        full_version(self.package.epoch, &self.package.version, self.package.release)
    }

    /// `<name>-<epoch~>version-<release>-<arch>.nova`
    pub fn file_name(&self) -> String {
        package_file_name(&self.package.name, &self.full_version(), &self.package.arch)
    }

    pub fn to_toml(&self) -> Result<String> {
        Ok(toml::to_string(self)?)
    }

    pub fn from_toml(s: &str) -> Result<Self> {
        toml::from_str(s).context("parsing manifest")
    }
}

pub fn full_version(epoch: u64, version: &str, release: u64) -> String {
    if epoch > 0 { format!("{epoch}:{version}-{release}") } else { format!("{version}-{release}") }
}

pub fn package_file_name(name: &str, full_version: &str, arch: &str) -> String {
    format!("{name}-{}-{arch}.nova", full_version.replace(':', "~"))
}

/// Entry type in `.NOVA/files`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FileType {
    File,
    Dir,
    Link,
    Config,
}

impl FileType {
    fn as_char(self) -> char {
        match self {
            FileType::File => 'f',
            FileType::Dir => 'd',
            FileType::Link => 'l',
            FileType::Config => 'c',
        }
    }
}

/// One line of `.NOVA/files`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub ty: FileType,
    /// Relative to `/`, no leading slash.
    pub path: String,
    /// Permission bits including setuid/setgid/sticky.
    pub mode: u32,
    /// `0` or a name (resolved at install time).
    pub owner: String,
    pub group: String,
    pub size: u64,
    /// sha256 for files/configs, link target for links, `-` for dirs.
    pub data: String,
}

impl FileEntry {
    pub fn is_regular(&self) -> bool {
        matches!(self.ty, FileType::File | FileType::Config)
    }

    pub fn to_line(&self) -> String {
        let owner = |o: &str| if o == "0" { "0".to_owned() } else { format!("{o}:") };
        format!(
            "{}\t{}\t{:04o}\t{}\t{}\t{}\t{}",
            self.ty.as_char(),
            self.path,
            self.mode,
            owner(&self.owner),
            owner(&self.group),
            self.size,
            self.data
        )
    }

    pub fn parse_line(line: &str) -> Result<Self> {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() != 7 {
            bail!("malformed files line: {line:?}");
        }
        let ty = match f[0] {
            "f" => FileType::File,
            "d" => FileType::Dir,
            "l" => FileType::Link,
            "c" => FileType::Config,
            t => bail!("unknown file type `{t}`"),
        };
        let id = |s: &str| s.trim_end_matches(':').to_owned();
        Ok(Self {
            ty,
            path: f[1].to_owned(),
            mode: u32::from_str_radix(f[2], 8).with_context(|| format!("bad mode in {line:?}"))?,
            owner: id(f[3]),
            group: id(f[4]),
            size: f[5].parse()?,
            data: f[6].to_owned(),
        })
    }
}

pub fn files_to_string(entries: &[FileEntry]) -> String {
    let mut s = String::new();
    for e in entries {
        s.push_str(&e.to_line());
        s.push('\n');
    }
    s
}

pub fn parse_files(s: &str) -> Result<Vec<FileEntry>> {
    s.lines().filter(|l| !l.is_empty()).map(FileEntry::parse_line).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_lines_roundtrip() {
        let e = FileEntry {
            ty: FileType::File,
            path: "usr/lib/ssh/ssh-keysign".into(),
            mode: 0o4711,
            owner: "0".into(),
            group: "sshd".into(),
            size: 12,
            data: "ab".into(),
        };
        let l = e.to_line();
        assert_eq!(l, "f\tusr/lib/ssh/ssh-keysign\t4711\t0\tsshd:\t12\tab");
        assert_eq!(FileEntry::parse_line(&l).unwrap(), e);
    }

    #[test]
    fn names() {
        assert_eq!(package_file_name("zlib", "1.3.1-1", "x86_64"), "zlib-1.3.1-1-x86_64.nova");
        assert_eq!(package_file_name("foo", "1:2.0-3", "x86_64"), "foo-1~2.0-3-x86_64.nova");
    }
}
