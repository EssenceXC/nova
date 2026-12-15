//! `updater.toml` (docs/updater.md §9).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Database, audit log, build logs, source cache, working trees.
    #[serde(default = "data_dir")]
    pub data_dir: PathBuf,
    pub server: Server,
    pub repo: Repo,
    #[serde(default)]
    pub check: Check,
    #[serde(default)]
    pub build: Build,
    #[serde(default)]
    pub cve: Cve,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    pub listen: String,
    /// Scheme and host, no path. Requests from other origins are refused.
    pub public_url: String,
    /// Behind a reverse proxy: the client address is the last entry of
    /// `X-Forwarded-For`. Without a proxy anyone could write that header.
    #[serde(default)]
    pub behind_proxy: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Repo {
    pub bare_path: PathBuf,
    pub signing_key: PathBuf,
    #[serde(default = "committer_name")]
    pub committer_name: String,
    #[serde(default = "committer_email")]
    pub committer_email: String,
    /// UTC, `HH:MM`.
    #[serde(default = "heartbeat_at")]
    pub heartbeat_at: String,
    /// Where `main` goes after every change: the servers that serve it
    /// (`ssh://user@host/path.git`).
    #[serde(default)]
    pub publish: Vec<String>,
    /// SSH key and `known_hosts` for `publish`.
    pub publish_ssh_key: Option<PathBuf>,
    pub publish_known_hosts: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Check {
    pub enabled: bool,
    pub default_interval: String,
    pub concurrency: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Build {
    pub enabled: bool,
    pub engine: String,
    pub image: String,
    pub cpus: u32,
    pub memory: String,
    pub timeout: String,
    /// `data_dir` as the container engine sees it, if it runs on the host and
    /// the updater in a container.
    pub host_data_dir: Option<PathBuf>,
    /// Too large for a test build.
    pub skip: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Cve {
    pub enabled: bool,
    pub nvd_api_key_file: Option<PathBuf>,
    pub refresh: String,
}

fn data_dir() -> PathBuf {
    "/data".into()
}
fn committer_name() -> String {
    "Favor Updater".into()
}
fn committer_email() -> String {
    "updater@essencexc.dev".into()
}
fn heartbeat_at() -> String {
    "03:00".into()
}

impl Default for Check {
    fn default() -> Self {
        Self { enabled: true, default_interval: "6h".into(), concurrency: 8 }
    }
}
impl Default for Build {
    fn default() -> Self {
        Self { enabled: false, engine: "podman".into(), image: "localhost/favor-buildenv:latest".into(), cpus: 4, memory: "8g".into(), timeout: "2h".into(), host_data_dir: None, skip: Vec::new() }
    }
}
impl Default for Cve {
    fn default() -> Self {
        Self { enabled: true, nvd_api_key_file: None, refresh: "24h".into() }
    }
}

/// `6h`, `30m`, `7d` in seconds.
pub fn duration(s: &str) -> Result<i64> {
    let n = nova_core::repo::parse_duration(s).with_context(|| format!("`{s}` is no duration like 30m, 6h or 7d"))?;
    Ok(i64::try_from(n)?)
}

/// Minutes after midnight.
pub fn time_of_day(s: &str) -> Result<i64> {
    let (h, m) = s.split_once(':').with_context(|| format!("`{s}` is no time like 03:00"))?;
    let (h, m): (i64, i64) = (h.parse()?, m.parse()?);
    ensure!((0..24).contains(&h) && (0..60).contains(&m), "`{s}` is no time like 03:00");
    Ok(h * 60 + m)
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let mut c: Self = toml::from_str(&text).with_context(|| format!("in {}", path.display()))?;
        while c.server.public_url.ends_with('/') {
            c.server.public_url.pop();
        }
        for d in [&c.check.default_interval, &c.build.timeout, &c.cve.refresh] {
            duration(d)?;
        }
        time_of_day(&c.repo.heartbeat_at)?;
        ensure!(c.check.concurrency > 0, "check.concurrency must be at least 1");
        for u in &c.repo.publish {
            ensure!(!u.starts_with('-') && !u.contains("::"), "repo.publish: `{u}` is no repository URL");
        }
        for p in [&c.repo.publish_ssh_key, &c.repo.publish_known_hosts].into_iter().flatten() {
            ensure!(!p.to_string_lossy().contains(['\'', '"', '\\', ' ']), "{}: no quotes, backslashes or spaces in this path", p.display());
        }
        Ok(c)
    }
    pub fn db(&self) -> PathBuf {
        self.data_dir.join("updater.db")
    }
    /// Nova's cache: sources, and the packages test builds needed.
    pub fn cache(&self) -> PathBuf {
        self.data_dir.join("buildcache")
    }
    pub fn sources(&self) -> PathBuf {
        self.cache().join("sources")
    }
    pub fn logs(&self) -> PathBuf {
        self.data_dir.join("logs")
    }
    pub fn trees(&self) -> PathBuf {
        self.data_dir.join("trees")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values() {
        assert_eq!(duration("30m").unwrap(), 1800);
        assert!(duration("5").is_err());
        assert_eq!(time_of_day("03:05").unwrap(), 185);
        assert!(time_of_day("24:00").is_err());
    }
}
