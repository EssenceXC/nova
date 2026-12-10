//! Recipe lint (docs/recipe-format.md §20).
//!
//! Static rules run here. Rules that need the built package (W040, the
//! file-list part of E041/E050) belong to the post-build lint in `nova-core`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde::Deserialize;

use crate::name::*;
use crate::repo::RepoIndex;
use crate::schema::*;
use crate::vars;
use crate::version::Dependency;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Error,
    Warning,
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Level::Error => "error",
            Level::Warning => "warning",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: &'static str,
    pub level: Level,
    pub message: String,
    /// The recipe file the diagnostic is about, if known.
    pub file: Option<PathBuf>,
}

impl Diagnostic {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        let level = if code.starts_with('W') { Level::Warning } else { Level::Error };
        Self { code, level, message: message.into(), file: None }
    }

    pub fn with_file(mut self, file: impl Into<PathBuf>) -> Self {
        self.file = Some(file.into());
        self
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(file) = &self.file {
            write!(f, "{}: ", file.display())?;
        }
        write!(f, "{} {}: {}", self.code, self.level, self.message)
    }
}

/// Parse recipe text. TOML syntax errors are `E001`, schema violations
/// (unknown keys, wrong types, missing required keys) are `E002`.
pub fn parse_recipe(text: &str) -> Result<Recipe, Diagnostic> {
    let line_of = |span: Option<std::ops::Range<usize>>| {
        span.map(|s| text[..s.start.min(text.len())].lines().count().max(1))
    };
    let describe = |e: &toml::de::Error| match line_of(e.span()) {
        Some(line) => format!("line {line}: {}", e.message().trim()),
        None => e.message().trim().to_owned(),
    };
    if let Err(e) = text.parse::<toml::Table>() {
        return Err(Diagnostic::new("E001", describe(&e)));
    }
    Recipe::from_toml(text).map_err(|e| Diagnostic::new("E002", describe(&e)))
}

/// Context for semantic checks of a single recipe.
#[derive(Debug, Default, Clone, Copy)]
pub struct LintContext<'a> {
    /// Directory containing `recipe.toml` (name check, `files/`).
    pub recipe_dir: Option<&'a Path>,
    /// Repository root (`keys/pgp/`).
    pub repo_root: Option<&'a Path>,
    /// All package names the repository provides (enables E020).
    pub known_packages: Option<&'a HashSet<String>>,
}

#[derive(Deserialize)]
struct SigningUpstreams {
    prefixes: Vec<String>,
}

fn signing_upstreams() -> &'static [String] {
    static LIST: OnceLock<Vec<String>> = OnceLock::new();
    LIST.get_or_init(|| {
        toml::from_str::<SigningUpstreams>(include_str!("../data/signing-upstreams.toml"))
            .expect("data/signing-upstreams.toml is valid")
            .prefixes
    })
}

const USRMERGE_DIRS: &[&str] = &["bin", "sbin", "lib", "lib64", "usr/sbin"];

fn violates_usrmerge(path: &str) -> bool {
    let p = path.trim_start_matches('/');
    USRMERGE_DIRS.iter().any(|d| p == *d || p.starts_with(&format!("{d}/")))
}

/// Strip the scheme: `https://zlib.net/x` → (`https`, `zlib.net/x`).
fn split_scheme(url: &str) -> Option<(&str, &str)> {
    url.split_once("://")
}

/// `6h`, `30m`, `1d` → seconds.
fn parse_interval(s: &str) -> Option<u64> {
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit())?);
    let n: u64 = num.parse().ok()?;
    let mult = match unit {
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => return None,
    };
    Some(n * mult)
}

struct Linter<'a> {
    recipe: &'a Recipe,
    ctx: LintContext<'a>,
    out: Vec<Diagnostic>,
}

impl<'a> Linter<'a> {
    fn push(&mut self, code: &'static str, msg: impl Into<String>) {
        self.out.push(Diagnostic::new(code, msg));
    }

    fn files_dir(&self) -> Option<PathBuf> {
        self.ctx.recipe_dir.map(|d| d.join("files"))
    }

    /// E060 if `rel` (relative to files/) does not exist.
    fn require_file(&mut self, what: &str, rel: &str) {
        if let Some(dir) = self.files_dir() {
            if rel.contains("${") {
                return; // depends on variables, checked at build time
            }
            if !dir.join(rel).is_file() {
                self.push("E060", format!("{what}: file `files/{rel}` does not exist"));
            }
        }
    }

    fn run(mut self) -> Vec<Diagnostic> {
        self.package();
        self.sources();
        self.patches();
        self.dependencies();
        self.options();
        self.build();
        self.install();
        self.services_accounts_hooks();
        self.multilib_binary();
        self.update();
        self.profiles();
        self.variables();
        self.out
    }

    fn package(&mut self) {
        let p = &self.recipe.package;
        if !is_valid_package_name(&p.name) {
            self.push("E003", format!("invalid package name `{}`", p.name));
        }
        if let Some(dir) = self.ctx.recipe_dir {
            let dir_name = dir.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            // A bare `recipe.toml` without a directory has no name to compare.
            if !dir_name.is_empty() && dir_name != p.name {
                self.push(
                    "E003",
                    format!("package name `{}` does not match directory `{dir_name}`", p.name),
                );
            }
        }
        for prov in &p.provides {
            if !is_valid_package_name(prov) {
                self.push("E003", format!("invalid name in `provides`: `{prov}`"));
            }
        }
        if !is_valid_upstream_version(&p.version) {
            self.push(
                "E004",
                format!("invalid version `{}` (allowed: A-Z a-z 0-9 . _ + ~)", p.version),
            );
        }
        if p.release < 1 {
            self.push("E004", format!("release must be >= 1, got {}", p.release));
        }
        if p.epoch < 0 {
            self.push("E004", format!("epoch must be >= 0, got {}", p.epoch));
        }
        let d = p.description.trim();
        if d.is_empty() {
            self.push("W010", "description is empty");
        } else {
            if d.chars().count() > 80 {
                self.push("W010", format!("description is {} chars (max 80)", d.chars().count()));
            }
            if d.ends_with('.') {
                self.push("W010", "description ends with a period");
            }
        }
        if p.license.to_vec().iter().any(|l| l.trim().is_empty()) {
            self.push("E002", "empty license identifier");
        }
    }

    fn check_transport(&mut self, what: &str, url: &str, signed: bool, allow_insecure: bool) {
        match split_scheme(url).map(|(s, _)| s) {
            Some("https") => {}
            Some("http" | "ftp") => {
                if !(allow_insecure && signed) {
                    self.push(
                        "E012",
                        format!(
                            "{what}: insecure transport `{url}` (needs `allow_insecure_transport = true` and a signature)"
                        ),
                    );
                }
            }
            _ => self.push("E012", format!("{what}: unsupported URL `{url}` (only https://)")),
        }
    }

    fn check_pgp(&mut self, what: &str, signed: bool, keys: &[String]) {
        if signed && keys.is_empty() {
            self.push("E013", format!("{what}: signature without `pgp_keys`"));
        }
        if !signed && !keys.is_empty() {
            self.push("E013", format!("{what}: `pgp_keys` without `signature` or `checksums_signed`"));
        }
        for k in keys {
            if !is_valid_pgp_fingerprint(k) {
                self.push(
                    "E013",
                    format!("{what}: `{k}` is not a full 40-hex uppercase fingerprint"),
                );
            } else if let Some(root) = self.ctx.repo_root {
                let key_file = root.join("keys/pgp").join(format!("{k}.asc"));
                if !key_file.is_file() {
                    self.push("E013", format!("{what}: key file `keys/pgp/{k}.asc` is missing"));
                }
            }
        }
    }

    fn check_checksums_signed(&mut self, what: &str, cs: &ChecksumsSigned) {
        self.check_transport(what, &cs.url, true, false);
        match (&cs.signature, cs.clearsigned) {
            (Some(sig), false) => self.check_transport(what, sig, true, false),
            (None, true) => {}
            (Some(_), true) => self.push(
                "E013",
                format!("{what}: `checksums_signed` is clearsigned and has a detached signature"),
            ),
            (None, false) => self.push(
                "E013",
                format!("{what}: `checksums_signed` needs `signature` or `clearsigned = true`"),
            ),
        }
    }

    fn warn_unsigned_upstream(&mut self, what: &str, url: &str) {
        let Some((_, rest)) = split_scheme(url) else { return };
        if signing_upstreams().iter().any(|p| rest.starts_with(p.as_str())) {
            self.push(
                "W002",
                format!("{what}: upstream is known to sign releases, but no signature is checked"),
            );
        }
    }

    fn sources(&mut self) {
        let r = self.recipe;
        if r.source.is_empty() && r.build.system != BuildSystem::Meta {
            self.push("E002", "at least one [[source]] is required (except build.system = \"meta\")");
        }
        for (i, s) in r.source.iter().enumerate() {
            let what = format!("source #{}", i + 1);
            let signed = s.signature.is_some() || s.checksums_signed.is_some();
            match (&s.url, &s.git) {
                (Some(url), None) => {
                    match &s.sha256 {
                        None => self.push("E010", format!("{what}: `sha256` is required for URL sources")),
                        Some(h) if !is_valid_sha256(h) => self.push(
                            "E010",
                            format!("{what}: `sha256` must be 64 lowercase hex chars, got `{h}`"),
                        ),
                        Some(_) => {}
                    }
                    if s.commit.is_some() {
                        self.push("E002", format!("{what}: `commit` only applies to git sources"));
                    }
                    self.check_transport(&what, url, signed, s.allow_insecure_transport);
                    if !signed {
                        self.warn_unsigned_upstream(&what, url);
                    }
                }
                (None, Some(git)) => {
                    match &s.commit {
                        Some(c) if is_valid_commit(c) => {}
                        Some(c) => self.push(
                            "E011",
                            format!("{what}: `commit` must be a full 40-hex SHA, got `{c}`"),
                        ),
                        None => self.push("E011", format!("{what}: git source without `commit`")),
                    }
                    self.check_transport(&what, git, signed, false);
                }
                (Some(_), Some(_)) => {
                    self.push("E002", format!("{what}: set either `url` or `git`, not both"))
                }
                (None, None) => self.push("E002", format!("{what}: needs `url` or `git`")),
            }
            if let Some(sig) = &s.signature {
                self.check_transport(&what, sig, true, s.allow_insecure_transport);
            }
            if let Some(cs) = &s.checksums_signed {
                if s.signature.is_some() {
                    self.push("E013", format!("{what}: use either `signature` or `checksums_signed`"));
                }
                self.check_checksums_signed(&what, cs);
            }
            self.check_pgp(&what, signed, &s.pgp_keys);
            if s.allow_weak_signature {
                self.push("W003", format!("{what}: accepts weak (SHA-1/DSA-1024) signatures"));
            }
        }
    }

    fn option_names(&self) -> BTreeSet<&'a str> {
        self.recipe.options.keys().map(String::as_str).collect()
    }

    fn check_option_condition(&mut self, what: &str, cond: &BTreeMap<String, bool>) {
        let known = self.option_names();
        for name in cond.keys() {
            if !known.contains(name.as_str()) {
                self.push("E030", format!("{what}: condition on unknown option `{name}`"));
            }
        }
    }

    fn patches(&mut self) {
        for (i, p) in self.recipe.patch.iter().enumerate() {
            let what = format!("patch #{} ({})", i + 1, p.file);
            self.require_file(&what, &p.file);
            self.check_option_condition(&what, &p.options);
        }
    }

    fn check_deps(&mut self, what: &str, deps: &[String]) {
        for d in deps {
            match d.parse::<Dependency>() {
                Err(e) => self.push("E020", format!("{what}: {e}")),
                Ok(dep) => {
                    if let Some(known) = self.ctx.known_packages {
                        if !known.contains(&dep.name) {
                            self.push("E020", format!("{what}: unknown package `{}`", dep.name));
                        }
                    }
                }
            }
        }
    }

    fn dependencies(&mut self) {
        let d = &self.recipe.dependencies;
        self.check_deps("dependencies.build", &d.build);
        self.check_deps("dependencies.runtime", &d.runtime);
        self.check_deps("dependencies.check", &d.check);
        let optional: Vec<String> = d.optional.iter().map(|o| o.name.clone()).collect();
        self.check_deps("dependencies.optional", &optional);
        let names = &self.recipe.package.rebuild_on;
        self.check_deps("package.rebuild_on", names);
    }

    fn options(&mut self) {
        let known = self.option_names();
        for (name, o) in &self.recipe.options {
            let what = format!("option `{name}`");
            if !is_valid_option_name(name) {
                self.push("E030", format!("invalid option name `{name}`"));
            }
            if o.default.is_none() {
                self.push("E030", format!("{what}: `default` is required"));
            }
            match &o.description {
                Some(d) if !d.trim().is_empty() => {}
                _ => self.push("E030", format!("{what}: `description` is required")),
            }
            for r in o.requires.iter().chain(&o.conflicts) {
                if !known.contains(r.as_str()) {
                    self.push("E030", format!("{what}: references unknown option `{r}`"));
                } else if r == name {
                    self.push("E030", format!("{what}: references itself"));
                }
            }
            self.check_deps(&format!("{what} dependencies.build"), &o.dependencies.build);
            self.check_deps(&format!("{what} dependencies.runtime"), &o.dependencies.runtime);
        }
    }

    fn check_steps(&mut self, what: &str, steps: &[Step]) {
        const INTERPRETERS: &[&str] = &["bash", "sh", "python", "python3", "perl"];
        for (i, s) in steps.iter().enumerate() {
            let w = format!("{what} #{}", i + 1);
            if s.cmd.is_empty() || s.cmd[0].trim().is_empty() {
                self.push("E031", format!("{w}: `cmd` is empty"));
                continue;
            }
            if s.mode == StepMode::Replace {
                self.push("W021", format!("{w}: replaces the standard `{:?}` step", s.phase).to_lowercase());
            }
            let first = s.cmd[0].as_str();
            let runs_script = first.starts_with("${filesdir}/")
                || (INTERPRETERS.contains(&first)
                    && s.cmd.iter().skip(1).any(|a| a.starts_with("${filesdir}/")));
            if runs_script {
                self.push("W020", format!("{w}: executes a script from files/"));
            }
            for a in &s.cmd {
                if let Some(rel) = a.strip_prefix("${filesdir}/") {
                    self.require_file(&w, rel);
                }
            }
            self.check_option_condition(&w, &s.options);
        }
    }

    fn build(&mut self) {
        let b = &self.recipe.build;
        if b.system == BuildSystem::Custom && b.steps.is_empty() {
            self.push("E031", "build.system = \"custom\" needs [[build.steps]]");
        }
        if b.system == BuildSystem::Kernel {
            match &b.config {
                Some(c) => self.require_file("build.config", c),
                None => self.push("E002", "build.system = \"kernel\" needs `build.config`"),
            }
        } else if b.config.is_some() || b.localversion.is_some() {
            self.push("E002", "`build.config`/`build.localversion` only apply to kernel builds");
        }
        if !b.order.is_empty() {
            if b.system != BuildSystem::Meta {
                self.push("E002", "`build.order` only applies to meta recipes");
            }
            let deps: Vec<&str> = self.recipe.dependencies.runtime.iter().map(|d| d.split(['<', '>', '=']).next().unwrap_or(d).trim()).collect();
            for o in &b.order {
                if !deps.contains(&o.as_str()) {
                    self.push("E002", &format!("build.order: `{o}` is not in dependencies.runtime"));
                }
            }
        }
        if b.out_of_tree && b.system != BuildSystem::Autotools {
            self.push("E002", "`out_of_tree` only applies to autotools");
        }
        self.check_steps("build.steps", &b.steps);
    }

    fn check_mode(&mut self, what: &str, mode: &Option<String>) {
        if let Some(m) = mode {
            if !is_valid_mode(m) {
                self.push("E002", format!("{what}: invalid mode `{m}` (octal, e.g. \"0644\")"));
            }
        }
    }

    fn check_target_path(&mut self, what: &str, path: &str, fixup: bool) {
        if !path.starts_with('/') && !path.starts_with("${") {
            self.push("E002", format!("{what}: path `{path}` must be absolute"));
        }
        if !fixup && violates_usrmerge(path) {
            self.push(
                "E040",
                format!("{what}: `{path}` violates usr-merge (usrmerge_fixup = false)"),
            );
        }
        if self.recipe.package.installonly && !path.contains("${version}") {
            self.push(
                "E050",
                format!("{what}: installonly package installs unversioned path `{path}`"),
            );
        }
    }

    fn check_from(&mut self, what: &str, from: &str) {
        if let Some(rel) = from.strip_prefix("${filesdir}/") {
            self.require_file(what, rel);
        }
    }

    fn install(&mut self) {
        let inst = &self.recipe.install;
        let fixup = inst.usrmerge_fixup;
        for f in &inst.files {
            let what = format!("install.files `{}`", f.to);
            self.check_target_path(&what, &f.to, fixup);
            self.check_mode(&what, &f.mode);
            self.check_from(&what, &f.from);
        }
        for l in &inst.links {
            self.check_target_path(&format!("install.links `{}`", l.link), &l.link, fixup);
        }
        for d in &inst.dirs {
            let what = format!("install.dirs `{}`", d.path);
            self.check_target_path(&what, &d.path, fixup);
            self.check_mode(&what, &d.mode);
        }
        let accounts: HashSet<&str> = self
            .recipe
            .user
            .iter()
            .map(|u| u.name.as_str())
            .chain(self.recipe.group.iter().map(|g| g.name.as_str()))
            .chain(["root", "bin", "daemon", "sys", "adm", "tty", "disk", "wheel", "nobody", "nogroup", "users", "mail", "utmp", "audio", "video", "input", "kvm"])
            .collect();
        for p in &inst.permissions {
            let what = format!("install.permissions `{}`", p.path);
            self.check_mode(&what, &p.mode);
            if p.mode.is_none() && p.owner.is_none() && p.group.is_none() {
                self.push("E002", format!("{what}: sets neither mode, owner nor group"));
            }
            for acc in [&p.owner, &p.group].into_iter().flatten() {
                if !accounts.contains(acc.as_str()) {
                    self.push(
                        "E041",
                        format!("{what}: account `{acc}` is not declared in [[user]]/[[group]]"),
                    );
                }
            }
        }
        for pat in &inst.remove {
            if let Err(e) = glob::Pattern::new(pat) {
                self.push("E002", format!("install.remove: invalid glob `{pat}`: {e}"));
            }
        }
    }

    fn services_accounts_hooks(&mut self) {
        let r = self.recipe;
        for s in &r.service {
            let what = format!("service `{}`", s.name);
            self.require_file(&what, &s.initd);
            if let Some(c) = &s.confd {
                self.require_file(&what, c);
            }
        }
        let groups: HashSet<&str> = r.group.iter().map(|g| g.name.as_str()).collect();
        for u in &r.user {
            if let Some(g) = &u.group {
                if !groups.contains(g.as_str()) && g != &u.name {
                    // Standard groups (users, wheel, …) are allowed.
                    if !["users", "wheel", "nogroup", "root"].contains(&g.as_str()) {
                        self.push(
                            "E002",
                            format!("user `{}`: group `{g}` is not declared in [[group]]", u.name),
                        );
                    }
                }
            }
        }
        let hooks: Vec<(&str, &Hook)> = r.hooks.all().collect();
        for (ev, h) in hooks {
            if h.run.is_empty() || h.run[0].trim().is_empty() {
                self.push("E031", format!("hooks.{ev}: `run` is empty"));
            }
        }
    }

    fn multilib_binary(&mut self) {
        let r = self.recipe;
        if let Some(m) = &r.multilib {
            for pat in &m.keep {
                if let Err(e) = glob::Pattern::new(pat) {
                    self.push("E002", format!("multilib.keep: invalid glob `{pat}`: {e}"));
                }
            }
        }
        let Some(b) = &r.binary else { return };
        let what = "binary";
        let signed = b.signature.is_some() || b.checksums_signed.is_some();
        match &b.sha256 {
            None => self.push("E010", "binary: `sha256` is required"),
            Some(h) if !is_valid_sha256(h) => {
                self.push("E010", format!("binary: `sha256` must be 64 lowercase hex chars, got `{h}`"))
            }
            Some(_) => {}
        }
        self.check_transport(what, &b.url, signed, false);
        if let Some(sig) = &b.signature {
            self.check_transport(what, sig, true, false);
        }
        if let Some(cs) = &b.checksums_signed {
            self.check_checksums_signed(what, cs);
        }
        self.check_pgp(what, signed, &b.pgp_keys);
        if b.allow_weak_signature {
            self.push("W003", "binary: accepts weak (SHA-1/DSA-1024) signatures");
        }
        if !signed {
            self.warn_unsigned_upstream(what, &b.url);
        }
        if let Some(v) = &b.version {
            if !is_valid_upstream_version(v) {
                self.push("E004", format!("binary.version: invalid version `{v}`"));
            }
        }
        self.check_deps("binary.runtime", &b.runtime);
        for i in &b.install {
            self.check_target_path(&format!("binary.install `{}`", i.to), &i.to, false);
        }
        for l in &b.links {
            self.check_target_path(&format!("binary.links `{}`", l.link), &l.link, false);
        }
        for f in &b.files {
            let w = format!("binary.files `{}`", f.to);
            self.check_target_path(&w, &f.to, false);
            self.check_mode(&w, &f.mode);
            self.check_from(&w, &f.from);
        }
    }

    fn update(&mut self) {
        let r = self.recipe;
        let Some(u) = &r.update else {
            if r.build.system != BuildSystem::Meta {
                self.push("W001", "[update] is missing; the updater will not check this package");
            }
            return;
        };
        let missing = |field: &str| format!("update: provider `{:?}` needs `{field}`", u.provider).to_lowercase();
        let required: &[(&str, bool)] = match u.provider {
            Provider::Github => &[("repo", u.repo.is_some())],
            Provider::Gitlab => &[("project", u.project.is_some())],
            Provider::Gitea => &[("host", u.host.is_some()), ("repo", u.repo.is_some())],
            Provider::Pypi => &[("project", u.project.is_some())],
            Provider::Crates => &[("crate", u.crate_name.is_some())],
            Provider::Npm => &[("package", u.package.is_some())],
            Provider::Anitya => &[("project_id", u.project_id.is_some())],
            Provider::Kernel => &[("channel", u.channel.is_some())],
            Provider::Html | Provider::FtpListing => {
                &[("url", u.url.is_some()), ("regex", u.regex.is_some())]
            }
            Provider::GitTags => &[("git", u.git.is_some()), ("tag_regex", u.tag_regex.is_some())],
            Provider::None => &[],
        };
        for (field, present) in required {
            if !present {
                self.push("E070", missing(field));
            }
        }
        if u.provider == Provider::None && u.reason.as_deref().is_none_or(|s| s.trim().is_empty()) {
            self.push("W030", "update: provider = \"none\" without `reason`");
        }
        if u.disabled && u.reason.as_deref().is_none_or(|s| s.trim().is_empty()) {
            self.push("E070", "update: `disabled = true` requires `reason`");
        }
        for (field, re) in [("regex", &u.regex), ("tag_regex", &u.tag_regex)] {
            if let Some(re) = re {
                match regex::Regex::new(re) {
                    Err(e) => self.push("E070", format!("update.{field}: invalid regex: {e}")),
                    Ok(rx) if rx.captures_len() < 2 && u.version_template.is_none() => self.push(
                        "E070",
                        format!("update.{field}: needs a capture group for the version"),
                    ),
                    Ok(_) => {}
                }
            }
        }
        for pat in &u.ignore {
            if let Err(e) = glob::Pattern::new(pat) {
                self.push("E070", format!("update.ignore: invalid glob `{pat}`: {e}"));
            }
        }
        if let Some(iv) = &u.interval {
            match parse_interval(iv) {
                None => self.push("E070", format!("update.interval: invalid interval `{iv}` (e.g. \"6h\")")),
                Some(secs) if secs < 3600 => {
                    self.push("E070", format!("update.interval: `{iv}` is below the minimum of 1h"))
                }
                Some(_) => {}
            }
        }
        if u.group_leader && u.group.is_none() {
            self.push("E070", "update: `group_leader = true` without `group`");
        }
        for (field, url) in [("url", &u.url), ("changelog", &u.changelog), ("git", &u.git)] {
            if let Some(url) = url {
                if split_scheme(url).map(|(s, _)| s) != Some("https") {
                    self.push("E012", format!("update.{field}: only https:// is allowed, got `{url}`"));
                }
            }
        }
    }

    fn profiles(&mut self) {
        for (name, p) in &self.recipe.profile {
            if !PROFILE_NAMES.contains(&name.as_str()) {
                self.push(
                    "E002",
                    format!("unknown profile `{name}` (allowed: {})", PROFILE_NAMES.join(", ")),
                );
            }
            if let Some(d) = &p.dependencies {
                self.check_deps(&format!("profile.{name}.dependencies.build"), &d.build);
                self.check_deps(&format!("profile.{name}.dependencies.runtime"), &d.runtime);
            }
            if let Some(steps) = &p.steps {
                self.check_steps(&format!("profile.{name}.steps"), steps);
            }
        }
    }

    /// E014: every substitutable string only uses known variables.
    fn variables(&mut self) {
        let mut strings: Vec<(String, &str)> = Vec::new();
        let r = self.recipe;
        let mut add = |what: &str, s: &'a str| strings.push((what.to_owned(), s));
        let add_all = |add: &mut dyn FnMut(&str, &'a str), what: &str, v: &'a [String]| {
            for s in v {
                add(what, s);
            }
        };

        for s in &r.source {
            for v in [&s.url, &s.git, &s.signature, &s.filename, &s.dest].into_iter().flatten() {
                add("source", v);
            }
            if let Some(cs) = &s.checksums_signed {
                for v in [Some(&cs.url), cs.signature.as_ref(), cs.entry.as_ref()].into_iter().flatten() {
                    add("source.checksums_signed", v);
                }
            }
        }
        for p in &r.patch {
            add("patch.file", &p.file);
            if let Some(d) = &p.dir {
                add("patch.dir", d);
            }
        }
        let b = &r.build;
        if let Some(d) = &b.dir {
            add("build.dir", d);
        }
        for (what, v) in [
            ("build.configure_args", &b.configure_args),
            ("build.cmake_args", &b.cmake_args),
            ("build.meson_args", &b.meson_args),
            ("build.make_args", &b.make_args),
            ("build.install_args", &b.install_args),
            ("build.cflags_append", &b.cflags_append),
            ("build.ldflags_append", &b.ldflags_append),
            ("build.cargo_fetch", &b.cargo_fetch),
            ("build.cargo_bins", &b.cargo_bins),
            ("build.go_bins", &b.go_bins),
            ("build.go_packages", &b.go_packages),
        ] {
            add_all(&mut add, what, v);
        }
        for v in b.env.values() {
            add("build.env", v);
        }
        let add_steps = |add: &mut dyn FnMut(&str, &'a str), what: &str, steps: &'a [Step]| {
            for s in steps {
                for a in &s.cmd {
                    add(what, a);
                }
                if let Some(c) = &s.cwd {
                    add(what, c);
                }
                for v in s.env.values() {
                    add(what, v);
                }
            }
        };
        add_steps(&mut add, "build.steps", &b.steps);
        for (name, o) in &r.options {
            for oo in [&o.configure_args, &o.cmake_args, &o.meson_args, &o.make_args, &o.cargo_features] {
                add_all(&mut add, &format!("option `{name}`"), &oo.on);
                add_all(&mut add, &format!("option `{name}`"), &oo.off);
            }
        }
        let i = &r.install;
        for f in &i.files {
            add("install.files", &f.from);
            add("install.files", &f.to);
        }
        for l in &i.links {
            add("install.links", &l.link);
            add("install.links", &l.target);
        }
        for d in &i.dirs {
            add("install.dirs", &d.path);
        }
        add_all(&mut add, "install.remove", &i.remove);
        add_all(&mut add, "install.licenses", &i.licenses);
        for p in &i.permissions {
            add("install.permissions", &p.path);
        }
        for (ev, h) in r.hooks.all() {
            for a in &h.run {
                add(ev, a);
            }
        }
        if let Some(m) = &r.multilib {
            for (what, v) in [
                ("multilib.configure_args", &m.configure_args),
                ("multilib.cmake_args", &m.cmake_args),
                ("multilib.meson_args", &m.meson_args),
                ("multilib.make_args", &m.make_args),
            ] {
                add_all(&mut add, what, v);
            }
        }
        if let Some(bin) = &r.binary {
            add("binary.url", &bin.url);
            if let Some(s) = &bin.signature {
                add("binary.signature", s);
            }
            if let Some(cs) = &bin.checksums_signed {
                for v in [Some(&cs.url), cs.signature.as_ref(), cs.entry.as_ref()].into_iter().flatten() {
                    add("binary.checksums_signed", v);
                }
            }
            for x in &bin.install {
                add("binary.install", &x.from);
                add("binary.install", &x.to);
            }
            for l in &bin.links {
                add("binary.links", &l.link);
                add("binary.links", &l.target);
            }
            for f in &bin.files {
                add("binary.files", &f.from);
                add("binary.files", &f.to);
            }
        }
        for (name, p) in &r.profile {
            for v in [&p.configure_args, &p.cmake_args, &p.meson_args, &p.make_args, &p.install_args]
                .into_iter()
                .flatten()
            {
                add_all(&mut add, &format!("profile.{name}"), v);
            }
            if let Some(env) = &p.env {
                for v in env.values() {
                    add(&format!("profile.{name}.env"), v);
                }
            }
            if let Some(steps) = &p.steps {
                add_steps(&mut add, &format!("profile.{name}.steps"), steps);
            }
        }

        for (what, s) in strings {
            if let Err(e) = vars::check(s) {
                self.push("E014", format!("{what}: {e}"));
            }
        }
    }
}

/// Semantic checks of one parsed recipe.
pub fn lint_recipe(recipe: &Recipe, ctx: &LintContext<'_>) -> Vec<Diagnostic> {
    Linter { recipe, ctx: *ctx, out: Vec::new() }.run()
}

/// Read, parse and lint one `recipe.toml`. If the file lies inside a
/// repository (a parent directory with `repo.toml`), repository context is used.
pub fn lint_file(path: &Path, index: Option<&RepoIndex>) -> Vec<Diagnostic> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => return vec![Diagnostic::new("E001", format!("cannot read: {e}")).with_file(path)],
    };
    let recipe = match parse_recipe(&text) {
        Ok(r) => r,
        Err(d) => return vec![d.with_file(path)],
    };
    let known = index.map(RepoIndex::known_packages);
    let ctx = LintContext {
        recipe_dir: path.parent().filter(|p| !p.as_os_str().is_empty()),
        repo_root: index.map(|i| i.root.as_path()),
        known_packages: known.as_ref(),
    };
    lint_recipe(&recipe, &ctx).into_iter().map(|d| d.with_file(path)).collect()
}

/// Lint a whole repository: every recipe, duplicate names (E003) and runtime
/// dependency cycles (E021).
pub fn lint_repo(index: &RepoIndex) -> Vec<Diagnostic> {
    let mut out: Vec<Diagnostic> = index.failures.clone();
    let known = index.known_packages();

    let mut seen: BTreeMap<&str, &Path> = BTreeMap::new();
    for e in &index.recipes {
        let ctx = LintContext {
            recipe_dir: Some(&e.dir),
            repo_root: Some(&index.root),
            known_packages: Some(&known),
        };
        out.extend(lint_recipe(&e.recipe, &ctx).into_iter().map(|d| d.with_file(&e.path)));
        let name = e.recipe.package.name.as_str();
        if let Some(first) = seen.insert(name, &e.path) {
            out.push(
                Diagnostic::new(
                    "E003",
                    format!("duplicate package `{name}` (also in {})", first.display()),
                )
                .with_file(&e.path),
            );
        }
    }

    for cycle in index.runtime_cycles() {
        let file = index.get(&cycle[0]).map(|e| e.path.clone());
        let mut d = Diagnostic::new("E021", format!("runtime dependency cycle: {}", cycle.join(" -> ")));
        d.file = file;
        out.push(d);
    }
    out
}
