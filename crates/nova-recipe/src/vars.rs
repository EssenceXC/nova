//! `${var}` substitution in recipe strings. `$$` is a literal `$`; a `$` not
//! followed by `{` or `$` is kept as is.

use std::collections::BTreeMap;

use crate::schema::Recipe;

/// Every variable a recipe may reference (lint E014 for anything else).
pub const KNOWN_VARIABLES: &[&str] = &[
    "name",
    "version",
    "version_major",
    "version_minor",
    "version_patch",
    "version_mm",
    "version_underscore",
    "release",
    "srcdir",
    "builddir",
    "destdir",
    "filesdir",
    "prefix",
    "libdir",
    "sysconfdir",
    "localstatedir",
    "chost",
    "jobs",
    "arch",
    // bootstrap only (`[profile.cross]`): triplet of the build host
    "build_triplet",
    // root the built programs will run in (`/`; `$FAVOR` while cross-compiling)
    "sysroot",
];

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VarError {
    #[error("unterminated `${{` in `{0}`")]
    Unterminated(String),
    #[error("empty variable name `${{}}` in `{0}`")]
    Empty(String),
    #[error("unknown variable `${{{name}}}` in `{text}`")]
    Unknown { name: String, text: String },
}

enum Piece<'a> {
    Lit(&'a str),
    Var(&'a str),
}

fn tokenize(s: &str) -> Result<Vec<Piece<'_>>, VarError> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(pos) = rest.find('$') {
        out.push(Piece::Lit(&rest[..pos]));
        let after = &rest[pos + 1..];
        if let Some(r) = after.strip_prefix('$') {
            out.push(Piece::Lit("$"));
            rest = r;
        } else if let Some(r) = after.strip_prefix('{') {
            let end = r.find('}').ok_or_else(|| VarError::Unterminated(s.to_owned()))?;
            if end == 0 {
                return Err(VarError::Empty(s.to_owned()));
            }
            out.push(Piece::Var(&r[..end]));
            rest = &r[end + 1..];
        } else {
            out.push(Piece::Lit("$"));
            rest = after;
        }
    }
    out.push(Piece::Lit(rest));
    Ok(out)
}

/// Names of all variables referenced in `s`.
pub fn referenced(s: &str) -> Result<Vec<&str>, VarError> {
    Ok(tokenize(s)?
        .into_iter()
        .filter_map(|p| match p {
            Piece::Var(v) => Some(v),
            Piece::Lit(_) => None,
        })
        .collect())
}

/// Check that `s` is well-formed and only uses known variables.
pub fn check(s: &str) -> Result<(), VarError> {
    for v in referenced(s)? {
        if !KNOWN_VARIABLES.contains(&v) {
            return Err(VarError::Unknown { name: v.to_owned(), text: s.to_owned() });
        }
    }
    Ok(())
}

/// Values used for substitution.
#[derive(Debug, Clone, Default)]
pub struct Vars(BTreeMap<String, String>);

/// Paths and settings that come from the build environment, not the recipe.
#[derive(Debug, Clone)]
pub struct BuildEnv {
    pub srcdir: String,
    pub destdir: String,
    pub filesdir: String,
    pub jobs: u32,
    /// Multilib (i686) build: `${libdir}` = /usr/lib32, `${chost}` = i686.
    pub multilib: bool,
    pub build_triplet: String,
    /// Target triplet override (bootstrap profiles); `x86_64-…` becomes
    /// `i686-…` for multilib builds.
    pub chost: Option<String>,
    /// `${sysroot}`: root the result runs in (profile `sysroot`, default `/`).
    pub sysroot: String,
}

impl Default for BuildEnv {
    fn default() -> Self {
        Self {
            srcdir: "/build/src".into(),
            destdir: "/build/dest".into(),
            filesdir: "/build/files".into(),
            jobs: 1,
            multilib: false,
            build_triplet: "x86_64-pc-linux-gnu".into(),
            chost: None,
            sysroot: "/".into(),
        }
    }
}

/// `major`/`minor`/`patch`: leading digits of the first three dot-separated
/// components (`9.9p1` → 9, 9, ""; `6.18` → 6, 18, "").
pub fn version_parts(version: &str) -> [String; 3] {
    let mut parts = version.split('.').map(|c| {
        c.bytes().take_while(u8::is_ascii_digit).map(char::from).collect::<String>()
    });
    std::array::from_fn(|_| parts.next().unwrap_or_default())
}

impl Vars {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&mut self, k: impl Into<String>, v: impl Into<String>) -> &mut Self {
        self.0.insert(k.into(), v.into());
        self
    }

    pub fn get(&self, k: &str) -> Option<&str> {
        self.0.get(k).map(String::as_str)
    }

    /// Variables for building `recipe` in `env`.
    pub fn for_recipe(recipe: &Recipe, env: &BuildEnv) -> Self {
        let chost = {
            let base = env.chost.as_deref().unwrap_or("x86_64-pc-linux-gnu");
            if env.multilib { base.replacen("x86_64", "i686", 1) } else { base.to_owned() }
        };
        let p = &recipe.package;
        let [major, minor, patch] = version_parts(&p.version);
        let mm = if minor.is_empty() { major.clone() } else { format!("{major}.{minor}") };
        let mut v = Vars::new();
        v.set("name", &p.name)
            .set("version", &p.version)
            .set("version_major", major)
            .set("version_minor", minor)
            .set("version_patch", patch)
            .set("version_mm", mm)
            .set("version_underscore", p.version.replace('.', "_"))
            .set("release", p.release.to_string())
            .set("srcdir", &env.srcdir)
            .set("destdir", &env.destdir)
            .set("filesdir", &env.filesdir)
            .set("prefix", "/usr")
            .set("libdir", if env.multilib { "/usr/lib32" } else { "/usr/lib" })
            .set("sysconfdir", "/etc")
            .set("localstatedir", "/var")
            .set("chost", &chost)
            .set("jobs", env.jobs.to_string())
            .set("arch", "x86_64")
            .set("sysroot", &env.sysroot)
            // Native builds (also multilib with -m32): build = host. Only a
            // profile chost (cross-compiling) separates the two.
            .set("build_triplet", if env.chost.is_some() { env.build_triplet.as_str() } else { chost.as_str() });
        // builddir depends on build.dir, which may itself use variables.
        let builddir = match &recipe.build.dir {
            Some(d) => match v.substitute(d) {
                Ok(d) => format!("{}/{}", env.srcdir, d),
                Err(_) => env.srcdir.clone(),
            },
            None => env.srcdir.clone(),
        };
        v.set("builddir", builddir);
        v
    }

    /// Substitute all `${var}` in `s`.
    pub fn substitute(&self, s: &str) -> Result<String, VarError> {
        let mut out = String::with_capacity(s.len());
        for piece in tokenize(s)? {
            match piece {
                Piece::Lit(l) => out.push_str(l),
                Piece::Var(name) => match self.0.get(name) {
                    Some(val) => out.push_str(val),
                    None => {
                        return Err(VarError::Unknown {
                            name: name.to_owned(),
                            text: s.to_owned(),
                        });
                    }
                },
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars() -> Vars {
        let mut v = Vars::new();
        v.set("name", "zlib").set("version", "1.3.1");
        v
    }

    #[test]
    fn substitution() {
        let v = vars();
        assert_eq!(v.substitute("${name}-${version}.tar.xz").unwrap(), "zlib-1.3.1.tar.xz");
        assert_eq!(v.substitute("cost: $$5").unwrap(), "cost: $5");
        assert_eq!(v.substitute("s/foo$/bar/").unwrap(), "s/foo$/bar/");
        assert_eq!(v.substitute("$${name}").unwrap(), "${name}");
        assert!(matches!(v.substitute("${nope}"), Err(VarError::Unknown { .. })));
        assert!(matches!(v.substitute("${name"), Err(VarError::Unterminated(_))));
        assert!(matches!(v.substitute("${}"), Err(VarError::Empty(_))));
    }

    #[test]
    fn known_check() {
        assert!(check("--libdir=${libdir}").is_ok());
        assert!(check("$${notavar}").is_ok());
        assert!(check("${pkgver}").is_err());
    }

    #[test]
    fn parts() {
        assert_eq!(version_parts("6.18.4"), ["6".to_string(), "18".into(), "4".into()]);
        assert_eq!(version_parts("9.9p1"), ["9".to_string(), "9".into(), "".into()]);
        assert_eq!(version_parts("2024"), ["2024".to_string(), "".into(), "".into()]);
    }

    #[test]
    fn profiles_and_chost() {
        let text = format!(
            "[package]\nname = \"m4\"\nversion = \"1.4.20\"\nrelease = 1\ndescription = \"d\"\nlicense = \"GPL-3.0-or-later\"\n\
             [[source]]\nurl = \"https://e.org/m4.tar.xz\"\nsha256 = \"{}\"\n[dependencies]\nbuild = [\"perl\"]\n\
             [build]\nsystem = \"autotools\"\nconfigure_args = [\"--normal\"]\n\
             [profile.cross]\nconfigure_args = [\"--host=${{chost}}\", \"--build=${{build_triplet}}\"]\ndependencies = {{ build = [] }}\n",
            "0".repeat(64)
        );
        let r = crate::parse_recipe(&text).unwrap();
        let c = r.with_profile("cross");
        assert_eq!(c.build.configure_args, ["--host=${chost}", "--build=${build_triplet}"]);
        assert!(c.dependencies.build.is_empty());
        assert_eq!(r.with_profile("temp"), r, "no such table: unchanged");

        let env = BuildEnv { chost: Some("x86_64-favor-linux-gnu".into()), build_triplet: "x86_64-pc-linux-gnu".into(), ..BuildEnv::default() };
        let v = Vars::for_recipe(&c, &env);
        assert_eq!(v.substitute("--host=${chost} --build=${build_triplet}").unwrap(), "--host=x86_64-favor-linux-gnu --build=x86_64-pc-linux-gnu");
        let ml = Vars::for_recipe(&c, &BuildEnv { multilib: true, ..env.clone() });
        assert_eq!(ml.get("chost"), Some("i686-favor-linux-gnu"));
        assert_eq!(Vars::for_recipe(&r, &BuildEnv { multilib: true, ..BuildEnv::default() }).get("chost"), Some("i686-pc-linux-gnu"));

        // Native builds: build = host (multilib too), so configure does not
        // think it is cross-compiling. Only a profile chost separates them.
        let native = Vars::for_recipe(&r, &BuildEnv::default());
        assert_eq!(native.get("build_triplet"), Some("x86_64-pc-linux-gnu"));
        assert_eq!(native.get("sysroot"), Some("/"));
        let ml_native = Vars::for_recipe(&r, &BuildEnv { multilib: true, ..BuildEnv::default() });
        assert_eq!(ml_native.get("build_triplet"), Some("i686-pc-linux-gnu"));
        let cross = Vars::for_recipe(&c, &BuildEnv { sysroot: "/mnt/favor".into(), ..env });
        assert_eq!(cross.get("build_triplet"), Some("x86_64-pc-linux-gnu"));
        assert_eq!(cross.get("chost"), Some("x86_64-favor-linux-gnu"));
        assert_eq!(cross.get("sysroot"), Some("/mnt/favor"));
    }
}
