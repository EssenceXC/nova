//! Version strings and comparison (`[epoch:]version-release`).
//!
//! The comparison follows pacman's `vercmp` (an RPM `rpmvercmp` derivative)
//! and adds RPM's `~` rule: a tilde sorts before everything, even the end of
//! the string, so `1.0~rc1 < 1.0`, and patch levels: `1.0 < 1.0p1`, `1.0 < 1.0a`.

use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

use crate::name::{is_valid_package_name, is_valid_upstream_version};

/// Compare two upstream version strings (without epoch or release).
pub fn vercmp(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let a = a.as_bytes();
    let b = b.as_bytes();
    let (mut i, mut j) = (0usize, 0usize);
    let at = |s: &[u8], k: usize| s.get(k).copied();

    loop {
        // pacman stops as soon as one side is exhausted; a pending `~` on the
        // other side still has to be looked at.
        let tilde_pending = at(a, i) == Some(b'~') || at(b, j) == Some(b'~');
        if !tilde_pending && (i >= a.len() || j >= b.len()) {
            break;
        }

        let (start_i, start_j) = (i, j);
        while i < a.len() && !a[i].is_ascii_alphanumeric() && a[i] != b'~' {
            i += 1;
        }
        while j < b.len() && !b[j].is_ascii_alphanumeric() && b[j] != b'~' {
            j += 1;
        }

        let (ta, tb) = (at(a, i) == Some(b'~'), at(b, j) == Some(b'~'));
        if ta || tb {
            if !ta {
                return Ordering::Greater;
            }
            if !tb {
                return Ordering::Less;
            }
            i += 1;
            j += 1;
            continue;
        }

        if i >= a.len() || j >= b.len() {
            break;
        }

        // Different separator lengths decide on their own (`2___a > 2_a`).
        let (sep_a, sep_b) = (i - start_i, j - start_j);
        if sep_a != sep_b {
            return sep_a.cmp(&sep_b);
        }

        let (seg_i, seg_j) = (i, j);
        let numeric = a[i].is_ascii_digit();
        if numeric {
            while i < a.len() && a[i].is_ascii_digit() {
                i += 1;
            }
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
        } else {
            while i < a.len() && a[i].is_ascii_alphabetic() {
                i += 1;
            }
            while j < b.len() && b[j].is_ascii_alphabetic() {
                j += 1;
            }
        }

        // Segment types differ: a numeric segment is newer than an alpha one.
        if j == seg_j {
            return if numeric { Ordering::Greater } else { Ordering::Less };
        }

        let (mut sa, mut sb) = (&a[seg_i..i], &b[seg_j..j]);
        let ord = if numeric {
            while sa.len() > 1 && sa[0] == b'0' {
                sa = &sa[1..];
            }
            while sb.len() > 1 && sb[0] == b'0' {
                sb = &sb[1..];
            }
            sa.len().cmp(&sb.len()).then_with(|| sa.cmp(sb))
        } else {
            sa.cmp(sb)
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }

    // A patch level is newer than the release it patches, unlike in pacman
    // (sudo 1.9.17p2 > 1.9.17, tmux 3.8a > 3.8): `p` and a digit or one last
    // letter, directly after a digit.
    let patch_level = |s: &[u8], k: usize| {
        k > 0 && s[k - 1].is_ascii_digit() && match at(s, k + 1) {
            None => at(s, k).is_some_and(|c| c.is_ascii_lowercase()),
            Some(c) => at(s, k) == Some(b'p') && c.is_ascii_digit(),
        }
    };
    match (at(a, i), at(b, j)) {
        (None, Some(_)) if patch_level(b, j) => Ordering::Less,
        (Some(_), None) if patch_level(a, i) => Ordering::Greater,
        (None, None) => Ordering::Equal,
        // A remaining alpha string never beats an empty string (1.0rc < 1.0),
        // anything else remaining is newer (1.0.1 > 1.0).
        (None, Some(c)) if !c.is_ascii_alphabetic() => Ordering::Less,
        (Some(c), _) if c.is_ascii_alphabetic() => Ordering::Less,
        _ => Ordering::Greater,
    }
}

/// A full version: `[epoch:]version[-release]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Version {
    pub epoch: u64,
    pub version: String,
    /// `None` when the string had no `-release`; such a version compares
    /// equal to any release of the same upstream version (pacman semantics).
    pub release: Option<u64>,
}

impl Version {
    pub fn new(epoch: u64, version: impl Into<String>, release: Option<u64>) -> Self {
        Self { epoch, version: version.into(), release }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VersionError {
    #[error("invalid epoch in version `{0}`")]
    Epoch(String),
    #[error("invalid release in version `{0}`")]
    Release(String),
    #[error("invalid upstream version `{0}` (allowed: A-Z a-z 0-9 . _ + ~)")]
    Upstream(String),
}

impl FromStr for Version {
    type Err = VersionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (epoch, rest) = match s.split_once(':') {
            Some((e, rest)) => {
                (e.parse::<u64>().map_err(|_| VersionError::Epoch(s.to_owned()))?, rest)
            }
            None => (0, s),
        };
        let (version, release) = match rest.rsplit_once('-') {
            Some((v, r)) => {
                let r = r.parse::<u64>().map_err(|_| VersionError::Release(s.to_owned()))?;
                if r == 0 {
                    return Err(VersionError::Release(s.to_owned()));
                }
                (v, Some(r))
            }
            None => (rest, None),
        };
        if !is_valid_upstream_version(version) {
            return Err(VersionError::Upstream(version.to_owned()));
        }
        Ok(Version::new(epoch, version, release))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.epoch != 0 {
            write!(f, "{}:", self.epoch)?;
        }
        f.write_str(&self.version)?;
        if let Some(r) = self.release {
            write!(f, "-{r}")?;
        }
        Ok(())
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| vercmp(&self.version, &other.version))
            .then_with(|| match (self.release, other.release) {
                (Some(a), Some(b)) => a.cmp(&b),
                _ => Ordering::Equal,
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Compare two full version strings. Unparsable strings fall back to a plain
/// `vercmp` of the whole string.
pub fn compare_full(a: &str, b: &str) -> Ordering {
    match (a.parse::<Version>(), b.parse::<Version>()) {
        (Ok(a), Ok(b)) => a.cmp(&b),
        _ => vercmp(a, b),
    }
}

/// Operator of a versioned dependency (`zlib>=1.2.13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Op {
    Ge,
    Le,
    Eq,
    Gt,
    Lt,
}

impl Op {
    pub fn as_str(self) -> &'static str {
        match self {
            Op::Ge => ">=",
            Op::Le => "<=",
            Op::Eq => "=",
            Op::Gt => ">",
            Op::Lt => "<",
        }
    }

    pub fn matches(self, ord: Ordering) -> bool {
        match self {
            Op::Ge => ord != Ordering::Less,
            Op::Le => ord != Ordering::Greater,
            Op::Eq => ord == Ordering::Equal,
            Op::Gt => ord == Ordering::Greater,
            Op::Lt => ord == Ordering::Less,
        }
    }
}

/// A dependency entry: `name` or `name<op>version`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Dependency {
    pub name: String,
    pub constraint: Option<(Op, Version)>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DependencyError {
    #[error("invalid package name in dependency `{0}`")]
    Name(String),
    #[error("missing version after operator in dependency `{0}`")]
    MissingVersion(String),
    #[error("invalid version in dependency `{dep}`: {err}")]
    Version { dep: String, err: VersionError },
}

impl FromStr for Dependency {
    type Err = DependencyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let Some(pos) = s.find(['<', '>', '=']) else {
            if !is_valid_package_name(s) {
                return Err(DependencyError::Name(s.to_owned()));
            }
            return Ok(Dependency { name: s.to_owned(), constraint: None });
        };
        let (name, rest) = s.split_at(pos);
        let (op, ver) = [Op::Ge, Op::Le, Op::Eq, Op::Gt, Op::Lt]
            .into_iter()
            .find_map(|op| rest.strip_prefix(op.as_str()).map(|v| (op, v)))
            .expect("rest starts with an operator character");
        if !is_valid_package_name(name) {
            return Err(DependencyError::Name(s.to_owned()));
        }
        if ver.is_empty() {
            return Err(DependencyError::MissingVersion(s.to_owned()));
        }
        let version = ver
            .parse::<Version>()
            .map_err(|err| DependencyError::Version { dep: s.to_owned(), err })?;
        Ok(Dependency { name: name.to_owned(), constraint: Some((op, version)) })
    }
}

impl Dependency {
    /// Whether `version` satisfies this dependency's constraint.
    pub fn satisfied_by(&self, version: &Version) -> bool {
        match &self.constraint {
            None => true,
            Some((op, want)) => op.matches(version.cmp(want)),
        }
    }
}

impl fmt::Display for Dependency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)?;
        if let Some((op, v)) = &self.constraint {
            write!(f, "{}{}", op.as_str(), v)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// pacman's test/util/vercmptest.sh plus `~` cases.
    #[test]
    fn patch_levels_are_newer() {
        for (a, b) in [("1.9.17", "1.9.17p1"), ("1.9.17p1", "1.9.17p2"), ("1.9.17p2", "1.9.18"), ("4.2.8p9", "4.2.8p18"), ("1.0pre1", "1.0"), ("3.8", "3.8a"), ("3.8a", "3.8b"), ("3.8a", "3.9"), ("1.0b1", "1.0")] {
            assert_eq!(vercmp(a, b), Ordering::Less, "{a} < {b}");
            assert_eq!(vercmp(b, a), Ordering::Greater, "{b} > {a}");
        }
    }

    #[test]
    fn pacman_vercmp_table() {
        let cases: &[(&str, &str, i32)] = &[
            ("1.5.0", "1.5.0", 0),
            ("1.5.1", "1.5.0", 1),
            ("1.5.1", "1.5", 1),
            ("1.5.0-1", "1.5.0-1", 0),
            ("1.5.0-1", "1.5.0-2", -1),
            ("1.5.0-1", "1.5.1-1", -1),
            ("1.5.0-2", "1.5.1-1", -1),
            ("1.5-1", "1.5.1-1", -1),
            ("1.5-2", "1.5.1-1", -1),
            ("1.5-2", "1.5.1-2", -1),
            ("1.5", "1.5-1", 0),
            ("1.5-1", "1.5", 0),
            ("1.1-1", "1.1", 0),
            ("1.0-1", "1.1", -1),
            ("1.1-1", "1.0", 1),
            ("1.5b-1", "1.5-1", 1),   // this and the next two: not like pacman, a letter release
            ("1.5b", "1.5", 1),
            ("1.5b-1", "1.5", 1),
            ("1.5b", "1.5.1", -1),
            ("1.0a", "1.0alpha", -1),
            ("1.0alpha", "1.0b", -1),
            ("1.0b", "1.0beta", -1),
            ("1.0beta", "1.0rc", -1),
            ("1.0rc", "1.0", -1),
            ("1.5.a", "1.5", 1),
            ("1.5.b", "1.5.a", 1),
            ("1.5.1", "1.5.b", 1),
            ("1.5.b-1", "1.5.b", 0),
            ("1.5-1", "1.5.b", -1),
            ("2.0", "2_0", 0),
            ("2.0_a", "2_0.a", 0),
            ("2.0a", "2.0.a", -1),
            ("2___a", "2_a", 1),
            ("0:1.0", "0:1.0", 0),
            ("0:1.0", "0:1.1", -1),
            ("1:1.0", "0:1.0", 1),
            ("1:1.0", "0:1.1", 1),
            ("1:1.0", "2:1.1", -1),
            ("1:1.0", "0:1.0-1", 1),
            ("1:1.0-1", "0:1.1-1", 1),
            ("0:1.0", "1.0", 0),
            ("0:1.0", "1.1", -1),
            ("0:1.1", "1.0", 1),
            ("1:1.0", "1.0", 1),
            ("1:1.0", "1.1", 1),
            ("1:1.1", "1.1", 1),
            // tilde
            ("1.0~rc1", "1.0", -1),
            ("1.0", "1.0~rc1", 1),
            ("1.0~rc1", "1.0~rc2", -1),
            ("1.0~rc1", "1.0~rc1", 0),
            ("1.0~~", "1.0~", -1),
            ("1.0~rc1", "0.9", 1),
            // numeric details
            ("1.010", "1.9", 1),
            ("1.001", "1.1", 0),
            ("9.9p1", "9.9", 1), // not like pacman: a patch level
            ("9.9p1", "9.10", -1),
            ("6.18.4", "6.18.10", -1),
            ("1.2.a", "1.2.1", -1),
        ];
        for &(a, b, want) in cases {
            let want = want.cmp(&0);
            assert_eq!(compare_full(a, b), want, "{a} vs {b}");
            assert_eq!(compare_full(b, a), want.reverse(), "{b} vs {a}");
        }
    }

    #[test]
    fn parse_and_display() {
        let v: Version = "1:2.0-3".parse().unwrap();
        assert_eq!(v, Version::new(1, "2.0", Some(3)));
        assert_eq!(v.to_string(), "1:2.0-3");
        assert_eq!("1.3.1-1".parse::<Version>().unwrap().to_string(), "1.3.1-1");
        assert!("1.0-0".parse::<Version>().is_err());
        assert!("x:1.0".parse::<Version>().is_err());
        assert!("1.0-a".parse::<Version>().is_err());
        assert!("1 0".parse::<Version>().is_err());
        assert!("".parse::<Version>().is_err());
    }

    #[test]
    fn dependencies() {
        let d: Dependency = "zlib>=1.2.13".parse().unwrap();
        assert_eq!(d.name, "zlib");
        assert_eq!(d.constraint.as_ref().unwrap().0, Op::Ge);
        assert!(d.satisfied_by(&"1.3.1-1".parse().unwrap()));
        assert!(!d.satisfied_by(&"1.2.12".parse().unwrap()));
        assert_eq!(d.to_string(), "zlib>=1.2.13");

        let d: Dependency = "glibc".parse().unwrap();
        assert!(d.constraint.is_none());
        assert_eq!("foo<2".parse::<Dependency>().unwrap().constraint.unwrap().0, Op::Lt);
        assert_eq!("foo<=2".parse::<Dependency>().unwrap().constraint.unwrap().0, Op::Le);
        assert_eq!("foo=2".parse::<Dependency>().unwrap().constraint.unwrap().0, Op::Eq);
        assert!("Foo".parse::<Dependency>().is_err());
        assert!("foo>=".parse::<Dependency>().is_err());
        assert!(">=1".parse::<Dependency>().is_err());
        assert!("foo>=1:".parse::<Dependency>().is_err());
    }
}
