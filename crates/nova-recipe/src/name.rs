//! Naming rules for packages, options, versions and fingerprints.

/// `^[a-z0-9][a-z0-9+._-]*$`, at most 64 characters.
pub fn is_valid_package_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"+._-".contains(&c))
}

/// `^[a-z0-9][a-z0-9_-]*$`.
pub fn is_valid_option_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_-".contains(&c))
}

/// Upstream version: `^[A-Za-z0-9._+~]+$` (no `-`, no `:`).
pub fn is_valid_upstream_version(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"._+~".contains(&c))
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|c| c.is_ascii_hexdigit())
}

/// Lowercase 64-char hex.
pub fn is_valid_sha256(s: &str) -> bool {
    is_hex(s, 64) && !s.bytes().any(|c| c.is_ascii_uppercase())
}

/// Full 40-char hex git commit (lowercase).
pub fn is_valid_commit(s: &str) -> bool {
    is_hex(s, 40) && !s.bytes().any(|c| c.is_ascii_uppercase())
}

/// Full 40-char hex OpenPGP v4 fingerprint (uppercase, no spaces).
pub fn is_valid_pgp_fingerprint(s: &str) -> bool {
    is_hex(s, 40) && !s.bytes().any(|c| c.is_ascii_lowercase())
}

/// Octal file mode with 3 or 4 digits (`0644`, `4711`, `755`).
pub fn is_valid_mode(s: &str) -> bool {
    (3..=4).contains(&s.len()) && s.bytes().all(|c| (b'0'..=b'7').contains(&c))
}

/// Mode has the setuid or setgid bit.
pub fn mode_is_setid(s: &str) -> bool {
    s.len() == 4 && matches!(s.as_bytes()[0], b'2' | b'4' | b'6')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_names() {
        for ok in ["zlib", "gtk3", "libstdc++", "python-pytest", "kde.plasma", "0ad", "xz-32"] {
            assert!(is_valid_package_name(ok), "{ok}");
        }
        for bad in ["", "Zlib", "-foo", ".foo", "foo bar", "foo/bar", &"a".repeat(65)] {
            assert!(!is_valid_package_name(bad), "{bad}");
        }
    }

    #[test]
    fn misc() {
        assert!(is_valid_option_name("x264"));
        assert!(!is_valid_option_name("x.264"));
        assert!(is_valid_upstream_version("9.9p1"));
        assert!(is_valid_upstream_version("1.0~rc1"));
        assert!(!is_valid_upstream_version("1.0-1"));
        assert!(!is_valid_upstream_version("1:1"));
        assert!(is_valid_mode("0644") && is_valid_mode("755") && !is_valid_mode("0844"));
        assert!(mode_is_setid("4711") && mode_is_setid("2755") && !mode_is_setid("0755"));
        assert!(is_valid_pgp_fingerprint("5ED46A6721D365587791E2AA783FCD8E58BCAFBA"));
        assert!(!is_valid_pgp_fingerprint("5ed46a6721d365587791e2aa783fcd8e58bcafba"));
    }
}
