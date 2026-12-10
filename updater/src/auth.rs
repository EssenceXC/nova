//! Password, TOTP and recovery codes.

use anyhow::{Result, anyhow};
use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::db::{Db, User};

pub const SESSION_AGE: i64 = 12 * 3600;
pub const SESSION_IDLE: i64 = 3600;
const WINDOW: i64 = 15 * 60;
const ATTEMPTS: i64 = 5;
const STEP: i64 = 30;
pub const MIN_PASSWORD: usize = 12;

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    getrandom::fill(&mut b).expect("the system has random numbers");
    b
}

pub fn token() -> String {
    hex::encode(random::<32>())
}

/// Secrets with enough randomness need no slow hash.
pub fn sha(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

pub fn same(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

pub fn hash_password(p: &str) -> Result<String> {
    let salt = SaltString::encode_b64(&random::<16>()).map_err(|e| anyhow!("{e}"))?;
    Ok(Argon2::default().hash_password(p.as_bytes(), &salt).map_err(|e| anyhow!("{e}"))?.to_string())
}

pub fn check_password(p: &str, hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|h| Argon2::default().verify_password(p.as_bytes(), &h).is_ok())
}

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32(data: &[u8]) -> String {
    let (mut out, mut acc, mut bits) = (String::new(), 0u32, 0);
    for b in data {
        acc = acc << 8 | u32::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32[(acc >> bits & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32[(acc << (5 - bits) & 31) as usize] as char);
    }
    out
}

fn unbase32(s: &str) -> Vec<u8> {
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0);
    for c in s.bytes() {
        let Some(v) = BASE32.iter().position(|b| *b == c) else { continue };
        acc = acc << 5 | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

/// RFC 6238: SHA-1, 6 digits, 30 s, what every authenticator app knows.
pub fn totp(secret: &str, step: i64) -> String {
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(&unbase32(secret)).expect("any length");
    mac.update(&step.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let at = usize::from(h[19] & 15);
    let n = u32::from_be_bytes([h[at], h[at + 1], h[at + 2], h[at + 3]]) & 0x7fff_ffff;
    format!("{:06}", n % 1_000_000)
}

/// Accept the code of this time step or one next to it, each only once.
pub fn check_totp(db: &Db, user: &User, code: &str, now: i64) -> Result<bool> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    for step in [now / STEP - 1, now / STEP, now / STEP + 1] {
        if step > user.totp_last && same(&code, &totp(&user.totp_secret, step)) {
            return db.use_totp(user.id, step);
        }
    }
    Ok(false)
}

/// A second factor: TOTP code, or a recovery code.
fn check_second(db: &Db, user: &User, code: &str, now: i64) -> Result<bool> {
    Ok(check_totp(db, user, code, now)? || db.use_recovery(user, &sha(&code.trim().to_lowercase()))?)
}

#[derive(Debug, PartialEq)]
pub enum Login {
    /// Value of the session cookie.
    Ok(String),
    Wrong,
    Locked,
}

pub fn login(db: &Db, name: &str, password: &str, code: &str, ip: &str) -> Result<Login> {
    let now = crate::db::now();
    if db.login_failures(ip, now - WINDOW)? >= ATTEMPTS {
        return Ok(Login::Locked);
    }
    let user = db.user(name)?;
    // Same work for an unknown name, so that the time tells nothing.
    const NOBODY: &str = "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let password_ok = check_password(password, user.as_ref().map_or(NOBODY, |u| &u.password_hash));
    if let Some(u) = user.filter(|_| password_ok) {
        if check_second(db, &u, code, now)? {
            let cookie = token();
            db.new_session(&sha(&cookie), u.id, &token(), ip)?;
            db.audit(&u.name, "login", None, Some(ip), "")?;
            return Ok(Login::Ok(cookie));
        }
    }
    db.login_failed(ip)?;
    db.audit("system", "login_failed", None, Some(ip), "")?;
    Ok(Login::Wrong)
}

/// New account, or new secrets for an existing one. Returns the TOTP secret
/// and the recovery codes: the only time they can be seen.
pub fn create_user(db: &Db, name: &str, password: &str) -> Result<(String, Vec<String>)> {
    anyhow::ensure!(password.chars().count() >= MIN_PASSWORD, "the password needs at least {MIN_PASSWORD} characters");
    let secret = base32(&random::<20>());
    let codes: Vec<String> = (0..10).map(|_| base32(&random::<10>()).to_lowercase()).collect();
    db.save_user(name, &hash_password(password)?, &secret, &codes.iter().map(|c| sha(c)).collect::<Vec<_>>())?;
    db.end_sessions(None)?;
    Ok((secret, codes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_6238() {
        let secret = base32(b"12345678901234567890");
        assert_eq!(secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        for (t, code) in [(59, "287082"), (1_111_111_109, "081804"), (20_000_000_000, "353130")] {
            assert_eq!(totp(&secret, t / 30), code);
        }
    }

    #[test]
    fn logging_in() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let (secret, codes) = create_user(&db, "admin", "correct horse battery").unwrap();
        let code = || totp(&secret, crate::db::now() / STEP);
        assert_eq!(login(&db, "admin", "wrong", &code(), "a").unwrap(), Login::Wrong);
        let Login::Ok(cookie) = login(&db, "admin", "correct horse battery", &code(), "a").unwrap() else { panic!() };
        assert_eq!(db.session(&sha(&cookie), SESSION_AGE, SESSION_IDLE).unwrap().unwrap().0, "admin");
        assert!(db.session(&cookie, SESSION_AGE, SESSION_IDLE).unwrap().is_none(), "the DB has no usable cookies");
        // a code works once, a recovery code too
        assert_eq!(login(&db, "admin", "correct horse battery", &code(), "a").unwrap(), Login::Wrong);
        assert!(matches!(login(&db, "admin", "correct horse battery", &codes[3], "a").unwrap(), Login::Ok(_)));
        assert_eq!(login(&db, "admin", "correct horse battery", &codes[3], "a").unwrap(), Login::Wrong);
        for _ in 0..2 {
            assert_eq!(login(&db, "nobody", "x", "", "a").unwrap(), Login::Wrong);
        }
        assert_eq!(login(&db, "admin", "correct horse battery", &codes[4], "a").unwrap(), Login::Locked);
        assert!(matches!(login(&db, "admin", "correct horse battery", &codes[4], "b").unwrap(), Login::Ok(_)));
        db.end_sessions(None).unwrap();
        assert!(db.session(&sha(&cookie), SESSION_AGE, SESSION_IDLE).unwrap().is_none());
    }
}
