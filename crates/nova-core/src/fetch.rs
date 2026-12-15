//! Fetch phase: download sources into the content-addressed cache and
//! verify sha256 + OpenPGP. This is the only phase with network access.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};
use nova_recipe::schema::{ChecksumFormat, ChecksumsSigned, Source};
use nova_recipe::vars::Vars;
use sha2::{Digest, Sha256, Sha512};

use crate::error::fail;
use crate::pgp;
use crate::extract;
use crate::util::{sha256_file, tmp_sibling};

/// A source ready for extraction.
#[derive(Debug, Clone)]
pub enum Fetched {
    File {
        /// `<sources>/<sha256>`
        path: PathBuf,
        /// File name used for type detection and `${srcdir}` placement.
        filename: String,
        sha256: String,
        extract: bool,
        dest: String,
        /// Who signed it, or its checksum file. `None`: no signature in the recipe.
        signer: Option<String>,
    },
    Git {
        /// Bare mirror in `<sources>/git/<hash of url>`
        mirror: PathBuf,
        commit: String,
        name: String,
        dest: String,
    },
}

impl Fetched {
    pub fn sha256_or_commit(&self) -> &str {
        match self {
            Fetched::File { sha256, .. } => sha256,
            Fetched::Git { commit, .. } => commit,
        }
    }
}

const USER_AGENT: &str = concat!("nova/", env!("CARGO_PKG_VERSION"));

/// No limit on the total transfer time (large tarballs on slow mirrors), but
/// a stalled connection fails instead of hanging forever.
fn agent() -> ureq::Agent {
    use std::time::Duration;
    ureq::Agent::config_builder()
        .user_agent(USER_AGENT)
        .https_only(false) // transport policy is enforced by lint (E012)
        .timeout_resolve(Some(Duration::from_secs(30)))
        .timeout_connect(Some(Duration::from_secs(30)))
        .timeout_recv_response(Some(Duration::from_secs(60)))
        .timeout_per_read(Some(Duration::from_secs(60)))
        .build()
        .into()
}

/// Seconds before each further attempt after a temporary error.
const RETRY_DELAYS: &[u64] = &[2, 10, 30, 60];

/// Worth another try: the network or the server failed, not the request.
pub fn temporary(e: &anyhow::Error) -> bool {
    e.chain().any(|c| match c.downcast_ref::<ureq::Error>() {
        Some(ureq::Error::StatusCode(s)) => *s >= 500 || *s == 429,
        Some(ureq::Error::Io(_) | ureq::Error::Timeout(_) | ureq::Error::HostNotFound | ureq::Error::ConnectionFailed) => true,
        Some(_) => false,
        // Reading the body: the connection broke.
        None => c.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() != std::io::ErrorKind::NotFound && e.kind() != std::io::ErrorKind::PermissionDenied && e.kind() != std::io::ErrorKind::StorageFull),
    })
}

fn retry<T>(delays: &[u64], mut f: impl FnMut() -> Result<T>) -> Result<T> {
    let mut delays = delays.iter();
    loop {
        match f() {
            Err(e) if temporary(&e) => match delays.next() {
                Some(s) => {
                    eprintln!("warning: {e:#}; next attempt in {s} s");
                    std::thread::sleep(std::time::Duration::from_secs(*s));
                }
                None => return Err(e),
            },
            r => return r,
        }
    }
}

/// Download `url` into memory (signatures, checksum files).
pub fn download_bytes(url: &str) -> Result<Vec<u8>> {
    retry(RETRY_DELAYS, || download_bytes_once(url))
}

fn download_bytes_once(url: &str) -> Result<Vec<u8>> {
    let mut resp = agent().get(url).call().with_context(|| format!("downloading {url}"))?;
    let mut out = Vec::new();
    resp.body_mut()
        .with_config()
        .limit(16 << 20)
        .reader()
        .read_to_end(&mut out)
        .with_context(|| format!("reading {url}"))?;
    Ok(out)
}

/// Download `url` to `dest`, returning the sha256 of what was written.
pub fn download_file(url: &str, dest: &Path, log: &mut dyn Write) -> Result<String> {
    writeln!(log, ":: downloading {url}")?;
    retry(RETRY_DELAYS, || download_file_once(url, dest))
}

fn download_file_once(url: &str, dest: &Path) -> Result<String> {
    let mut resp = agent().get(url).call().with_context(|| format!("downloading {url}"))?;
    let tmp = tmp_sibling(dest, ".part");
    let mut out = File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
    let mut hasher = Sha256::new();
    let mut reader = resp.body_mut().with_config().limit(u64::MAX).reader();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = reader.read(&mut buf).with_context(|| format!("reading {url}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n])?;
    }
    out.sync_all()?;
    fs::rename(&tmp, dest)?;
    Ok(hex::encode(hasher.finalize()))
}

fn default_filename(url: &str) -> String {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    path.rsplit('/').next().unwrap_or("source").to_owned()
}

/// Inputs for fetching one recipe's sources.
pub struct FetchContext<'a> {
    pub vars: &'a Vars,
    pub sources_dir: &'a Path,
    /// `keys/pgp` of the repository the recipe comes from.
    pub keys_dir: Option<&'a Path>,
}

/// Fetch and verify every `[[source]]`.
pub fn fetch_all(sources: &[Source], ctx: &FetchContext<'_>, log: &mut dyn Write) -> Result<Vec<Fetched>> {
    fs::create_dir_all(ctx.sources_dir)
        .with_context(|| format!("creating source cache {}", ctx.sources_dir.display()))?;
    sources.iter().map(|s| fetch_one(s, ctx, log)).collect()
}

fn sub(vars: &Vars, s: &str) -> Result<String> {
    vars.substitute(s).map_err(Into::into)
}

fn fetch_one(src: &Source, ctx: &FetchContext<'_>, log: &mut dyn Write) -> Result<Fetched> {
    let dest = sub(ctx.vars, src.dest.as_deref().unwrap_or(""))?;
    if let Some(git) = &src.git {
        let commit = src.commit.clone().context("git source without commit")?;
        return fetch_git(&sub(ctx.vars, git)?, &commit, ctx.sources_dir, dest, log);
    }
    let url = sub(ctx.vars, src.url.as_deref().context("source without url")?)?;
    let want = src.sha256.clone().context("source without sha256")?;
    let filename = match &src.filename {
        Some(f) => sub(ctx.vars, f)?,
        None => default_filename(&url),
    };
    let cached = ctx.sources_dir.join(&want);
    let have = if cached.is_file() { Some(sha256_file(&cached)?) } else { None };
    if have.as_deref() != Some(want.as_str()) {
        let got = download_file(&url, &cached, log)?;
        if got != want {
            let _ = fs::remove_file(&cached);
            return Err(fail!(Verify, "sha256 mismatch for {url}: expected {want}, got {got}"));
        }
    } else {
        writeln!(log, ":: {filename}: cached")?;
    }
    fs::write(ctx.sources_dir.join(format!("{want}.name")), &filename)?;
    writeln!(log, ":: {filename}: sha256 ok")?;

    let need_keys = || -> Result<Vec<sequoia_openpgp::Cert>> {
        let dir = ctx.keys_dir.ok_or_else(|| fail!(Verify, "{filename}: no keys/pgp directory for this recipe"))?;
        pgp::load_certs(dir, &src.pgp_keys)
    };
    let mut signer = None;
    if let Some(sig_url) = &src.signature {
        let url = sub(ctx.vars, sig_url)?;
        let tar = tmp_sibling(&cached, ".tar");
        let signed = if extract::signs_uncompressed(&url, &filename) {
            extract::decompress_tar(&cached, &filename, &tar)?;
            &tar
        } else {
            &cached
        };
        let by = with_proofs(&cached, download_bytes, |get| {
            pgp::verify_detached(signed, &get(&url)?, need_keys()?, src.allow_weak_signature)
        });
        let _ = fs::remove_file(&tar);
        let by = by?;
        writeln!(log, ":: {filename}: PGP signature ok ({by})")?;
        signer = Some(by.to_string());
    }
    if let Some(cs) = &src.checksums_signed {
        with_proofs(&cached, download_bytes, |get| {
            verify_checksums_signed(cs, &cached, &filename, ctx.vars, need_keys()?, src.allow_weak_signature, get)
        })?;
        writeln!(log, ":: {filename}: signed checksum ok")?;
        signer.get_or_insert_with(|| format!("checksum file signed by one of {}", src.pgp_keys.join(", ")));
    }

    Ok(Fetched::File {
        path: cached,
        filename,
        sha256: want,
        extract: src.extract.unwrap_or(true),
        dest,
        signer,
    })
}

type Getter<'a> = dyn FnMut(&str) -> Result<Vec<u8>> + 'a;

/// Run `verify` with the signature files of an earlier successful run, kept
/// next to the source, so that a cached source needs no network. They are
/// verified like fresh ones; if that fails, they are downloaded again.
fn with_proofs<T>(source: &Path, download: impl Fn(&str) -> Result<Vec<u8>>, mut verify: impl FnMut(&mut Getter<'_>) -> Result<T>) -> Result<T> {
    let path = |url: &str| {
        let id = hex::encode(Sha256::digest(url.as_bytes()));
        source.with_file_name(format!("{}.proof-{}", source.file_name().unwrap_or_default().to_string_lossy(), &id[..16]))
    };
    if let Ok(v) = verify(&mut |url| Ok(fs::read(path(url))?)) {
        return Ok(v);
    }
    let mut fresh = Vec::new();
    let v = verify(&mut |url| {
        let body = download(url)?;
        fresh.push((path(url), body.clone()));
        Ok(body)
    })?;
    for (p, body) in fresh {
        crate::util::atomic_write(&p, &body)?;
    }
    Ok(v)
}

/// The hash of `entry` in a checksum list: `sha256sum` lines (`HASH  name`,
/// `HASH *name`) or Debian's `.dsc`/`Release` lines (` HASH SIZE name`).
/// Hashes of another length (the SHA-1 list of a `.dsc`) are skipped.
fn checksum_entry(text: &str, entry: &str, hash_len: usize) -> Option<String> {
    text.lines().find_map(|l| {
        let l = l.trim_start();
        let (hash, rest) = l.split_once(char::is_whitespace)?;
        if hash.len() != hash_len || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let mut name = rest.trim_start();
        if let Some((size, n)) = name.split_once(char::is_whitespace) {
            if !size.is_empty() && size.bytes().all(|b| b.is_ascii_digit()) && !n.trim().is_empty() && !n.trim().contains(char::is_whitespace) {
                name = n.trim_start();
            }
        }
        let name = name.trim_end().trim_start_matches('*');
        (name == entry || name.trim_start_matches("./") == entry).then(|| hash.to_lowercase())
    })
}

/// Download a signed checksum file and check `file` against its entry.
fn verify_checksums_signed(
    cs: &ChecksumsSigned,
    file: &Path,
    filename: &str,
    vars: &Vars,
    certs: Vec<sequoia_openpgp::Cert>,
    allow_weak: bool,
    get: &mut Getter<'_>,
) -> Result<()> {
    let body = get(&sub(vars, &cs.url)?)?;
    let content = if cs.clearsigned {
        pgp::verify_clearsigned(&body, certs, allow_weak)?
    } else {
        let sig_url = cs.signature.as_deref().context("checksums_signed without signature")?;
        let sig = get(&sub(vars, sig_url)?)?;
        let tmp = tmp_sibling(file, ".sums");
        fs::write(&tmp, &body)?;
        let r = pgp::verify_detached(&tmp, &sig, certs, allow_weak);
        let _ = fs::remove_file(&tmp);
        r?;
        body
    };
    let entry = match &cs.entry {
        Some(e) => sub(vars, e)?,
        None => filename.to_owned(),
    };
    let text = String::from_utf8_lossy(&content);
    let hash_len = match cs.format {
        ChecksumFormat::Sha256sum => 64,
        ChecksumFormat::Sha512sum => 128,
    };
    let expected = checksum_entry(&text, &entry, hash_len).ok_or_else(|| fail!(Verify, "`{entry}` not listed in signed checksum file"))?;
    let actual = match cs.format {
        ChecksumFormat::Sha256sum => sha256_file(file)?,
        ChecksumFormat::Sha512sum => {
            let mut h = Sha512::new();
            std::io::copy(&mut File::open(file)?, &mut h)?;
            hex::encode(h.finalize())
        }
    };
    if expected != actual {
        return Err(fail!(Verify, "{entry}: signed checksum {expected} does not match {actual}"));
    }
    Ok(())
}

fn run_git(args: &[&str], cwd: Option<&Path>) -> Result<()> {
    let mut c = Command::new("git");
    c.args(args).env("GIT_TERMINAL_PROMPT", "0");
    if let Some(d) = cwd {
        c.current_dir(d);
    }
    let st = c.status().context("running git (is it installed?)")?;
    anyhow::ensure!(st.success(), "git {} failed", args.join(" "));
    Ok(())
}

fn fetch_git(url: &str, commit: &str, sources: &Path, dest: String, log: &mut dyn Write) -> Result<Fetched> {
    let key = crate::util::sha256_bytes(url.as_bytes());
    let mirror = sources.join("git").join(&key[..16]);
    if !mirror.join("HEAD").is_file() {
        writeln!(log, ":: cloning {url}")?;
        fs::create_dir_all(&mirror)?;
        run_git(&["init", "--bare", "--quiet"], Some(&mirror))?;
    }
    let has_commit = Command::new("git")
        .args(["cat-file", "-e", &format!("{commit}^{{commit}}")])
        .current_dir(&mirror)
        .stderr(std::process::Stdio::null()) // "Not a valid object name" just means: fetch it
        .status()
        .is_ok_and(|s| s.success());
    if !has_commit {
        writeln!(log, ":: fetching {commit} from {url}")?;
        run_git(&["fetch", "--quiet", url, commit], Some(&mirror))?;
    }
    let name = default_filename(url).trim_end_matches(".git").to_owned();
    Ok(Fetched::Git { mirror, commit: commit.to_owned(), name, dest })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_lists_in_sha256sum_and_debian_form() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let sums = format!("{a}  foo-1.tar.gz\n{b} *./bar-1.tar.gz\n");
        assert_eq!(checksum_entry(&sums, "foo-1.tar.gz", 64), Some(a.clone()));
        assert_eq!(checksum_entry(&sums, "bar-1.tar.gz", 64), Some(b.clone()));
        assert_eq!(checksum_entry(&sums, "baz.tar.gz", 64), None);
        let dsc = format!("Checksums-Sha1: \n {} 20409598 steam_1.tar.gz\nChecksums-Sha256: \n {a} 20409598 steam_1.tar.gz\nFiles: \n {} 20409598 steam_1.tar.gz\n", "c".repeat(40), "d".repeat(32));
        assert_eq!(checksum_entry(&dsc, "steam_1.tar.gz", 64), Some(a));
        assert_eq!(checksum_entry(&dsc, "steam_1.tar.gz", 128), None);
    }

    /// A server that answers `status` twice and then delivers; returns the
    /// number of requests and whether the download succeeded.
    fn attempts(status: &'static str) -> (u32, bool) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/x", l.local_addr().unwrap());
        let t = std::thread::spawn(move || {
            let mut n = 0;
            loop {
                n += 1;
                let (mut c, _) = l.accept().unwrap();
                let _ = c.read(&mut [0u8; 1024]);
                let st = if n < 3 { status } else { "200 OK" };
                let _ = c.write_all(format!("HTTP/1.1 {st}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").as_bytes());
                if n == 3 || status.starts_with('4') {
                    return n;
                }
            }
        });
        let r = retry(&[0, 0, 0], || download_bytes_once(&url));
        (t.join().unwrap(), r.is_ok())
    }

    #[test]
    fn only_temporary_errors_are_retried() {
        assert_eq!(attempts("503 Unavailable"), (3, true));
        assert_eq!(attempts("404 Not Found"), (1, false));
    }

    #[test]
    fn proofs_are_reused_only_if_they_verify() {
        let t = tempfile::tempdir().unwrap();
        let source = t.path().join("abc");
        let downloads = std::cell::Cell::new(0);
        let run = |served: &'static str, accept: &'static str| {
            with_proofs(
                &source,
                |_| {
                    downloads.set(downloads.get() + 1);
                    Ok(served.as_bytes().to_vec())
                },
                |get| if get("https://x/sig")? == accept.as_bytes() { Ok(()) } else { anyhow::bail!("bad signature") },
            )
            .is_ok()
        };
        assert!(!run("forged", "good"), "a bad signature fails");
        assert!(run("good", "good"), "and was not kept");
        assert_eq!(downloads.get(), 2);
        assert!(run("unused", "good"), "no download");
        assert_eq!(downloads.get(), 2);
        assert!(run("newer", "newer"), "an outdated one is fetched again");
        assert_eq!(downloads.get(), 3);
        assert!(!run("newer", "good"));
    }
}
