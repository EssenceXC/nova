//! OpenPGP verification of upstream sources (sequoia, pure Rust).

use std::path::Path;

use anyhow::{Context, Result};
use openpgp::cert::Cert;
use openpgp::parse::Parse;
use openpgp::parse::stream::{
    DetachedVerifierBuilder, MessageLayer, MessageStructure, VerificationHelper, VerifierBuilder,
};
use openpgp::policy::{AsymmetricAlgorithm, Policy, StandardPolicy};
use openpgp::types::HashAlgorithm;
use openpgp::{Fingerprint, KeyHandle};
use sequoia_openpgp as openpgp;

use crate::error::fail;

/// Load the certificates for `fingerprints` from `keys_dir/<FPR>.asc`.
pub fn load_certs(keys_dir: &Path, fingerprints: &[String]) -> Result<Vec<Cert>> {
    let mut certs = Vec::new();
    for fpr in fingerprints {
        let path = keys_dir.join(format!("{fpr}.asc"));
        let cert = Cert::from_file(&path)
            .with_context(|| format!("reading PGP key {}", path.display()))?;
        let want: Fingerprint = fpr.parse().with_context(|| format!("bad fingerprint {fpr}"))?;
        if cert.fingerprint() != want {
            return Err(fail!(
                Verify,
                "{} contains key {}, expected {fpr}",
                path.display(),
                cert.fingerprint()
            ));
        }
        certs.push(cert);
    }
    Ok(certs)
}

struct Helper {
    certs: Vec<Cert>,
    signer: Option<Fingerprint>,
}

impl VerificationHelper for Helper {
    fn get_certs(&mut self, _ids: &[KeyHandle]) -> openpgp::Result<Vec<Cert>> {
        Ok(self.certs.clone())
    }

    fn check(&mut self, structure: MessageStructure) -> openpgp::Result<()> {
        let mut errors = Vec::new();
        for layer in structure {
            if let MessageLayer::SignatureGroup { results } = layer {
                for r in results {
                    match r {
                        Ok(good) => {
                            self.signer = Some(good.ka.cert().fingerprint());
                            return Ok(());
                        }
                        Err(e) => errors.push(e.to_string()),
                    }
                }
            }
        }
        Err(anyhow::anyhow!("no valid signature from a trusted key ({})", errors.join("; ")))
    }
}

/// Policy for one verification. `allow_weak` accepts SHA-1 and DSA-1024
/// (some long-standing upstream keys, e.g. zlib); the recipe must opt in.
fn policy(allow_weak: bool) -> StandardPolicy<'static> {
    let mut p = StandardPolicy::new();
    if allow_weak {
        p.accept_hash(HashAlgorithm::SHA1);
        p.accept_asymmetric_algo(AsymmetricAlgorithm::DSA1024);
    }
    p
}

/// Verify a detached signature over `data_file`. Returns the signer.
pub fn verify_detached(
    data_file: &Path,
    signature: &[u8],
    certs: Vec<Cert>,
    allow_weak: bool,
) -> Result<Fingerprint> {
    let p = policy(allow_weak);
    let helper = Helper { certs, signer: None };
    let mut v = DetachedVerifierBuilder::from_bytes(signature)
        .context("parsing signature")?
        .with_policy(&p as &dyn Policy, None, helper)
        .map_err(|e| fail!(Verify, "{e:#}"))?;
    v.verify_file(data_file).map_err(|e| fail!(Verify, "{}: {e:#}", data_file.display()))?;
    v.into_helper().signer.ok_or_else(|| fail!(Verify, "no signer"))
}

/// Verify a clearsigned (or inline-signed) message and return its content.
pub fn verify_clearsigned(message: &[u8], certs: Vec<Cert>, allow_weak: bool) -> Result<Vec<u8>> {
    let p = policy(allow_weak);
    let helper = Helper { certs, signer: None };
    let mut v = VerifierBuilder::from_bytes(message)
        .context("parsing signed message")?
        .with_policy(&p as &dyn Policy, None, helper)
        .map_err(|e| fail!(Verify, "{e:#}"))?;
    let mut out = Vec::new();
    std::io::copy(&mut v, &mut out).map_err(|e| fail!(Verify, "{e}"))?;
    Ok(out)
}

/// Issuer fingerprints of the signature(s) in `sig` (for `nova new`).
pub fn signature_issuers(sig: &[u8]) -> Vec<String> {
    use openpgp::packet::Packet;
    use openpgp::parse::PacketParserResult;
    let mut out = Vec::new();
    let Ok(mut ppr) = openpgp::parse::PacketParser::from_bytes(sig) else { return out };
    while let PacketParserResult::Some(pp) = ppr {
        if let Packet::Signature(s) = &pp.packet {
            for f in s.issuer_fingerprints() {
                out.push(f.to_hex());
            }
        }
        match pp.recurse() {
            Ok((_, next)) => ppr = next,
            Err(_) => break,
        }
    }
    out
}
