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

/// Policy for one verification.
///
/// SHA-1 is always accepted where only second-preimage resistance matters:
/// self-signatures and subkey bindings of old upstream keys (e.g. the
/// kernel.org checksum autosigner, 2013). Signatures over data still need
/// collision resistance. `allow_weak` additionally accepts SHA-1 data
/// signatures, DSA-1024 (e.g. zlib) and v3 signature packets (e.g.
/// dejagnu 1.6.3); the recipe must opt in (lint W003).
fn policy(allow_weak: bool) -> StandardPolicy<'static> {
    let mut p = StandardPolicy::new();
    p.accept_hash_property(HashAlgorithm::SHA1, openpgp::policy::HashAlgoSecurity::SecondPreImageResistance);
    if allow_weak {
        p.accept_hash(HashAlgorithm::SHA1);
        p.accept_asymmetric_algo(AsymmetricAlgorithm::DSA1024);
        p.accept_packet_tag_version(openpgp::packet::Tag::Signature, 3);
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
    let helper = Helper { certs: certs.clone(), signer: None };
    let strict = DetachedVerifierBuilder::from_bytes(signature)
        .context("parsing signature")?
        .with_policy(&p as &dyn Policy, None, helper)
        .and_then(|mut v| {
            v.verify_file(data_file)?;
            Ok(v.into_helper().signer)
        });
    match strict {
        Ok(Some(signer)) => Ok(signer),
        Ok(None) => Err(fail!(Verify, "no signer")),
        Err(e) => verify_detached_now(data_file, signature, &certs, &p, allow_weak)
            .map_err(|_| fail!(Verify, "{}: {e:#}", data_file.display())),
    }
}

/// Fallback for keys whose validity was extended after the signature was
/// made (glibc 2.44: the subkey binding valid at signing time had expired;
/// the extension was signed later). Like GnuPG, accept a binary signature
/// when the signing key is valid and signing-capable *now*, the signature
/// itself is alive and passes the policy. Revoked keys still fail.
/// With `allow_weak`, a primary key that states no usage at all (ddrescue:
/// a key of 2003) may sign too.
fn verify_detached_now(
    data_file: &Path,
    signature: &[u8],
    certs: &[Cert],
    p: &StandardPolicy<'static>,
    allow_weak: bool,
) -> Result<Fingerprint> {
    use openpgp::Packet;
    use openpgp::cert::amalgamation::key::PrimaryKey;
    use openpgp::types::SignatureType;

    let mut sigs = Vec::new();
    for pkt in openpgp::PacketPile::from_bytes(signature)?.into_children() {
        if let Packet::Signature(s) = pkt {
            sigs.push(s);
        }
    }
    for sig in sigs {
        if sig.typ() != SignatureType::Binary
            || p.signature(&sig, openpgp::policy::HashAlgoSecurity::CollisionResistance).is_err()
            || sig.signature_alive(None, None).is_err()
        {
            continue;
        }
        for cert in certs {
            let Ok(vc) = cert.with_policy(p as &dyn Policy, None) else { continue };
            if vc.alive().is_err() || matches!(vc.revocation_status(), openpgp::types::RevocationStatus::Revoked(_)) {
                continue;
            }
            for issuer in sig.get_issuers() {
                for ka in vc.keys().key_handle(issuer.clone()).alive().revoked(false) {
                    let no_usage = allow_weak && ka.primary() && ka.key_flags().is_none() && ka.key().pk_algo().for_signing();
                    if !ka.for_signing() && !no_usage {
                        continue;
                    }
                    let mut ctx = sig.hash_algo().context()?.for_signature(sig.version());
                    let mut f = std::fs::File::open(data_file)?;
                    std::io::copy(&mut f, &mut ctx)?;
                    if sig.verify_hash(ka.key(), ctx).is_ok() {
                        return Ok(cert.fingerprint());
                    }
                }
            }
        }
    }
    Err(anyhow::anyhow!("no signature valid under the current key"))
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

#[cfg(test)]
mod tests {
    use super::*;
    use openpgp::cert::CertBuilder;
    use openpgp::packet::signature::SignatureBuilder;
    use openpgp::serialize::SerializeInto;
    use openpgp::types::SignatureType;
    use std::time::{Duration, SystemTime};

    const DAY: Duration = Duration::from_secs(86400);

    /// A primary key without key flags signs only with `allow_weak`.
    #[test]
    fn key_without_usage_flags_needs_allow_weak() {
        let (cert, _) = CertBuilder::new().add_userid("Old <old@example.org>").generate().unwrap();
        let mut primary = cert.primary_key().key().clone().parts_into_secret().unwrap().into_keypair().unwrap();
        // the same key, certified by a self-signature that states no usage
        let user = openpgp::packet::UserID::from("Old <old@example.org>");
        let binding = SignatureBuilder::new(SignatureType::PositiveCertification).sign_userid_binding(&mut primary, None, &user).unwrap();
        let cert = Cert::from_packets(
            vec![openpgp::Packet::from(cert.primary_key().key().clone().parts_into_public()), user.into(), binding.into()].into_iter(),
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("data");
        std::fs::write(&file, b"release").unwrap();
        let sig = SignatureBuilder::new(SignatureType::Binary).sign_message(&mut primary, b"release").unwrap();
        let sig = openpgp::Packet::from(sig).to_vec().unwrap();
        assert!(verify_detached(&file, &sig, vec![cert.clone()], false).is_err());
        assert_eq!(verify_detached(&file, &sig, vec![cert.clone()], true).unwrap(), cert.fingerprint());
        std::fs::write(&file, b"changed").unwrap();
        assert!(verify_detached(&file, &sig, vec![cert], true).is_err());
    }

    /// The glibc 2.44 case: the signing subkey had expired when the release
    /// was signed; the owner extended it afterwards.
    #[test]
    fn key_extended_after_signing_is_accepted_revocation_and_tampering_are_not() {
        let p = StandardPolicy::new();
        let now = SystemTime::now();
        let (cert, _) = CertBuilder::new()
            .set_creation_time(now - 30 * DAY)
            .set_validity_period(10 * DAY)
            .add_userid("Release Signer <rel@example.org>")
            .add_signing_subkey()
            .generate()
            .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("pkg.tar");
        std::fs::write(&data, b"release payload").unwrap();
        let sub = cert.keys().subkeys().secret().next().unwrap().key().clone();
        let mut sub_signer = sub.clone().into_keypair().unwrap();
        let sig = SignatureBuilder::new(SignatureType::Binary)
            .set_signature_creation_time(now - 15 * DAY)
            .unwrap()
            .sign_message(&mut sub_signer, b"release payload")
            .unwrap();
        let sig = openpgp::Packet::from(sig).to_vec().unwrap();
        let public = |c: &Cert| Cert::from_bytes(&c.armored().to_vec().unwrap()).unwrap();

        // Expired key: rejected.
        assert!(verify_detached(&data, &sig, vec![public(&cert)], false).is_err());

        // Owner extends primary and subkey (new self-signatures dated now).
        let mut primary =
            cert.primary_key().key().clone().parts_into_secret().unwrap().into_keypair().unwrap();
        let vc = cert.with_policy(&p, now).unwrap();
        let mut new_sigs = vc.primary_key().set_expiration_time(&mut primary, None).unwrap();
        for ka in vc.keys().subkeys() {
            new_sigs.extend(ka.set_expiration_time(&mut primary, Some(&mut sub_signer), None).unwrap());
        }
        let fpr0 = cert.fingerprint();
        let (extended, _) = cert.clone().insert_packets(new_sigs).unwrap();
        let fpr = verify_detached(&data, &sig, vec![public(&extended)], false).unwrap();
        assert_eq!(fpr, fpr0);

        // Tampered data still fails.
        std::fs::write(&data, b"release payloaX").unwrap();
        assert!(verify_detached(&data, &sig, vec![public(&extended)], false).is_err());
        std::fs::write(&data, b"release payload").unwrap();

        // A revoked key fails even though it is otherwise valid now.
        let rev = extended
            .revoke(&mut primary, openpgp::types::ReasonForRevocation::KeyCompromised, b"x")
            .unwrap();
        let (revoked, _) = extended.clone().insert_packets(rev).unwrap();
        assert!(verify_detached(&data, &sig, vec![public(&revoked)], false).is_err());
    }
}
