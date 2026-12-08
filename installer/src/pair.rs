//! pair subcommand (v0.3.7; fallback key-fetch chain v0.3.8;
//! key generation reverted v0.3.9): mint a brand-new classic-lockdown
//! pairing record from scratch and save it as a pairing file.
//!
//! Why: the Phase 2 service-connection deaths (v0.3.1..v0.3.6) left
//! exactly two suspects standing — our client stack, or the pairing
//! record every run so far has carried. `pair` creates a fresh record
//! over the plaintext lockdown channel (the layer that has always
//! worked) so svcprobe can be re-run against it unchanged: services
//! alive => the old record was the culprit; same death => our stack.
//!
//! The ceremony mirrors libimobiledevice (lockdown.c do_pair,
//! userpref.c pair_record_generate_keys_and_certs), not idevice's
//! single-key shortcut:
//!   - two RSA-2048 keys (root + host); private keys as PKCS#8 PEM;
//!   - root cert: self-signed, serial 0, empty DN, 10-year validity,
//!     BasicConstraints critical CA:TRUE, no KeyUsage;
//!   - host cert: root-signed, serial 0, empty DN, BC critical
//!     CA:FALSE, KeyUsage critical digitalSignature+keyEncipherment;
//!   - device cert: root-signed over the device public key; same
//!     shape as the host cert plus SubjectKeyIdentifier (hash);
//!   - the Pair request's PairRecord is the full record minus the
//!     two private keys; the reply contributes only the EscrowBag.
//! Waiting states (PairingDialogResponsePending / PasswordProtected)
//! re-send every 2 s for up to 120 s; any other Error is printed
//! verbatim and aborts. The output file is written only on success,
//! never over an existing file, and is re-loaded through the normal
//! PairingFile path plus the phase-0 self-check before [pair] OK.
//!
//! v0.3.8: the v0.3.7 field run died at the first fetch — on an
//! unpaired connection over the LocalDevVPN loopback, GetValue
//! DevicePublicKey came back GetProhibited. Desk verdict
//! (PAIR-GETPROHIBITED-DESK): our request shape matches all three
//! reference stacks exactly; the standing explanation is a
//! connection-class gate on unpaired key fetches over network-class
//! connections. So the fetch is now a chain of rungs, each printed:
//!   1. named GetValue DevicePublicKey (the v0.3.7 path);
//!   2. keyless GetValue — the full value table, pick the key out
//!      (the path pymobiledevice3's _initialize actually uses);
//!   3. with --base-pairing: the base record's own DeviceCertificate
//!      carries the device key — extract its SPKI locally, no wire;
//!   4. with --base-pairing: ask again inside a TLS session opened
//!      with the base record (diag::prod_open).
//! Whichever rung lands the key, the Pair request itself still goes
//! over a fresh plaintext connection in the classic shape. Two
//! v0.3.7 self-inflicted steps are gone: SystemBUID is never fetched
//! from the device (all three stacks source it host-side; the base
//! record's value is reused, or a fresh UUID is minted), and UDID
//! is not fetched before pairing (the base record's is reused or
//! the field is omitted). Key generation: v0.3.8's faster
//! search is reverted in v0.3.9 — see rsa_key() for the SIGILL
//! post-mortem.
//!
//! v0.3.10: the v0.3.9 field run got one step further and died with
//! a Segmentation fault immediately after the "device values" line
//! — inside build_cert for the device certificate, at the program's
//! first-ever Sha1 call (the SubjectKeyIdentifier hash).
//! x509-cert's SubjectKeyIdentifier::try_from hashes with the sha1
//! crate, whose x86 backend is chosen by a runtime cpufeatures
//! probe and runs SHA-NI intrinsics; iSH's CPUID advertises the SHA
//! extension while its emulator's SHA1 instruction forms are broken
//! (the same lying-CPUID trap as the AVX2 SIGILL and the AES
//! miscompute, in a third costume). The root and host cert builds
//! survived because they never compute a SKID. Fix: the SKID is now
//! hashed locally with the sha1 crate pinned to its software
//! backend (Cargo.toml: force-soft) and the extension value is
//! constructed directly — byte-identical output (RFC 5280 method
//! (1): SHA-1 of the BIT STRING contents), one hardware-dispatched
//! path fewer. Signposts after the device-values line are permanent
//! so a future crash in this stretch names its step.
//!
//! v0.3.11: the v0.3.10 field run died at the same spot — the
//! signposts localized it inside build_cert for the device
//! certificate, past "building device certificate" and before
//! "built"; the SKID fix did not cure it, so the whole assembly
//! stretch (x509-cert builder + rsa-crate signing) stands
//! suspected and is bypassed, not bisected (option B, user's
//! call). When a base record is present, the new device
//! certificate is the base certificate's TBS bytes verbatim —
//! issuer/subject empty DN, serial 0, the same device key, and
//! BC/KU/SKID all live inside the TBS and were verified equal
//! to what build_cert produces — re-signed with the fresh root
//! key through ring (RSA_PKCS1_SHA256 over
//! RsaKeyPair::from_pkcs8, the Phase 1 field-proven signing
//! family). The result differs from a from-scratch build only
//! in the signature value (and the inherited validity window).
//! Any template failure aborts the pair; there is no silent
//! fallback to build_cert, so a field verdict never mixes the
//! two constructions. Without a base file the assembled path
//! runs as before.

use std::net::{IpAddr, TcpStream as StdTcpStream};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use idevice::pairing_file::PairingFile;
use plist::{Dictionary, Value};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs8::{DecodePublicKey, EncodePrivateKey, LineEnding, SubjectPublicKeyInfo};
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;
use x509_cert::builder::{Builder, CertificateBuilder, Profile};
use x509_cert::der::asn1::GeneralizedTime;
use x509_cert::der::referenced::OwnedToRef;
use x509_cert::der::{Decode, Encode};
use x509_cert::der::EncodePem;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages, SubjectKeyIdentifier};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfoOwned;
use x509_cert::time::{Time, Validity};
use x509_cert::Certificate;

use crate::diag;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const PAIR_WAIT_TOTAL: Duration = Duration::from_secs(120);
const PAIR_RETRY_EVERY: Duration = Duration::from_secs(2);

// ---------------------------------------------------------------------------
// Key + certificate generation (userpref.c's two-key model).

fn new_uuid() -> String {
    let rng = ring::rand::SystemRandom::new();
    let mut b = [0u8; 16];
    ring::rand::SecureRandom::fill(&rng, &mut b).expect("system rng must fill");
    b[6] = (b[6] & 0x0f) | 0x40; // version 4
    b[8] = (b[8] & 0x3f) | 0x80; // variant 1
    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
        b[14], b[15]
    )
}

fn validity_10y() -> Result<Validity, String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("system time before epoch: {e}"))?;
    let then = now + Duration::from_secs(10 * 365 * 24 * 60 * 60);
    Ok(Validity {
        not_before: Time::GeneralTime(
            GeneralizedTime::from_unix_duration(now)
                .map_err(|e| format!("validity not_before: {e:?}"))?,
        ),
        not_after: Time::GeneralTime(
            GeneralizedTime::from_unix_duration(then)
                .map_err(|e| format!("validity not_after: {e:?}"))?,
        ),
    })
}

/// Build one certificate in the userpref.c shape: serial 0, empty DN,
/// signed by `signer` (the root key). `ca` selects the root shape
/// (BC CA:TRUE, no KeyUsage, self-issued); otherwise the leaf shape
/// (BC CA:FALSE + KeyUsage), with a SubjectKeyIdentifier when
/// `with_skid` is set (the device cert).
fn build_cert(
    subject_spki: SubjectPublicKeyInfoOwned,
    ca: bool,
    with_skid: bool,
    signer: &RsaPrivateKey,
) -> Result<Vec<u8>, String> {
    let skid = if with_skid {
        // RFC 5280 method (1): SHA-1 of the BIT STRING contents.
        // NOT SubjectKeyIdentifier::try_from — that hashes inside
        // x509-cert with the sha1 crate's CPUID-dispatched SHA-NI
        // backend, which faults under iSH (v0.3.10 post-mortem in
        // the module doc). The digest here comes from the same
        // crate pinned to its software backend (force-soft), and
        // the extension value is the identical 20-byte octet string.
        use sha1::Digest as _;
        let spki_ref = subject_spki.owned_to_ref();
        let digest = sha1::Sha1::digest(spki_ref.subject_public_key.raw_bytes());
        Some(SubjectKeyIdentifier(
            x509_cert::der::asn1::OctetString::new(digest.to_vec())
                .map_err(|e| format!("subject key id: {e:?}"))?,
        ))
    } else {
        None
    };
    let profile = if ca {
        Profile::Manual { issuer: None }
    } else {
        Profile::Manual {
            issuer: Some(Name::default()),
        }
    };
    let signing_key = rsa::pkcs1v15::SigningKey::<Sha256>::new(signer.clone());
    let mut builder = CertificateBuilder::new(
        profile,
        SerialNumber::new(&[0]).map_err(|e| format!("serial number: {e:?}"))?,
        validity_10y()?,
        Name::default(),
        subject_spki,
        &signing_key,
    )
    .map_err(|e| format!("certificate builder: {e:?}"))?;
    builder
        .add_extension(&BasicConstraints {
            ca,
            path_len_constraint: None,
        })
        .map_err(|e| format!("basic constraints extension: {e:?}"))?;
    if !ca {
        builder
            .add_extension(&KeyUsage(
                KeyUsages::DigitalSignature | KeyUsages::KeyEncipherment,
            ))
            .map_err(|e| format!("key usage extension: {e:?}"))?;
    }
    if let Some(skid) = &skid {
        builder
            .add_extension(skid)
            .map_err(|e| format!("subject key id extension: {e:?}"))?;
    }
    let cert = builder
        .build()
        .map_err(|e| format!("certificate build: {e:?}"))?;
    cert.to_pem(LineEnding::LF)
        .map(|s| s.into_bytes())
        .map_err(|e| format!("certificate pem: {e:?}"))
}

/// One RSA-2048 key, generated by the rsa crate's own search
/// (RsaPrivateKey::new over OsRng) — the v0.3.7 path, restored in
/// v0.3.9. v0.3.8 swapped the search for crypto-primes +
/// crypto-bigint with a ChaCha8 stream feeding the candidate
/// draws, and the field run died with SIGILL (Illegal
/// instruction) inside the search, before the first progress
/// line: rand 0.10's ChaCha8Rng is chacha20 0.10's, whose AVX2
/// backend is compiled in and selected at runtime by a
/// cpufeatures CPUID probe — and iSH's CPUID advertises AVX2
/// while its emulator does not implement the VEX/ymm instruction
/// forms, so the first RNG draw faulted. (crypto-bigint itself
/// is clean: no target_feature code, no BMI2/ADX in its objects.
/// The shipped v0.3.8 binary carries 148 VEX instructions, all
/// in the chacha20 AVX2 backend; v0.3.7's carries none.) Do not
/// reintroduce a CPUID-dispatched SIMD hot path on the iSH side
/// of this project — iSH's CPUID lies (the ring AES-NI
/// miscompute in TLS-DESK is the same trap in the other
/// direction). The two keys are still searched in parallel
/// threads with a progress line each (generate_keys below);
/// only the search engine is back to the field-proven one.
/// Output shape is unchanged: RSA-2048, e = 65537, two primes,
/// PKCS#8 PEM via key_pem below.
fn rsa_key() -> Result<RsaPrivateKey, String> {
    let mut rng = rsa::rand_core::OsRng;
    RsaPrivateKey::new(&mut rng, 2048).map_err(|e| format!("rsa keygen: {e:?}"))
}

fn key_pem(key: &RsaPrivateKey) -> Result<Vec<u8>, String> {
    key.to_pkcs8_pem(LineEnding::LF)
        .map(|s| s.as_bytes().to_vec())
        .map_err(|e| format!("private key pem: {e:?}"))
}

fn spki_of(key: &RsaPublicKey) -> Result<SubjectPublicKeyInfoOwned, String> {
    SubjectPublicKeyInfo::from_key(key.clone()).map_err(|e| format!("subject public key: {e:?}"))
}

/// The device public key as fetched over the wire: a PKCS#1 PEM on
/// the real device (libimobiledevice / idevice both read it as PEM);
/// fall back to PKCS#1 DER if the PEM parse fails.
fn device_public_key(data: &[u8]) -> Result<RsaPublicKey, String> {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(k) = RsaPublicKey::from_pkcs1_pem(text) {
            return Ok(k);
        }
    }
    RsaPublicKey::from_pkcs1_der(data)
        .map_err(|e| format!("DevicePublicKey is neither PKCS#1 PEM nor DER: {e:?}"))
}

/// Rung 3's source: the device public key out of a pairing record's
/// DeviceCertificate. Real records (libimobiledevice's included)
/// carry no standalone DevicePublicKey field — the key lives in the
/// certificate's SPKI. Returns the key plus the bytes to store in
/// the new record's DevicePublicKey field (PKCS#1 DER, a form
/// device_public_key above can re-read).
fn device_key_from_cert(cert_der: &[u8]) -> Result<(RsaPublicKey, Vec<u8>), String> {
    let cert = Certificate::from_der(cert_der)
        .map_err(|e| format!("parse DeviceCertificate: {e:?}"))?;
    let spki = cert.tbs_certificate.subject_public_key_info.clone();
    let spki_der = spki
        .to_der()
        .map_err(|e| format!("encode DeviceCertificate SPKI: {e:?}"))?;
    let key = RsaPublicKey::from_public_key_der(&spki_der)
        .map_err(|e| format!("DeviceCertificate SPKI is not an RSA key: {e:?}"))?;
    let pkcs1 = rsa::pkcs1::EncodeRsaPublicKey::to_pkcs1_der(&key)
        .map_err(|e| format!("encode DevicePublicKey as PKCS#1: {e:?}"))?;
    Ok((key, pkcs1.as_bytes().to_vec()))
}

// ---------------------------------------------------------------------------
// v0.3.11: the template device certificate (base TBS + ring re-sign).
// Only reached with a base record; see the module doc.

/// One DER TLV header at `off`: (tag, header length, content length).
fn der_tlv(buf: &[u8], off: usize) -> Result<(u8, usize, usize), String> {
    if off + 2 > buf.len() {
        return Err("DER: truncated TLV header".to_string());
    }
    let tag = buf[off];
    let b0 = buf[off + 1];
    if b0 & 0x80 == 0 {
        return Ok((tag, 2, b0 as usize));
    }
    let n = (b0 & 0x7f) as usize;
    if n == 0 || n > 4 || off + 2 + n > buf.len() {
        return Err("DER: bad long-form length".to_string());
    }
    let mut len = 0usize;
    for i in 0..n {
        len = (len << 8) | buf[off + 2 + i] as usize;
    }
    Ok((tag, 2 + n, len))
}

fn der_push_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.push(0x81);
        out.push(len as u8);
    } else if len < 0x1_0000 {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
}

/// PEM (64-column base64, LF) — the encoding build_cert's output
/// and libimobiledevice's records both use.
fn pem_encode_certificate(der: &[u8]) -> Vec<u8> {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut enc = String::with_capacity((der.len() + 2) / 3 * 4);
    for chunk in der.chunks(3) {
        let n = (chunk[0] as u32) << 16
            | (*chunk.get(1).unwrap_or(&0) as u32) << 8
            | (*chunk.get(2).unwrap_or(&0) as u32);
        enc.push(B64[(n >> 18) as usize & 63] as char);
        enc.push(B64[(n >> 12) as usize & 63] as char);
        enc.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        enc.push(if chunk.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in enc.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ascii"));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out.into_bytes()
}

/// A validity time as the raw ASCII the DER carries
/// (UTCTime YYMMDDHHMMSSZ / GeneralizedTime YYYYMMDDHHMMSSZ).
fn time_ascii(t: &Time) -> Result<String, String> {
    let der = t
        .to_der()
        .map_err(|e| format!("validity time encode: {e:?}"))?;
    let (_, hlen, clen) = der_tlv(&der, 0)?;
    if hlen + clen > der.len() {
        return Err("validity time: truncated".to_string());
    }
    Ok(String::from_utf8_lossy(&der[hlen..hlen + clen]).into_owned())
}

/// The template device certificate: the base certificate's TBS
/// bytes verbatim (sliced out of the DER, never re-encoded),
/// re-signed with the fresh root key through ring, reassembled
/// as SEQUENCE { tbs, sha256WithRSAEncryption algId, BIT STRING
/// signature } and PEM-encoded like build_cert's output.
fn device_cert_from_template(
    base: &PairingFile,
    root_key: &RsaPrivateKey,
) -> Result<Vec<u8>, String> {
    let cert_der = base.device_certificate.as_ref();
    let (tag, outer_hlen, outer_clen) = der_tlv(cert_der, 0)?;
    if tag != 0x30 || outer_hlen + outer_clen > cert_der.len() {
        return Err("base DeviceCertificate: not a well-formed DER SEQUENCE".to_string());
    }
    let (ttag, tbs_hlen, tbs_clen) = der_tlv(cert_der, outer_hlen)?;
    if ttag != 0x30 || outer_hlen + tbs_hlen + tbs_clen > cert_der.len() {
        return Err("base DeviceCertificate: TBS is not a well-formed SEQUENCE".to_string());
    }
    let tbs = &cert_der[outer_hlen..outer_hlen + tbs_hlen + tbs_clen];
    let parsed = Certificate::from_der(cert_der)
        .map_err(|e| format!("base DeviceCertificate parse: {e:?}"))?;
    let nb = time_ascii(&parsed.tbs_certificate.validity.not_before)?;
    let na = time_ascii(&parsed.tbs_certificate.validity.not_after)?;

    let pkcs8 = root_key
        .to_pkcs8_der()
        .map_err(|e| format!("root key PKCS#8: {e:?}"))?;
    let signer = ring::signature::RsaKeyPair::from_pkcs8(pkcs8.as_bytes())
        .map_err(|e| format!("ring root key: {e:?}"))?;
    let rng = ring::rand::SystemRandom::new();
    let mut sig = vec![0u8; signer.public().modulus_len()];
    signer
        .sign(&ring::signature::RSA_PKCS1_SHA256, &rng, tbs, &mut sig)
        .map_err(|e| format!("ring sign device TBS: {e:?}"))?;
    println!(
        "[pair] device certificate: template TBS from base ({} bytes, validity {nb}..{na}), re-signed with new root",
        tbs.len()
    );

    const ALG_ID: &[u8] = &[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
    ];
    let mut body = Vec::with_capacity(tbs.len() + ALG_ID.len() + sig.len() + 8);
    body.extend_from_slice(tbs);
    body.extend_from_slice(ALG_ID);
    body.push(0x03);
    der_push_len(&mut body, sig.len() + 1);
    body.push(0x00);
    body.extend_from_slice(&sig);
    let mut der = vec![0x30];
    der_push_len(&mut der, body.len());
    der.extend_from_slice(&body);
    Ok(pem_encode_certificate(&der))
}

struct KeyMaterial {
    root_key_pem: Vec<u8>,
    host_key_pem: Vec<u8>,
    root_cert_pem: Vec<u8>,
    host_cert_pem: Vec<u8>,
    root_key: RsaPrivateKey,
}

fn generate_keys() -> Result<KeyMaterial, String> {
    // Root and host keys are independent: search for them in
    // parallel (two threads), one progress line as each lands.
    let root_thread = std::thread::spawn(rsa_key);
    let host_thread = std::thread::spawn(rsa_key);
    let root_key = root_thread
        .join()
        .map_err(|_| "root key generation thread panicked".to_string())??;
    println!("[pair] root RSA-2048 key ready");
    let host_key = host_thread
        .join()
        .map_err(|_| "host key generation thread panicked".to_string())??;
    println!("[pair] host RSA-2048 key ready");
    let root_cert_pem = build_cert(spki_of(&RsaPublicKey::from(&root_key))?, true, false, &root_key)?;
    let host_cert_pem = build_cert(
        spki_of(&RsaPublicKey::from(&host_key))?,
        false,
        false,
        &root_key,
    )?;
    Ok(KeyMaterial {
        root_key_pem: key_pem(&root_key)?,
        host_key_pem: key_pem(&host_key)?,
        root_cert_pem,
        host_cert_pem,
        root_key,
    })
}

// ---------------------------------------------------------------------------
// Plaintext lockdown wire helpers (same framing as diag's prologue).

fn request_dict(pairs: &[(&str, Value)]) -> Dictionary {
    let mut d = Dictionary::new();
    d.insert("Label".to_string(), Value::String("eiliash".to_string()));
    for (k, v) in pairs {
        d.insert(k.to_string(), v.clone());
    }
    d
}

fn get_value(io: &mut StdTcpStream, key: &str) -> Result<Option<Value>, String> {
    let req = request_dict(&[
        ("Request", Value::String("GetValue".to_string())),
        ("Key", Value::String(key.to_string())),
    ]);
    diag::std_send_frame(io, &req)?;
    let resp = diag::std_recv_dict(io)?;
    if let Some(e) = resp.get("Error") {
        return Err(format!("GetValue {key}: device replied Error {e:?}"));
    }
    Ok(resp.get("Value").cloned())
}

/// Keyless GetValue: no Key, no Domain — the device answers with
/// its full value table as one dictionary (the read pymobiledevice3
/// performs in _initialize before it ever names a key).
fn get_value_table(io: &mut StdTcpStream) -> Result<Dictionary, String> {
    let req = request_dict(&[("Request", Value::String("GetValue".to_string()))]);
    diag::std_send_frame(io, &req)?;
    let resp = diag::std_recv_dict(io)?;
    if let Some(e) = resp.get("Error") {
        return Err(format!("keyless GetValue: device replied Error {e:?}"));
    }
    match resp.get("Value") {
        Some(Value::Dictionary(d)) => Ok(d.clone()),
        other => Err(format!(
            "keyless GetValue: Value = {other:?}, expected a dictionary"
        )),
    }
}

fn get_string(io: &mut StdTcpStream, key: &str) -> Result<Option<String>, String> {
    match get_value(io, key)? {
        Some(Value::String(s)) if !s.is_empty() => Ok(Some(s)),
        _ => Ok(None),
    }
}

/// Connect and run the QueryType prologue, checking the reply's
/// Type really names the lockdown service (v0.3.7 discarded the
/// reply unchecked; a wrong endpoint would have carried the whole
/// ceremony along with it).
fn open_checked(addr: IpAddr, port: u16) -> Result<StdTcpStream, (i32, String)> {
    let mut io = match StdTcpStream::connect_timeout(&(addr, port).into(), CONNECT_TIMEOUT) {
        Ok(s) => s,
        Err(e) => return Err((3, format!("connect {addr}:{port}: {e:?}"))),
    };
    let _ = io.set_read_timeout(Some(IO_TIMEOUT));
    let _ = io.set_write_timeout(Some(IO_TIMEOUT));
    println!("[pair] connect {addr}:{port}: ok");
    let q = request_dict(&[("Request", Value::String("QueryType".to_string()))]);
    diag::std_send_frame(&mut io, &q).map_err(|e| (4, e))?;
    let resp = diag::std_recv_dict(&mut io).map_err(|e| (4, e))?;
    match resp.get("Type") {
        Some(Value::String(t)) if t == "com.apple.mobile.lockdown" => Ok(io),
        other => Err((
            4,
            format!("QueryType reply Type = {other:?}, expected \"com.apple.mobile.lockdown\""),
        )),
    }
}

// ---------------------------------------------------------------------------
// The device-public-key fetch chain (v0.3.8). Every rung prints its
// own outcome; the first rung that lands a parsable key wins.

struct FetchedKey {
    key: RsaPublicKey,
    /// The bytes to store in the new record's DevicePublicKey field.
    data: Vec<u8>,
    /// WiFiAddress read inside the rung-4 session, when that rung ran.
    session_wifi: Option<String>,
}

/// Rung 4's fetch: GetValue DevicePublicKey (and, tolerantly,
/// WiFiAddress) inside a TLS session opened with the base record,
/// reusing diag's proven prod_open ladder.
fn fetch_key_in_session(
    addr: IpAddr,
    port: u16,
    base: &PairingFile,
) -> Result<(Vec<u8>, Option<String>), String> {
    let mut session = diag::prod_open(addr, port, base, diag::Phase1Mode::Install)
        .map_err(|code| format!("base session open failed (ladder exit code {code})"))?;
    let resp = session.request(&request_dict(&[
        ("Request", Value::String("GetValue".to_string())),
        ("Key", Value::String("DevicePublicKey".to_string())),
    ]))?;
    if let Some(e) = resp.get("Error") {
        return Err(format!("device replied Error {e:?}"));
    }
    let data = match resp.get("Value") {
        Some(Value::Data(d)) => d.clone(),
        other => return Err(format!("Value = {other:?}, expected data")),
    };
    let wifi = session
        .request(&request_dict(&[
            ("Request", Value::String("GetValue".to_string())),
            ("Key", Value::String("WiFiAddress".to_string())),
        ]))
        .ok()
        .and_then(|r| match r.get("Value") {
            Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
            _ => None,
        });
    Ok((data, wifi))
}

fn fetch_device_key(
    addr: IpAddr,
    port: u16,
    base: Option<&PairingFile>,
) -> Result<FetchedKey, (i32, String)> {
    // Rungs 1-2 share one plaintext connection.
    let mut io = open_checked(addr, port)?;

    // Rung 1: named GetValue (the v0.3.7 path).
    match get_value(&mut io, "DevicePublicKey") {
        Ok(Some(Value::Data(d))) => match device_public_key(&d) {
            Ok(k) => {
                println!(
                    "[pair] key fetch rung 1 (named GetValue DevicePublicKey): ok ({} bytes)",
                    d.len()
                );
                return Ok(FetchedKey {
                    key: k,
                    data: d,
                    session_wifi: None,
                });
            }
            Err(e) => println!(
                "[pair] key fetch rung 1 (named GetValue DevicePublicKey): unparsable key: {e}"
            ),
        },
        Ok(other) => println!(
            "[pair] key fetch rung 1 (named GetValue DevicePublicKey): no data value (Value = {other:?})"
        ),
        Err(e) => println!("[pair] key fetch rung 1 (named GetValue DevicePublicKey): failed: {e}"),
    }

    // Rung 2: keyless GetValue — pick the key out of the full table.
    match get_value_table(&mut io) {
        Ok(table) => match table.get("DevicePublicKey") {
            Some(Value::Data(d)) => match device_public_key(d) {
                Ok(k) => {
                    println!(
                        "[pair] key fetch rung 2 (keyless GetValue table): ok ({} bytes)",
                        d.len()
                    );
                    return Ok(FetchedKey {
                        key: k,
                        data: d.clone(),
                        session_wifi: None,
                    });
                }
                Err(e) => println!(
                    "[pair] key fetch rung 2 (keyless GetValue table): unparsable key: {e}"
                ),
            },
            other => println!(
                "[pair] key fetch rung 2 (keyless GetValue table): no DevicePublicKey data in table (entry = {other:?})"
            ),
        },
        Err(e) => println!("[pair] key fetch rung 2 (keyless GetValue table): failed: {e}"),
    }
    drop(io);

    if let Some(base) = base {
        // Rung 3: the base record's DeviceCertificate carries the
        // device key in its SPKI — no wire at all.
        match device_key_from_cert(base.device_certificate.as_ref()) {
            Ok((k, d)) => {
                println!(
                    "[pair] key fetch rung 3 (base file DeviceCertificate SPKI): ok ({} bytes)",
                    d.len()
                );
                return Ok(FetchedKey {
                    key: k,
                    data: d,
                    session_wifi: None,
                });
            }
            Err(e) => println!(
                "[pair] key fetch rung 3 (base file DeviceCertificate SPKI): failed: {e}"
            ),
        }

        // Rung 4: ask again inside a TLS session the base record opens.
        match fetch_key_in_session(addr, port, base) {
            Ok((d, wifi)) => match device_public_key(&d) {
                Ok(k) => {
                    println!(
                        "[pair] key fetch rung 4 (in-session GetValue): ok ({} bytes)",
                        d.len()
                    );
                    return Ok(FetchedKey {
                        key: k,
                        data: d,
                        session_wifi: wifi,
                    });
                }
                Err(e) => println!(
                    "[pair] key fetch rung 4 (in-session GetValue): unparsable key: {e}"
                ),
            },
            Err(e) => println!("[pair] key fetch rung 4 (in-session GetValue): failed: {e}"),
        }
    }

    Err((
        4,
        "device public key: every fetch rung failed (see the rung lines above)".to_string(),
    ))
}

// ---------------------------------------------------------------------------
// The pair run itself. Exit codes: 0 ok, 2 file problems (existing
// --out, unreadable --base-pairing, write failure), 3 connect,
// 4 protocol / device refusal, 5 trust-wait timeout,
// 6 written file failed the self-verification.

pub(crate) fn run_pair(addr: IpAddr, port: u16, out: &Path, base_path: Option<&Path>) -> i32 {
    if out.exists() {
        println!(
            "[pair] FAILED: {} already exists; refusing to overwrite",
            out.display()
        );
        return 2;
    }
    let base = match base_path {
        Some(p) => match PairingFile::read_from_file(p) {
            Ok(b) => {
                println!(
                    "[pair] base pairing: {} (HostID {}, SystemBUID {})",
                    p.display(),
                    b.host_id,
                    b.system_buid
                );
                Some(b)
            }
            Err(e) => {
                println!("[pair] FAILED: base pairing file {}: {e}", p.display());
                return 2;
            }
        },
        None => None,
    };

    println!("[pair] generating root + host RSA-2048 key material");
    let keys = match generate_keys() {
        Ok(k) => k,
        Err(e) => {
            println!("[pair] FAILED: key generation: {e}");
            return 4;
        }
    };
    let host_id = new_uuid();
    println!("[pair] HostID {host_id}");

    let fetched = match fetch_device_key(addr, port, base.as_ref()) {
        Ok(f) => f,
        Err((code, msg)) => {
            println!("[pair] FAILED: {msg}");
            return code;
        }
    };

    // The Pair request goes over its own fresh plaintext connection,
    // whatever rung produced the key.
    let mut io = match open_checked(addr, port) {
        Ok(s) => s,
        Err((code, msg)) => {
            println!("[pair] FAILED: {msg}");
            return code;
        }
    };
    match pair_on_connection(&mut io, &keys, &host_id, out, &fetched, base.as_ref()) {
        Ok(()) => 0,
        Err((code, msg)) => {
            println!("[pair] FAILED: {msg}");
            code
        }
    }
}

fn pair_on_connection(
    io: &mut StdTcpStream,
    keys: &KeyMaterial,
    host_id: &str,
    out: &Path,
    fetched: &FetchedKey,
    base: Option<&PairingFile>,
) -> Result<(), (i32, String)> {
    let bad = |e: String| (4, e);

    // The record's host-side values. SystemBUID is a host-side
    // identifier in all three reference stacks (usbmuxd's BUID /
    // a stored UUID), never a device GetValue: reuse the base
    // record's, or mint one and store it in the new record.
    let (system_buid, buid_src) = match base {
        Some(b) => (b.system_buid.clone(), "from base pairing file"),
        None => (new_uuid(), "generated (no base file)"),
    };
    // WiFiAddress: the rung-4 session read wins; then a plaintext
    // fetch on this connection (after the key, before Pair — the
    // order libimobiledevice insists on); then the base record's
    // stored value; else the empty string the parser accepts.
    let wifi_mac = fetched
        .session_wifi
        .clone()
        .or_else(|| get_string(io, "WiFiAddress").ok().flatten())
        .or_else(|| {
            base.map(|b| b.wifi_mac_address.clone())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default();
    // UDID is not fetched before pairing (the project's own 2026-10-12
    // EiliStore lesson: it draws GetProhibited and the ceremony does
    // not need it); reuse the base record's or omit the field.
    let udid = base.and_then(|b| b.udid.clone());
    println!(
        "[pair] device values: SystemBUID {system_buid} ({buid_src}), WiFiMACAddress {}, UDID {}",
        if wifi_mac.is_empty() { "(none)" } else { &wifi_mac },
        udid.as_deref().unwrap_or("(none)")
    );

    // Produce the device certificate (template re-sign with a
    // base record, assembled from scratch without one — see the
    // module doc) and assemble the record (this is the exact dict
    // that gets saved, minus the private keys for the wire copy).
    // The signposts in this stretch
    // are permanent: the v0.3.9 field run died somewhere in it with
    // no marker past "device values" (v0.3.10 post-mortem).
    println!("[pair] building device certificate");
    let device_cert_pem = match base {
        // v0.3.11 template path: the base certificate's TBS
        // re-signed with the new root (module doc). A failure
        // here aborts the pair — no silent fallback to the
        // assembled path, so a field verdict never mixes the
        // two constructions.
        Some(b) => device_cert_from_template(b, &keys.root_key).map_err(bad)?,
        None => {
            println!("[pair] device certificate: assembled (no base file)");
            build_cert(
                spki_of(&fetched.key).map_err(bad)?,
                false,
                true,
                &keys.root_key,
            )
            .map_err(bad)?
        }
    };
    println!(
        "[pair] device certificate built ({} bytes)",
        device_cert_pem.len()
    );
    let mut record = Dictionary::new();
    record.insert(
        "DeviceCertificate".to_string(),
        Value::Data(device_cert_pem),
    );
    record.insert(
        "DevicePublicKey".to_string(),
        Value::Data(fetched.data.clone()),
    );
    record.insert(
        "HostCertificate".to_string(),
        Value::Data(keys.host_cert_pem.clone()),
    );
    record.insert("HostID".to_string(), Value::String(host_id.to_string()));
    record.insert(
        "RootCertificate".to_string(),
        Value::Data(keys.root_cert_pem.clone()),
    );
    record.insert("SystemBUID".to_string(), Value::String(system_buid));
    record.insert("WiFiMACAddress".to_string(), Value::String(wifi_mac));
    if let Some(u) = &udid {
        record.insert("UDID".to_string(), Value::String(u.clone()));
    }

    let mut options = Dictionary::new();
    options.insert(
        "ExtendedPairingErrors".to_string(),
        Value::Boolean(true),
    );
    let req = request_dict(&[
        ("Request", Value::String("Pair".to_string())),
        ("PairRecord", Value::Dictionary(record.clone())),
        ("ProtocolVersion", Value::String("2".to_string())),
        ("PairingOptions", Value::Dictionary(options)),
    ]);
    let mut rec_buf: Vec<u8> = Vec::new();
    plist::to_writer_binary(&mut rec_buf, &Value::Dictionary(record.clone()))
        .map_err(|e| bad(format!("serialize pair record: {e:?}")))?;
    println!("[pair] pair record assembled ({} bytes)", rec_buf.len());
    println!("[pair] sending Pair");

    // Send Pair; waiting states re-send until the deadline.
    let escrow_bag: Vec<u8> = {
        let deadline = Instant::now() + PAIR_WAIT_TOTAL;
        loop {
            diag::std_send_frame(io, &req).map_err(bad)?;
            let resp = diag::std_recv_dict(io).map_err(bad)?;
            match resp.get("Error") {
                None => match resp.get("EscrowBag") {
                    Some(Value::Data(b)) => break b.clone(),
                    other => {
                        let mut keys_seen: Vec<&String> = resp.keys().collect();
                        keys_seen.sort();
                        return Err(bad(format!(
                            "Pair reply has no Error but EscrowBag = {other:?} (reply keys: {keys_seen:?})"
                        )));
                    }
                },
                Some(Value::String(name))
                    if name == "PairingDialogResponsePending" || name == "PasswordProtected" =>
                {
                    if Instant::now() >= deadline {
                        return Err((
                            5,
                            format!(
                                "device still waiting after {}s (last state: {name})",
                                PAIR_WAIT_TOTAL.as_secs()
                            ),
                        ));
                    }
                    println!("[pair] waiting: {name}");
                    std::thread::sleep(PAIR_RETRY_EVERY);
                }
                Some(other) => {
                    return Err(bad(format!("Pair: device replied Error {other:?}")));
                }
            }
        }
    };
    println!("[pair] device accepted; EscrowBag {} bytes", escrow_bag.len());

    // Complete the record and save it.
    record.insert("EscrowBag".to_string(), Value::Data(escrow_bag));
    record.insert(
        "HostPrivateKey".to_string(),
        Value::Data(keys.host_key_pem.clone()),
    );
    record.insert(
        "RootPrivateKey".to_string(),
        Value::Data(keys.root_key_pem.clone()),
    );
    let mut buf: Vec<u8> = Vec::new();
    plist::to_writer_xml(&mut buf, &Value::Dictionary(record))
        .map_err(|e| (2, format!("serialize pairing file: {e:?}")))?;
    std::fs::write(out, &buf).map_err(|e| (2, format!("write {}: {e}", out.display())))?;
    println!("[pair] wrote {} ({} bytes)", out.display(), buf.len());

    // Self-verification: reload through the production PairingFile
    // path and run the phase-0 self-check, exactly as a later
    // probe/svcprobe would see the file.
    let reloaded = match PairingFile::read_from_file(out) {
        Ok(p) => p,
        Err(e) => {
            let _ = std::fs::remove_file(out);
            return Err((6, format!("self-verify: reload {}: {e}", out.display())));
        }
    };
    if reloaded.host_id != host_id {
        let _ = std::fs::remove_file(out);
        return Err((6, "self-verify: HostID mismatch after reload".to_string()));
    }
    if reloaded.escrow_bag.is_none() {
        let _ = std::fs::remove_file(out);
        return Err((6, "self-verify: EscrowBag missing after reload".to_string()));
    }
    let verdict = diag::pairing_self_check(&reloaded);
    if verdict != "MATCH" {
        let _ = std::fs::remove_file(out);
        return Err((
            6,
            format!("self-verify: pairing self-check verdict {verdict}, not MATCH"),
        ));
    }
    println!("[pair] OK: wrote {}", out.display());
    Ok(())
}
