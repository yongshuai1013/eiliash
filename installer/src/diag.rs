//! `probe --diag`: measurement mode specified by STARTSESSION-DESK §6,
//! extended by TLS-DESK §5 (round 2, v0.1.3; round 3, v0.1.4).
//!
//! Round 3 adds a TLS flight walker over the bytes each attempt's
//! counting stream captured: the server flight is dissected (record /
//! handshake layout, ServerHello parameters, the CertificateRequest's
//! signature_algorithms and acceptable-CA size) and the final record is
//! decoded — when the peer kills the handshake right after the client
//! flight, that record is where the reason lives (a fatal alert, or a
//! bare tail to hex-dump). See TLS-DESK §6 (2026-12-06 verdict).
//!
//! The default `probe` path is untouched. Diag runs:
//!   0. a pairing self-check (TLS-DESK §3): the PEM block labels of
//!      HostPrivateKey, which key container from_pem_slice actually
//!      picks, and whether that key's public key matches the host
//!      certificate's (fingerprints only, never key material);
//!   A. the idevice path again, but with idevice's own tracing subscriber
//!      switched on (its send_plist/read_plist debug! the full XML both
//!      ways) and errors printed as Debug so the io kind shows;
//!   B. a hand-written plaintext segment on a raw TcpStream — QueryType,
//!      GetValue(ProductVersion), StartSession in CarkitProbe's proven
//!      shape, each packet written as ONE combined length+body write
//!      (idevice writes in pieces; this is the control), every read()
//!      logged with sequence number, byte count / error kind, and the
//!      elapsed milliseconds since connect;
//!   B2. a padded-write probe on its own connection (a ~2.3 KB QueryType,
//!      before any StartSession on that connection; run between A and B
//!      so no diag connection is held open during it), reported
//!      separately so it cannot pollute phase B's verdict (TLS-DESK §4);
//!   C. only if B completes: TLS upgrades — baseline (idevice's shape)
//!      on B's own connection, then (a) TLS 1.2 only, (b) client chain
//!      leaf+root, (c) no SNI, (d) minimal hello (TLS-DESK §5.3), each
//!      on a fresh connection that re-runs the plaintext segment
//!      quietly; every attempt rides a byte-counting stream so the EOF
//!      position (0 bytes back vs a full server flight) is measured;
//!      finally (e) a blocking-io attempt: std TcpStream + hand-written
//!      plaintext + synchronous rustls with the baseline config
//!      (TLS-DESK §5.4).
//!
//! Output split: tracing goes to stderr (filter = $EILIASH_LOG, default
//! "debug", ANSI off); diag's own lines go to stdout.

use std::io;
use std::io::Write as _;
use std::net::TcpStream as StdTcpStream;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use idevice::pairing_file::PairingFile;
use idevice::provider::TcpProvider;
use idevice::services::lockdown::LockdownClient;
use idevice::IdeviceService;
use plist::{Dictionary, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::Args;

// Target port comes from Args (--port, default 62078) since v0.1.8.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const STEP_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_FRAME: u32 = 1 << 24;

fn init_tracing() {
    let filter = std::env::var("EILIASH_LOG").unwrap_or_else(|_| "debug".to_string());
    let env_filter = tracing_subscriber::EnvFilter::try_new(&filter)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("debug"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_writer(io::stderr)
        .with_ansi(false)
        .try_init();
}

// ---------------------------------------------------------------------------
// Pairing self-check (TLS-DESK §3). Fingerprints are SHA-256 over the
// DER SubjectPublicKeyInfo; the key side rebuilds the SPKI from the
// public components inside the very key container that
// PrivateKeyDer::from_pem_slice selects (the first key-labelled PEM
// section — the same key the TLS stack will use). No private-key
// material is ever printed.

fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bitlen = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

fn fp16(spki_der: &[u8]) -> String {
    hex(&sha256(spki_der)[..8])
}

/// One DER TLV: (tag, header length, content length). None if truncated.
fn der_tlv(b: &[u8]) -> Option<(u8, usize, usize)> {
    if b.len() < 2 {
        return None;
    }
    let tag = b[0];
    let l0 = b[1] as usize;
    if l0 < 0x80 {
        Some((tag, 2, l0))
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 2 || b.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | b[2 + i] as usize;
        }
        Some((tag, 2 + n, len))
    }
}

/// Content slice of the TLV starting at `off`.
fn der_content(b: &[u8], off: usize) -> Option<&[u8]> {
    let (_, hdr, len) = der_tlv(&b[off..])?;
    b.get(off + hdr..off + hdr + len)
}

/// Full TLV slice starting at `off`.
fn der_full(b: &[u8], off: usize) -> Option<&[u8]> {
    let (_, hdr, len) = der_tlv(&b[off..])?;
    b.get(off..off + hdr + len)
}

/// Offset just past the TLV starting at `off`.
fn der_next(b: &[u8], off: usize) -> Option<usize> {
    let (_, hdr, len) = der_tlv(&b[off..])?;
    Some(off + hdr + len)
}

fn der_encode_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len < 256 {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, len as u8]
    }
}

fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_encode_len(content.len()));
    out.extend_from_slice(content);
    out
}

/// Extract the SPKI TLV from a DER certificate.
fn cert_spki(cert: &[u8]) -> Option<&[u8]> {
    let tbs_full = der_full(cert, 0)?; // Certificate SEQUENCE content offset differs; walk properly:
    let (_, chdr, _) = der_tlv(cert)?;
    let tbs_off = chdr; // first child = tbsCertificate
    let (_, thdr, _) = der_tlv(&cert[tbs_off..])?;
    let mut p = tbs_off + thdr; // first child of tbs
    // optional [0] explicit version
    if cert.get(p) == Some(&0xa0) {
        p = der_next(cert, p)?;
    }
    // serial, signature algId, issuer, validity, subject: skip 5
    for _ in 0..5 {
        p = der_next(cert, p)?;
    }
    let _ = tbs_full;
    der_full(cert, p)
}

/// (n TLV, e TLV) from a PKCS#1 RSAPrivateKey SEQUENCE content.
fn rsa_pub_from_pkcs1(seq_content: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let version_end = der_next(seq_content, 0)?; // version INTEGER
    let n_end = der_next(seq_content, version_end)?;
    let n = der_full(seq_content, version_end)?.to_vec();
    let e = der_full(seq_content, n_end)?.to_vec();
    Some((n, e))
}

fn rsa_spki(n_tlv: &[u8], e_tlv: &[u8]) -> Vec<u8> {
    // algId: SEQUENCE { OID 1.2.840.113549.1.1.1, NULL }
    let alg = der_wrap(0x30, &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00]);
    let mut key_seq_content = n_tlv.to_vec();
    key_seq_content.extend_from_slice(e_tlv);
    let key_seq = der_wrap(0x30, &key_seq_content);
    let mut bit_content = vec![0u8]; // 0 unused bits
    bit_content.extend_from_slice(&key_seq);
    let bits = der_wrap(0x03, &bit_content);
    let mut spki_content = alg;
    spki_content.extend_from_slice(&bits);
    der_wrap(0x30, &spki_content)
}

/// Build the SPKI DER for the public key inside a private-key container.
/// Returns (spki, description) or None when the shape is not understood.
fn key_spki(key: &rustls::pki_types::PrivateKeyDer<'_>) -> Option<(Vec<u8>, String)> {
    use rustls::pki_types::PrivateKeyDer as K;
    match key {
        K::Pkcs1(der) => {
            let content = der_content(der.secret_pkcs1_der(), 0)?;
            let (n, e) = rsa_pub_from_pkcs1(content)?;
            Some((rsa_spki(&n, &e), "PKCS#1 RSA".to_string()))
        }
        K::Pkcs8(der) => {
            let content = der_content(der.secret_pkcs8_der(), 0)?;
            let v_end = der_next(content, 0)?; // version
            let alg_full = der_full(content, v_end)?.to_vec(); // algId TLV
            let oct_off = der_next(content, v_end)?;
            let inner = der_content(content, oct_off)?; // privateKey bytes
            // RSA: inner is a PKCS#1 SEQUENCE.
            if let Some(ic) = der_content(inner, 0) {
                if let Some((n, e)) = rsa_pub_from_pkcs1(ic) {
                    return Some((rsa_spki(&n, &e), "PKCS#8 RSA".to_string()));
                }
            }
            // EC: inner is SEC1; its [1] publicKey may be present.
            if let Some(ic) = der_content(inner, 0) {
                let mut p = der_next(ic, 0)?; // version
                p = der_next(ic, p)?; // privateKey OCTET STRING
                while p < ic.len() {
                    let (tag, hdr, len) = der_tlv(&ic[p..])?;
                    if tag == 0xa1 {
                        let bit_content = &ic[p + hdr..p + hdr + len];
                        if bit_content.len() > 1 {
                            let mut bits = vec![0u8];
                            bits.extend_from_slice(&bit_content[1..]);
                            let mut spki_content = alg_full;
                            spki_content.extend_from_slice(&der_wrap(0x03, &bits));
                            return Some((der_wrap(0x30, &spki_content), "PKCS#8 EC".to_string()));
                        }
                    }
                    p += hdr + len;
                }
            }
            None
        }
        K::Sec1(der) => {
            let content = der_content(der.secret_sec1_der(), 0)?;
            let mut p = der_next(content, 0)?; // version
            p = der_next(content, p)?; // privateKey OCTET STRING
            let mut curve_oid: Option<Vec<u8>> = None;
            let mut point: Option<Vec<u8>> = None;
            while p < content.len() {
                let (tag, hdr, len) = der_tlv(&content[p..])?;
                let body = &content[p + hdr..p + hdr + len];
                if tag == 0xa0 {
                    curve_oid = Some(body.to_vec()); // parameters TLV content (OID TLV inside)
                    if let Some(oid_full) = der_full(body, 0) {
                        curve_oid = Some(oid_full.to_vec());
                    }
                } else if tag == 0xa1 && body.len() > 1 {
                    point = Some(body[1..].to_vec());
                }
                p += hdr + len;
            }
            let oid = curve_oid?;
            let point = point?;
            // algId: SEQUENCE { OID 1.2.840.10045.2.1 (ecPublicKey), curve OID }
            let mut alg_content = vec![0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
            alg_content.extend_from_slice(&oid);
            let alg = der_wrap(0x30, &alg_content);
            let mut bits = vec![0u8];
            bits.extend_from_slice(&point);
            let mut spki_content = alg;
            spki_content.extend_from_slice(&der_wrap(0x03, &bits));
            Some((der_wrap(0x30, &spki_content), "SEC1 EC".to_string()))
        }
        _ => None,
    }
}

fn pem_labels(bytes: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(bytes);
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("-----BEGIN ") {
            if let Some(label) = rest.strip_suffix("-----") {
                out.push(label.to_string());
            }
        }
    }
    out
}

/// Runs the pairing self-check; returns "MATCH" / "MISMATCH" /
/// "UNDETERMINED" for the summary line.
pub(crate) fn pairing_self_check(pairing: &PairingFile) -> String {
    println!("-- diag phase 0: pairing self-check (public fingerprints only) --");
    let raw = &pairing.host_private_key;
    let labels = pem_labels(raw);
    println!(
        "[selfcheck] HostPrivateKey: {} raw bytes, PEM blocks in order: {labels:?}",
        raw.len()
    );
    let key = match rustls::pki_types::PrivateKeyDer::from_pem_slice(raw) {
        Ok(k) => k,
        Err(e) => {
            println!("[selfcheck] from_pem_slice FAILED: {e:?} (TLS would die before any handshake)");
            return "UNDETERMINED".to_string();
        }
    };
    let kind = match &key {
        rustls::pki_types::PrivateKeyDer::Pkcs1(_) => "PKCS#1",
        rustls::pki_types::PrivateKeyDer::Pkcs8(_) => "PKCS#8",
        rustls::pki_types::PrivateKeyDer::Sec1(_) => "SEC1",
        _ => "other",
    };
    println!("[selfcheck] from_pem_slice selects: {kind} container");
    let cert_der = pairing.host_certificate.as_ref();
    let cert_fp = cert_spki(cert_der).map(|s| fp16(s));
    if let Some(rfp) = cert_spki(pairing.root_certificate.as_ref()).map(|s| fp16(s)) {
        println!("[selfcheck] RootCertificate SPKI sha256[0..8]: {rfp}");
        if let Some(cf) = &cert_fp {
            if *cf == rfp {
                println!("[selfcheck] WARNING: host certificate IS the root certificate (the pairing's HostCertificate field does not hold a distinct leaf)");
            }
        }
    }
    match (cert_fp, key_spki(&key)) {
        (Some(cf), Some((spki, desc))) => {
            let kf = fp16(&spki);
            println!("[selfcheck] HostCertificate SPKI sha256[0..8]: {cf}");
            println!("[selfcheck] key-derived SPKI ({desc}) sha256[0..8]: {kf}");
            if cf == kf {
                println!("[selfcheck] verdict: MATCH (the key TLS will use belongs to the host certificate)");
                "MATCH".to_string()
            } else {
                println!("[selfcheck] verdict: MISMATCH (TLS will sign CertificateVerify with a key that does NOT match the host certificate — the device must reject the handshake)");
                "MISMATCH".to_string()
            }
        }
        _ => {
            println!("[selfcheck] verdict: UNDETERMINED (could not extract one of the public keys)");
            "UNDETERMINED".to_string()
        }
    }
}

// ---------------------------------------------------------------------------
// TLS A/B (desk §6 item 5). idevice's `sni` module is private, so the
// "accept without verifying" verifier shape is re-stated here for diag's
// own configs; the default probe path never uses it.

#[derive(Debug)]
struct NoVerify;

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Variant {
    tag: &'static str,
    desc: &'static str,
    tls12_only: bool,
    with_root: bool,
    no_sni: bool,
    minimal: bool,
    cv_sha256: bool,
    chacha_only: bool,
    swgcm: bool,
    swgcm13: bool,
}

const VARIANTS: [Variant; 5] = [
    Variant { tag: "tls-0", desc: "baseline = idevice shape (leaf chain, SNI 'Device', TLS 1.2+1.3)", tls12_only: false, with_root: false, no_sni: false, minimal: false, cv_sha256: false, chacha_only: false, swgcm: false, swgcm13: false },
    Variant { tag: "tls-a", desc: "switch (a): TLS 1.2 only", tls12_only: true, with_root: false, no_sni: false, minimal: false, cv_sha256: false, chacha_only: false, swgcm: false, swgcm13: false },
    Variant { tag: "tls-b", desc: "switch (b): client chain = leaf + root", tls12_only: false, with_root: true, no_sni: false, minimal: false, cv_sha256: false, chacha_only: false, swgcm: false, swgcm13: false },
    Variant { tag: "tls-c", desc: "switch (c): no SNI (IP-literal server name)", tls12_only: false, with_root: false, no_sni: true, minimal: false, cv_sha256: false, chacha_only: false, swgcm: false, swgcm13: false },
    Variant { tag: "tls-d", desc: "switch (d): minimal hello (TLS 1.2, ECDHE-RSA/ECDSA AES-128-GCM only, kx SECP256R1 only, RSA sig-algs only, resumption off)", tls12_only: true, with_root: false, no_sni: false, minimal: true, cv_sha256: false, chacha_only: false, swgcm: false, swgcm13: false },
];

/// tls-h's variant (TLS-DESK §8): baseline in every field;
/// build_config tells it apart solely by `cv_sha256`. Kept out of
/// VARIANTS so the async A/B loop does not pick it up — tls-h runs
/// only in the hand-driven section, as tls-g's twin.
const VARIANT_TLS_H: Variant = Variant {
    tag: "tls-h",
    desc: "switch (h): CV signature forced to RSA_PKCS1_SHA256",
    tls12_only: false,
    with_root: false,
    no_sni: false,
    minimal: false,
    cv_sha256: true,
    chacha_only: false,
    swgcm: false,
    swgcm13: false,
};

/// tls-i's variant (TLS-DESK §10): the KAT field run convicted
/// AES-GCM inside iSH (both seals garbage; every other primitive
/// correct). build_config tells it apart solely by `chacha_only`:
/// the provider keeps only ChaCha20-Poly1305 suites, whose ring
/// implementation is software and never touches the AES path.
/// Kept out of VARIANTS; runs hand-driven like tls-g/h.
const VARIANT_TLS_I: Variant = Variant {
    tag: "tls-i",
    desc: "switch (i): ChaCha20-Poly1305 suites only (AES convicted by KAT)",
    tls12_only: false,
    with_root: false,
    no_sni: false,
    minimal: false,
    cv_sha256: false,
    chacha_only: true,
    swgcm: false,
    swgcm13: false,
};

/// tls-j's variant (TLS-DESK §11): the device refused ChaCha at
/// the hello, so AES has to work instead — the provider offers
/// ring's two RSA AES-GCM suites rebuilt on the software AEAD in
/// crate::swgcm. build_config tells it apart solely by `swgcm`.
/// Kept out of VARIANTS; runs hand-driven like tls-g/h/i.
pub(crate) const VARIANT_TLS_J: Variant = Variant {
    tag: "tls-j",
    desc: "switch (j): software AES-GCM suites only (ring AES path convicted by KAT)",
    tls12_only: false,
    with_root: false,
    no_sni: false,
    minimal: false,
    cv_sha256: false,
    chacha_only: false,
    swgcm: true,
    swgcm13: false,
};

/// tls-jc's variant (v0.3.4, svcprobe [svc-afc-chain]): tls-j's
/// twin in every field except `with_root` — the client chain is
/// leaf + root instead of leaf only. The v0.3.3 field run left a
/// single unmeasured identity input on service connections: the
/// session connection carries plaintext-era pairing context the
/// device can cross-check, while a service daemon may need the
/// full chain to match the connection against the pairing record
/// — and drop the connection silently after the handshake when it
/// cannot. Kept out of VARIANTS; only svcprobe's chain section
/// builds a config from it.
pub(crate) const VARIANT_TLS_JC: Variant = Variant {
    tag: "tls-jc",
    desc: "switch (jc): tls-j + client chain = leaf + root (svcprobe chain section only)",
    tls12_only: false,
    with_root: true,
    no_sni: false,
    minimal: false,
    cv_sha256: false,
    chacha_only: false,
    swgcm: true,
    swgcm13: false,
};

/// tls-k's variant (v0.3.5, svcprobe [svc-afc13]): tls-j in
/// every field except the two the version cell turns on —
/// build_config tells it apart solely by `swgcm13`: the provider
/// adds the two TLS 1.3 AES-GCM suites rebuilt on the same
/// software AEAD (HKDF via HkdfUsingHmac over ring HMAC), and the
/// offered protocol versions become [1.3, 1.2]. The v0.3.2–v0.3.4
/// field runs closed every other measured cell on service
/// connections (daemon, negotiation shape, peer identity, race,
/// chain shape); the one concrete difference left between this
/// client and every client that works against the real device
/// is the TLS version — the session connection tolerates our
/// forced 1.2, the service terminators may not. Kept out of
/// VARIANTS; only svcprobe's 1.3 section builds a config from it.
pub(crate) const VARIANT_TLS_K: Variant = Variant {
    tag: "tls-k",
    desc: "switch (k): tls-j + TLS 1.3 software AES-GCM suites (versions 1.3 + 1.2 offered)",
    tls12_only: false,
    with_root: false,
    no_sni: false,
    minimal: false,
    cv_sha256: false,
    chacha_only: false,
    swgcm: false,
    swgcm13: true,
};

// v0.1.7 (TLS-DESK §8): forcing the CertificateVerify scheme.
// rustls picks the CV scheme by asking the client-auth signing
// key to choose from the server's CertificateRequest list; the
// ring RSA key's own preference put RSA_PKCS1_SHA512 first in
// every round so far, while the device lists RSA_PKCS1_SHA256
// first. The wrapper below narrows what the key is offered to
// just SHA256 (falling back to the full list if SHA256 is not
// offered), so the choice is forced and nothing else in the
// handshake changes. The key-provider wrapper installs it
// transparently for with_client_auth_cert.
#[derive(Debug)]
struct CvSha256Key(Arc<dyn rustls::sign::SigningKey>);

impl rustls::sign::SigningKey for CvSha256Key {
    fn choose_scheme(
        &self,
        offered: &[rustls::SignatureScheme],
    ) -> Option<Box<dyn rustls::sign::Signer>> {
        if offered.contains(&rustls::SignatureScheme::RSA_PKCS1_SHA256) {
            self.0
                .choose_scheme(&[rustls::SignatureScheme::RSA_PKCS1_SHA256])
        } else {
            self.0.choose_scheme(offered)
        }
    }

    fn public_key(&self) -> Option<rustls::pki_types::SubjectPublicKeyInfoDer<'_>> {
        self.0.public_key()
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        self.0.algorithm()
    }
}

#[derive(Debug)]
struct CvSha256KeyProvider;

impl rustls::crypto::KeyProvider for CvSha256KeyProvider {
    fn load_private_key(
        &self,
        key_der: rustls::pki_types::PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
        let inner = rustls::crypto::ring::default_provider()
            .key_provider
            .load_private_key(key_der)?;
        Ok(Arc::new(CvSha256Key(inner)))
    }

    fn fips(&self) -> bool {
        rustls::crypto::ring::default_provider()
            .key_provider
            .fips()
    }
}

static CV_SHA256_KEY_PROVIDER: CvSha256KeyProvider = CvSha256KeyProvider;

// ---------------------------------------------------------------------------
// v0.1.12 (TLS-DESK §11): software AES-GCM AEAD for rustls,
// mirroring ring's GcmAlgorithm line for line — the only swap is
// the AEAD core (crate::swgcm instead of ring::aead), because
// ring's AES hardware path computes garbage inside iSH while the
// device offers nothing but AES suites.

use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, KeyBlockShape, MessageDecrypter,
    MessageEncrypter, Nonce as CipherNonce, OutboundOpaqueMessage, OutboundPlainMessage,
    PrefixedPayload, Tls12AeadAlgorithm, Tls13AeadAlgorithm, UnsupportedOperationError,
    make_tls12_aad, make_tls13_aad,
};
use rustls::ConnectionTrafficSecrets;

struct SwGcmAlgorithm {
    key_len: usize,
}

static SW_AES128_GCM: SwGcmAlgorithm = SwGcmAlgorithm { key_len: 16 };
static SW_AES256_GCM: SwGcmAlgorithm = SwGcmAlgorithm { key_len: 32 };

const SW_GCM_OVERHEAD: usize = 8 + 16; // explicit nonce + tag

fn sw_gcm_iv(write_iv: &[u8], explicit: &[u8]) -> Iv {
    let mut iv = [0u8; 12];
    iv[..4].copy_from_slice(write_iv);
    iv[4..].copy_from_slice(explicit);
    Iv::new(iv)
}

impl Tls12AeadAlgorithm for SwGcmAlgorithm {
    fn encrypter(
        &self,
        enc_key: AeadKey,
        write_iv: &[u8],
        explicit: &[u8],
    ) -> Box<dyn MessageEncrypter> {
        Box::new(SwGcmEncrypter {
            key: enc_key.as_ref().to_vec(),
            iv: sw_gcm_iv(write_iv, explicit),
        })
    }

    fn decrypter(&self, dec_key: AeadKey, dec_iv: &[u8]) -> Box<dyn MessageDecrypter> {
        let mut salt = [0u8; 4];
        salt.copy_from_slice(dec_iv);
        Box::new(SwGcmDecrypter {
            key: dec_key.as_ref().to_vec(),
            salt,
        })
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: self.key_len,
            fixed_iv_len: 4,
            explicit_nonce_len: 8,
        }
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        write_iv: &[u8],
        explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        let iv = sw_gcm_iv(write_iv, explicit);
        Ok(match self.key_len {
            16 => ConnectionTrafficSecrets::Aes128Gcm { key, iv },
            _ => ConnectionTrafficSecrets::Aes256Gcm { key, iv },
        })
    }

    fn fips(&self) -> bool {
        false
    }
}

struct SwGcmEncrypter {
    key: Vec<u8>,
    iv: Iv,
}

impl MessageEncrypter for SwGcmEncrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, rustls::Error> {
        let nonce = CipherNonce::new(&self.iv, seq).0;
        let aad = make_tls12_aad(seq, msg.typ, msg.version, msg.payload.len());
        let mut plain_buf = PrefixedPayload::with_capacity(msg.payload.len());
        plain_buf.extend_from_chunks(&msg.payload);
        let sealed = crate::swgcm::seal(&self.key, &nonce, &aad, plain_buf.as_ref());
        let mut payload = PrefixedPayload::with_capacity(8 + sealed.len());
        payload.extend_from_slice(&nonce[4..]);
        payload.extend_from_slice(&sealed);
        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + SW_GCM_OVERHEAD
    }
}

struct SwGcmDecrypter {
    key: Vec<u8>,
    salt: [u8; 4],
}

impl MessageDecrypter for SwGcmDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, rustls::Error> {
        if msg.payload.len() < SW_GCM_OVERHEAD {
            return Err(rustls::Error::DecryptError);
        }
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&self.salt);
        nonce[4..].copy_from_slice(&msg.payload[..8]);
        let aad = make_tls12_aad(seq, msg.typ, msg.version, msg.payload.len() - SW_GCM_OVERHEAD);
        let pt = crate::swgcm::open(&self.key, &nonce, &aad, &msg.payload[8..])
            .ok_or(rustls::Error::DecryptError)?;
        if pt.len() > 16384 {
            return Err(rustls::Error::PeerSentOversizedRecord);
        }
        msg.payload[..pt.len()].copy_from_slice(&pt);
        msg.payload.truncate(pt.len());
        Ok(msg.into_plain_message())
    }
}

/// Rebuild one of ring's TLS 1.2 suites with the software AEAD:
/// every field (suite id, hash, PRF, kx, sign schemes) is copied
/// from the ring original; only `aead_alg` changes.
fn sw_suite(
    base: rustls::SupportedCipherSuite,
    aead: &'static SwGcmAlgorithm,
) -> rustls::SupportedCipherSuite {
    let rustls::SupportedCipherSuite::Tls12(t) = base else {
        unreachable!()
    };
    let leaked = Box::leak(Box::new(rustls::Tls12CipherSuite {
        common: rustls::CipherSuiteCommon {
            suite: t.common.suite,
            hash_provider: t.common.hash_provider,
            confidentiality_limit: t.common.confidentiality_limit,
        },
        prf_provider: t.prf_provider,
        kx: t.kx,
        sign: t.sign,
        aead_alg: aead,
    }));
    rustls::SupportedCipherSuite::Tls12(leaked)
}

// ---------------------------------------------------------------------------
// v0.3.5: TLS 1.3 on the same software AEAD. The 1.3 suites need
// an HKDF provider; rustls's documented assembly is
// crypto::tls13::HkdfUsingHmac over a crypto::hmac::Hmac. rustls's
// own ring-backed Hmac is pub(crate), so the identical thin
// wrapper is assembled here from the ring crate directly (ring is
// already a dependency; SHA/HMAC are KAT-clean inside iSH).

struct SwHmac(&'static ring::hmac::Algorithm);

static SW_HMAC_SHA256: SwHmac = SwHmac(&ring::hmac::HMAC_SHA256);
static SW_HMAC_SHA384: SwHmac = SwHmac(&ring::hmac::HMAC_SHA384);

impl rustls::crypto::hmac::Hmac for SwHmac {
    fn with_key(&self, key: &[u8]) -> Box<dyn rustls::crypto::hmac::Key> {
        Box::new(SwHmacKey(ring::hmac::Key::new(*self.0, key)))
    }

    fn hash_output_len(&self) -> usize {
        self.0.digest_algorithm().output_len()
    }
}

struct SwHmacKey(ring::hmac::Key);

impl rustls::crypto::hmac::Key for SwHmacKey {
    fn sign_concat(
        &self,
        first: &[u8],
        middle: &[&[u8]],
        last: &[u8],
    ) -> rustls::crypto::hmac::Tag {
        let mut ctx = ring::hmac::Context::with_key(&self.0);
        ctx.update(first);
        for d in middle {
            ctx.update(d);
        }
        ctx.update(last);
        rustls::crypto::hmac::Tag::new(ctx.sign().as_ref())
    }

    fn tag_len(&self) -> usize {
        self.0.algorithm().digest_algorithm().output_len()
    }
}

/// The HKDF providers backing the tls-k suites — also what kat's
/// RFC 8448 item derives its traffic keys through, so the KAT
/// exercises the exact objects the handshake will use.
pub(crate) static SW_HKDF_SHA256: rustls::crypto::tls13::HkdfUsingHmac<'static> =
    rustls::crypto::tls13::HkdfUsingHmac(&SW_HMAC_SHA256);
pub(crate) static SW_HKDF_SHA384: rustls::crypto::tls13::HkdfUsingHmac<'static> =
    rustls::crypto::tls13::HkdfUsingHmac(&SW_HMAC_SHA384);

/// HKDF-Expand-Label (RFC 8446 §7.1): the info is the serialized
/// HkdfLabel — uint16 output length, then "tls13 " + label and
/// the context, each as a length-prefixed opaque.
pub(crate) fn hkdf_expand_label(
    expander: &dyn rustls::crypto::tls13::HkdfExpander,
    label: &[u8],
    context: &[u8],
    output: &mut [u8],
) -> Result<(), rustls::crypto::tls13::OutputLengthError> {
    let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1 + context.len());
    info.extend_from_slice(&(output.len() as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    expander.expand_slice(&[&info], output)
}

struct SwGcm13Encrypter {
    key: Vec<u8>,
    iv: Iv,
}

impl MessageEncrypter for SwGcm13Encrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, rustls::Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let nonce = CipherNonce::new(&self.iv, seq).0;
        let aad = make_tls13_aad(total_len);
        let mut plain = PrefixedPayload::with_capacity(msg.payload.len() + 1);
        plain.extend_from_chunks(&msg.payload);
        plain.extend_from_slice(&msg.typ.to_array());
        let sealed = crate::swgcm::seal(&self.key, &nonce, &aad, plain.as_ref());
        let mut payload = PrefixedPayload::with_capacity(sealed.len());
        payload.extend_from_slice(&sealed);
        Ok(OutboundOpaqueMessage::new(
            rustls::ContentType::ApplicationData,
            // All TLS 1.3 records carry the TLSv1_2 legacy version
            // (RFC 8446 §5.1), exactly as ring's encrypter emits.
            rustls::ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + 16 // inner content type + tag
    }
}

struct SwGcm13Decrypter {
    key: Vec<u8>,
    iv: Iv,
}

impl MessageDecrypter for SwGcm13Decrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, rustls::Error> {
        if msg.payload.len() < 16 {
            return Err(rustls::Error::DecryptError);
        }
        let nonce = CipherNonce::new(&self.iv, seq).0;
        let aad = make_tls13_aad(msg.payload.len());
        let pt = crate::swgcm::open(&self.key, &nonce, &aad, &msg.payload)
            .ok_or(rustls::Error::DecryptError)?;
        msg.payload[..pt.len()].copy_from_slice(&pt);
        msg.payload.truncate(pt.len());
        msg.into_tls13_unpadded_message()
    }
}

impl Tls13AeadAlgorithm for SwGcmAlgorithm {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(SwGcm13Encrypter {
            key: key.as_ref().to_vec(),
            iv,
        })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(SwGcm13Decrypter {
            key: key.as_ref().to_vec(),
            iv,
        })
    }

    fn key_len(&self) -> usize {
        self.key_len
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(match self.key_len {
            16 => ConnectionTrafficSecrets::Aes128Gcm { key, iv },
            _ => ConnectionTrafficSecrets::Aes256Gcm { key, iv },
        })
    }

    fn fips(&self) -> bool {
        false
    }
}

/// Rebuild one of ring's TLS 1.3 suites on the software AEAD:
/// `common` (suite id, hash, confidentiality limit) is copied
/// from the ring original; `hkdf_provider` is the HkdfUsingHmac
/// over ring HMAC above; `quic` is None — there is no QUIC here,
/// and ring's QUIC key builder would point back at the convicted
/// hardware AEAD.
fn sw_suite13(
    base: rustls::SupportedCipherSuite,
    aead: &'static SwGcmAlgorithm,
    hkdf: &'static dyn rustls::crypto::tls13::Hkdf,
) -> rustls::SupportedCipherSuite {
    let rustls::SupportedCipherSuite::Tls13(t) = base else {
        unreachable!()
    };
    let leaked = Box::leak(Box::new(rustls::Tls13CipherSuite {
        common: rustls::CipherSuiteCommon {
            suite: t.common.suite,
            hash_provider: t.common.hash_provider,
            confidentiality_limit: t.common.confidentiality_limit,
        },
        hkdf_provider: hkdf,
        aead_alg: aead,
        quic: None,
    }));
    rustls::SupportedCipherSuite::Tls13(leaked)
}

pub(crate) fn build_config(pairing: &PairingFile, v: &Variant) -> Result<rustls::ClientConfig, String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut root_store = rustls::RootCertStore::empty();
    root_store
        .add(pairing.root_certificate.clone())
        .map_err(|e| format!("root cert: {e:?}"))?;
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(&pairing.host_private_key)
        .map_err(|e| format!("host private key: {e:?}"))?;
    let chain = if v.with_root {
        vec![
            pairing.host_certificate.clone(),
            pairing.root_certificate.clone(),
        ]
    } else {
        vec![pairing.host_certificate.clone()]
    };
    let builder = if v.cv_sha256 {
        // v0.1.7 (TLS-DESK §8): the baseline provider with only
        // its key provider swapped for the CV-SHA256-forcing one;
        // protocol versions match the baseline builder (1.3 + 1.2).
        let mut provider = rustls::crypto::ring::default_provider();
        provider.key_provider = &CV_SHA256_KEY_PROVIDER;
        rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| format!("cv_sha256 provider versions: {e:?}"))?
    } else if v.minimal {
        // TLS-DESK §5.3: trimmed provider — two cipher suites, one kx
        // group, signature-algorithm mapping cut to the RSA family —
        // and resumption disabled (no session-ticket / PSK extensions).
        let mut provider = rustls::crypto::ring::default_provider();
        provider.cipher_suites = vec![
            rustls::crypto::ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            rustls::crypto::ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        ];
        provider.kx_groups = vec![rustls::crypto::ring::kx_group::SECP256R1];
        let base = provider.signature_verification_algorithms;
        let filtered: Vec<_> = base
            .mapping
            .iter()
            .filter(|(scheme, _)| {
                matches!(
                    scheme,
                    rustls::SignatureScheme::RSA_PKCS1_SHA256
                        | rustls::SignatureScheme::RSA_PKCS1_SHA384
                        | rustls::SignatureScheme::RSA_PKCS1_SHA512
                        | rustls::SignatureScheme::RSA_PSS_SHA256
                        | rustls::SignatureScheme::RSA_PSS_SHA384
                        | rustls::SignatureScheme::RSA_PSS_SHA512
                )
            })
            .cloned()
            .collect();
        let mapping = Box::leak(filtered.into_boxed_slice());
        provider.signature_verification_algorithms = rustls::crypto::WebPkiSupportedAlgorithms {
            all: base.all,
            mapping,
        };
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .map_err(|e| format!("minimal provider versions: {e:?}"))?
            .with_root_certificates(root_store)
            .with_client_auth_cert(chain, key)
            .map_err(|e| format!("client config: {e:?}"))?;
        config.resumption = rustls::client::Resumption::disabled();
        config.dangerous().set_certificate_verifier(Arc::new(NoVerify));
        return Ok(config);
    } else if v.chacha_only {
        // v0.1.10 (TLS-DESK §10): only ChaCha20-Poly1305 suites
        // survive — one per protocol version — so whichever
        // version is negotiated, the AEAD is software ChaCha and
        // the broken AES hardware path is never touched.
        let mut provider = rustls::crypto::ring::default_provider();
        provider.cipher_suites = vec![
            rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            rustls::crypto::ring::cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        ];
        rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| format!("chacha provider versions: {e:?}"))?
    } else if v.swgcm13 {
        // v0.3.5: tls-k — ring's provider shape; the cipher suite
        // list is tls-j's two software TLS 1.2 suites plus the two
        // TLS 1.3 AES-GCM suites rebuilt on the same software
        // AEAD (HKDF via HkdfUsingHmac over ring HMAC); protocol
        // versions 1.3 + 1.2. The 1.3 record path runs
        // crate::swgcm through SwGcmAlgorithm's Tls13AeadAlgorithm
        // impl — ring's AES-GCM is never offered in any version.
        let mut provider = rustls::crypto::ring::default_provider();
        provider.cipher_suites = vec![
            sw_suite13(
                rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
                &SW_AES256_GCM,
                &SW_HKDF_SHA384,
            ),
            sw_suite13(
                rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
                &SW_AES128_GCM,
                &SW_HKDF_SHA256,
            ),
            sw_suite(
                rustls::crypto::ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                &SW_AES256_GCM,
            ),
            sw_suite(
                rustls::crypto::ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                &SW_AES128_GCM,
            ),
        ];
        rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| format!("swgcm13 provider versions: {e:?}"))?
    } else if v.swgcm {
        // v0.1.12 (TLS-DESK §11): ring's provider shape, but the
        // cipher suite list is exactly the two RSA AES-GCM suites
        // rebuilt on the software AEAD; TLS 1.2 only.
        let mut provider = rustls::crypto::ring::default_provider();
        provider.cipher_suites = vec![
            sw_suite(
                rustls::crypto::ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                &SW_AES256_GCM,
            ),
            sw_suite(
                rustls::crypto::ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                &SW_AES128_GCM,
            ),
        ];
        rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .map_err(|e| format!("swgcm provider versions: {e:?}"))?
    } else if v.tls12_only {
        rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS12])
    } else {
        rustls::ClientConfig::builder()
    };
    let mut config = builder
        .with_root_certificates(root_store)
        .with_client_auth_cert(chain, key)
        .map_err(|e| format!("client config: {e:?}"))?;
    config.dangerous().set_certificate_verifier(Arc::new(NoVerify));
    Ok(config)
}

// ---------------------------------------------------------------------------
// v0.1.5 (TLS-DESK §7, item A): pure RSA sign bench. The 413-420 ms
// server-flight -> client-flight gap measured by v0.1.4 sits inside
// rustls's flight construction; its one expensive primitive is the
// CertificateVerify RSA signature. Price that operation in isolation:
// same pairing key, same scheme rustls picks first from the device's
// CertificateRequest list (rsa_pkcs1_sha256, seen in the v0.1.4 log).

fn rsa_sign_bench(pairing: &PairingFile) -> String {
    let key = match rustls::pki_types::PrivateKeyDer::from_pem_slice(&pairing.host_private_key) {
        Ok(k) => k,
        Err(e) => return format!("FAILED: host private key: {e:?}"),
    };
    let signing = match rustls::crypto::ring::sign::any_supported_type(&key) {
        Ok(s) => s,
        Err(e) => return format!("FAILED: signing key: {e:?}"),
    };
    let scheme = rustls::SignatureScheme::RSA_PKCS1_SHA256;
    let msg = [0xA5u8; 48];
    let mut runs: Vec<f64> = Vec::new();
    for _ in 0..3 {
        let signer = match signing.choose_scheme(&[scheme]) {
            Some(s) => s,
            None => return "FAILED: no signer for RSA_PKCS1_SHA256".to_string(),
        };
        let t = Instant::now();
        match signer.sign(&msg) {
            Ok(sig) => {
                if sig.len() != 256 {
                    return format!("FAILED: unexpected signature length {}", sig.len());
                }
                runs.push(t.elapsed().as_micros() as f64 / 1000.0);
            }
            Err(e) => return format!("FAILED: sign: {e:?}"),
        }
    }
    format!(
        "RSA_PKCS1_SHA256 sign with the pairing host key, 3 runs: {:.2} ms, {:.2} ms, {:.2} ms",
        runs[0], runs[1], runs[2]
    )
}

use rustls::pki_types::pem::PemObject;

// ---------------------------------------------------------------------------
// Byte-counting stream (TLS-DESK §1/§4): wraps the TCP stream under a
// TLS attempt and records every write/read size with elapsed ms, so an
// EOF can be placed: 0 bytes received = the peer closed without
// answering the ClientHello; a full server flight received = the peer
// closed later, at the client-certificate stage.

/// Cap on captured received bytes per attempt (v0.1.4 flight walker).
/// A lockdownd server flight is ~1.2 KB; the cap only guards against a
/// peer that streams forever.
const RECV_CAPTURE_CAP: usize = 1 << 16;

#[derive(Default)]
struct IoLog {
    events: Vec<String>,
    sent: usize,
    received: usize,
    /// First RECV_CAPTURE_CAP received bytes, for the flight walker.
    recv: Vec<u8>,
    recv_dropped: usize,
}

impl IoLog {
    fn capture(&mut self, bytes: &[u8]) {
        let room = RECV_CAPTURE_CAP.saturating_sub(self.recv.len());
        let take = room.min(bytes.len());
        self.recv.extend_from_slice(&bytes[..take]);
        self.recv_dropped += bytes.len() - take;
    }
}

struct CountingStream {
    inner: TcpStream,
    t0: Instant,
    log: Arc<Mutex<IoLog>>,
}

impl CountingStream {
    fn new(inner: TcpStream) -> (Self, Arc<Mutex<IoLog>>) {
        let log = Arc::new(Mutex::new(IoLog::default()));
        (
            CountingStream {
                inner,
                t0: Instant::now(),
                log: log.clone(),
            },
            log,
        )
    }

    fn record(&self, ev: String, sent: usize, received: usize) {
        let mut log = self.log.lock().unwrap();
        log.sent += sent;
        log.received += received;
        log.events.push(ev);
    }
}

impl AsyncRead for CountingStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let ms = self.t0.elapsed().as_millis();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let n = buf.filled().len() - before;
                {
                    let mut log = self.log.lock().unwrap();
                    log.received += n;
                    if n == 0 {
                        log.events.push(format!("read 0 = EOF at +{ms} ms"));
                    } else {
                        log.capture(&buf.filled()[before..]);
                        log.events.push(format!("read {n} at +{ms} ms"));
                    }
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl AsyncWrite for CountingStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let ms = self.t0.elapsed().as_millis();
        match Pin::new(&mut self.inner).poll_write(cx, data) {
            Poll::Ready(Ok(n)) => {
                self.record(format!("write {n} (of {} offered) at +{ms} ms", data.len()), n, 0);
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// TLS flight walker (v0.1.4, round 3): dissects the received bytes one
// attempt's counting stream captured. Prints the record and handshake
// layout of the server flight, the ServerHello's negotiated version
// and cipher, the CertificateRequest's signature_algorithms and the
// size of its acceptable-CA list — and, the point of the exercise, the
// final record: when the peer kills the handshake right after the
// client-certificate flight, the reason (if the peer sends one) is a
// fatal alert there; otherwise the tail is hex-dumped as-is. Pure byte
// walking, no I/O; unit tests at the bottom of the module.

fn tls_record_type_name(t: u8) -> String {
    match t {
        20 => "change_cipher_spec".to_string(),
        21 => "alert".to_string(),
        22 => "handshake".to_string(),
        23 => "application_data".to_string(),
        other => format!("unknown({other})"),
    }
}

fn hs_type_name(t: u8) -> String {
    match t {
        0 => "HelloRequest".to_string(),
        1 => "ClientHello".to_string(),
        2 => "ServerHello".to_string(),
        4 => "NewSessionTicket".to_string(),
        8 => "EncryptedExtensions".to_string(),
        11 => "Certificate".to_string(),
        12 => "ServerKeyExchange".to_string(),
        13 => "CertificateRequest".to_string(),
        14 => "ServerHelloDone".to_string(),
        15 => "CertificateVerify".to_string(),
        16 => "ClientKeyExchange".to_string(),
        20 => "Finished".to_string(),
        other => format!("handshake({other})"),
    }
}

fn cipher_name(id: u16) -> Option<&'static str> {
    Some(match id {
        0x1301 => "TLS_AES_128_GCM_SHA256",
        0x1302 => "TLS_AES_256_GCM_SHA384",
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        0xc02b => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        0xc02c => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        0xc02f => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        0xc030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        0xcca8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        0xcca9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        0xccaa => "TLS_PSK_WITH_CHACHA20_POLY1305_SHA256",
        0xc013 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        0xc014 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        0xc009 => "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
        0xc00a => "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        0x009c => "TLS_RSA_WITH_AES_128_GCM_SHA256",
        0x009d => "TLS_RSA_WITH_AES_256_GCM_SHA384",
        0x002f => "TLS_RSA_WITH_AES_128_CBC_SHA",
        0x0035 => "TLS_RSA_WITH_AES_256_CBC_SHA",
        _ => return None,
    })
}

/// TLS 1.3-style SignatureScheme code -> name (also used for the
/// signature_algorithms extension inside a 1.3 CertificateRequest).
fn sig_scheme_name(code: u16) -> String {
    let name = match code {
        0x0201 => "rsa_pkcs1_sha1",
        0x0202 => "dsa_sha1",
        0x0203 => "ecdsa_sha1",
        0x0301 => "rsa_pkcs1_sha224",
        0x0302 => "dsa_sha224",
        0x0303 => "ecdsa_sha224",
        0x0401 => "rsa_pkcs1_sha256",
        0x0402 => "dsa_sha256",
        0x0403 => "ecdsa_secp256r1_sha256",
        0x0501 => "rsa_pkcs1_sha384",
        0x0502 => "dsa_sha384",
        0x0503 => "ecdsa_secp384r1_sha384",
        0x0601 => "rsa_pkcs1_sha512",
        0x0602 => "dsa_sha512",
        0x0603 => "ecdsa_secp521r1_sha512",
        0x0804 => "rsa_pss_rsae_sha256",
        0x0805 => "rsa_pss_rsae_sha384",
        0x0806 => "rsa_pss_rsae_sha512",
        0x0807 => "ed25519",
        0x0808 => "ed448",
        0x0809 => "rsa_pss_pss_sha256",
        0x080a => "rsa_pss_pss_sha384",
        0x080b => "rsa_pss_pss_sha512",
        _ => return format!("0x{code:04x}"),
    };
    format!("{name} (0x{code:04x})")
}

fn hash_alg_name(b: u8) -> String {
    match b {
        0 => "none".to_string(),
        1 => "md5".to_string(),
        2 => "sha1".to_string(),
        3 => "sha224".to_string(),
        4 => "sha256".to_string(),
        5 => "sha384".to_string(),
        6 => "sha512".to_string(),
        8 => "intrinsic".to_string(),
        other => format!("hash({other})"),
    }
}

fn sig_alg_name(b: u8) -> String {
    match b {
        0 => "anonymous".to_string(),
        1 => "rsa".to_string(),
        2 => "dsa".to_string(),
        3 => "ecdsa".to_string(),
        other => format!("sig({other})"),
    }
}

fn cert_type_name(b: u8) -> String {
    match b {
        1 => "rsa_sign".to_string(),
        2 => "dss_sign".to_string(),
        3 => "rsa_fixed_dh".to_string(),
        4 => "dss_fixed_dh".to_string(),
        64 => "ecdsa_sign".to_string(),
        65 => "rsa_fixed_ecdh".to_string(),
        66 => "ecdsa_fixed_ecdh".to_string(),
        other => format!("cert_type({other})"),
    }
}

fn alert_name(code: u8) -> &'static str {
    match code {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        21 => "decryption_failed",
        22 => "record_overflow",
        30 => "decompression_failure",
        40 => "handshake_failure",
        41 => "no_certificate",
        42 => "bad_certificate",
        43 => "unsupported_certificate",
        44 => "certificate_revoked",
        45 => "certificate_expired",
        46 => "certificate_unknown",
        47 => "illegal_parameter",
        48 => "unknown_ca",
        49 => "access_denied",
        50 => "decode_error",
        51 => "decrypt_error",
        60 => "export_restriction",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        90 => "user_canceled",
        100 => "no_renegotiation",
        110 => "unsupported_extension",
        111 => "certificate_unobtainable",
        112 => "unrecognized_name",
        113 => "bad_certificate_status_response",
        114 => "bad_certificate_hash_value",
        115 => "unknown_psk_identity",
        116 => "certificate_required",
        120 => "no_application_protocol",
        _ => "unknown alert code",
    }
}

fn alert_hint(code: u8) -> Option<&'static str> {
    Some(match code {
        42 => "the peer rejected the client certificate itself",
        43 => "the peer does not support the client certificate's type",
        46 => "the peer could not process the client certificate",
        48 => "the peer does not trust the CA that issued the client certificate",
        51 => "the peer could not verify our Finished (transcript / key mismatch)",
        50 => "the peer could not decode a message in our flight",
        47 => "a field in our flight was malformed or out of range",
        40 => "generic handshake failure (no common parameters, or an unspecified rejection)",
        116 => "the peer requires a client certificate and accepted none",
        _ => return None,
    })
}

struct TlsRecord {
    ty: u8,
    off: usize, // payload offset into the capture
    len: usize, // payload length
}

/// Split a capture into complete TLS records. The bool is true when
/// trailing bytes do not form a complete record (partial header, or a
/// record whose body never fully arrived).
fn walk_records(bytes: &[u8]) -> (Vec<TlsRecord>, bool) {
    let mut out = Vec::new();
    let mut p = 0usize;
    while p + 5 <= bytes.len() {
        let len = u16::from_be_bytes([bytes[p + 3], bytes[p + 4]]) as usize;
        if p + 5 + len > bytes.len() {
            return (out, true);
        }
        out.push(TlsRecord {
            ty: bytes[p],
            off: p + 5,
            len,
        });
        p += 5 + len;
    }
    (out, p != bytes.len())
}

fn u16be(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(off)?, *b.get(off + 1)?]))
}

/// Parse a ServerHello body; returns (line, negotiated_tls13).
fn parse_server_hello(body: &[u8]) -> (String, bool) {
    if body.len() < 2 + 32 + 1 + 2 + 1 {
        return ("ServerHello: too short to parse".to_string(), false);
    }
    let legacy = u16be(body, 0).unwrap_or(0);
    let mut p = 2 + 32;
    let sid_len = body[p] as usize;
    p += 1 + sid_len;
    let cipher = match u16be(body, p) {
        Some(c) => c,
        None => return ("ServerHello: truncated at the cipher field".to_string(), false),
    };
    p += 2 + 1; // cipher + compression
    let mut tls13 = false;
    if let Some(total) = u16be(body, p) {
        let end = (p + 2 + total as usize).min(body.len());
        let mut q = p + 2;
        while q + 4 <= end {
            let et = u16be(body, q).unwrap_or(0);
            let el = u16be(body, q + 2).unwrap_or(0) as usize;
            if et == 0x002b {
                if let Some(sv) = u16be(body, q + 4) {
                    if sv == 0x0304 {
                        tls13 = true;
                    }
                }
            }
            q += 4 + el;
        }
    }
    let negotiated = if tls13 {
        "TLS 1.3"
    } else {
        match legacy {
            0x0303 => "TLS 1.2",
            0x0302 => "TLS 1.1",
            0x0301 => "TLS 1.0",
            _ => "unknown version",
        }
    };
    (
        format!(
            "ServerHello: negotiated {negotiated} (legacy version 0x{legacy:04x}), cipher 0x{cipher:04x} {}",
            cipher_name(cipher).unwrap_or("(name not in the walker's table)")
        ),
        tls13,
    )
}

/// Parse a CertificateRequest body into lines. TLS 1.2 shape unless
/// the ServerHello negotiated 1.3 (different framing + the signature
/// list moves into an extension).
fn parse_cert_request(body: &[u8], tls13: bool) -> Vec<String> {
    let mut lines = Vec::new();
    if tls13 {
        // request_context (1-byte length + bytes), then extensions.
        if body.is_empty() {
            return vec!["CertificateRequest: empty body".to_string()];
        }
        let ctx_len = body[0] as usize;
        let mut p = 1 + ctx_len;
        let total = match u16be(body, p) {
            Some(t) => t as usize,
            None => return vec!["CertificateRequest (1.3): truncated before extensions".to_string()],
        };
        p += 2;
        let end = (p + total).min(body.len());
        let mut q = p;
        let mut sig_seen = false;
        let mut ca_count = 0usize;
        let mut ca_bytes = 0usize;
        while q + 4 <= end {
            let et = u16be(body, q).unwrap_or(0);
            let el = u16be(body, q + 2).unwrap_or(0) as usize;
            let ev = &body[q + 4..(q + 4 + el).min(end)];
            if et == 0x000d {
                if let Some(n) = u16be(ev, 0) {
                    let list = &ev[2..(2 + n as usize).min(ev.len())];
                    let schemes: Vec<String> = list
                        .chunks_exact(2)
                        .map(|c| sig_scheme_name(u16::from_be_bytes([c[0], c[1]])))
                        .collect();
                    lines.push(format!(
                        "CertificateRequest: signature_algorithms ({}): {}",
                        schemes.len(),
                        schemes.join(", ")
                    ));
                    sig_seen = true;
                }
            } else if et == 0x002f {
                // certificate_authorities: a vector of length-prefixed DNs.
                let mut r = 0usize;
                if let Some(n) = u16be(ev, 0) {
                    let list = &ev[2..(2 + n as usize).min(ev.len())];
                    while r + 2 <= list.len() {
                        let dl = u16be(list, r).unwrap_or(0) as usize;
                        ca_count += 1;
                        ca_bytes += dl;
                        r += 2 + dl;
                    }
                }
            }
            q += 4 + el;
        }
        if !sig_seen {
            lines.push("CertificateRequest: no signature_algorithms extension".to_string());
        }
        lines.push(format!(
            "CertificateRequest: acceptable CAs: {ca_count} DN(s), {ca_bytes} bytes of DN data"
        ));
        return lines;
    }
    // TLS 1.2: certificate_types, signature_algorithms, certificate_authorities.
    if body.is_empty() {
        return vec!["CertificateRequest: empty body".to_string()];
    }
    let ntypes = body[0] as usize;
    let types_end = (1 + ntypes).min(body.len());
    let types: Vec<String> = body[1..types_end].iter().map(|b| cert_type_name(*b)).collect();
    lines.push(format!(
        "CertificateRequest: certificate types ({}): {}",
        types.len(),
        types.join(", ")
    ));
    let mut p = types_end;
    let sa_len = match u16be(body, p) {
        Some(n) => n as usize,
        None => {
            lines.push("CertificateRequest: truncated before signature_algorithms".to_string());
            return lines;
        }
    };
    p += 2;
    let sa = &body[p..(p + sa_len).min(body.len())];
    // Each entry is a (hash, signature) pair in the TLS 1.2 framing,
    // but modern stacks put TLS 1.3 SignatureScheme codes in the same
    // field; when the u16 is a known scheme code, its name is the
    // accurate reading (0x0807 as a pair would decode to nonsense).
    let known_scheme = |code: u16| !sig_scheme_name(code).starts_with("0x");
    let pairs: Vec<String> = sa
        .chunks_exact(2)
        .map(|c| {
            let code = u16::from_be_bytes([c[0], c[1]]);
            if known_scheme(code) {
                sig_scheme_name(code)
            } else {
                format!(
                    "0x{:02x}{:02x} ({}+{})",
                    c[0],
                    c[1],
                    hash_alg_name(c[0]),
                    sig_alg_name(c[1])
                )
            }
        })
        .collect();
    lines.push(format!(
        "CertificateRequest: signature_algorithms ({}): {}",
        pairs.len(),
        pairs.join(", ")
    ));
    p += sa_len;
    let ca_total = match u16be(body, p) {
        Some(n) => n as usize,
        None => {
            lines.push("CertificateRequest: no certificate_authorities list".to_string());
            return lines;
        }
    };
    p += 2;
    let ca = &body[p..(p + ca_total).min(body.len())];
    let mut count = 0usize;
    let mut r = 0usize;
    while r + 2 <= ca.len() {
        let dl = u16be(ca, r).unwrap_or(0) as usize;
        count += 1;
        r += 2 + dl;
    }
    lines.push(format!(
        "CertificateRequest: acceptable CAs: {count} DN(s), {ca_total} bytes total"
    ));
    lines
}

/// Dissect one attempt's captured received bytes. Returns printable
/// lines (the caller adds the "[tag flight]" prefix).
fn analyze_flight(bytes: &[u8]) -> Vec<String> {
    let mut lines = Vec::new();
    if bytes.is_empty() {
        lines.push("flight: no received bytes captured".to_string());
        return lines;
    }
    let (records, partial) = walk_records(bytes);
    let kinds: Vec<String> = records
        .iter()
        .map(|r| format!("{}({})", tls_record_type_name(r.ty), r.len))
        .collect();
    lines.push(format!(
        "flight: {} captured bytes, {} complete record(s) [{}]{}",
        bytes.len(),
        records.len(),
        kinds.join(", "),
        if partial { ", plus a trailing partial record" } else { "" }
    ));
    if records.is_empty() {
        let tail = &bytes[bytes.len().saturating_sub(32)..];
        lines.push(format!("flight: no complete record; tail hex: {}", hex(tail)));
        return lines;
    }
    // Handshake messages may span records; concatenate the handshake
    // payloads in order and walk messages over the joined stream.
    let mut hs = Vec::new();
    for r in &records {
        if r.ty == 22 {
            hs.extend_from_slice(&bytes[r.off..r.off + r.len]);
        }
    }
    let mut msgs: Vec<(u8, &[u8])> = Vec::new();
    let mut p = 0usize;
    while p + 4 <= hs.len() {
        let mlen = ((hs[p + 1] as usize) << 16) | ((hs[p + 2] as usize) << 8) | hs[p + 3] as usize;
        if p + 4 + mlen > hs.len() {
            break;
        }
        msgs.push((hs[p], &hs[p + 4..p + 4 + mlen]));
        p += 4 + mlen;
    }
    if !msgs.is_empty() {
        let names: Vec<String> = msgs.iter().map(|(t, _)| hs_type_name(*t)).collect();
        lines.push(format!("handshake messages: {}", names.join(", ")));
    }
    let mut tls13 = false;
    for (t, body) in &msgs {
        if *t == 2 {
            let (line, is13) = parse_server_hello(body);
            tls13 = is13;
            lines.push(line);
        }
    }
    for (t, body) in &msgs {
        if *t == 13 {
            lines.extend(parse_cert_request(body, tls13));
        }
    }
    // The final record is where a rejection lands.
    let last = &records[records.len() - 1];
    let payload = &bytes[last.off..last.off + last.len];
    if last.ty == 21 && last.len == 2 {
        let (level, code) = (payload[0], payload[1]);
        let level_name = match level {
            1 => "warning",
            2 => "fatal",
            _ => "unknown level",
        };
        let mut line = format!(
            "final record: ALERT level {level} ({level_name}), code {code} ({})",
            alert_name(code)
        );
        if let Some(hint) = alert_hint(code) {
            line.push_str(" — ");
            line.push_str(hint);
        }
        lines.push(line);
    } else {
        let tail = &bytes[bytes.len().saturating_sub(32)..];
        lines.push(format!(
            "final record: {} (not an alert), length {}; capture tail hex: {}",
            tls_record_type_name(last.ty),
            last.len,
            hex(tail)
        ));
    }
    lines
}

fn print_flight_analysis(tag: &str, bytes: &[u8], dropped: usize) {
    for line in analyze_flight(bytes) {
        println!("[{tag} flight] {line}");
    }
    if dropped > 0 {
        println!(
            "[{tag} flight] note: capture hit its cap; {dropped} received byte(s) beyond the first {} were counted but not kept",
            bytes.len()
        );
    }
}

#[cfg(test)]
mod flight_tests {
    use super::*;

    fn rec(ty: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![ty, 0x03, 0x03];
        v.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    fn hs_msg(ty: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![ty];
        let n = body.len();
        v.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]);
        v.extend_from_slice(body);
        v
    }

    fn server_hello_body() -> Vec<u8> {
        let mut b = vec![0x03, 0x03];
        b.extend_from_slice(&[7u8; 32]); // random
        b.push(0); // session id: empty
        b.extend_from_slice(&0xc02fu16.to_be_bytes()); // ECDHE_RSA AES_128_GCM
        b.push(0); // compression: null
        b
    }

    fn cert_request_body() -> Vec<u8> {
        let mut b = vec![1, 1]; // one cert type: rsa_sign
        let sigalgs: [u8; 4] = [0x04, 0x01, 0x05, 0x01]; // sha256+rsa, sha384+rsa
        b.extend_from_slice(&(sigalgs.len() as u16).to_be_bytes());
        b.extend_from_slice(&sigalgs);
        let dn: [u8; 5] = [0x30, 0x03, 0x31, 0x01, 0x00];
        let mut cas = Vec::new();
        cas.extend_from_slice(&(dn.len() as u16).to_be_bytes());
        cas.extend_from_slice(&dn);
        b.extend_from_slice(&(cas.len() as u16).to_be_bytes());
        b.extend_from_slice(&cas);
        b
    }

    #[test]
    fn full_flight_with_alert() {
        let mut flight = Vec::new();
        flight.extend_from_slice(&hs_msg(2, &server_hello_body()));
        flight.extend_from_slice(&hs_msg(11, &[0, 0, 3, 1, 2, 3])); // Certificate (shape only)
        flight.extend_from_slice(&hs_msg(13, &cert_request_body()));
        flight.extend_from_slice(&hs_msg(14, &[])); // ServerHelloDone
        let mut bytes = rec(22, &flight);
        bytes.extend_from_slice(&rec(21, &[2, 42])); // fatal, bad_certificate
        let text = analyze_flight(&bytes).join("\n");
        assert!(text.contains("handshake messages: ServerHello, Certificate, CertificateRequest, ServerHelloDone"), "{text}");
        assert!(text.contains("negotiated TLS 1.2"), "{text}");
        assert!(text.contains("0xc02f TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"), "{text}");
        assert!(text.contains("rsa_pkcs1_sha256 (0x0401)"), "{text}");
        assert!(text.contains("rsa_pkcs1_sha384 (0x0501)"), "{text}");
        assert!(text.contains("acceptable CAs: 1 DN(s), 7 bytes total"), "{text}");
        assert!(text.contains("ALERT level 2 (fatal), code 42 (bad_certificate)"), "{text}");
    }

    #[test]
    fn bare_tail_is_hex_dumped() {
        // The 2026-12-06 field shape family: a server flight, then a
        // short non-alert tail before EOF (7 bytes: one more record).
        let mut bytes = rec(22, &hs_msg(2, &server_hello_body()));
        bytes.extend_from_slice(&rec(20, &[1])); // change_cipher_spec
        let text = analyze_flight(&bytes).join("\n");
        assert!(text.contains("final record: change_cipher_spec (not an alert)"), "{text}");
        assert!(text.contains("capture tail hex:"), "{text}");
    }

    #[test]
    fn empty_and_partial() {
        assert_eq!(analyze_flight(&[]).len(), 1);
        let text = analyze_flight(&[22, 3, 3, 0, 100, 1, 2]).join("\n");
        assert!(text.contains("no complete record"), "{text}");
        let text = analyze_flight(&[22, 3]).join("\n");
        assert!(text.contains("no complete record"), "{text}");
    }

    #[test]
    fn warning_alert_and_unknown_code() {
        let bytes = rec(21, &[1, 90]);
        let text = analyze_flight(&bytes).join("\n");
        assert!(text.contains("ALERT level 1 (warning), code 90 (user_canceled)"), "{text}");
        let bytes = rec(21, &[2, 200]);
        let text = analyze_flight(&bytes).join("\n");
        assert!(text.contains("code 200 (unknown alert code)"), "{text}");
    }
}

fn print_io_log(tag: &str, log: &Arc<Mutex<IoLog>>) {
    let log = log.lock().unwrap();
    for ev in &log.events {
        println!("[{tag} io] {ev}");
    }
    println!(
        "[{tag} io] totals: sent {} bytes, received {} bytes",
        log.sent, log.received
    );
    if log.received == 0 {
        println!(
            "[{tag} io] reading: EOF with 0 bytes received — peer closed without answering the ClientHello (died before ServerHello)"
        );
    } else {
        println!(
            "[{tag} io] reading: {} bytes received before the end — a server flight arrived; death is at/after the client-certificate stage",
            log.received
        );
    }
}

async fn tls_attempt(
    stream: TcpStream,
    pairing: &PairingFile,
    v: &Variant,
    addr: std::net::IpAddr,
) -> Result<String, String> {
    let config = build_config(pairing, v)?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let server_name = if v.no_sni {
        rustls::pki_types::ServerName::IpAddress(addr.into())
    } else {
        rustls::pki_types::ServerName::try_from("Device")
            .map_err(|e| format!("server name: {e:?}"))?
    };
    let (counted, log) = CountingStream::new(stream);
    let r = match timeout(STEP_TIMEOUT, connector.connect(server_name, counted)).await {
        Ok(Ok(s)) => {
            let (_, conn) = s.get_ref();
            Ok(format!(
                "handshake OK, negotiated version {:?}, cipher {:?}",
                conn.protocol_version(),
                conn.negotiated_cipher_suite()
            ))
        }
        Ok(Err(e)) => Err(format!("{e:?}")),
        Err(_) => Err(format!("TIMED OUT after {} s", STEP_TIMEOUT.as_secs())),
    };
    print_io_log(v.tag, &log);
    {
        let log = log.lock().unwrap();
        print_flight_analysis(v.tag, &log.recv, log.recv_dropped);
    }
    r
}

// ---------------------------------------------------------------------------
// Hand-written plaintext segment (desk §6 items 3-4): raw TcpStream,
// one combined length+body write per packet (the control against
// idevice's split writes), every read() logged, per-step totals.

struct Death {
    stage: String,
    detail: String,
}

enum ReadFail {
    Eof,
    Io(io::Error),
    Timeout,
}

struct Conn {
    stream: TcpStream,
    t0: Instant,
    sent: usize,
    received: usize,
    reads: usize,
    verbose: bool,
}

impl Conn {
    fn ms(&self) -> u128 {
        self.t0.elapsed().as_millis()
    }

    fn totals_line(&self, after: &str) {
        println!(
            "[seg] after {after}: sent {} bytes, received {} bytes, alive {} ms",
            self.sent,
            self.received,
            self.ms()
        );
    }

    async fn read_some(&mut self, buf: &mut [u8]) -> Result<usize, ReadFail> {
        self.reads += 1;
        let seq = self.reads;
        match timeout(IO_TIMEOUT, self.stream.read(buf)).await {
            Ok(Ok(0)) => {
                if self.verbose {
                    println!("  read #{seq}: 0 bytes = EOF (peer closed / FIN) at +{} ms", self.ms());
                }
                Err(ReadFail::Eof)
            }
            Ok(Ok(n)) => {
                self.received += n;
                if self.verbose {
                    println!("  read #{seq}: {n} bytes at +{} ms", self.ms());
                }
                Ok(n)
            }
            Ok(Err(e)) => {
                if self.verbose {
                    println!("  read #{seq}: ERROR kind={:?} ({e:?}) at +{} ms", e.kind(), self.ms());
                }
                Err(ReadFail::Io(e))
            }
            Err(_) => {
                if self.verbose {
                    println!(
                        "  read #{seq}: TIMEOUT ({} s, no bytes) at +{} ms",
                        IO_TIMEOUT.as_secs(),
                        self.ms()
                    );
                }
                Err(ReadFail::Timeout)
            }
        }
    }

    async fn read_exact_tracked(&mut self, n: usize, stage: &str) -> Result<Vec<u8>, Death> {
        let mut out = vec![0u8; n];
        let mut got = 0;
        while got < n {
            match self.read_some(&mut out[got..]).await {
                Ok(m) => got += m,
                Err(ReadFail::Eof) => {
                    return Err(Death {
                        stage: stage.to_string(),
                        detail: format!("EOF after {got}/{n} bytes"),
                    });
                }
                Err(ReadFail::Io(e)) => {
                    return Err(Death {
                        stage: stage.to_string(),
                        detail: format!("io error kind={:?} ({e:?}) after {got}/{n} bytes", e.kind()),
                    });
                }
                Err(ReadFail::Timeout) => {
                    return Err(Death {
                        stage: stage.to_string(),
                        detail: format!("timeout after {got}/{n} bytes"),
                    });
                }
            }
        }
        Ok(out)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn xml_of(dict: &Dictionary) -> Vec<u8> {
    let mut buf = Vec::new();
    Value::Dictionary(dict.clone())
        .to_writer_xml(&mut buf)
        .expect("plist serialization cannot fail");
    buf
}

impl Conn {
    async fn send_packet(&mut self, name: &str, dict: &Dictionary) -> Result<(), Death> {
        let body = xml_of(dict);
        let mut frame = (body.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(&body);
        println!(
            "[seg] send {name}: {} bytes total (4 header + {} body), single combined write",
            frame.len(),
            body.len()
        );
        match timeout(IO_TIMEOUT, self.stream.write_all(&frame)).await {
            Ok(Ok(())) => {
                self.sent += frame.len();
                Ok(())
            }
            Ok(Err(e)) => Err(Death {
                stage: format!("{name}: write"),
                detail: format!("io error kind={:?} ({e:?})", e.kind()),
            }),
            Err(_) => Err(Death {
                stage: format!("{name}: write"),
                detail: "timeout".to_string(),
            }),
        }
    }

    async fn recv_packet(&mut self, name: &str) -> Result<Dictionary, Death> {
        let hdr = self.read_exact_tracked(4, &format!("{name}: read header")).await?;
        let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        if len == 0 || len > MAX_FRAME {
            return Err(Death {
                stage: format!("{name}: read header"),
                detail: format!("implausible frame length {len}"),
            });
        }
        let body = self
            .read_exact_tracked(len as usize, &format!("{name}: read body"))
            .await?;
        println!(
            "[seg] recv {name}: body {} bytes; first-64-bytes hex: {}",
            body.len(),
            hex(&body[..body.len().min(64)])
        );
        let value = Value::from_reader_xml(&body[..]).map_err(|e| Death {
            stage: format!("{name}: parse response"),
            detail: format!("{e:?}"),
        })?;
        let dict = match value {
            Value::Dictionary(d) => d,
            other => {
                return Err(Death {
                    stage: format!("{name}: parse response"),
                    detail: format!("response is not a dictionary: {other:?}"),
                });
            }
        };
        let mut keys: Vec<&String> = dict.keys().collect();
        keys.sort();
        println!("[seg] recv {name}: keys = {keys:?}");
        if let Some(err) = dict.get("Error") {
            println!("[seg] recv {name}: Error = {err:?}");
        }
        Ok(dict)
    }
}

async fn manual_segment(args: &Args, pairing: &PairingFile, verbose: bool) -> Result<Conn, Death> {
    let stream = match timeout(CONNECT_TIMEOUT, TcpStream::connect((args.addr, args.port))).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return Err(Death {
                stage: "connect".to_string(),
                detail: format!("io error kind={:?} ({e:?})", e.kind()),
            });
        }
        Err(_) => {
            return Err(Death {
                stage: "connect".to_string(),
                detail: "timeout".to_string(),
            });
        }
    };
    let mut conn = Conn {
        stream,
        t0: Instant::now(),
        sent: 0,
        received: 0,
        reads: 0,
        verbose,
    };
    println!("[seg] connect {}:{}: ok at +{} ms", args.addr, args.port, conn.ms());

    let mut q = Dictionary::new();
    q.insert("Label".to_string(), Value::String("eiliash".to_string()));
    q.insert("Request".to_string(), Value::String("QueryType".to_string()));
    conn.send_packet("QueryType", &q).await?;
    let resp = conn.recv_packet("QueryType").await?;
    if let Some(t) = resp.get("Type") {
        println!("[seg] QueryType -> Type = {t:?}");
    }
    conn.totals_line("QueryType");

    let mut g = Dictionary::new();
    g.insert("Label".to_string(), Value::String("eiliash".to_string()));
    g.insert("Request".to_string(), Value::String("GetValue".to_string()));
    g.insert("Key".to_string(), Value::String("ProductVersion".to_string()));
    conn.send_packet("GetValue", &g).await?;
    let resp = conn.recv_packet("GetValue").await?;
    if let Some(v) = resp.get("Value") {
        println!("[seg] GetValue(ProductVersion) -> Value = {v:?}");
    }
    conn.totals_line("GetValue");

    let mut s = Dictionary::new();
    s.insert("Label".to_string(), Value::String("eiliash".to_string()));
    s.insert("Request".to_string(), Value::String("StartSession".to_string()));
    s.insert("HostID".to_string(), Value::String(pairing.host_id.clone()));
    s.insert(
        "SystemBUID".to_string(),
        Value::String(pairing.system_buid.clone()),
    );
    conn.send_packet("StartSession", &s).await?;
    let resp = conn.recv_packet("StartSession").await?;
    if let Some(e) = resp.get("Error") {
        return Err(Death {
            stage: "StartSession: device replied Error".to_string(),
            detail: format!("{e:?}"),
        });
    }
    match resp.get("EnableSessionSSL") {
        Some(Value::Boolean(true)) => {
            if let Some(id) = resp.get("SessionID") {
                println!("[seg] StartSession -> SessionID = {id:?}, EnableSessionSSL = true");
            }
        }
        other => {
            return Err(Death {
                stage: "StartSession: response check".to_string(),
                detail: format!("EnableSessionSSL = {other:?}"),
            });
        }
    }
    conn.totals_line("StartSession");
    Ok(conn)
}

// ---------------------------------------------------------------------------
// Padded-write probe (TLS-DESK §4): its own connection, a QueryType
// padded with an inert key to ~2.3 KB, sent before any StartSession on
// that connection. Reported on its own line; never folded into phase
// B's verdict.

async fn pad_probe(args: &Args) -> String {
    println!("-- diag phase B2: padded-write probe (own connection, ~2.3 KB QueryType) --");
    let mut stream = match timeout(CONNECT_TIMEOUT, TcpStream::connect((args.addr, args.port))).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            println!("[pad] connect FAILED: kind={:?} ({e:?})", e.kind());
            return "CONNECT-FAILED".to_string();
        }
        Err(_) => {
            println!("[pad] connect TIMED OUT");
            return "CONNECT-TIMEOUT".to_string();
        }
    };
    let mut q = Dictionary::new();
    q.insert("Label".to_string(), Value::String("eiliash".to_string()));
    q.insert("Request".to_string(), Value::String("QueryType".to_string()));
    q.insert("DiagPad".to_string(), Value::String("A".repeat(2048)));
    let body = xml_of(&q);
    let mut frame = (body.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(&body);
    let total = frame.len();
    let t0 = Instant::now();
    if let Err(e) = timeout(IO_TIMEOUT, stream.write_all(&frame)).await {
        println!("[pad] write of {total} bytes FAILED: {e:?}");
        return "WRITE-FAILED".to_string();
    }
    println!("[pad] wrote {total} bytes in one write at +{} ms", t0.elapsed().as_millis());
    let mut hdr = [0u8; 4];
    match timeout(IO_TIMEOUT, stream.read_exact(&mut hdr)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => {
            println!("[pad] read header FAILED after write: kind={:?} ({e:?}) at +{} ms", e.kind(), t0.elapsed().as_millis());
            return "READ-FAILED".to_string();
        }
        Err(_) => {
            println!("[pad] read header TIMED OUT at +{} ms", t0.elapsed().as_millis());
            return "READ-TIMEOUT".to_string();
        }
    }
    let len = u32::from_be_bytes(hdr) as usize;
    let mut body = vec![0u8; len];
    match timeout(IO_TIMEOUT, stream.read_exact(&mut body)).await {
        Ok(Ok(_)) => {
            println!(
                "[pad] response: {} body bytes at +{} ms (large write + response both fine)",
                len,
                t0.elapsed().as_millis()
            );
            "OK".to_string()
        }
        Ok(Err(e)) => {
            println!("[pad] read body FAILED: kind={:?} ({e:?})", e.kind());
            "READ-FAILED".to_string()
        }
        Err(_) => {
            println!("[pad] read body TIMED OUT");
            "READ-TIMEOUT".to_string()
        }
    }
}

// ---------------------------------------------------------------------------
// tls-e (TLS-DESK §5.4): blocking-io attempt. std TcpStream, hand-written
// plaintext segment, then a synchronous rustls ClientConnection with the
// baseline (tls-0) config, all through a byte-counting io wrapper. The
// hypothesis under test: tokio/mio async io on iSH's emulated kernel is
// itself the problem; blocking io is the shape iSH proves daily.

struct CountIo {
    inner: StdTcpStream,
    t0: Instant,
    sent: usize,
    received: usize,
    events: Vec<String>,
    /// Captured received bytes for the flight walker (same cap and
    /// semantics as IoLog::capture). Cleared together with the counters
    /// when the plaintext segment ends, so it holds handshake bytes
    /// only.
    recv: Vec<u8>,
    recv_dropped: usize,
}

impl CountIo {
    fn ms(&self) -> u128 {
        self.t0.elapsed().as_millis()
    }

    fn capture(&mut self, bytes: &[u8]) {
        let room = RECV_CAPTURE_CAP.saturating_sub(self.recv.len());
        let take = room.min(bytes.len());
        self.recv.extend_from_slice(&bytes[..take]);
        self.recv_dropped += bytes.len() - take;
    }
}

impl io::Read for CountIo {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.inner.read(buf) {
            Ok(0) => {
                self.events.push(format!("read 0 = EOF at +{} ms", self.ms()));
                Ok(0)
            }
            Ok(n) => {
                self.received += n;
                self.capture(&buf[..n]);
                self.events.push(format!("read {n} at +{} ms", self.ms()));
                Ok(n)
            }
            Err(e) => {
                self.events.push(format!("read ERROR kind={:?} at +{} ms", e.kind(), self.ms()));
                Err(e)
            }
        }
    }
}

impl io::Write for CountIo {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.inner.write(buf) {
            Ok(n) => {
                self.sent += n;
                self.events.push(format!("write {n} (of {} offered) at +{} ms", buf.len(), self.ms()));
                Ok(n)
            }
            Err(e) => {
                self.events.push(format!("write ERROR kind={:?} at +{} ms", e.kind(), self.ms()));
                Err(e)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub(crate) fn std_send_frame(io: &mut impl io::Write, dict: &Dictionary) -> Result<(), String> {
    let body = xml_of(dict);
    let mut frame = (body.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(&body);
    io.write_all(&frame).map_err(|e| format!("write: {e:?}"))
}

pub(crate) fn std_recv_dict(io: &mut impl io::Read) -> Result<Dictionary, String> {
    let mut hdr = [0u8; 4];
    io.read_exact(&mut hdr).map_err(|e| format!("read header: {e:?}"))?;
    let len = u32::from_be_bytes(hdr);
    if len == 0 || len > MAX_FRAME {
        return Err(format!("implausible frame length {len}"));
    }
    let mut body = vec![0u8; len as usize];
    io.read_exact(&mut body).map_err(|e| format!("read body: {e:?}"))?;
    match Value::from_reader_xml(&body[..]) {
        Ok(Value::Dictionary(d)) => Ok(d),
        Ok(other) => Err(format!("response is not a dictionary: {other:?}")),
        Err(e) => Err(format!("parse: {e:?}")),
    }
}

fn blocking_attempt(addr: std::net::IpAddr, port: u16, pairing: &PairingFile) -> (Result<String, String>, Vec<String>, usize, usize, Vec<u8>, usize) {
    let mut events: Vec<String> = Vec::new();
    let fail = |events: Vec<String>, msg: String| (Err(msg), events, 0, 0, Vec::new(), 0);
    let sock = match StdTcpStream::connect_timeout(&(addr, port).into(), CONNECT_TIMEOUT) {
        Ok(s) => s,
        Err(e) => return fail(events, format!("connect: {e:?}")),
    };
    let _ = sock.set_read_timeout(Some(IO_TIMEOUT));
    let _ = sock.set_write_timeout(Some(IO_TIMEOUT));
    let mut io = CountIo {
        inner: sock,
        t0: Instant::now(),
        sent: 0,
        received: 0,
        events: Vec::new(),
        recv: Vec::new(),
        recv_dropped: 0,
    };
    macro_rules! step {
        ($e:expr) => {
            match $e {
                Ok(v) => v,
                Err(m) => {
                    let (s, r) = (io.sent, io.received);
                    return (Err(m), io.events, s, r, Vec::new(), 0);
                }
            }
        };
    }
    let mut q = Dictionary::new();
    q.insert("Label".to_string(), Value::String("eiliash".to_string()));
    q.insert("Request".to_string(), Value::String("QueryType".to_string()));
    step!(std_send_frame(&mut io, &q));
    step!(std_recv_dict(&mut io));
    let mut g = Dictionary::new();
    g.insert("Label".to_string(), Value::String("eiliash".to_string()));
    g.insert("Request".to_string(), Value::String("GetValue".to_string()));
    g.insert("Key".to_string(), Value::String("ProductVersion".to_string()));
    step!(std_send_frame(&mut io, &g));
    step!(std_recv_dict(&mut io));
    let mut s = Dictionary::new();
    s.insert("Label".to_string(), Value::String("eiliash".to_string()));
    s.insert("Request".to_string(), Value::String("StartSession".to_string()));
    s.insert("HostID".to_string(), Value::String(pairing.host_id.clone()));
    s.insert("SystemBUID".to_string(), Value::String(pairing.system_buid.clone()));
    step!(std_send_frame(&mut io, &s));
    let resp = step!(std_recv_dict(&mut io));
    if !matches!(resp.get("EnableSessionSSL"), Some(Value::Boolean(true))) {
        let (sn, rc) = (io.sent, io.received);
        return (Err(format!("StartSession response: EnableSessionSSL = {:?}", resp.get("EnableSessionSSL"))), io.events, sn, rc, Vec::new(), 0);
    }
    events.append(&mut io.events);
    let plain_sent = io.sent;
    let plain_recv = io.received;
    // Reset counters so the printed io log covers the handshake only.
    io.sent = 0;
    io.received = 0;
    io.recv.clear();
    io.recv_dropped = 0;
    let config = match build_config(pairing, &VARIANTS[0]) {
        Ok(c) => Arc::new(c),
        Err(e) => return (Err(format!("config: {e}")), events, plain_sent, plain_recv, Vec::new(), 0),
    };
    let server_name = match rustls::pki_types::ServerName::try_from("Device") {
        Ok(n) => n,
        Err(e) => return (Err(format!("server name: {e:?}")), events, plain_sent, plain_recv, Vec::new(), 0),
    };
    let mut conn = match rustls::ClientConnection::new(config, server_name) {
        Ok(c) => c,
        Err(e) => return (Err(format!("client connection: {e:?}")), events, plain_sent, plain_recv, Vec::new(), 0),
    };
    let hs = loop {
        match conn.complete_io(&mut io) {
            Ok(_) => {
                if !conn.is_handshaking() {
                    break Ok(format!(
                        "handshake OK (blocking io), negotiated version {:?}, cipher {:?}",
                        conn.protocol_version(),
                        conn.negotiated_cipher_suite()
                    ));
                }
            }
            Err(e) => break Err(format!("complete_io: {e:?}")),
        }
    };
    events.append(&mut io.events);
    (hs, events, io.sent, io.received, io.recv, io.recv_dropped)
}

// ---------------------------------------------------------------------------
// tls-f / tls-g / tls-h (TLS-DESK §7/§8): hand-driven blocking-io attempts.
// Same plaintext prologue and baseline config as tls-e, but the
// rustls connection is driven by hand (write_tls / read_tls /
// process_new_packets) so the flight-construction window can be
// stamped — and, for tls-f, held shut for an artificial delay; for
// tls-g the flight is rendered into memory first and pushed onto
// the wire in a single write, with the rendered bytes captured for
// the sent-flight dump. Returns tls-e's tuple plus timing lines.

/// One wants_write drain. With `coalesce`, the pending bytes are
/// rendered into memory first, then pushed through `io` starting
/// with a single write (the plaintext segment's proven shape); the
/// rendered bytes are also appended to `capture` when given.
fn flush_writes(
    conn: &mut rustls::ClientConnection,
    io: &mut CountIo,
    capture: Option<&mut Vec<u8>>,
    stage: &str,
) -> Result<(), String> {
    let mut buf: Vec<u8> = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut buf)
            .map_err(|e| format!("write_tls ({stage}, render): {e:?}"))?;
    }
    if let Some(c) = capture {
        c.extend_from_slice(&buf);
    }
    let mut off = 0;
    while off < buf.len() {
        match io.write(&buf[off..]) {
            Ok(0) => return Err(format!("write ({stage}): 0 bytes written")),
            Ok(n) => off += n,
            Err(e) => return Err(format!("write ({stage}): {e:?}")),
        }
    }
    Ok(())
}

/// Record-level one-liner for a captured sent flight.
fn sent_flight_line(bytes: &[u8]) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut off = 0;
    while off + 5 <= bytes.len() {
        let t = bytes[off];
        let len = u16::from_be_bytes([bytes[off + 3], bytes[off + 4]]) as usize;
        parts.push(format!("{}({})", tls_record_type_name(t), len));
        off += 5 + len;
    }
    if off != bytes.len() {
        parts.push(format!("trailing {} byte(s) unparsed", bytes.len() - off));
    }
    format!(
        "flight: {} bytes, {} record(s) [{}]",
        bytes.len(),
        parts.len(),
        parts.join(", ")
    )
}

fn manual_attempt(
    addr: std::net::IpAddr,
    port: u16,
    pairing: &PairingFile,
    delay_ms: u64,
    coalesce: bool,
    tag: &'static str,
    variant: &Variant,
) -> (Result<String, String>, Vec<String>, usize, usize, Vec<u8>, usize, Vec<String>) {
    let mut events: Vec<String> = Vec::new();
    let mut timing: Vec<String> = Vec::new();
    let fail = |events: Vec<String>, timing: Vec<String>, msg: String| {
        (Err(msg), events, 0, 0, Vec::new(), 0, timing)
    };
    let sock = match StdTcpStream::connect_timeout(&(addr, port).into(), CONNECT_TIMEOUT) {
        Ok(s) => s,
        Err(e) => return fail(events, timing, format!("connect: {e:?}")),
    };
    let _ = sock.set_read_timeout(Some(IO_TIMEOUT));
    let _ = sock.set_write_timeout(Some(IO_TIMEOUT));
    let mut io = CountIo {
        inner: sock,
        t0: Instant::now(),
        sent: 0,
        received: 0,
        events: Vec::new(),
        recv: Vec::new(),
        recv_dropped: 0,
    };
    macro_rules! step {
        ($e:expr) => {
            match $e {
                Ok(v) => v,
                Err(m) => {
                    let (s, r) = (io.sent, io.received);
                    return (Err(m), io.events, s, r, Vec::new(), 0, timing);
                }
            }
        };
    }
    let mut q = Dictionary::new();
    q.insert("Label".to_string(), Value::String("eiliash".to_string()));
    q.insert("Request".to_string(), Value::String("QueryType".to_string()));
    step!(std_send_frame(&mut io, &q));
    step!(std_recv_dict(&mut io));
    let mut g = Dictionary::new();
    g.insert("Label".to_string(), Value::String("eiliash".to_string()));
    g.insert("Request".to_string(), Value::String("GetValue".to_string()));
    g.insert("Key".to_string(), Value::String("ProductVersion".to_string()));
    step!(std_send_frame(&mut io, &g));
    step!(std_recv_dict(&mut io));
    let mut s = Dictionary::new();
    s.insert("Label".to_string(), Value::String("eiliash".to_string()));
    s.insert("Request".to_string(), Value::String("StartSession".to_string()));
    s.insert("HostID".to_string(), Value::String(pairing.host_id.clone()));
    s.insert("SystemBUID".to_string(), Value::String(pairing.system_buid.clone()));
    step!(std_send_frame(&mut io, &s));
    let resp = step!(std_recv_dict(&mut io));
    if !matches!(resp.get("EnableSessionSSL"), Some(Value::Boolean(true))) {
        let (sn, rc) = (io.sent, io.received);
        return (Err(format!("StartSession response: EnableSessionSSL = {:?}", resp.get("EnableSessionSSL"))), io.events, sn, rc, Vec::new(), 0, timing);
    }
    events.append(&mut io.events);
    let plain_sent = io.sent;
    let plain_recv = io.received;
    io.sent = 0;
    io.received = 0;
    io.recv.clear();
    io.recv_dropped = 0;
    let config = match build_config(pairing, variant) {
        Ok(c) => Arc::new(c),
        Err(e) => return (Err(format!("config: {e}")), events, plain_sent, plain_recv, Vec::new(), 0, timing),
    };
    let server_name = match rustls::pki_types::ServerName::try_from("Device") {
        Ok(n) => n,
        Err(e) => return (Err(format!("server name: {e:?}")), events, plain_sent, plain_recv, Vec::new(), 0, timing),
    };
    let mut conn = match rustls::ClientConnection::new(config, server_name) {
        Ok(c) => c,
        Err(e) => return (Err(format!("client connection: {e:?}")), events, plain_sent, plain_recv, Vec::new(), 0, timing),
    };
    let t_hs = Instant::now();
    let mut t_hello_out: Option<Instant> = None;
    let mut t_last_read: Option<Instant> = None;
    let mut t_queued: Option<Instant> = None;
    let mut t_first_write: Option<Instant> = None;
    let mut t_flight_out: Option<Instant> = None;
    let hs: Result<String, String> = (|| {
        // Stage 1: ClientHello out (single write when coalescing).
        if coalesce {
            flush_writes(&mut conn, &mut io, None, "hello")?;
        } else {
            while conn.wants_write() {
                conn.write_tls(&mut io).map_err(|e| format!("write_tls (hello): {e:?}"))?;
            }
        }
        t_hello_out = Some(Instant::now());
        // Stage 2: read + process until rustls queues the client
        // flight. The process_new_packets call that flips wants_write
        // is the one that constructs the flight — CertificateVerify
        // signature included — so last_read -> queued prices the
        // flight preparation on its own.
        loop {
            let n = conn.read_tls(&mut io).map_err(|e| format!("read_tls: {e:?}"))?;
            if n == 0 {
                return Err("EOF before the client flight was queued".to_string());
            }
            t_last_read = Some(Instant::now());
            conn.process_new_packets()
                .map_err(|e| format!("process_new_packets: {e:?}"))?;
            if conn.wants_write() {
                t_queued = Some(Instant::now());
                break;
            }
        }
        // Delay window (item B): the flight is queued inside rustls
        // but not yet on the wire. Poll the socket; if the device
        // speaks first or closes, that is the observation this form
        // exists for. Record it, then still attempt the flight below
        // so the write behaviour is on record too.
        if delay_ms > 0 {
            let _ = io.inner.set_read_timeout(Some(Duration::from_millis(30)));
            let wait_start = Instant::now();
            let mut note: Option<String> = None;
            while (wait_start.elapsed().as_millis() as u64) < delay_ms {
                let mut b = [0u8; 1];
                match io.inner.peek(&mut b) {
                    Ok(0) => {
                        note = Some(format!(
                            "peer closed (EOF) {} ms into the wait",
                            wait_start.elapsed().as_millis()
                        ));
                        break;
                    }
                    Ok(_) => {
                        match conn.read_tls(&mut io) {
                            Ok(n) => {
                                let p = conn.process_new_packets();
                                note = Some(format!(
                                    "peer sent {n} byte(s) {} ms into the wait (read + process: {})",
                                    wait_start.elapsed().as_millis(),
                                    match p {
                                        Ok(_) => "ok".to_string(),
                                        Err(e) => format!("{e:?}"),
                                    }
                                ));
                            }
                            Err(e) => {
                                note = Some(format!("read during wait failed: {e:?}"));
                            }
                        }
                        break;
                    }
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            || e.kind() == io::ErrorKind::TimedOut =>
                    {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Err(e) => {
                        note = Some(format!("peek during wait failed: {e:?}"));
                        break;
                    }
                }
            }
            let _ = io.inner.set_read_timeout(Some(IO_TIMEOUT));
            timing.push(format!(
                "[{tag} timing] delay window {delay_ms} ms: {}",
                note.unwrap_or_else(|| "peer quiet for the whole window".to_string())
            ));
        }
        // Stage 3: the client flight goes on the wire. When
        // coalescing it is rendered into memory first and pushed in
        // one write; the rendered bytes are dumped into the timing
        // lines for the sent-flight record walk + hex.
        if coalesce {
            let mut cap: Vec<u8> = Vec::new();
            flush_writes(&mut conn, &mut io, Some(&mut cap), "flight")?;
            t_first_write = Some(Instant::now());
            timing.push(format!("[{tag} sent] {}", sent_flight_line(&cap)));
            timing.push(format!("[{tag} sent] hex: {}", hex(&cap)));
        } else {
            let mut first = true;
            while conn.wants_write() {
                conn.write_tls(&mut io).map_err(|e| format!("write_tls (flight): {e:?}"))?;
                if first {
                    t_first_write = Some(Instant::now());
                    first = false;
                }
            }
        }
        t_flight_out = Some(Instant::now());
        // Stage 4: server CCS + Finished — or the device's refusal.
        while conn.is_handshaking() {
            if conn.wants_write() {
                if coalesce {
                    flush_writes(&mut conn, &mut io, None, "finish")?;
                } else {
                    conn.write_tls(&mut io)
                        .map_err(|e| format!("write_tls (finish): {e:?}"))?;
                }
                continue;
            }
            let n = conn.read_tls(&mut io).map_err(|e| format!("read_tls (finish): {e:?}"))?;
            if n == 0 {
                return Err(
                    "EOF after the client flight (device closed without finishing)".to_string(),
                );
            }
            conn.process_new_packets()
                .map_err(|e| format!("process_new_packets (finish): {e:?}"))?;
        }
        Ok(format!(
            "handshake OK (manual io, delay {delay_ms} ms, coalesce {coalesce}), negotiated version {:?}, cipher {:?}",
            conn.protocol_version(),
            conn.negotiated_cipher_suite()
        ))
    })();
    let ms = |o: Option<Instant>| -> String {
        o.map(|t| format!("{}", t.duration_since(t_hs).as_millis()))
            .unwrap_or_else(|| "-".to_string())
    };
    let prep = match (t_last_read, t_queued) {
        (Some(a), Some(b)) => format!("{}", b.duration_since(a).as_millis()),
        _ => "-".to_string(),
    };
    timing.push(format!(
        "[{tag} timing] hello_out=+{} ms, server_flight_read=+{} ms, flight_queued=+{} ms (flight prep {} ms), first_flight_byte=+{} ms, flight_out=+{} ms",
        ms(t_hello_out), ms(t_last_read), ms(t_queued), prep, ms(t_first_write), ms(t_flight_out)
    ));
    events.append(&mut io.events);
    (hs, events, io.sent, io.received, io.recv, io.recv_dropped, timing)
}

// ---------------------------------------------------------------------------
// v0.2.0: the production probe path (main.rs, no --diag). The exact
// tls-j shape that passed against the real lockdownd (TLS-DESK §11):
// manual_attempt's plaintext prologue, then its hand-driven staged
// handshake (delay 0, flight coalesced into one write) with
// VARIANT_TLS_J's config — the software-AES-GCM provider. The
// session opened in plaintext stays bound to the connection across
// the upgrade (v0.2.0 field verdict: a second StartSession inside
// TLS is answered Error "SessionActive"), so since v0.2.1 rung 4
// verifies that session in-TLS with a GetValue instead of reopening
// it.
// v0.3.0: the ladder up to the TLS upgrade is factored into
// prod_open(), which returns a live ProdSession. prod_attempt()
// (the probe) adds its rung-4 GetValue check on top; install
// (install.rs) drives StartService / AFC / installation_proxy over
// the same session. prod_open's printed lines depend on the mode:
// Probe keeps the [n/4] ladder lines exactly as they were; Install
// reports the whole ladder as its [1/5] step. Failures carry the
// exit code of the stage they died on (3 connect, 4 plaintext/TLS,
// 5 in-TLS request for the probe's rung 4).

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase1Mode {
    Probe,
    Install,
}

/// A live classic-lockdown session: TLS (software AES-GCM) already
/// up over the connection the plaintext StartSession was opened on;
/// the session stays bound to this connection.
pub(crate) struct ProdSession {
    conn: rustls::ClientConnection,
    io: CountIo,
    pub session_id: String,
}

impl ProdSession {
    /// One plist request/response round-trip inside the TLS session.
    pub(crate) fn request(&mut self, dict: &Dictionary) -> Result<Dictionary, String> {
        let mut stream = rustls::Stream::new(&mut self.conn, &mut self.io);
        std_send_frame(&mut stream, dict)?;
        std_recv_dict(&mut stream)
    }

    /// StartService inside the session; returns (Port, EnableServiceSSL).
    pub(crate) fn start_service(&mut self, service: &str) -> Result<(u16, bool), String> {
        let mut d = Dictionary::new();
        d.insert("Label".to_string(), Value::String("eiliash".to_string()));
        d.insert("Request".to_string(), Value::String("StartService".to_string()));
        d.insert("Service".to_string(), Value::String(service.to_string()));
        let resp = self.request(&d)?;
        if let Some(e) = resp.get("Error") {
            return Err(format!("device replied Error {e:?}"));
        }
        let port = match resp.get("Port") {
            Some(Value::Integer(i)) => {
                let p = i
                    .as_unsigned()
                    .ok_or_else(|| "StartService response: Port is negative".to_string())?;
                u16::try_from(p)
                    .map_err(|_| "StartService response: Port out of range".to_string())?
            }
            other => return Err(format!("StartService response: Port = {other:?}")),
        };
        let ssl = matches!(resp.get("EnableServiceSSL"), Some(Value::Boolean(true)));
        Ok((port, ssl))
    }

    /// Measurement accessor (v0.3.3, svcprobe's [svc-cert]): the
    /// peer leaf certificate this session's TLS handshake presented,
    /// as DER bytes. Read-only — no wire behavior, no output.
    pub(crate) fn peer_leaf_der(&self) -> Option<Vec<u8>> {
        self.conn
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|leaf| leaf.as_ref().to_vec())
    }
}

pub(crate) fn prod_open(
    addr: std::net::IpAddr,
    port: u16,
    pairing: &PairingFile,
    mode: Phase1Mode,
) -> Result<ProdSession, i32> {
    let probe = mode == Phase1Mode::Probe;
    let sock = match StdTcpStream::connect_timeout(&(addr, port).into(), CONNECT_TIMEOUT) {
        Ok(s) => s,
        Err(e) => {
            if probe {
                println!("[2/4] connect {addr}:{port}: FAILED: {e:?}");
            } else {
                println!("[1/5] session: FAILED: connect {addr}:{port}: {e:?}");
            }
            return Err(3);
        }
    };
    if probe {
        println!("[2/4] connect {addr}:{port}: ok");
    }
    let _ = sock.set_read_timeout(Some(IO_TIMEOUT));
    let _ = sock.set_write_timeout(Some(IO_TIMEOUT));
    let mut io = CountIo {
        inner: sock,
        t0: Instant::now(),
        sent: 0,
        received: 0,
        events: Vec::new(),
        recv: Vec::new(),
        recv_dropped: 0,
    };

    // Plaintext prologue: manual_attempt's three packets, same shape.
    // Yields the SessionID: the session it opens survives the TLS
    // upgrade (rung 4 verifies it, it cannot be reopened).
    let plain: Result<String, String> = (|| {
        let mut q = Dictionary::new();
        q.insert("Label".to_string(), Value::String("eiliash".to_string()));
        q.insert("Request".to_string(), Value::String("QueryType".to_string()));
        std_send_frame(&mut io, &q)?;
        std_recv_dict(&mut io)?;
        let mut g = Dictionary::new();
        g.insert("Label".to_string(), Value::String("eiliash".to_string()));
        g.insert("Request".to_string(), Value::String("GetValue".to_string()));
        g.insert("Key".to_string(), Value::String("ProductVersion".to_string()));
        std_send_frame(&mut io, &g)?;
        std_recv_dict(&mut io)?;
        let mut s = Dictionary::new();
        s.insert("Label".to_string(), Value::String("eiliash".to_string()));
        s.insert("Request".to_string(), Value::String("StartSession".to_string()));
        s.insert("HostID".to_string(), Value::String(pairing.host_id.clone()));
        s.insert("SystemBUID".to_string(), Value::String(pairing.system_buid.clone()));
        std_send_frame(&mut io, &s)?;
        let resp = std_recv_dict(&mut io)?;
        if !matches!(resp.get("EnableSessionSSL"), Some(Value::Boolean(true))) {
            return Err(format!(
                "StartSession response: EnableSessionSSL = {:?}",
                resp.get("EnableSessionSSL")
            ));
        }
        match resp.get("SessionID") {
            Some(Value::String(id)) => Ok(id.clone()),
            other => Err(format!("StartSession response: SessionID = {other:?}")),
        }
    })();
    let session_id = match plain {
        Ok(id) => id,
        Err(e) => {
            if probe {
                println!("[3/4] StartSession (plaintext): FAILED: {e}");
            } else {
                println!("[1/5] session: FAILED: StartSession (plaintext): {e}");
            }
            return Err(4);
        }
    };

    // TLS upgrade: tls-j's config and manual_attempt's staged drive
    // (hello in one write, read until the client flight is queued,
    // flight in one write, then read to the end of the handshake).
    let config = match build_config(pairing, &VARIANT_TLS_J) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            if probe {
                println!("[3/4] TLS upgrade (software AES-GCM): FAILED: config: {e}");
            } else {
                println!("[1/5] session: FAILED: TLS upgrade (software AES-GCM): config: {e}");
            }
            return Err(4);
        }
    };
    let server_name = match rustls::pki_types::ServerName::try_from("Device") {
        Ok(n) => n,
        Err(e) => {
            if probe {
                println!("[3/4] TLS upgrade (software AES-GCM): FAILED: server name: {e:?}");
            } else {
                println!("[1/5] session: FAILED: TLS upgrade (software AES-GCM): server name: {e:?}");
            }
            return Err(4);
        }
    };
    let mut conn = match rustls::ClientConnection::new(config, server_name) {
        Ok(c) => c,
        Err(e) => {
            if probe {
                println!("[3/4] TLS upgrade (software AES-GCM): FAILED: client connection: {e:?}");
            } else {
                println!("[1/5] session: FAILED: TLS upgrade (software AES-GCM): client connection: {e:?}");
            }
            return Err(4);
        }
    };
    let hs: Result<(), String> = (|| {
        flush_writes(&mut conn, &mut io, None, "hello")?;
        loop {
            let n = conn.read_tls(&mut io).map_err(|e| format!("read_tls: {e:?}"))?;
            if n == 0 {
                return Err("EOF before the client flight was queued".to_string());
            }
            conn.process_new_packets()
                .map_err(|e| format!("process_new_packets: {e:?}"))?;
            if conn.wants_write() {
                break;
            }
        }
        flush_writes(&mut conn, &mut io, None, "flight")?;
        while conn.is_handshaking() {
            if conn.wants_write() {
                flush_writes(&mut conn, &mut io, None, "finish")?;
                continue;
            }
            let n = conn.read_tls(&mut io).map_err(|e| format!("read_tls (finish): {e:?}"))?;
            if n == 0 {
                return Err(
                    "EOF after the client flight (device closed without finishing)".to_string(),
                );
            }
            conn.process_new_packets()
                .map_err(|e| format!("process_new_packets (finish): {e:?}"))?;
        }
        Ok(())
    })();
    if let Err(e) = hs {
        if probe {
            println!("[3/4] TLS upgrade (software AES-GCM): FAILED: {e}");
        } else {
            println!("[1/5] session: FAILED: TLS upgrade (software AES-GCM): {e}");
        }
        return Err(4);
    }
    if probe {
        println!(
            "[3/4] StartSession: ok (SessionID = {session_id}); TLS upgrade (software AES-GCM): ok (negotiated version {:?}, cipher {:?})",
            conn.protocol_version(),
            conn.negotiated_cipher_suite()
        );
    } else {
        println!(
            "[1/5] session: ok (connect {addr}:{port}; StartSession SessionID = {session_id}; TLS upgrade (software AES-GCM): ok, negotiated version {:?}, cipher {:?})",
            conn.protocol_version(),
            conn.negotiated_cipher_suite()
        );
    }
    Ok(ProdSession {
        conn,
        io,
        session_id,
    })
}

pub(crate) fn prod_attempt(
    addr: std::net::IpAddr,
    port: u16,
    pairing: &PairingFile,
) -> Result<String, i32> {
    let mut session = prod_open(addr, port, pairing, Phase1Mode::Probe)?;

    // Session check inside TLS: the plaintext session is bound to
    // this connection and still live after the upgrade (a second
    // StartSession is refused with Error "SessionActive"), so prove
    // the encrypted channel serves the session with a GetValue.
    let check: Result<Dictionary, String> = (|| {
        let mut g = Dictionary::new();
        g.insert("Label".to_string(), Value::String("eiliash".to_string()));
        g.insert("Request".to_string(), Value::String("GetValue".to_string()));
        g.insert("Key".to_string(), Value::String("ProductType".to_string()));
        session.request(&g)
    })();
    let resp = match check {
        Ok(r) => r,
        Err(e) => {
            println!("[4/4] session check (over TLS): FAILED: {e}");
            return Err(5);
        }
    };
    if let Some(e) = resp.get("Error") {
        println!("[4/4] session check (over TLS): FAILED: device replied Error {e:?}");
        return Err(5);
    }
    match resp.get("Value") {
        Some(Value::String(pt)) => {
            println!(
                "[4/4] session check (over TLS): ok (SessionID = {}, ProductType = {pt})",
                session.session_id
            );
            Ok(session.session_id.clone())
        }
        other => {
            println!("[4/4] session check (over TLS): FAILED: Value = {other:?}");
            Err(5)
        }
    }
}

// ---------------------------------------------------------------------------

pub async fn run(args: &Args) -> i32 {
    init_tracing();
    println!("== eiliash probe --diag: measurement mode round 9 (TLS-DESK §11) ==");
    println!("diag: target {}:{}", args.addr, args.port);
    let port = args.port;
    println!("diag: tracing -> stderr (filter $EILIASH_LOG, default debug); diag lines -> stdout");

    let pairing = match PairingFile::read_from_file(&args.pairing) {
        Ok(p) => p,
        Err(e) => {
            println!("[diag 1/4] pairing file: FAILED: {e:?}");
            return 2;
        }
    };
    println!(
        "[diag 1/4] pairing file: ok (HostID {}, SystemBUID {}, UDID {})",
        pairing.host_id,
        pairing.system_buid,
        pairing.udid.clone().unwrap_or_else(|| "(none)".into()),
    );
    let selfcheck = pairing_self_check(&pairing);

    println!("-- diag phase A: idevice path (connect + start_session), tracing on, Debug errors --");
    // idevice unwraps its client-config build (a key/cert mismatch inside
    // the pairing panics instead of erroring), so phase A runs in its own
    // task: a panic there must not eat the rest of the measurement.
    let provider = TcpProvider {
        addr: args.addr,
        scope_id: None,
        pairing_file: pairing.clone(),
        label: "eiliash".to_string(),
    };
    let pairing_a = pairing.clone();
    let a_ok = match tokio::spawn(async move {
        let mut ok = false;
        match timeout(STEP_TIMEOUT, LockdownClient::connect(&provider)).await {
            Ok(Ok(mut lc)) => {
                println!("[diag A] idevice connect: ok");
                match timeout(STEP_TIMEOUT, lc.start_session(&pairing_a)).await {
                    Ok(Ok(_)) => {
                        println!("[diag A] idevice start_session: ok");
                        ok = true;
                    }
                    Ok(Err(e)) => println!("[diag A] idevice start_session: FAILED: {e:?}"),
                    Err(_) => println!("[diag A] idevice start_session: TIMED OUT"),
                }
            }
            Ok(Err(e)) => println!("[diag A] idevice connect: FAILED: {e:?}"),
            Err(_) => println!("[diag A] idevice connect: TIMED OUT"),
        }
        ok
    })
    .await
    {
        Ok(ok) => ok,
        Err(e) => {
            println!("[diag A] idevice path PANICKED: {e:?} (idevice unwraps its config build — a key/cert mismatch inside the pairing file lands here; see the phase 0 verdict)");
            false
        }
    };
    let a_str = if a_ok { "ok" } else { "FAILED" };

    // The pad probe runs before phase B so that no diag connection is
    // being held open while it runs (single-threaded servers included).
    let pad = pad_probe(args).await;
    println!("[pad] verdict: {pad} (independent of the plaintext/TLS verdicts)");

    println!("-- diag phase B: hand-written plaintext segment (single combined writes, per-read log) --");
    let conn = match manual_segment(args, &pairing, true).await {
        Ok(c) => c,
        Err(d) => {
            println!("DIAG: plaintext segment DIED at [{}]: {}", d.stage, d.detail);
            println!("DIAG SUMMARY: selfcheck={selfcheck}, idevice-path={a_str}, padwrite={pad}, plaintext=DIED at [{}]", d.stage);
            return if d.stage == "connect" { 3 } else { 4 };
        }
    };
    println!("[seg] plaintext segment COMPLETE: StartSession accepted, EnableSessionSSL = true");

    println!("-- diag phase C: TLS A/B (baseline on phase B's connection; a/b/c/d on fresh connections; e = blocking io; f = delayed flight; g = single-write flight; h = single-write flight, CV forced to RSA_PKCS1_SHA256; i = single-write flight, ChaCha20-Poly1305 suites only; j = single-write flight, software AES-GCM suites only) --");
    println!("[bench] {}", rsa_sign_bench(&pairing));
    let mut results: Vec<String> = Vec::new();
    fn report(results: &mut Vec<String>, v: &Variant, r: &Result<String, String>) {
        match r {
            Ok(msg) => println!("[{}] {}: {msg}", v.tag, v.desc),
            Err(e) => println!("[{}] {}: FAILED: {e}", v.tag, v.desc),
        }
        results.push(format!("{}={}", v.tag, if r.is_ok() { "OK" } else { "FAILED" }));
    }
    let r0 = tls_attempt(conn.stream, &pairing, &VARIANTS[0], args.addr).await;
    report(&mut results, &VARIANTS[0], &r0);
    let baseline_ok = r0.is_ok();
    for v in &VARIANTS[1..] {
        match manual_segment(args, &pairing, false).await {
            Ok(c) => {
                let r = tls_attempt(c.stream, &pairing, v, args.addr).await;
                report(&mut results, v, &r);
            }
            Err(d) => {
                println!("[{}] {}: plaintext segment died at [{}]: {}", v.tag, v.desc, d.stage, d.detail);
                results.push(format!("{}=PLAINTEXT-DIED", v.tag));
            }
        }
    }
    // tls-e: blocking io (TLS-DESK §5.4), baseline config, counted.
    {
        let addr = args.addr;
        let pairing_e = pairing.clone();
        let (r, events, hs_sent, hs_recv, hs_bytes, hs_dropped) =
            match tokio::task::spawn_blocking(move || blocking_attempt(addr, port, &pairing_e)).await {
                Ok(v) => v,
                Err(e) => (Err(format!("blocking task: {e:?}")), Vec::new(), 0, 0, Vec::new(), 0),
            };
        match &r {
            Ok(msg) => println!("[tls-e] blocking io, baseline config: {msg}"),
            Err(e) => println!("[tls-e] blocking io, baseline config: FAILED: {e}"),
        }
        for ev in &events {
            println!("[tls-e io] {ev}");
        }
        println!("[tls-e io] handshake totals: sent {hs_sent} bytes, received {hs_recv} bytes");
        print_flight_analysis("tls-e", &hs_bytes, hs_dropped);
        if hs_recv == 0 && r.is_err() {
            println!("[tls-e io] reading: EOF with 0 bytes received in the handshake — same position as the async attempts, or the plaintext totals above say otherwise");
        }
        results.push(format!("tls-e={}", if r.is_ok() { "OK" } else { "FAILED" }));
    }
    // tls-i: hand-driven blocking io, tls-g's exact shape (flight
    // in one write, sent bytes captured) with exactly one variable
    // changed — the provider offers only ChaCha20-Poly1305 cipher
    // suites, routing around the AES path the KAT convicted inside
    // iSH (TLS-DESK §10).
    {
        let addr = args.addr;
        let pairing_i = pairing.clone();
        let (r, events, hs_sent, hs_recv, hs_bytes, hs_dropped, timing) =
            match tokio::task::spawn_blocking(move || manual_attempt(addr, port, &pairing_i, 0, true, "tls-i", &VARIANT_TLS_I)).await {
                Ok(v) => v,
                Err(e) => (Err(format!("blocking task: {e:?}")), Vec::new(), 0, 0, Vec::new(), 0, Vec::new()),
            };
        match &r {
            Ok(msg) => println!("[tls-i] manual io, ChaCha20-Poly1305 suites only, flight in one write: {msg}"),
            Err(e) => println!("[tls-i] manual io, ChaCha20-Poly1305 suites only, flight in one write: FAILED: {e}"),
        }
        for ev in &events {
            println!("[tls-i io] {ev}");
        }
        for t in &timing {
            println!("{t}");
        }
        println!("[tls-i io] handshake totals: sent {hs_sent} bytes, received {hs_recv} bytes");
        print_flight_analysis("tls-i", &hs_bytes, hs_dropped);
        results.push(format!("tls-i={}", if r.is_ok() { "OK" } else { "FAILED" }));
    }
    // tls-j: hand-driven blocking io, tls-g's exact shape (flight
    // in one write, sent bytes captured) with exactly one variable
    // changed — the AES-GCM AEAD is the software implementation in
    // crate::swgcm instead of ring's hardware path (TLS-DESK §11).
    {
        let addr = args.addr;
        let pairing_j = pairing.clone();
        let (r, events, hs_sent, hs_recv, hs_bytes, hs_dropped, timing) =
            match tokio::task::spawn_blocking(move || manual_attempt(addr, port, &pairing_j, 0, true, "tls-j", &VARIANT_TLS_J)).await {
                Ok(v) => v,
                Err(e) => (Err(format!("blocking task: {e:?}")), Vec::new(), 0, 0, Vec::new(), 0, Vec::new()),
            };
        match &r {
            Ok(msg) => println!("[tls-j] manual io, software AES-GCM suites only, flight in one write: {msg}"),
            Err(e) => println!("[tls-j] manual io, software AES-GCM suites only, flight in one write: FAILED: {e}"),
        }
        for ev in &events {
            println!("[tls-j io] {ev}");
        }
        for t in &timing {
            println!("{t}");
        }
        println!("[tls-j io] handshake totals: sent {hs_sent} bytes, received {hs_recv} bytes");
        print_flight_analysis("tls-j", &hs_bytes, hs_dropped);
        results.push(format!("tls-j={}", if r.is_ok() { "OK" } else { "FAILED" }));
    }
    // tls-f: hand-driven blocking io, baseline config, client flight
    // held back 2000 ms after the server flight (TLS-DESK §7).
    {
        let addr = args.addr;
        let pairing_f = pairing.clone();
        let (r, events, hs_sent, hs_recv, hs_bytes, hs_dropped, timing) =
            match tokio::task::spawn_blocking(move || manual_attempt(addr, port, &pairing_f, 2000, false, "tls-f", &VARIANTS[0])).await {
                Ok(v) => v,
                Err(e) => (Err(format!("blocking task: {e:?}")), Vec::new(), 0, 0, Vec::new(), 0, Vec::new()),
            };
        match &r {
            Ok(msg) => println!("[tls-f] manual io, flight delayed 2000 ms: {msg}"),
            Err(e) => println!("[tls-f] manual io, flight delayed 2000 ms: FAILED: {e}"),
        }
        for ev in &events {
            println!("[tls-f io] {ev}");
        }
        for t in &timing {
            println!("{t}");
        }
        println!("[tls-f io] handshake totals: sent {hs_sent} bytes, received {hs_recv} bytes");
        print_flight_analysis("tls-f", &hs_bytes, hs_dropped);
        results.push(format!("tls-f={}", if r.is_ok() { "OK" } else { "FAILED" }));
    }
    // tls-g: hand-driven blocking io, baseline config, client flight
    // rendered into memory and sent in a single write (TLS-DESK §8).
    {
        let addr = args.addr;
        let pairing_g = pairing.clone();
        let (r, events, hs_sent, hs_recv, hs_bytes, hs_dropped, timing) =
            match tokio::task::spawn_blocking(move || manual_attempt(addr, port, &pairing_g, 0, true, "tls-g", &VARIANTS[0])).await {
                Ok(v) => v,
                Err(e) => (Err(format!("blocking task: {e:?}")), Vec::new(), 0, 0, Vec::new(), 0, Vec::new()),
            };
        match &r {
            Ok(msg) => println!("[tls-g] manual io, flight in one write: {msg}"),
            Err(e) => println!("[tls-g] manual io, flight in one write: FAILED: {e}"),
        }
        for ev in &events {
            println!("[tls-g io] {ev}");
        }
        for t in &timing {
            println!("{t}");
        }
        println!("[tls-g io] handshake totals: sent {hs_sent} bytes, received {hs_recv} bytes");
        print_flight_analysis("tls-g", &hs_bytes, hs_dropped);
        results.push(format!("tls-g={}", if r.is_ok() { "OK" } else { "FAILED" }));
    }
    // tls-h: hand-driven blocking io, tls-g's exact shape (flight
    // in one write, sent bytes captured) with exactly one variable
    // changed — the CertificateVerify signature is forced to
    // RSA_PKCS1_SHA256 via VARIANT_TLS_H (TLS-DESK §8).
    {
        let addr = args.addr;
        let pairing_h = pairing.clone();
        let (r, events, hs_sent, hs_recv, hs_bytes, hs_dropped, timing) =
            match tokio::task::spawn_blocking(move || manual_attempt(addr, port, &pairing_h, 0, true, "tls-h", &VARIANT_TLS_H)).await {
                Ok(v) => v,
                Err(e) => (Err(format!("blocking task: {e:?}")), Vec::new(), 0, 0, Vec::new(), 0, Vec::new()),
            };
        match &r {
            Ok(msg) => println!("[tls-h] manual io, CV forced to RSA_PKCS1_SHA256, flight in one write: {msg}"),
            Err(e) => println!("[tls-h] manual io, CV forced to RSA_PKCS1_SHA256, flight in one write: FAILED: {e}"),
        }
        for ev in &events {
            println!("[tls-h io] {ev}");
        }
        for t in &timing {
            println!("{t}");
        }
        println!("[tls-h io] handshake totals: sent {hs_sent} bytes, received {hs_recv} bytes");
        print_flight_analysis("tls-h", &hs_bytes, hs_dropped);
        results.push(format!("tls-h={}", if r.is_ok() { "OK" } else { "FAILED" }));
    }
    println!(
        "DIAG SUMMARY: selfcheck={selfcheck}, idevice-path={a_str}, plaintext=ok, padwrite={pad}, {}",
        results.join(", ")
    );
    if baseline_ok {
        0
    } else {
        6
    }
}
