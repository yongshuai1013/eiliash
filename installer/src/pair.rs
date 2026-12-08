//! pair subcommand (v0.3.7): mint a brand-new classic-lockdown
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
//!   - device cert: root-signed over the device public key fetched
//!     via GetValue DevicePublicKey; same shape as the host cert
//!     plus SubjectKeyIdentifier (hash method);
//!   - the Pair request's PairRecord is the full record minus the
//!     two private keys; the reply contributes only the EscrowBag.
//! Waiting states (PairingDialogResponsePending / PasswordProtected)
//! re-send every 2 s for up to 120 s; any other Error is printed
//! verbatim and aborts. The output file is written only on success,
//! never over an existing file, and is re-loaded through the normal
//! PairingFile path plus the phase-0 self-check before [pair] OK.

use std::net::{IpAddr, TcpStream as StdTcpStream};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use idevice::pairing_file::PairingFile;
use plist::{Dictionary, Value};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs8::{EncodePrivateKey, LineEnding, SubjectPublicKeyInfo};
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;
use x509_cert::builder::{Builder, CertificateBuilder, Profile};
use x509_cert::der::asn1::GeneralizedTime;
use x509_cert::der::referenced::OwnedToRef;
use x509_cert::der::EncodePem;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages, SubjectKeyIdentifier};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfoOwned;
use x509_cert::time::{Time, Validity};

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
        Some(
            SubjectKeyIdentifier::try_from(subject_spki.owned_to_ref())
                .map_err(|e| format!("subject key id: {e:?}"))?,
        )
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

/// The device public key arrives as GetValue data: a PKCS#1 PEM on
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

fn get_string(io: &mut StdTcpStream, key: &str) -> Result<Option<String>, String> {
    match get_value(io, key)? {
        Some(Value::String(s)) if !s.is_empty() => Ok(Some(s)),
        _ => Ok(None),
    }
}

struct KeyMaterial {
    root_key_pem: Vec<u8>,
    host_key_pem: Vec<u8>,
    root_cert_pem: Vec<u8>,
    host_cert_pem: Vec<u8>,
    root_key: RsaPrivateKey,
}

fn generate_keys() -> Result<KeyMaterial, String> {
    let root_key = rsa_key()?;
    let host_key = rsa_key()?;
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
// The pair run itself. Exit codes: 0 ok, 2 output-file problems,
// 3 connect, 4 protocol / device refusal, 5 trust-wait timeout,
// 6 written file failed the self-verification.

pub(crate) fn run_pair(addr: IpAddr, port: u16, out: &Path) -> i32 {
    if out.exists() {
        println!(
            "[pair] FAILED: {} already exists; refusing to overwrite",
            out.display()
        );
        return 2;
    }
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

    let mut io = match StdTcpStream::connect_timeout(&(addr, port).into(), CONNECT_TIMEOUT) {
        Ok(s) => s,
        Err(e) => {
            println!("[pair] FAILED: connect {addr}:{port}: {e:?}");
            return 3;
        }
    };
    let _ = io.set_read_timeout(Some(IO_TIMEOUT));
    let _ = io.set_write_timeout(Some(IO_TIMEOUT));
    println!("[pair] connect {addr}:{port}: ok");

    match pair_on_connection(&mut io, &keys, &host_id, out) {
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
) -> Result<(), (i32, String)> {
    let bad = |e: String| (4, e);

    // Prologue: QueryType, the same first packet as the proven
    // session ladder.
    let q = request_dict(&[("Request", Value::String("QueryType".to_string()))]);
    diag::std_send_frame(io, &q).map_err(bad)?;
    diag::std_recv_dict(io).map_err(bad)?;

    // Fetch the device-side values the record is built from.
    let device_pub_data = match get_value(io, "DevicePublicKey").map_err(bad)? {
        Some(Value::Data(d)) => d,
        other => {
            return Err(bad(format!(
                "GetValue DevicePublicKey: Value = {other:?}, expected data"
            )))
        }
    };
    let device_pub = device_public_key(&device_pub_data).map_err(bad)?;
    let system_buid = match get_string(io, "SystemBUID").map_err(bad)? {
        Some(s) => s,
        None => {
            let s = new_uuid();
            println!("[pair] device offered no SystemBUID; generated {s}");
            s
        }
    };
    let wifi_mac = get_string(io, "WiFiAddress").map_err(bad)?.unwrap_or_default();
    let udid = get_string(io, "UniqueDeviceID").map_err(bad)?;
    println!(
        "[pair] device values: SystemBUID {system_buid}, WiFiMACAddress {}, UDID {}",
        if wifi_mac.is_empty() { "(none)" } else { &wifi_mac },
        udid.as_deref().unwrap_or("(none)")
    );

    // Sign the device certificate with the root key and assemble the
    // record (this is the exact dict that gets saved, minus the
    // private keys for the wire copy).
    let device_cert_pem = build_cert(
        spki_of(&device_pub).map_err(bad)?,
        false,
        true,
        &keys.root_key,
    )
    .map_err(bad)?;
    let mut record = Dictionary::new();
    record.insert(
        "DeviceCertificate".to_string(),
        Value::Data(device_cert_pem),
    );
    record.insert(
        "DevicePublicKey".to_string(),
        Value::Data(device_pub_data.clone()),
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
