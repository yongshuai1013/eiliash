//! `svcprobe` (v0.3.2): measurement only — no fixes, install's flow
//! untouched. The v0.3.1 field runs died at install [3/5]: the real
//! device closed the AFC service connection right after our first
//! AFC packet (run 1: read-side UnexpectedEof; run 2: write-side
//! BrokenPipe — same shape twice, not a transient). install's
//! afc_upload swallows the get_file_info error (it only falls
//! through to mk_dir), so what the FIRST operation actually met is
//! still unknown, and the two suspect families are unseparated:
//!   (family A) the shared service layer — our service-connection
//!     TLS record layer / the tunnel's second connection;
//!   (family B) the device's AFC daemon rejecting our first packet.
//!
//! svcprobe separates them by measuring each piece on its own line:
//!   1. the Phase 1 session via diag::prod_open (install's [1/5]
//!      path, same prints);
//!   2. [svc-afc] StartService com.apple.afc, a measured service
//!      connection (negotiated TLS version + cipher printed), then
//!      get_file_info("PublicStaging") with its Result printed
//!      verbatim; mk_dir follows only if the connection survived
//!      (a device status reply — IdeviceError::Afc — means alive;
//!      a transport error — Socket / Rustls / Timeout — means dead);
//!   3. [svc-proxy] StartService installation_proxy, measured
//!      connection, one Install dict for a deliberately missing
//!      package; the first reply dict (or the read failure) is
//!      printed — any reply at all acquits the shared layer;
//!   4. [svc-session] GetValue ProductType inside the Phase 1
//!      session's TLS, proving the session connection survived the
//!      two extra service connections next to it.
//! Every step prints its own line and a failed step never aborts
//! the run: in a measurement, the failures are the data. The run
//! ends with SVCPROBE DONE and exit 0; only a session that cannot
//! be opened at all returns prod_open's exit code.
//!
//! TLS is diag::build_config(pairing, &VARIANT_TLS_J) everywhere —
//! the software AES-GCM provider, the pairing identity, NoVerify —
//! byte-identical to install's connect_service; no default-provider
//! config is ever constructed.
//!
//! v0.3.3: the v0.3.2 field run acquitted the AFC daemon (family B)
//! and the tunnel: both service connections negotiated exactly the
//! lockdown parameters and died on their first application byte
//! (AFC read-side ECONNRESET, instproxy write-side EPIPE), while
//! the session connection served a GetValue afterwards. Three
//! cells remain unseparated, one new section each:
//!   [svc-cert] (inside the AFC section) — NoVerify means we have
//!     never checked WHO the service handshake's peer is: print the
//!     SHA-256 of the peer leaf the AFC service presented, of the
//!     pairing file's DeviceCertificate, whether they match, and
//!     the lockdown session's own peer leaf as the reference;
//!   [svc-afc-delay] — a fresh AFC connection that sleeps 2 s
//!     between the handshake and the first packet, separating a
//!     StartService registration race from a hard refusal;
//!   [svc-syslog] — com.apple.syslog_relay, a service the device
//!     may offer in plaintext: separates "TLS service connections
//!     die" from "all service connections die".
//!
//! v0.3.4: the v0.3.3 field run closed the other three cells —
//! the peer is the real device ([svc-cert] match: true), the
//! delay changed nothing ([svc-afc-delay] died during the sleep,
//! FIN already waiting), and on this device even syslog_relay is
//! a TLS service and died unread ([svc-syslog]) — while the
//! session connection stayed alive throughout. One identity
//! input remains unmeasured: build_config is shared verbatim
//! between the session upgrade and the service connections, and
//! its client chain is leaf-only. The session connection carries
//! plaintext-era pairing context the device can cross-check; a
//! service daemon may need the full leaf+root chain to match the
//! connection against the pairing record. One new section:
//!   [svc-afc-chain] — a fresh AFC connection whose handshake
//!     uses VARIANT_TLS_JC (tls-j in every field except
//!     with_root), then the usual first exchange, no delay.
//!
//! v0.3.5: the v0.3.4 field run closed the chain cell too —
//! leaf+root died in the same shape ([svc-afc-chain]
//! get_file_info UnexpectedEof), the fifth falsified hypothesis
//! on this connection class. One concrete difference remains
//! between this client and every client that works against the
//! real device: the TLS version. The session connection
//! tolerates our forced 1.2 (software AEAD has no 1.3 suites to
//! offer); the service terminators may not. One new section:
//!   [svc-afc13] — a fresh AFC connection whose handshake uses
//!     VARIANT_TLS_K (tls-j plus TLS 1.3 AES-GCM suites rebuilt
//!     on the same software AEAD, versions 1.3 + 1.2 offered),
//!     then the usual first exchange, no delay. The negotiated
//!     version is printed: TLSv1_3 with a device status reply
//!     acquits 1.2 itself; TLSv1_3 with the same death closes
//!     the version cell as well.
//!
//! v0.3.7: no new section. The cross-device reference run and the
//! Termux/LAN run closed the transport family too; the only inputs
//! never yet varied are the client stack and the pairing record.
//! v0.3.7 adds `pair` (pair.rs) to vary the record; this probe is
//! the unchanged instrument re-run against the fresh record.
//!
//! v0.3.8: no new section either. The v0.3.7 pair field run died at
//! GetValue DevicePublicKey (GetProhibited on the unpaired loopback
//! connection), so v0.3.8 changes only pair: a four-rung key-fetch
//! fallback chain, --base-pairing, and a faster prime search. This
//! probe is still the unchanged instrument.
//!
//! v0.3.9: no new section. pair's key generation is reverted to
//! the rsa crate's own search — the v0.3.8 crypto-primes/ChaCha8
//! search died with SIGILL under iSH (chacha20's AVX2 backend,
//! selected by a CPUID probe that iSH answers dishonestly; see
//! pair.rs rsa_key()). The fallback key-fetch chain is unchanged.
//! This probe is still the unchanged instrument.
//!
//! v0.3.10: no new section. pair's device-certificate SKID is
//! hashed with a software-pinned SHA-1 instead of x509-cert's
//! TryFrom (whose sha1 backend is CPUID-dispatched SHA-NI and
//! faulted under iSH; see pair.rs), and pair grew permanent
//! signposts past the device-values line. This probe is still
//! the unchanged instrument.
//!
//! v0.3.11: no new section. pair's device certificate, when a
//! base record is present, is the base certificate's TBS bytes
//! re-signed with the new root through ring instead of the
//! build_cert assembly that faulted twice on the device (see
//! pair.rs). This probe is still the unchanged instrument.
//!
//! v0.3.6: the v0.3.5 field run closed the version cell too —
//! offered 1.3 + 1.2, the device itself picked 1.2 and the
//! connection died in the same shape. Every protocol-shape cell
//! is now closed; what has never been measured is TIME. This
//! project has a hard field datum (v0.1.5): inside iSH, time
//! dilates — a programmed 2 s wait took ~60 s of wall clock.
//! Every service section so far reached its first packet through
//! tokio + the async AfcClient, while the one connection class
//! that lives — the session — is driven on the blocking stack
//! (diag::prod_open). New hypothesis: a StartService-spawned
//! daemon enforces a first-packet deadline, and our wall-clock
//! gap between handshake completion and the first AFC byte on
//! the wire (async machinery on an emulated CPU) overruns it;
//! lockdownd proper has no such deadline, so the session lives.
//! One new section, built to make that gap as small as this
//! stack can make it — and to print it:
//!   [svc-afc-fast] — a fresh AFC connection on the BLOCKING
//!     stack (std TcpStream + a hand-driven rustls
//!     ClientConnection, build_config(pairing, &VARIANT_TLS_J),
//!     the session's exact config), the get_file_info packet
//!     fully prebuilt BEFORE the TCP connect, written in the
//!     very next call after the handshake completes, with
//!     Instant stamps t0..t4 (connect start / TCP up / handshake
//!     done / first packet out / first read back) printed in
//!     relative milliseconds. The reply is parsed by hand in
//!     idevice's AfcClient shapes; a live reply is followed by a
//!     hand-built mk_dir (packet_num 1) on the same connection.

use std::net::{IpAddr, TcpStream as StdTcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use idevice::afc::AfcClient;
use idevice::pairing_file::PairingFile;
use idevice::{Idevice, IdeviceError, ReadWrite};
use plist::{Dictionary, Value};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::diag::{
    build_config, prod_open, Phase1Mode, ProdSession, Variant, VARIANT_TLS_J, VARIANT_TLS_JC,
    VARIANT_TLS_K,
};
use crate::install::{recv_dict, send_dict};

const AFC_SERVICE: &str = "com.apple.afc";
const INSTPROXY_SERVICE: &str = "com.apple.mobile.installation_proxy";
const SYSLOG_SERVICE: &str = "com.apple.syslog_relay";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// [svc-afc-delay]: the pause between the service handshake and
/// the first packet, sized to outlast any plausible StartService
/// registration lag on the device side.
const DELAY_BEFORE_FIRST_PACKET: Duration = Duration::from_secs(2);
/// [svc-syslog]: one read, this long, up to SYSLOG_READ_MAX bytes.
const SYSLOG_READ_TIMEOUT: Duration = Duration::from_secs(3);
const SYSLOG_READ_MAX: usize = 4096;
/// PackagePath for the [svc-proxy] Install: deliberately missing,
/// so a healthy device answers with an Error dict — the reply
/// itself is the measurement, nothing can actually install.
const PROBE_MISSING_PATH: &str = "PublicStaging/__svcprobe_missing__.ipa";
/// [svc-afc-fast]: per-read/write timeout on the blocking socket
/// (diag's blocking paths use the same 10 s).
const FAST_IO_TIMEOUT: Duration = Duration::from_secs(10);
/// AFC opcodes (idevice afc/opcode.rs), for the hand-built
/// [svc-afc-fast] packets and its reply parser.
const AFC_OP_STATUS: u64 = 0x01;
const AFC_OP_MAKE_DIR: u64 = 0x09;
const AFC_OP_GET_FILE_INFO: u64 = 0x0a;

/// A service connection plus, when the device asked for SSL, the
/// negotiated TLS parameters of that connection (the measurement
/// install's connect_service cannot report) and the SHA-256 of the
/// peer leaf certificate the handshake presented ([svc-cert]).
struct ServiceConn {
    stream: Box<dyn ReadWrite>,
    negotiated: Option<String>,
    peer_leaf_sha256: Option<String>,
}

/// Lowercase hex SHA-256 of raw bytes (a certificate's DER, here).
/// ring is already in the tree (kat links it directly).
fn sha256_hex(bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut out = String::with_capacity(64);
    for b in digest.as_ref() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// connect_service's measurable twin: same TcpStream connect, same
/// build_config handshake, same "Device" server name — only the
/// reporting differs (the negotiated version/cipher are read off
/// the TlsStream before it is boxed). Every section passes
/// &VARIANT_TLS_J (install's exact config) except [svc-afc-chain]
/// (&VARIANT_TLS_JC) and [svc-afc13] (&VARIANT_TLS_K) — the
/// one-variable contrast is the point of those sections.
async fn connect_service_measured(
    pairing: &PairingFile,
    addr: IpAddr,
    port: u16,
    ssl: bool,
    variant: &Variant,
) -> Result<ServiceConn, String> {
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((addr, port)))
        .await
        .map_err(|_| format!("connect {addr}:{port}: timed out"))?
        .map_err(|e| format!("connect {addr}:{port}: {e}"))?;
    if !ssl {
        return Ok(ServiceConn {
            stream: Box::new(stream),
            negotiated: None,
            peer_leaf_sha256: None,
        });
    }
    let config = build_config(pairing, variant).map_err(|e| format!("TLS config: {e}"))?;
    let connector = TlsConnector::from(Arc::new(config));
    let server_name = rustls::pki_types::ServerName::try_from("Device")
        .map_err(|e| format!("server name: {e:?}"))?;
    let tls = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, stream))
        .await
        .map_err(|_| format!("TLS handshake {addr}:{port}: timed out"))?
        .map_err(|e| format!("TLS handshake {addr}:{port}: {e}"))?;
    let (_, conn) = tls.get_ref();
    let negotiated = format!(
        "version {:?}, cipher {:?}",
        conn.protocol_version(),
        conn.negotiated_cipher_suite()
    );
    let peer_leaf_sha256 = conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|leaf| sha256_hex(leaf.as_ref()));
    Ok(ServiceConn {
        stream: Box::new(tls),
        negotiated: Some(negotiated),
        peer_leaf_sha256,
    })
}

/// StartService on the blocking session thread, without install's
/// step prints (svcprobe labels its own lines). The session always
/// comes back out — a refused service must not eat the later
/// probes. Err(70) only when the blocking task itself failed and
/// the session is gone with it.
async fn svc_start_service(
    session: ProdSession,
    service: &'static str,
) -> Result<(ProdSession, Result<(u16, bool), String>), i32> {
    let joined = tokio::task::spawn_blocking(move || {
        let mut s = session;
        let r = s.start_service(service);
        (s, r)
    })
    .await;
    match joined {
        Ok(v) => Ok(v),
        Err(e) => {
            println!("[svc] internal error: blocking task failed: {e:?}");
            Err(70)
        }
    }
}

/// Whether an AFC error killed the transport (family A evidence)
/// as opposed to the daemon answering with a status (the packet
/// was understood; the connection is alive). Socket io, rustls
/// failures and timeouts are transport; an IdeviceError::Afc
/// status is a reply.
fn afc_transport_dead(e: &IdeviceError) -> bool {
    matches!(
        e,
        IdeviceError::Socket(_) | IdeviceError::Rustls(_) | IdeviceError::Timeout
    )
}

/// [svc-afc]: the AFC first-exchange measurement install swallows.
async fn afc_probe(
    session: ProdSession,
    pairing: &PairingFile,
    addr: IpAddr,
) -> Result<ProdSession, i32> {
    let (session, res) = svc_start_service(session, AFC_SERVICE).await?;
    let (port, ssl) = match res {
        Ok(v) => v,
        Err(e) => {
            println!("[svc-afc] StartService {AFC_SERVICE}: FAILED: {e}");
            return Ok(session);
        }
    };
    println!(
        "[svc-afc] StartService {AFC_SERVICE}: ok (port {port}, {})",
        if ssl { "TLS" } else { "plaintext" }
    );
    let conn = match connect_service_measured(pairing, addr, port, ssl, &VARIANT_TLS_J).await {
        Ok(c) => c,
        Err(e) => {
            println!("[svc-afc] connect: FAILED: {e}");
            return Ok(session);
        }
    };
    if let Some(n) = &conn.negotiated {
        println!("[svc-afc] service TLS negotiated: {n}");
    }
    // [svc-cert]: the config is NoVerify, so until now nothing has
    // ever checked who a service handshake's peer actually is. The
    // peer leaf the device (or whatever answered) presented, the
    // pairing file's DeviceCertificate, and the lockdown session's
    // own peer leaf as the reference — fingerprints only.
    let pairing_fp = sha256_hex(pairing.device_certificate.as_ref());
    match &conn.peer_leaf_sha256 {
        Some(fp) => println!("[svc-cert] AFC service peer leaf sha256: {fp}"),
        None => println!(
            "[svc-cert] AFC service peer leaf sha256: unavailable ({})",
            if ssl {
                "no certificate presented"
            } else {
                "plaintext connection"
            }
        ),
    }
    println!("[svc-cert] pairing DeviceCertificate sha256: {pairing_fp}");
    match &conn.peer_leaf_sha256 {
        Some(fp) => println!("[svc-cert] match: {}", fp == &pairing_fp),
        None => println!("[svc-cert] match: unavailable"),
    }
    match session.peer_leaf_der() {
        Some(der) => {
            println!("[svc-cert] lockdown session peer leaf sha256: {}", sha256_hex(&der))
        }
        None => println!("[svc-cert] lockdown session peer leaf sha256: unavailable"),
    }
    let idev = Idevice::new(conn.stream, "eiliash");
    let mut afc = AfcClient::new(idev);
    let alive = match afc.get_file_info("PublicStaging").await {
        Ok(info) => {
            println!(
                "[svc-afc] get_file_info(\"PublicStaging\") -> Ok(size = {}, blocks = {}, st_ifmt = {})",
                info.size, info.blocks, info.st_ifmt
            );
            true
        }
        Err(e) => {
            println!("[svc-afc] get_file_info(\"PublicStaging\") -> Err({e:?})");
            !afc_transport_dead(&e)
        }
    };
    if !alive {
        println!("[svc-afc] connection dead after get_file_info; mk_dir skipped");
        return Ok(session);
    }
    match afc.mk_dir("PublicStaging").await {
        Ok(()) => println!("[svc-afc] mk_dir(\"PublicStaging\") -> Ok"),
        Err(e) => println!("[svc-afc] mk_dir(\"PublicStaging\") -> Err({e:?})"),
    }
    Ok(session)
}

/// [svc-proxy]: one Install dict over a measured service
/// connection, framed exactly as install's instproxy loop frames
/// it (send_dict/recv_dict are shared). Only the first reply is
/// read: a dict — even an Error dict — proves this service
/// connection carried a full round-trip.
async fn proxy_probe(
    session: ProdSession,
    pairing: &PairingFile,
    addr: IpAddr,
) -> Result<ProdSession, i32> {
    let (session, res) = svc_start_service(session, INSTPROXY_SERVICE).await?;
    let (port, ssl) = match res {
        Ok(v) => v,
        Err(e) => {
            println!("[svc-proxy] StartService {INSTPROXY_SERVICE}: FAILED: {e}");
            return Ok(session);
        }
    };
    println!(
        "[svc-proxy] StartService {INSTPROXY_SERVICE}: ok (port {port}, {})",
        if ssl { "TLS" } else { "plaintext" }
    );
    let conn = match connect_service_measured(pairing, addr, port, ssl, &VARIANT_TLS_J).await {
        Ok(c) => c,
        Err(e) => {
            println!("[svc-proxy] connect: FAILED: {e}");
            return Ok(session);
        }
    };
    if let Some(n) = &conn.negotiated {
        println!("[svc-proxy] service TLS negotiated: {n}");
    }
    let mut stream = conn.stream;
    let mut options = Dictionary::new();
    options.insert(
        "PackageType".to_string(),
        Value::String("Developer".to_string()),
    );
    let mut cmd = Dictionary::new();
    cmd.insert("Command".to_string(), Value::String("Install".to_string()));
    cmd.insert(
        "PackagePath".to_string(),
        Value::String(PROBE_MISSING_PATH.to_string()),
    );
    cmd.insert("ClientOptions".to_string(), Value::Dictionary(options));
    match send_dict(&mut stream, &cmd).await {
        Ok(()) => println!("[svc-proxy] Install sent (PackagePath = {PROBE_MISSING_PATH})"),
        Err(e) => {
            println!("[svc-proxy] send Install: FAILED: {e}");
            return Ok(session);
        }
    }
    match recv_dict(&mut stream).await {
        Ok(d) => println!("[svc-proxy] Install first reply: {d:?}"),
        Err(e) => println!("[svc-proxy] Install first reply: FAILED: {e}"),
    }
    Ok(session)
}

/// [svc-afc-delay]: a second, fresh AFC connection that waits
/// DELAY_BEFORE_FIRST_PACKET between the handshake and the first
/// packet. If StartService's registration on the device lags the
/// handshake, the first packet stops arriving "too early" and the
/// daemon answers; a hard refusal repeats the v0.3.2 death shape.
async fn afc_delay_probe(
    session: ProdSession,
    pairing: &PairingFile,
    addr: IpAddr,
) -> Result<ProdSession, i32> {
    let (session, res) = svc_start_service(session, AFC_SERVICE).await?;
    let (port, ssl) = match res {
        Ok(v) => v,
        Err(e) => {
            println!("[svc-afc-delay] StartService {AFC_SERVICE}: FAILED: {e}");
            return Ok(session);
        }
    };
    println!(
        "[svc-afc-delay] StartService {AFC_SERVICE}: ok (port {port}, {})",
        if ssl { "TLS" } else { "plaintext" }
    );
    let conn = match connect_service_measured(pairing, addr, port, ssl, &VARIANT_TLS_J).await {
        Ok(c) => c,
        Err(e) => {
            println!("[svc-afc-delay] connect: FAILED: {e}");
            return Ok(session);
        }
    };
    if let Some(n) = &conn.negotiated {
        println!("[svc-afc-delay] service TLS negotiated: {n}");
    }
    println!(
        "[svc-afc-delay] handshake complete; sleeping {}s before the first packet",
        DELAY_BEFORE_FIRST_PACKET.as_secs()
    );
    tokio::time::sleep(DELAY_BEFORE_FIRST_PACKET).await;
    let idev = Idevice::new(conn.stream, "eiliash");
    let mut afc = AfcClient::new(idev);
    match afc.get_file_info("PublicStaging").await {
        Ok(info) => {
            println!(
                "[svc-afc-delay] get_file_info(\"PublicStaging\") -> Ok(size = {}, blocks = {}, st_ifmt = {})",
                info.size, info.blocks, info.st_ifmt
            );
        }
        Err(e) => {
            println!("[svc-afc-delay] get_file_info(\"PublicStaging\") -> Err({e:?})");
        }
    }
    Ok(session)
}

/// [svc-afc-chain] (v0.3.4): a third, fresh AFC connection whose
/// handshake presents the full client chain — leaf + root —
/// instead of the leaf alone. VARIANT_TLS_JC differs from tls-j
/// in the single field `with_root`; provider, suites, SNI and
/// verifier are unchanged, and there is no delay: if the chain
/// shape is the input the service daemons were missing, the
/// first exchange is answered like the mock's; if the death
/// repeats verbatim, the chain cell is closed too.
async fn afc_chain_probe(
    session: ProdSession,
    pairing: &PairingFile,
    addr: IpAddr,
) -> Result<ProdSession, i32> {
    let (session, res) = svc_start_service(session, AFC_SERVICE).await?;
    let (port, ssl) = match res {
        Ok(v) => v,
        Err(e) => {
            println!("[svc-afc-chain] StartService {AFC_SERVICE}: FAILED: {e}");
            return Ok(session);
        }
    };
    println!(
        "[svc-afc-chain] StartService {AFC_SERVICE}: ok (port {port}, {})",
        if ssl { "TLS" } else { "plaintext" }
    );
    let conn = match connect_service_measured(pairing, addr, port, ssl, &VARIANT_TLS_JC).await {
        Ok(c) => c,
        Err(e) => {
            println!("[svc-afc-chain] connect: FAILED: {e}");
            return Ok(session);
        }
    };
    if let Some(n) = &conn.negotiated {
        println!("[svc-afc-chain] service TLS negotiated: {n}");
    }
    println!(
        "[svc-afc-chain] client chain: leaf+root (variant tls-jc, with_root=true; all other fields = tls-j)"
    );
    let idev = Idevice::new(conn.stream, "eiliash");
    let mut afc = AfcClient::new(idev);
    let alive = match afc.get_file_info("PublicStaging").await {
        Ok(info) => {
            println!(
                "[svc-afc-chain] get_file_info(\"PublicStaging\") -> Ok(size = {}, blocks = {}, st_ifmt = {})",
                info.size, info.blocks, info.st_ifmt
            );
            true
        }
        Err(e) => {
            println!("[svc-afc-chain] get_file_info(\"PublicStaging\") -> Err({e:?})");
            !afc_transport_dead(&e)
        }
    };
    if !alive {
        println!("[svc-afc-chain] connection dead after get_file_info; mk_dir skipped");
        return Ok(session);
    }
    match afc.mk_dir("PublicStaging").await {
        Ok(()) => println!("[svc-afc-chain] mk_dir(\"PublicStaging\") -> Ok"),
        Err(e) => println!("[svc-afc-chain] mk_dir(\"PublicStaging\") -> Err({e:?})"),
    }
    Ok(session)
}

/// [svc-afc13] (v0.3.5): a fourth, fresh AFC connection whose
/// handshake offers TLS 1.3 + 1.2 — VARIANT_TLS_K, tls-j in
/// every field except the protocol versions and the two added
/// TLS 1.3 software AES-GCM suites. No delay, leaf-only chain:
/// the single variable against [svc-afc] is the version on
/// offer. The negotiated line says which version the device
/// picked; the get_file_info Result says whether the connection
/// then lived.
async fn afc13_probe(
    session: ProdSession,
    pairing: &PairingFile,
    addr: IpAddr,
) -> Result<ProdSession, i32> {
    let (session, res) = svc_start_service(session, AFC_SERVICE).await?;
    let (port, ssl) = match res {
        Ok(v) => v,
        Err(e) => {
            println!("[svc-afc13] StartService {AFC_SERVICE}: FAILED: {e}");
            return Ok(session);
        }
    };
    println!(
        "[svc-afc13] StartService {AFC_SERVICE}: ok (port {port}, {})",
        if ssl { "TLS" } else { "plaintext" }
    );
    let conn = match connect_service_measured(pairing, addr, port, ssl, &VARIANT_TLS_K).await {
        Ok(c) => c,
        Err(e) => {
            println!("[svc-afc13] connect: FAILED: {e}");
            return Ok(session);
        }
    };
    if let Some(n) = &conn.negotiated {
        println!("[svc-afc13] service TLS negotiated: {n}");
    }
    println!(
        "[svc-afc13] client offers: TLS 1.3 + 1.2 (variant tls-k; software AES-GCM suites in both versions; all other fields = tls-j)"
    );
    let idev = Idevice::new(conn.stream, "eiliash");
    let mut afc = AfcClient::new(idev);
    let alive = match afc.get_file_info("PublicStaging").await {
        Ok(info) => {
            println!(
                "[svc-afc13] get_file_info(\"PublicStaging\") -> Ok(size = {}, blocks = {}, st_ifmt = {})",
                info.size, info.blocks, info.st_ifmt
            );
            true
        }
        Err(e) => {
            println!("[svc-afc13] get_file_info(\"PublicStaging\") -> Err({e:?})");
            !afc_transport_dead(&e)
        }
    };
    if !alive {
        println!("[svc-afc13] connection dead after get_file_info; mk_dir skipped");
        return Ok(session);
    }
    match afc.mk_dir("PublicStaging").await {
        Ok(()) => println!("[svc-afc13] mk_dir(\"PublicStaging\") -> Ok"),
        Err(e) => println!("[svc-afc13] mk_dir(\"PublicStaging\") -> Err({e:?})"),
    }
    Ok(session)
}

/// [svc-afc-fast] packet builder: byte-identical to what
/// idevice's AfcClient sends for a path-only operation (send_op,
/// and mk_dir's open-coded twin): a 40-byte header — magic
/// "CFA6LPAA", entire_len, header_payload_len, packet_num,
/// operation, all u64 LE — with the path bytes as the header
/// payload and no payload, so entire_len == header_payload_len.
fn afc_build_packet(packet_num: u64, operation: u64, path: &str) -> Vec<u8> {
    let header_len = 40u64 + path.len() as u64;
    let mut pkt = Vec::with_capacity(header_len as usize);
    pkt.extend_from_slice(b"CFA6LPAA");
    pkt.extend_from_slice(&header_len.to_le_bytes());
    pkt.extend_from_slice(&header_len.to_le_bytes());
    pkt.extend_from_slice(&packet_num.to_le_bytes());
    pkt.extend_from_slice(&operation.to_le_bytes());
    pkt.extend_from_slice(path.as_bytes());
    pkt
}

/// One AFC reply packet, read by hand in AfcPacket::read's shape.
struct AfcReply {
    operation: u64,
    packet_num: u64,
    header_payload: Vec<u8>,
    payload: Vec<u8>,
}

fn afc_read_reply(io: &mut (impl std::io::Read + std::io::Write)) -> Result<AfcReply, String> {
    let mut hdr = [0u8; 40];
    io.read_exact(&mut hdr).map_err(|e| format!("read header: {e}"))?;
    if &hdr[..8] != b"CFA6LPAA" {
        return Err(format!("bad magic: {:02x?}", &hdr[..8]));
    }
    let u64le = |b: &[u8]| u64::from_le_bytes(b.try_into().unwrap());
    let entire_len = u64le(&hdr[8..16]);
    let header_payload_len = u64le(&hdr[16..24]);
    let packet_num = u64le(&hdr[24..32]);
    let operation = u64le(&hdr[32..40]);
    if header_payload_len < 40 || entire_len < header_payload_len || entire_len > 16 * 1024 * 1024 {
        return Err(format!(
            "implausible lengths: entire_len = {entire_len}, header_payload_len = {header_payload_len}"
        ));
    }
    let mut header_payload = vec![0u8; (header_payload_len - 40) as usize];
    io.read_exact(&mut header_payload)
        .map_err(|e| format!("read header payload: {e}"))?;
    let mut payload = vec![0u8; (entire_len - header_payload_len) as usize];
    io.read_exact(&mut payload)
        .map_err(|e| format!("read payload: {e}"))?;
    Ok(AfcReply {
        operation,
        packet_num,
        header_payload,
        payload,
    })
}

/// AFC status code names, idevice's AfcError discriminants.
fn afc_status_name(code: u64) -> &'static str {
    match code {
        0 => "Success",
        1 => "UnknownError",
        2 => "OpHeaderInvalid",
        3 => "NoResources",
        4 => "ReadError",
        5 => "WriteError",
        6 => "UnknownPacketType",
        7 => "InvalidArg",
        8 => "ObjectNotFound",
        9 => "ObjectIsDir",
        10 => "PermDenied",
        11 => "ServiceNotConnected",
        12 => "OpTimeout",
        13 => "TooMuchData",
        14 => "EndOfData",
        15 => "OpNotSupported",
        16 => "ObjectExists",
        17 => "ObjectBusy",
        18 => "NoSpaceLeft",
        19 => "OpWouldBlock",
        20 => "IoError",
        21 => "OpInterrupted",
        22 => "OpInProgress",
        23 => "InternalError",
        30 => "MuxError",
        31 => "NoMem",
        32 => "NotEnoughData",
        33 => "DirNotEmpty",
        _ => "UnknownCode",
    }
}

/// Print one [svc-afc-fast] reply in idevice's reading
/// (AfcClient::read + get_file_info_raw): a Status packet
/// carries the device status code in its header payload; a
/// GetFileInfo reply carries the key/value attributes in its
/// payload. Either shape is a device answer — the connection
/// carried a full round-trip.
fn afc_fast_verdict(what: &str, reply: &AfcReply) {
    if reply.operation == AFC_OP_STATUS {
        if reply.header_payload.len() >= 8 {
            let code = u64::from_le_bytes(reply.header_payload[..8].try_into().unwrap());
            println!(
                "[svc-afc-fast] {what} -> device status reply: code {code} ({})",
                afc_status_name(code)
            );
        } else {
            println!(
                "[svc-afc-fast] {what} -> device status reply with a short header payload ({} bytes)",
                reply.header_payload.len()
            );
        }
    } else if reply.operation == AFC_OP_GET_FILE_INFO {
        let (mut size, mut blocks, mut ifmt) = (None, None, None);
        let strs: Vec<&[u8]> = reply
            .payload
            .split(|b| *b == 0)
            .filter(|s| !s.is_empty())
            .collect();
        for pair in strs.as_chunks::<2>().0 {
            let (k, v) = (
                String::from_utf8_lossy(pair[0]).into_owned(),
                String::from_utf8_lossy(pair[1]).into_owned(),
            );
            match k.as_str() {
                "st_size" => size = Some(v),
                "st_blocks" => blocks = Some(v),
                "st_ifmt" => ifmt = Some(v),
                _ => {}
            }
        }
        println!(
            "[svc-afc-fast] {what} -> device file-info reply: st_size = {}, st_blocks = {}, st_ifmt = {}",
            size.as_deref().unwrap_or("?"),
            blocks.as_deref().unwrap_or("?"),
            ifmt.as_deref().unwrap_or("?")
        );
    } else {
        println!(
            "[svc-afc-fast] {what} -> device reply: operation {}, packet_num {}, header_payload {} bytes, payload {} bytes",
            reply.operation,
            reply.packet_num,
            reply.header_payload.len(),
            reply.payload.len()
        );
    }
}

/// Drive a blocking rustls ClientConnection to handshake
/// completion over a std TcpStream — write_tls / read_tls /
/// process_new_packets by hand, the session path's shape
/// (diag::prod_open drives its upgrade the same way).
fn afc_fast_handshake(
    conn: &mut rustls::ClientConnection,
    sock: &mut StdTcpStream,
) -> Result<(), String> {
    while conn.is_handshaking() {
        while conn.wants_write() {
            conn.write_tls(&mut *sock)
                .map_err(|e| format!("write_tls: {e:?}"))?;
        }
        if conn.is_handshaking() {
            if !conn.wants_read() {
                return Err("handshake stalled: wants neither read nor write".to_string());
            }
            let n = conn
                .read_tls(&mut *sock)
                .map_err(|e| format!("read_tls: {e:?}"))?;
            if n == 0 {
                return Err("EOF during handshake".to_string());
            }
            conn.process_new_packets()
                .map_err(|e| format!("process_new_packets: {e:?}"))?;
        }
    }
    while conn.wants_write() {
        conn.write_tls(&mut *sock)
            .map_err(|e| format!("write_tls (post-handshake): {e:?}"))?;
    }
    Ok(())
}

/// The timed [svc-afc-fast] exchange on an already-connected
/// blocking stream: the prebuilt packet goes out in the first
/// call after the handshake (t3), one reply is read back (t4).
/// A live reply is followed by a hand-built mk_dir
/// (packet_num 1) on the same connection.
fn afc_fast_run(io: &mut (impl std::io::Read + std::io::Write), pkt: &[u8], t0: Instant, t2: Duration) {
    match io.write_all(pkt).and_then(|()| io.flush()) {
        Ok(()) => {
            let t3 = t0.elapsed();
            println!(
                "[svc-afc-fast] t3 (+{} ms): first packet written ({} bytes); handshake->write gap {} ms",
                t3.as_millis(),
                pkt.len(),
                (t3 - t2).as_millis()
            );
        }
        Err(e) => {
            println!(
                "[svc-afc-fast] t3 (+{} ms): first packet write FAILED: {e}",
                t0.elapsed().as_millis()
            );
            return;
        }
    }
    let reply = match afc_read_reply(io) {
        Ok(r) => {
            println!(
                "[svc-afc-fast] t4 (+{} ms): first reply read (operation {}, packet_num {})",
                t0.elapsed().as_millis(),
                r.operation,
                r.packet_num
            );
            r
        }
        Err(e) => {
            println!(
                "[svc-afc-fast] t4 (+{} ms): first read FAILED: {e}",
                t0.elapsed().as_millis()
            );
            println!("[svc-afc-fast] connection dead after the first packet");
            return;
        }
    };
    afc_fast_verdict("get_file_info(\"PublicStaging\")", &reply);
    let pkt2 = afc_build_packet(1, AFC_OP_MAKE_DIR, "PublicStaging");
    match io.write_all(&pkt2).and_then(|()| io.flush()) {
        Ok(()) => {}
        Err(e) => {
            println!("[svc-afc-fast] mk_dir(\"PublicStaging\") write FAILED: {e}");
            return;
        }
    }
    match afc_read_reply(io) {
        Ok(r) => afc_fast_verdict("mk_dir(\"PublicStaging\")", &r),
        Err(e) => println!("[svc-afc-fast] mk_dir(\"PublicStaging\") read FAILED: {e}"),
    }
}

/// [svc-afc-fast] (v0.3.6): the deadline measurement. Everything
/// that can be prepared ahead of time is — the first packet is
/// fully built, and the TLS config + ClientConnection object are
/// constructed — BEFORE t0 starts the clock on the connect, so
/// the printed handshake->write gap is the wire path alone, on
/// the blocking stack the session connection lives on. No tokio,
/// no AfcClient.
async fn afc_fast_probe(
    session: ProdSession,
    pairing: &PairingFile,
    addr: IpAddr,
) -> Result<ProdSession, i32> {
    let (session, res) = svc_start_service(session, AFC_SERVICE).await?;
    let (port, ssl) = match res {
        Ok(v) => v,
        Err(e) => {
            println!("[svc-afc-fast] StartService {AFC_SERVICE}: FAILED: {e}");
            return Ok(session);
        }
    };
    println!(
        "[svc-afc-fast] StartService {AFC_SERVICE}: ok (port {port}, {})",
        if ssl { "TLS" } else { "plaintext" }
    );
    let pkt = afc_build_packet(0, AFC_OP_GET_FILE_INFO, "PublicStaging");
    println!(
        "[svc-afc-fast] first packet prebuilt before connect: get_file_info(\"PublicStaging\"), {} bytes, packet_num 0",
        pkt.len()
    );
    // The TLS stack is also built before the clock starts.
    let mut tls_conn: Option<rustls::ClientConnection> = None;
    if ssl {
        let config = match build_config(pairing, &VARIANT_TLS_J) {
            Ok(c) => Arc::new(c),
            Err(e) => {
                println!("[svc-afc-fast] TLS config: FAILED: {e}");
                return Ok(session);
            }
        };
        let server_name = match rustls::pki_types::ServerName::try_from("Device") {
            Ok(n) => n,
            Err(e) => {
                println!("[svc-afc-fast] server name: FAILED: {e:?}");
                return Ok(session);
            }
        };
        match rustls::ClientConnection::new(config, server_name) {
            Ok(c) => tls_conn = Some(c),
            Err(e) => {
                println!("[svc-afc-fast] client connection: FAILED: {e:?}");
                return Ok(session);
            }
        }
    }
    let t0 = Instant::now();
    println!("[svc-afc-fast] t0 (+0 ms): connect start");
    let mut sock = match StdTcpStream::connect_timeout(&(addr, port).into(), CONNECT_TIMEOUT) {
        Ok(s) => s,
        Err(e) => {
            println!(
                "[svc-afc-fast] t1 (+{} ms): TCP connect FAILED: {e}",
                t0.elapsed().as_millis()
            );
            return Ok(session);
        }
    };
    let t1 = t0.elapsed();
    println!("[svc-afc-fast] t1 (+{} ms): TCP connected", t1.as_millis());
    let _ = sock.set_read_timeout(Some(FAST_IO_TIMEOUT));
    let _ = sock.set_write_timeout(Some(FAST_IO_TIMEOUT));
    if let Some(mut conn) = tls_conn {
        if let Err(e) = afc_fast_handshake(&mut conn, &mut sock) {
            println!(
                "[svc-afc-fast] t2 (+{} ms): TLS handshake FAILED: {e}",
                t0.elapsed().as_millis()
            );
            return Ok(session);
        }
        let t2 = t0.elapsed();
        println!(
            "[svc-afc-fast] t2 (+{} ms): TLS handshake complete (version {:?}, cipher {:?})",
            t2.as_millis(),
            conn.protocol_version(),
            conn.negotiated_cipher_suite()
        );
        let mut stream = rustls::Stream::new(&mut conn, &mut sock);
        afc_fast_run(&mut stream, &pkt, t0, t2);
    } else {
        println!(
            "[svc-afc-fast] t2 (+{} ms): plaintext service (no TLS handshake)",
            t1.as_millis()
        );
        afc_fast_run(&mut sock, &pkt, t0, t1);
    }
    Ok(session)
}

/// [svc-syslog]: com.apple.syslog_relay pushes its stream without
/// being asked, so one timed read is the whole measurement: bytes
/// arriving means a service connection carried application data
/// end-to-end. Runs in whichever shape StartService dictates —
/// plaintext is the interesting one (the first non-TLS service
/// connection this probe has ever made); the TLS shape is labeled
/// as such.
async fn syslog_probe(
    session: ProdSession,
    pairing: &PairingFile,
    addr: IpAddr,
) -> Result<ProdSession, i32> {
    let (session, res) = svc_start_service(session, SYSLOG_SERVICE).await?;
    let (port, ssl) = match res {
        Ok(v) => v,
        Err(e) => {
            println!("[svc-syslog] StartService {SYSLOG_SERVICE}: FAILED: {e}");
            return Ok(session);
        }
    };
    println!(
        "[svc-syslog] StartService {SYSLOG_SERVICE}: ok (port {port}, {})",
        if ssl { "TLS" } else { "plaintext" }
    );
    let conn = match connect_service_measured(pairing, addr, port, ssl, &VARIANT_TLS_J).await {
        Ok(c) => c,
        Err(e) => {
            println!("[svc-syslog] connect: FAILED: {e}");
            return Ok(session);
        }
    };
    if let Some(n) = &conn.negotiated {
        println!("[svc-syslog] service TLS negotiated: {n}");
    }
    let shape = if ssl { "TLS" } else { "plaintext" };
    let mut stream = conn.stream;
    let mut buf = vec![0u8; SYSLOG_READ_MAX];
    match tokio::time::timeout(SYSLOG_READ_TIMEOUT, stream.read(&mut buf)).await {
        Ok(Ok(0)) => println!("[svc-syslog] read ({shape}): 0 bytes (peer closed)"),
        Ok(Ok(n)) => {
            let head = String::from_utf8_lossy(&buf[..n.min(64)])
                .replace('\r', "\\r")
                .replace('\n', "\\n");
            println!("[svc-syslog] read ({shape}): {n} bytes, first bytes: {head}");
        }
        Ok(Err(e)) => println!("[svc-syslog] read ({shape}): FAILED: {e}"),
        Err(_) => println!(
            "[svc-syslog] read ({shape}): 0 bytes ({}s timeout, nothing pushed)",
            SYSLOG_READ_TIMEOUT.as_secs()
        ),
    }
    Ok(session)
}

/// [svc-session]: after both service connections lived (and died)
/// next to it, is the Phase 1 session still served inside its TLS?
async fn session_check(session: ProdSession) -> Result<ProdSession, i32> {
    let joined = tokio::task::spawn_blocking(move || {
        let mut s = session;
        let mut g = Dictionary::new();
        g.insert("Label".to_string(), Value::String("eiliash".to_string()));
        g.insert("Request".to_string(), Value::String("GetValue".to_string()));
        g.insert("Key".to_string(), Value::String("ProductType".to_string()));
        let r = s.request(&g);
        (s, r)
    })
    .await;
    let (session, res) = match joined {
        Ok(v) => v,
        Err(e) => {
            println!("[svc-session] internal error: blocking task failed: {e:?}");
            return Err(70);
        }
    };
    match res {
        Ok(resp) => {
            if let Some(e) = resp.get("Error") {
                println!("[svc-session] GetValue ProductType -> device replied Error {e:?}");
            } else {
                println!(
                    "[svc-session] GetValue ProductType -> Ok(Value = {:?})",
                    resp.get("Value")
                );
            }
        }
        Err(e) => println!("[svc-session] GetValue ProductType -> FAILED: {e}"),
    }
    Ok(session)
}

pub(crate) async fn run_svcprobe(pairing: &PairingFile, addr: IpAddr, port: u16) -> i32 {
    println!("[svcprobe] measurement only (v0.3.11): session, then [svc-afc] (+[svc-cert]) / [svc-proxy] / [svc-afc-delay] / [svc-afc-chain] / [svc-afc13] / [svc-afc-fast] / [svc-syslog] / [svc-session]; a failed probe is data, not an abort");

    // Step 1: the Phase 1 session, install's [1/5] path verbatim
    // (prod_open prints the [1/5] line itself, SessionID included).
    // Only a failure here returns a nonzero code.
    let pairing_owned = pairing.clone();
    let joined = tokio::task::spawn_blocking(move || {
        prod_open(addr, port, &pairing_owned, Phase1Mode::Install)
    })
    .await;
    let session = match joined {
        Ok(Ok(s)) => s,
        Ok(Err(code)) => return code,
        Err(e) => {
            println!("[svcprobe] session: FAILED: internal error: blocking task failed: {e:?}");
            return 70;
        }
    };

    let session = match afc_probe(session, pairing, addr).await {
        Ok(s) => s,
        Err(code) => return code,
    };
    let session = match proxy_probe(session, pairing, addr).await {
        Ok(s) => s,
        Err(code) => return code,
    };
    let session = match afc_delay_probe(session, pairing, addr).await {
        Ok(s) => s,
        Err(code) => return code,
    };
    let session = match afc_chain_probe(session, pairing, addr).await {
        Ok(s) => s,
        Err(code) => return code,
    };
    let session = match afc13_probe(session, pairing, addr).await {
        Ok(s) => s,
        Err(code) => return code,
    };
    let session = match afc_fast_probe(session, pairing, addr).await {
        Ok(s) => s,
        Err(code) => return code,
    };
    let session = match syslog_probe(session, pairing, addr).await {
        Ok(s) => s,
        Err(code) => return code,
    };
    match session_check(session).await {
        Ok(_) => {}
        Err(code) => return code,
    }
    println!("SVCPROBE DONE");
    0
}
