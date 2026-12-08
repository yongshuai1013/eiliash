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

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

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
    println!("[svcprobe] measurement only (v0.3.5): session, then [svc-afc] (+[svc-cert]) / [svc-proxy] / [svc-afc-delay] / [svc-afc-chain] / [svc-afc13] / [svc-syslog] / [svc-session]; a failed probe is data, not an abort");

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
