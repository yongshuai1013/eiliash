//! Phase 2 (`install`, v0.3.0): the real install chain on top of the
//! Phase 1 session (diag::prod_open, software AES-GCM TLS):
//!   [1/5] Phase 1 session (connect -> StartSession -> TLS upgrade)
//!   [2/5] StartService "com.apple.afc" inside the session -> port
//!   [3/5] AFC on a fresh connection: ensure PublicStaging, upload
//!         the IPA, verify the remote size via GetFileInfo
//!   [4/5] StartService "com.apple.mobile.installation_proxy" ->
//!         fresh connection, Install command, stream the status
//!         replies until Status "Complete"
//!   [5/5] INSTALL OK
//!
//! AFC uses the idevice crate's AfcClient over an Idevice built from
//! our own tokio TcpStream (Idevice::new takes any Box<dyn ReadWrite>;
//! the service connections are independent, they never touch idevice's
//! lockdown/usbmux flow or its TLS). The instproxy message loop is
//! hand-rolled on the service stream because idevice's
//! send_plist/read_plist are not pub and InstallationProxyClient's
//! progress callback exposes only PercentComplete — this loop needs
//! the Status strings and the raw Error field. Its framing is byte-
//! identical to idevice's: u32 BE length + XML plist.
//!
//! v0.3.1: service-layer TLS. The v0.3.0 field run showed the real
//! device answering StartService with EnableServiceSSL=true (for AFC,
//! and installation_proxy is expected to match): on this device the
//! service connections are TLS too, with the same identity as the
//! lockdown session. When a service asks for SSL, connect_service
//! runs a TLS client handshake first — the config is diag's
//! build_config(pairing, &VARIANT_TLS_J), byte-identical to the
//! lockdown upgrade (software AES-GCM provider, pairing identity,
//! NoVerify); no default-provider config is ever constructed.
//! idevice's ReadWrite is tokio-shaped (AsyncRead + AsyncWrite), so
//! the TLS side is tokio-rustls over the TcpStream, whose TlsStream
//! satisfies the ReadWrite blanket impl like the plain stream does.
//!
//! Exit codes: 2 pairing/local IPA, 3 connect, 4 session/TLS,
//! 5 StartService, 6 AFC, 7 installation_proxy.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use idevice::afc::opcode::AfcFopenMode;
use idevice::afc::AfcClient;
use idevice::pairing_file::PairingFile;
use idevice::{Idevice, ReadWrite};
use plist::{Dictionary, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::diag::{build_config, prod_open, Phase1Mode, ProdSession, VARIANT_TLS_J};

const AFC_SERVICE: &str = "com.apple.afc";
const INSTPROXY_SERVICE: &str = "com.apple.mobile.installation_proxy";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// StartService on the blocking session thread; the session comes
/// back out for the next stage. Ok((port, ssl)) or the exit code.
async fn start_service(
    session: ProdSession,
    service: &'static str,
    step: &str,
) -> Result<(ProdSession, u16, bool), i32> {
    let joined = tokio::task::spawn_blocking(move || {
        let mut s = session;
        let r = s.start_service(service);
        (s, r)
    })
    .await;
    let (session, res) = match joined {
        Ok(v) => v,
        Err(e) => {
            println!("{step} StartService {service}: FAILED: internal error: blocking task failed: {e:?}");
            return Err(70);
        }
    };
    match res {
        Ok((port, ssl)) => {
            if ssl {
                println!("{step} StartService {service}: ok (port {port}, TLS)");
            } else {
                println!("{step} StartService {service}: ok (port {port})");
            }
            Ok((session, port, ssl))
        }
        Err(e) => {
            println!("{step} StartService {service}: FAILED: {e}");
            Err(5)
        }
    }
}

/// Fresh connection to a service port. When the device asked for
/// SSL (EnableServiceSSL), the TLS client handshake runs before any
/// protocol byte, with the lockdown upgrade's exact config
/// (build_config + VARIANT_TLS_J: software AES-GCM provider,
/// pairing client identity, NoVerify) and its server name.
async fn connect_service(
    pairing: &PairingFile,
    addr: IpAddr,
    port: u16,
    ssl: bool,
) -> Result<Box<dyn ReadWrite>, String> {
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((addr, port)))
        .await
        .map_err(|_| format!("connect {addr}:{port}: timed out"))?
        .map_err(|e| format!("connect {addr}:{port}: {e}"))?;
    if !ssl {
        return Ok(Box::new(stream));
    }
    let config = build_config(pairing, &VARIANT_TLS_J).map_err(|e| format!("TLS config: {e}"))?;
    let connector = TlsConnector::from(Arc::new(config));
    let server_name = rustls::pki_types::ServerName::try_from("Device")
        .map_err(|e| format!("server name: {e:?}"))?;
    let tls = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, stream))
        .await
        .map_err(|_| format!("TLS handshake {addr}:{port}: timed out"))?
        .map_err(|e| format!("TLS handshake {addr}:{port}: {e}"))?;
    Ok(Box::new(tls))
}

/// [3/5]: AFC upload of the IPA into PublicStaging + size verify.
async fn afc_upload(
    pairing: &PairingFile,
    addr: IpAddr,
    port: u16,
    ssl: bool,
    file_name: &str,
    bytes: &[u8],
) -> Result<(), i32> {
    let run = async {
        let stream = connect_service(pairing, addr, port, ssl).await?;
        let idev = Idevice::new(stream, "eiliash");
        let mut afc = AfcClient::new(idev);
        // Mirror idevice's own ensure_public_staging: stat first,
        // create only when the stat fails.
        if afc.get_file_info("PublicStaging").await.is_err() {
            afc.mk_dir("PublicStaging")
                .await
                .map_err(|e| format!("make PublicStaging: {e:?}"))?;
        }
        let remote = format!("PublicStaging/{file_name}");
        let mut fd = afc
            .open(&remote, AfcFopenMode::WrOnly)
            .await
            .map_err(|e| format!("open {remote}: {e:?}"))?;
        let written = fd.write_entire(bytes).await;
        let closed = fd.close().await;
        written.map_err(|e| format!("write {remote}: {e:?}"))?;
        closed.map_err(|e| format!("close {remote}: {e:?}"))?;
        let info = afc
            .get_file_info(&remote)
            .await
            .map_err(|e| format!("get file info {remote}: {e:?}"))?;
        if info.size as u64 != bytes.len() as u64 {
            return Err(format!(
                "size mismatch for {remote}: device reports {}, local IPA is {}",
                info.size,
                bytes.len()
            ));
        }
        Ok::<(), String>(())
    };
    match run.await {
        Ok(()) => {
            println!(
                "[3/5] AFC upload: ok (PublicStaging/{file_name}, {} bytes, remote size verified)",
                bytes.len()
            );
            Ok(())
        }
        Err(e) => {
            println!("[3/5] AFC upload: FAILED: {e}");
            Err(6)
        }
    }
}

pub(crate) async fn send_dict<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    dict: &Dictionary,
) -> Result<(), String> {
    let mut buf = Vec::new();
    Value::Dictionary(dict.clone())
        .to_writer_xml(&mut buf)
        .map_err(|e| format!("serialize plist: {e}"))?;
    let len = u32::try_from(buf.len()).map_err(|_| "plist too large".to_string())?;
    stream
        .write_all(&len.to_be_bytes())
        .await
        .map_err(|e| format!("write: {e}"))?;
    stream
        .write_all(&buf)
        .await
        .map_err(|e| format!("write: {e}"))?;
    stream.flush().await.map_err(|e| format!("flush: {e}"))?;
    Ok(())
}

pub(crate) async fn recv_dict<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<Dictionary, String> {
    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .await
        .map_err(|e| format!("read: {e}"))?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len > 64 * 1024 * 1024 {
        return Err(format!("implausible plist length {len}"));
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|e| format!("read: {e}"))?;
    match plist::from_bytes(&buf).map_err(|e| format!("parse plist: {e}"))? {
        Value::Dictionary(d) => Ok(d),
        other => Err(format!("expected dictionary, got {other:?}")),
    }
}

/// [4/5] second half: the Install command and its status stream.
/// One loop for both shapes: `stream` is the plaintext TcpStream or
/// the TLS stream, whichever connect_service produced.
async fn instproxy_install(
    pairing: &PairingFile,
    addr: IpAddr,
    port: u16,
    ssl: bool,
    remote_path: &str,
) -> Result<(), i32> {
    let run = async {
        let mut stream = connect_service(pairing, addr, port, ssl).await?;
        let mut options = Dictionary::new();
        options.insert(
            "PackageType".to_string(),
            Value::String("Developer".to_string()),
        );
        let mut cmd = Dictionary::new();
        cmd.insert("Command".to_string(), Value::String("Install".to_string()));
        cmd.insert(
            "PackagePath".to_string(),
            Value::String(remote_path.to_string()),
        );
        cmd.insert("ClientOptions".to_string(), Value::Dictionary(options));
        send_dict(&mut stream, &cmd).await?;
        loop {
            let resp = recv_dict(&mut stream)
                .await
                .map_err(|e| format!("{e} (before Status Complete)"))?;
            if let Some(err) = resp.get("Error") {
                let desc = resp
                    .get("ErrorDescription")
                    .and_then(|v| v.as_string())
                    .map(|d| format!(" ({d})"))
                    .unwrap_or_default();
                return Err(format!("device replied Error {err:?}{desc}"));
            }
            let pct = resp.get("PercentComplete").and_then(|v| v.as_unsigned_integer());
            let status = resp.get("Status").and_then(|v| v.as_string());
            let mut parts: Vec<String> = Vec::new();
            if let Some(p) = pct {
                parts.push(format!("PercentComplete = {p}"));
            }
            if let Some(s) = status {
                parts.push(format!("Status = {s}"));
            }
            if !parts.is_empty() {
                println!("  [install] {}", parts.join(", "));
            }
            if status == Some("Complete") {
                return Ok(());
            }
        }
    };
    match run.await {
        Ok(()) => Ok(()),
        Err(e) => {
            println!("[4/5] install: FAILED: {e}");
            Err(7)
        }
    }
}

pub(crate) async fn run_install(
    pairing: &PairingFile,
    addr: IpAddr,
    port: u16,
    ipa_path: &Path,
) -> i32 {
    let file_name = match ipa_path.file_name().and_then(|n| n.to_str()) {
        Some(n) if !n.is_empty() => n.to_string(),
        _ => {
            println!("[install] bad --ipa path: {}", ipa_path.display());
            return 64;
        }
    };
    let bytes = match std::fs::read(ipa_path) {
        Ok(b) => b,
        Err(e) => {
            println!("[install] cannot read IPA {}: {e}", ipa_path.display());
            return 2;
        }
    };

    // [1/5] Phase 1 session (blocking wire shape, as the probe).
    let pairing_owned = pairing.clone();
    let joined = tokio::task::spawn_blocking(move || {
        prod_open(addr, port, &pairing_owned, Phase1Mode::Install)
    })
    .await;
    let session = match joined {
        Ok(Ok(s)) => s,
        Ok(Err(code)) => return code,
        Err(e) => {
            println!("[1/5] session: FAILED: internal error: blocking task failed: {e:?}");
            return 70;
        }
    };

    // [2/5] AFC service.
    let (session, afc_port, afc_ssl) = match start_service(session, AFC_SERVICE, "[2/5]").await {
        Ok(v) => v,
        Err(code) => return code,
    };

    // [3/5] Upload.
    if let Err(code) = afc_upload(pairing, addr, afc_port, afc_ssl, &file_name, &bytes).await {
        return code;
    }

    // [4/5] installation_proxy service + Install.
    let (_session, proxy_port, proxy_ssl) =
        match start_service(session, INSTPROXY_SERVICE, "[4/5]").await {
            Ok(v) => v,
            Err(code) => return code,
        };
    let remote = format!("PublicStaging/{file_name}");
    if let Err(code) = instproxy_install(pairing, addr, proxy_port, proxy_ssl, &remote).await {
        return code;
    }

    println!("[5/5] INSTALL OK: {file_name} ({} bytes)", bytes.len());
    0
}
