//! `probe --diag`: measurement mode specified by STARTSESSION-DESK §6.
//!
//! The default `probe` path is untouched. Diag runs three phases:
//!   A. the idevice path again, but with idevice's own tracing subscriber
//!      switched on (its send_plist/read_plist debug! the full XML both
//!      ways) and errors printed as Debug so the io kind shows;
//!   B. a hand-written plaintext segment on a raw TcpStream — QueryType,
//!      GetValue(ProductVersion), StartSession in CarkitProbe's proven
//!      shape, each packet written as ONE combined length+body write
//!      (idevice writes in pieces; this is the control), every read()
//!      logged with sequence number, byte count / error kind, and the
//!      elapsed milliseconds since connect;
//!   C. only if B completes: TLS upgrades with A/B switches — baseline
//!      (idevice's shape) on B's own connection, then (a) TLS 1.2 only,
//!      (b) client chain leaf+root, (c) no SNI — each on a fresh
//!      connection that re-runs the plaintext segment quietly.
//!
//! Output split: tracing goes to stderr (filter = $EILIASH_LOG, default
//! "debug", ANSI off); diag's own lines go to stdout.

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use idevice::pairing_file::PairingFile;
use idevice::provider::TcpProvider;
use idevice::services::lockdown::LockdownClient;
use idevice::IdeviceService;
use plist::{Dictionary, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::Args;

const PORT: u16 = 62078;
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
struct Variant {
    tag: &'static str,
    desc: &'static str,
    tls12_only: bool,
    with_root: bool,
    no_sni: bool,
}

const VARIANTS: [Variant; 4] = [
    Variant { tag: "tls-0", desc: "baseline = idevice shape (leaf chain, SNI 'Device', TLS 1.2+1.3)", tls12_only: false, with_root: false, no_sni: false },
    Variant { tag: "tls-a", desc: "switch (a): TLS 1.2 only", tls12_only: true, with_root: false, no_sni: false },
    Variant { tag: "tls-b", desc: "switch (b): client chain = leaf + root", tls12_only: false, with_root: true, no_sni: false },
    Variant { tag: "tls-c", desc: "switch (c): no SNI (IP-literal server name)", tls12_only: false, with_root: false, no_sni: true },
];

fn build_config(pairing: &PairingFile, v: &Variant) -> Result<rustls::ClientConfig, String> {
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
    let builder = if v.tls12_only {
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

use rustls::pki_types::pem::PemObject;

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
    match timeout(STEP_TIMEOUT, connector.connect(server_name, stream)).await {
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
    }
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
    let stream = match timeout(CONNECT_TIMEOUT, TcpStream::connect((args.addr, PORT))).await {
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
    println!("[seg] connect {}:{}: ok at +{} ms", args.addr, PORT, conn.ms());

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

pub async fn run(args: &Args) -> i32 {
    init_tracing();
    println!("== eiliash probe --diag: measurement mode (STARTSESSION-DESK §6) ==");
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

    println!("-- diag phase A: idevice path (connect + start_session), tracing on, Debug errors --");
    let provider = TcpProvider {
        addr: args.addr,
        scope_id: None,
        pairing_file: pairing.clone(),
        label: "eiliash".to_string(),
    };
    let mut a_ok = false;
    match timeout(STEP_TIMEOUT, LockdownClient::connect(&provider)).await {
        Ok(Ok(mut lc)) => {
            println!("[diag A] idevice connect: ok");
            match timeout(STEP_TIMEOUT, lc.start_session(&pairing)).await {
                Ok(Ok(_)) => {
                    println!("[diag A] idevice start_session: ok");
                    a_ok = true;
                }
                Ok(Err(e)) => println!("[diag A] idevice start_session: FAILED: {e:?}"),
                Err(_) => println!("[diag A] idevice start_session: TIMED OUT"),
            }
        }
        Ok(Err(e)) => println!("[diag A] idevice connect: FAILED: {e:?}"),
        Err(_) => println!("[diag A] idevice connect: TIMED OUT"),
    }
    let a_str = if a_ok { "ok" } else { "FAILED" };

    println!("-- diag phase B: hand-written plaintext segment (single combined writes, per-read log) --");
    let conn = match manual_segment(args, &pairing, true).await {
        Ok(c) => c,
        Err(d) => {
            println!("DIAG: plaintext segment DIED at [{}]: {}", d.stage, d.detail);
            println!("DIAG SUMMARY: idevice-path={a_str}, plaintext=DIED at [{}]", d.stage);
            return if d.stage == "connect" { 3 } else { 4 };
        }
    };
    println!("[seg] plaintext segment COMPLETE: StartSession accepted, EnableSessionSSL = true");

    println!("-- diag phase C: TLS A/B (baseline on phase B's connection; a/b/c on fresh connections) --");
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
    println!(
        "DIAG SUMMARY: idevice-path={a_str}, plaintext=ok, {}",
        results.join(", ")
    );
    if baseline_ok {
        0
    } else {
        6
    }
}
