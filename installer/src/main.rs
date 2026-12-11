//! eiliash — our own installer shell.
//!
//! Phase 1 (`probe`): the classic-lockdown connection ladder against the
//! device itself, reached through LocalDevVPN's loopback (10.7.0.1):
//!   1. read the classic pairing file
//!   2. TCP connect to lockdownd (port 62078)
//!   3. StartSession (plaintext), then upgrade the same connection to
//!      TLS — since v0.2.0 with the software AES-GCM provider
//!      (crate::swgcm via diag::prod_attempt, the tls-j shape proven
//!      against the real lockdownd; ring's AES hardware path computes
//!      garbage inside iSH, TLS-DESK §10/§11)
//!   4. session check inside TLS (GetValue): the plaintext session
//!      stays bound to the connection across the upgrade (a second
//!      StartSession is refused, Error "SessionActive"; since v0.2.1)
//! Each rung prints its own line and has its own exit code, so a field run
//! says exactly which rung it died on. This file is only the shell:
//! arguments, timeouts, reporting; the wire work is diag::prod_attempt.
//!
//! Phase 2 (`install`, v0.3.0): on top of the Phase 1 session —
//! StartService com.apple.afc, upload the IPA into PublicStaging over
//! AFC, then StartService com.apple.mobile.installation_proxy and
//! stream its Install until Status "Complete" (install.rs). Steps
//! print [1/5]..[5/5], each with its own exit code. Since v0.3.1 the
//! service connections honour EnableServiceSSL: the real device asks
//! for TLS there too, so they handshake with the lockdown upgrade's
//! own config (software AES-GCM) before speaking AFC / instproxy.
//!
//! `pair` (v0.3.7; v0.3.8 fallback key-fetch chain, --base-pairing,
//! faster key generation): mint a brand-new pairing record over the
//! plaintext lockdown Pair ceremony (pair.rs) — the discriminator for
//! the Phase 2 service-connection deaths: re-running svcprobe against
//! a fresh record separates "our client stack" from "the record we
//! carried".
//!
//! `--log <file>` (v0.1.4) tees all output (stdout + stderr) to a file at
//! fd level, so a field run can be handed over as one file; `--diag`
//! without `--log` defaults to ~/eiliash-diag.log.

use std::io::Write as _;
use std::net::IpAddr;
use std::path::PathBuf;

use idevice::pairing_file::PairingFile;

mod diag;
mod install;
mod kat;
mod pair;
mod svcprobe;
mod swgcm;

const DEFAULT_ADDR: &str = "10.7.0.1";
const DEFAULT_SERVICE: &str = "com.apple.mobile.installation_proxy";

const USAGE: &str = "usage: eiliash probe --pairing <file.plist> [--addr <ip>] [--port <n>] [--service <name>] [--diag] [--log <file>]\n       eiliash install --pairing <file.plist> --ipa <path> [--addr <ip>] [--port <n>] [--log <file>]\n       eiliash pair --out <file.plist> [--base-pairing <file.plist>] [--addr <ip>] [--port <n>]\n       eiliash kat";

fn usage() -> ! {
    eprintln!("{USAGE}");
    std::process::exit(64);
}

fn print_help() -> ! {
    println!("{USAGE}");
    println!();
    println!("  --diag        measurement mode (see diag.rs); also writes the full");
    println!("                output to a log file (default ~/eiliash-diag.log)");
    println!("  --log <file>  also write all output (stdout + stderr, byte-identical");
    println!("                to the terminal) to <file>, for handing a run over");
    println!("  --port <n>    target port (default 62078)");
    println!("  --help        this text");
    println!();
    println!("eiliash install --pairing <file.plist> --ipa <path> [--addr <ip>] [--port <n>]");
    println!("                install an IPA over the Phase 1 session (AFC upload");
    println!("                into PublicStaging, then installation_proxy Install)");
    println!("eiliash pair --out <file.plist> [--base-pairing <file.plist>] [--addr <ip>] [--port <n>]");
    println!("                mint a brand-new pairing record over the plaintext");
    println!("                lockdown Pair ceremony and save it (--out must not exist);");
    println!("                --base-pairing lends an existing record to the key-fetch");
    println!("                fallback chain (its DeviceCertificate, its session)");
    println!("eiliash kat     crypto known-answer self-test (no network, no pairing)");
    std::process::exit(0);
}

pub(crate) struct Args {
    pairing: PathBuf,
    addr: IpAddr,
    port: u16,
    // Explicit --service: probe continues past Phase 1 into the
    // svcprobe measurement (StartService + service-connection TLS +
    // first read; first section is com.apple.afc).
    service: String,
    service_explicit: bool,
    diag: bool,
    // Recorded for completeness; the tee itself is installed from the
    // raw-argv scan (scan_log_setting) before parse_args runs.
    #[allow(dead_code)]
    log: Option<PathBuf>,
}

fn parse_args() -> Args {
    let argv: Vec<String> = std::env::args().collect();
    if argv.len() < 2 || argv[1] != "probe" {
        usage();
    }
    let mut pairing: Option<PathBuf> = None;
    let mut addr: IpAddr = DEFAULT_ADDR.parse().unwrap();
    let mut port: u16 = 62078;
    let mut service = DEFAULT_SERVICE.to_string();
    let mut service_explicit = false;
    let mut diag = false;
    let mut log: Option<PathBuf> = None;
    let mut i = 2;
    while i < argv.len() {
        match argv[i].as_str() {
            "--pairing" => {
                i += 1;
                pairing = Some(PathBuf::from(argv.get(i).unwrap_or_else(|| usage())));
            }
            "--addr" => {
                i += 1;
                addr = argv
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage());
            }
            "--port" => {
                i += 1;
                port = argv
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage());
            }
            "--service" => {
                i += 1;
                service = argv.get(i).unwrap_or_else(|| usage()).clone();
                service_explicit = true;
            }
            "--diag" => {
                diag = true;
            }
            "--log" => {
                i += 1;
                log = Some(PathBuf::from(argv.get(i).unwrap_or_else(|| usage())));
            }
            "--help" | "-h" => print_help(),
            _ => usage(),
        }
        i += 1;
    }
    Args {
        pairing: pairing.unwrap_or_else(|| usage()),
        addr,
        port,
        service,
        service_explicit,
        diag,
        log,
    }
}

// ---------------------------------------------------------------------------
// Log tee (v0.1.4): fd-level tee of stdout and stderr into a log file.
// Each stream gets a pipe + a drain thread; fd 1/2 are dup2'ed onto the
// pipe write ends, and the drain copies every chunk to the original fd
// (the terminal) and to the shared log file. The capture is therefore
// byte-identical to what the terminal sees — diag lines (stdout), the
// tracing subscriber and panic messages (stderr) included — and no
// output content is added or changed. The decision (which file, or off)
// is scanned from raw argv before parse_args runs, so even a usage
// error lands in the log; parse_args stays the authority on validity.

mod tee {
    use std::fs::File;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;

    pub struct Tee {
        pub path: PathBuf,
        // (stream fd, saved dup of its original target) per stream.
        saved: Vec<(i32, i32)>,
        drains: Vec<JoinHandle<()>>,
    }

    fn write_all_fd(fd: i32, mut chunk: &[u8]) {
        while !chunk.is_empty() {
            let n = unsafe { libc::write(fd, chunk.as_ptr() as *const libc::c_void, chunk.len()) };
            if n <= 0 {
                return;
            }
            chunk = &chunk[n as usize..];
        }
    }

    pub fn install(path: &Path) -> Option<Tee> {
        let file = match File::create(path) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("[log] cannot open {} for writing: {e} (continuing without a log file)", path.display());
                return None;
            }
        };
        let shared = Arc::new(Mutex::new(file));
        let mut saved: Vec<(i32, i32)> = Vec::new();
        let mut drains: Vec<JoinHandle<()>> = Vec::new();
        for fd in [libc::STDOUT_FILENO, libc::STDERR_FILENO] {
            let keep = unsafe { libc::dup(fd) };
            let peer = unsafe { libc::dup(fd) };
            let mut pipefd = [0i32; 2];
            let ok = keep >= 0
                && peer >= 0
                && unsafe { libc::pipe(pipefd.as_mut_ptr()) } == 0
                && unsafe { libc::dup2(pipefd[1], fd) } >= 0;
            if !ok {
                // Roll back any stream already redirected, then give up.
                for (sfd, skeep) in saved.drain(..) {
                    unsafe {
                        libc::dup2(skeep, sfd);
                        libc::close(skeep);
                    }
                }
                for d in drains.drain(..) {
                    let _ = d.join();
                }
                eprintln!("[log] tee setup failed (continuing without a log file)");
                return None;
            }
            unsafe {
                libc::close(pipefd[1]);
            }
            let rd = pipefd[0];
            let shared2 = shared.clone();
            drains.push(std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                loop {
                    let n = unsafe { libc::read(rd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
                    if n <= 0 {
                        break;
                    }
                    let chunk = &buf[..n as usize];
                    write_all_fd(peer, chunk);
                    if let Ok(mut f) = shared2.lock() {
                        let _ = f.write_all(chunk);
                        let _ = f.flush();
                    }
                }
                unsafe {
                    libc::close(rd);
                    libc::close(peer);
                }
            }));
            saved.push((fd, keep));
        }
        Some(Tee {
            path: path.to_path_buf(),
            saved,
            drains,
        })
    }

    impl Tee {
        /// Restore fd 1/2 to their original targets (which closes the pipe
        /// write ends, so the drains see EOF after the buffered tail) and
        /// join the drain threads. Call after the final output is flushed.
        pub fn finish(self) {
            for (fd, keep) in &self.saved {
                unsafe {
                    libc::dup2(*keep, *fd);
                    libc::close(*keep);
                }
            }
            for d in self.drains {
                let _ = d.join();
            }
        }
    }
}

fn default_log_path() -> PathBuf {
    match std::env::var_os("HOME") {
        Some(h) if !h.is_empty() => PathBuf::from(h).join("eiliash-diag.log"),
        _ => PathBuf::from("eiliash-diag.log"),
    }
}

/// Decide the log file from raw argv: an explicit --log wins; --diag
/// without --log defaults to ~/eiliash-diag.log; otherwise no log file.
fn scan_log_setting(argv: &[String]) -> Option<PathBuf> {
    let mut log: Option<PathBuf> = None;
    let mut diag = false;
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "--log" => {
                if let Some(v) = argv.get(i + 1) {
                    log = Some(PathBuf::from(v));
                    i += 1;
                }
            }
            "--diag" => diag = true,
            _ => {}
        }
        i += 1;
    }
    if log.is_some() {
        log
    } else if diag {
        Some(default_log_path())
    } else {
        None
    }
}

async fn run() -> i32 {
    let argv: Vec<String> = std::env::args().collect();
    if argv.get(1).map(|s| s.as_str()) == Some("kat") {
        return kat::run();
    }
    if argv.iter().skip(1).any(|a| a == "--help" || a == "-h") {
        print_help();
    }
    let tee = scan_log_setting(&argv).and_then(|p| tee::install(&p));
    let code = run_inner().await;
    if let Some(t) = tee {
        println!(
            "[log] full output of this run (stdout + stderr) also written to {}",
            t.path.display()
        );
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        t.finish();
    }
    code
}

fn parse_install_args(argv: &[String]) -> (PathBuf, PathBuf, IpAddr, u16) {
    let mut pairing: Option<PathBuf> = None;
    let mut ipa: Option<PathBuf> = None;
    let mut addr: IpAddr = DEFAULT_ADDR.parse().unwrap();
    let mut port: u16 = 62078;
    let mut i = 2;
    while i < argv.len() {
        match argv[i].as_str() {
            "--pairing" => {
                i += 1;
                pairing = Some(PathBuf::from(argv.get(i).unwrap_or_else(|| usage())));
            }
            "--ipa" => {
                i += 1;
                ipa = Some(PathBuf::from(argv.get(i).unwrap_or_else(|| usage())));
            }
            "--addr" => {
                i += 1;
                addr = argv
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage());
            }
            "--port" => {
                i += 1;
                port = argv
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage());
            }
            "--log" => {
                // Consumed by the tee (scan_log_setting); skip its value.
                i += 1;
            }
            "--help" | "-h" => print_help(),
            _ => usage(),
        }
        i += 1;
    }
    (
        pairing.unwrap_or_else(|| usage()),
        ipa.unwrap_or_else(|| usage()),
        addr,
        port,
    )
}

async fn run_install_cmd() -> i32 {
    let argv: Vec<String> = std::env::args().collect();
    let (pairing_path, ipa_path, addr, port) = parse_install_args(&argv);
    let pairing = match PairingFile::read_from_file(&pairing_path) {
        Ok(p) => p,
        Err(e) => {
            println!(
                "[1/5] session: FAILED: pairing file {}: {e}",
                pairing_path.display()
            );
            return 2;
        }
    };
    install::run_install(&pairing, addr, port, &ipa_path).await
}

fn parse_svcprobe_args(argv: &[String]) -> (PathBuf, IpAddr, u16) {
    let mut pairing: Option<PathBuf> = None;
    let mut addr: IpAddr = DEFAULT_ADDR.parse().unwrap();
    let mut port: u16 = 62078;
    let mut i = 2;
    while i < argv.len() {
        match argv[i].as_str() {
            "--pairing" => {
                i += 1;
                pairing = Some(PathBuf::from(argv.get(i).unwrap_or_else(|| usage())));
            }
            "--addr" => {
                i += 1;
                addr = argv
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage());
            }
            "--port" => {
                i += 1;
                port = argv
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage());
            }
            "--log" => {
                // Consumed by the tee (scan_log_setting); skip its value.
                i += 1;
            }
            "--help" | "-h" => print_help(),
            _ => usage(),
        }
        i += 1;
    }
    (pairing.unwrap_or_else(|| usage()), addr, port)
}

async fn run_svcprobe_cmd() -> i32 {
    let argv: Vec<String> = std::env::args().collect();
    let (pairing_path, addr, port) = parse_svcprobe_args(&argv);
    let pairing = match PairingFile::read_from_file(&pairing_path) {
        Ok(p) => p,
        Err(e) => {
            println!(
                "[svcprobe] session: FAILED: pairing file {}: {e}",
                pairing_path.display()
            );
            return 2;
        }
    };
    svcprobe::run_svcprobe(&pairing, addr, port).await
}

fn parse_pair_args(argv: &[String]) -> (PathBuf, Option<PathBuf>, IpAddr, u16) {
    let mut out: Option<PathBuf> = None;
    let mut base_pairing: Option<PathBuf> = None;
    let mut addr: IpAddr = DEFAULT_ADDR.parse().unwrap();
    let mut port: u16 = 62078;
    let mut i = 2;
    while i < argv.len() {
        match argv[i].as_str() {
            "--out" => {
                i += 1;
                out = Some(PathBuf::from(argv.get(i).unwrap_or_else(|| usage())));
            }
            "--base-pairing" => {
                i += 1;
                base_pairing = Some(PathBuf::from(argv.get(i).unwrap_or_else(|| usage())));
            }
            "--addr" => {
                i += 1;
                addr = argv
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage());
            }
            "--port" => {
                i += 1;
                port = argv
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage());
            }
            "--log" => {
                // Consumed by the tee (scan_log_setting); skip its value.
                i += 1;
            }
            "--help" | "-h" => print_help(),
            _ => usage(),
        }
        i += 1;
    }
    (out.unwrap_or_else(|| usage()), base_pairing, addr, port)
}

async fn run_pair_cmd() -> i32 {
    let argv: Vec<String> = std::env::args().collect();
    let (out, base_pairing, addr, port) = parse_pair_args(&argv);
    // The pair ceremony is blocking std-io (like the probe ladder);
    // keep it off the async runtime's worker threads.
    let res = tokio::task::spawn_blocking(move || {
        pair::run_pair(addr, port, &out, base_pairing.as_deref())
    })
    .await;
    match res {
        Ok(code) => code,
        Err(e) => {
            println!("[pair] internal error: blocking task failed: {e:?}");
            70
        }
    }
}

async fn run_inner() -> i32 {
    let argv: Vec<String> = std::env::args().collect();
    if argv.get(1).map(|s| s.as_str()) == Some("install") {
        return run_install_cmd().await;
    }
    if argv.get(1).map(|s| s.as_str()) == Some("pair") {
        return run_pair_cmd().await;
    }
    if argv.get(1).map(|s| s.as_str()) == Some("svcprobe") {
        return run_svcprobe_cmd().await;
    }
    let args = parse_args();
    if args.diag {
        return diag::run(&args).await;
    }
    if args.service_explicit {
        // probe --service <name>: Phase 1 session, then the svcprobe
        // measurement sections (StartService com.apple.afc first:
        // service-connection TLS + first AFC read verdict lines).
        println!("[probe] --service {}: continuing into svcprobe measurement", args.service);
        let pairing = match PairingFile::read_from_file(&args.pairing) {
            Ok(p) => p,
            Err(e) => {
                println!("[1/4] pairing file: FAILED to read {}: {e}", args.pairing.display());
                return 2;
            }
        };
        return svcprobe::run_svcprobe(&pairing, args.addr, args.port).await;
    }

    // Rung 1: the pairing file.
    let pairing = match PairingFile::read_from_file(&args.pairing) {
        Ok(p) => p,
        Err(e) => {
            println!("[1/4] pairing file: FAILED to read {}: {e}", args.pairing.display());
            return 2;
        }
    };
    println!(
        "[1/4] pairing file: ok (HostID {}, SystemBUID {}, UDID {})",
        pairing.host_id,
        pairing.system_buid,
        pairing.udid.clone().unwrap_or_else(|| "(none)".into()),
    );

    // Rungs 2-4 run on a blocking thread: the production wire shape
    // (diag::prod_attempt) is std TcpStream + hand-driven rustls, the
    // tls-j form proven against the real lockdownd. It prints the
    // [2/4]..[4/4] lines itself and yields the session's SessionID.
    let (addr, port) = (args.addr, args.port);
    let res = tokio::task::spawn_blocking(move || diag::prod_attempt(addr, port, &pairing)).await;
    match res {
        Ok(Ok(session_id)) => {
            println!(
                "PHASE1 OK: pairing -> connect -> StartSession -> TLS (software AES-GCM) -> session check (GetValue); SessionID {session_id}"
            );
            0
        }
        Ok(Err(code)) => code,
        Err(e) => {
            println!("[probe] internal error: blocking task failed: {e:?}");
            70
        }
    }
}

#[tokio::main]
async fn main() {
    std::process::exit(run().await);
}
