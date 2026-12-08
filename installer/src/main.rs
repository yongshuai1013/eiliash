//! eiliash — our own installer shell.
//!
//! Phase 1 (`probe`): the classic-lockdown connection ladder against the
//! device itself, reached through LocalDevVPN's loopback (10.7.0.1):
//!   1. read the classic pairing file
//!   2. TCP connect to lockdownd (port 62078)
//!   3. StartSession (upgrades the same connection to TLS)
//!   4. StartService(com.apple.mobile.installation_proxy) -> its port
//! Each rung prints its own line and has its own exit code, so a field run
//! says exactly which rung it died on. Protocol work is idevice's; this
//! file is only the shell: arguments, timeouts, reporting.
//!
//! `--log <file>` (v0.1.4) tees all output (stdout + stderr) to a file at
//! fd level, so a field run can be handed over as one file; `--diag`
//! without `--log` defaults to ~/eiliash-diag.log.

use std::io::Write as _;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use idevice::IdeviceService;
use idevice::pairing_file::PairingFile;
use idevice::provider::TcpProvider;
use idevice::services::lockdown::LockdownClient;

mod diag;
mod kat;
mod swgcm;

const DEFAULT_ADDR: &str = "10.7.0.1";
const DEFAULT_SERVICE: &str = "com.apple.mobile.installation_proxy";
const STEP_TIMEOUT: Duration = Duration::from_secs(20);

const USAGE: &str = "usage: eiliash probe --pairing <file.plist> [--addr <ip>] [--port <n>] [--service <name>] [--diag] [--log <file>]";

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
    println!("  --port <n>    diag-mode target port (default 62078); the plain");
    println!("                probe always uses 62078 (idevice's provider)");
    println!("  --help        this text");
    println!();
    println!("eiliash kat     crypto known-answer self-test (no network, no pairing)");
    std::process::exit(0);
}

pub(crate) struct Args {
    pairing: PathBuf,
    addr: IpAddr,
    port: u16,
    service: String,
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

async fn run_inner() -> i32 {
    let args = parse_args();
    if args.diag {
        return diag::run(&args).await;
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

    let provider = TcpProvider {
        addr: args.addr,
        scope_id: None,
        pairing_file: pairing.clone(),
        label: "eiliash".to_string(),
    };

    // Rung 2: TCP connect to lockdownd.
    let mut lockdown = match tokio::time::timeout(STEP_TIMEOUT, LockdownClient::connect(&provider)).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            println!("[2/4] connect {}:62078: FAILED: {e} (LocalDevVPN connected? on Wi-Fi?)", args.addr);
            return 3;
        }
        Err(_) => {
            println!("[2/4] connect {}:62078: TIMED OUT after {} s (nothing carried the connection)", args.addr, STEP_TIMEOUT.as_secs());
            return 3;
        }
    };
    println!("[2/4] connect {}:62078: ok", args.addr);

    // Rung 3: StartSession, which also upgrades this connection to TLS.
    match tokio::time::timeout(STEP_TIMEOUT, lockdown.start_session(&pairing)).await {
        Ok(Ok(_legacy)) => {}
        Ok(Err(e)) => {
            println!("[3/4] StartSession: FAILED: {e}");
            return 4;
        }
        Err(_) => {
            println!("[3/4] StartSession: TIMED OUT");
            return 4;
        }
    }
    println!("[3/4] StartSession: ok (session live, connection now TLS)");

    // On the TLS session, ask who answered, as a sanity check.
    for key in ["UniqueDeviceID", "ProductVersion", "DeviceName"] {
        match lockdown.get_value(Some(key), None).await {
            Ok(v) => println!("       {key} = {}", v.as_string().unwrap_or("(non-string value)")),
            Err(e) => println!("       {key}: FAILED: {e}"),
        }
    }

    // Rung 4: StartService for the install service; its port is the goal.
    let (port, ssl) = match tokio::time::timeout(STEP_TIMEOUT, lockdown.start_service(args.service.clone())).await {
        Ok(Ok(p)) => p,
        Ok(Err(e)) => {
            println!("[4/4] StartService({}): FAILED: {e}", args.service);
            return 5;
        }
        Err(_) => {
            println!("[4/4] StartService({}): TIMED OUT", args.service);
            return 5;
        }
    };
    println!(
        "[4/4] StartService({}): PORT {port} (EnableServiceSSL: {ssl})",
        args.service
    );
    println!("PHASE1 OK: pairing -> connect -> StartSession(TLS) -> StartService port {port}");
    0
}

#[tokio::main]
async fn main() {
    std::process::exit(run().await);
}
