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

use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use idevice::IdeviceService;
use idevice::pairing_file::PairingFile;
use idevice::provider::TcpProvider;
use idevice::services::lockdown::LockdownClient;

mod diag;

const DEFAULT_ADDR: &str = "10.7.0.1";
const DEFAULT_SERVICE: &str = "com.apple.mobile.installation_proxy";
const STEP_TIMEOUT: Duration = Duration::from_secs(20);

fn usage() -> ! {
    eprintln!("usage: eiliash probe --pairing <file.plist> [--addr <ip>] [--service <name>] [--diag]");
    std::process::exit(64);
}

pub(crate) struct Args {
    pairing: PathBuf,
    addr: IpAddr,
    service: String,
    diag: bool,
}

fn parse_args() -> Args {
    let argv: Vec<String> = std::env::args().collect();
    if argv.len() < 2 || argv[1] != "probe" {
        usage();
    }
    let mut pairing: Option<PathBuf> = None;
    let mut addr: IpAddr = DEFAULT_ADDR.parse().unwrap();
    let mut service = DEFAULT_SERVICE.to_string();
    let mut diag = false;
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
            "--service" => {
                i += 1;
                service = argv.get(i).unwrap_or_else(|| usage()).clone();
            }
            "--diag" => {
                diag = true;
            }
            _ => usage(),
        }
        i += 1;
    }
    Args {
        pairing: pairing.unwrap_or_else(|| usage()),
        addr,
        service,
        diag,
    }
}

async fn run() -> i32 {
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
