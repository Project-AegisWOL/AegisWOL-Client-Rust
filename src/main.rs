use std::env;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

use aegiswol_client::build_info;
use aegiswol_client::client::AegisClient;
use aegiswol_client::config::{load_config, CliOverrides, LogLevel, TlsVerifyMode};
use aegiswol_client::http::{HttpClientOptions, StdHttpClient};
use aegiswol_client::log;
use aegiswol_client::validators::{
    format_mac, parse_unicast_mac, validate_broadcast_ipv4, validate_port,
};
use aegiswol_client::wol::{build_magic_packet, UdpWolSender, WolOptions, WolSender};

static SHUTDOWN_SIGNAL: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_termination_signal(_sig: libc::c_int) {
    SHUTDOWN_SIGNAL.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
fn install_signal_handlers() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_termination_signal as *const () as usize;
        sa.sa_flags = 0; // Do NOT set SA_RESTART so blocking poll recv can wake on SIGTERM
        if libc::sigemptyset(&mut sa.sa_mask) != 0
            || libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut()) != 0
            || libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut()) != 0
            || libc::signal(libc::SIGPIPE, libc::SIG_IGN) == libc::SIG_ERR
        {
            eprintln!(
                "warning: failed to install signal handlers: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}

#[cfg(not(unix))]
fn install_signal_handlers() {}

fn print_usage() {
    let tls_status = if cfg!(feature = "tls") {
        "enabled (pure-Rust rustls)"
    } else {
        "disabled (HTTP-only)"
    };
    eprintln!(
        "aegiswol-client {} (git {}, TLS: {})\n\n\
USAGE:\n\
  aegiswol-client [run] [OPTIONS]\n\
  aegiswol-client check-config [OPTIONS]\n\
  aegiswol-client tls-pin <https://host[:port]>\n\
  aegiswol-client wake --mac <MAC> --broadcast <IPV4> [--port 9] [--interface <IF>] [--bind-ip <IP>] [--repeat 1]\n\
  aegiswol-client version\n\n\
RUN / CHECK-CONFIG OPTIONS:\n\
  -c, --config <PATH>            Key=value config file (env: AEGISWOL_CONFIG)\n\
  -s, --server-url <URL>         Server base URL http(s)://host[:port] (env: AEGISWOL_SERVER_URL)\n\
  -i, --client-id <ID>           Client ID [a-z0-9][a-z0-9_-]{{0,63}} (env: AEGISWOL_CLIENT_ID)\n\
      --psk-file <PATH>          File containing 32-byte Base64 PSK (env: AEGISWOL_PSK_FILE or AEGISWOL_PSK)\n\
      --interface <IFNAME>       Bind WOL UDP socket to Linux interface via SO_BINDTODEVICE (e.g. br-lan)\n\
      --bind-ip <IPV4>           Bind WOL UDP socket to local IPv4 address (e.g. 10.0.0.1)\n\
      --wol-repeat <1..5>        Number of UDP magic packets to send per task (default: 1)\n\
      --read-timeout <SECS>      HTTP read timeout in seconds (default: 35)\n\
      --connect-timeout <SECS>   TCP connect timeout in seconds (default: 10)\n\
      --keepalive <SECS>         HTTP/1.1 keep-alive idle window in seconds, 0 disables (default: 55)\n\
      --ca-cert <PATH>           Custom PEM CA certificate file for HTTPS\n\
      --tls-verify <MODE>        strict | auto | no_time | pin | none (default: strict)\n\
      --tls-pin <SHA256_B64>     SPKI SHA-256 pin(s), comma-separated (sha256//...)\n\
      --use-report               After each poll, POST /api/v1/client/report to flush fresh ACKs\n\
      --no-use-report            Disable report flushing from the config file\n\
      --strict-permissions       Fail startup if secret file is group/world readable\n\
      --no-strict-permissions    Disable the strict file-permission check\n\
      --log-level <LEVEL>        error | warn | info | debug (default: info)\n\
  -h, --help                     Print help\n",
        env!("CARGO_PKG_VERSION"),
        build_info::git_label(),
        tls_status
    );
}

fn next_arg(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    *idx += 1;
    let value = args
        .get(*idx)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))?;
    // A value that looks like another option is almost always a missing argument
    // (`--config --log-level debug`), not a legitimate path or identifier.
    if value.starts_with('-') && value != "-" {
        return Err(format!(
            "missing value for {flag} (next token '{value}' looks like an option)"
        ));
    }
    Ok(value)
}

fn parse_client_args(args: &[String]) -> Result<Option<CliOverrides>, String> {
    let mut ov = CliOverrides::default();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-c" | "--config" => {
                ov.config_path = Some(PathBuf::from(next_arg(args, &mut i, "--config")?))
            }
            "-s" | "--server-url" => ov.server_url = Some(next_arg(args, &mut i, "--server-url")?),
            "-i" | "--client-id" => ov.client_id = Some(next_arg(args, &mut i, "--client-id")?),
            "--psk-file" => {
                ov.psk_file = Some(PathBuf::from(next_arg(args, &mut i, "--psk-file")?))
            }
            "--interface" => ov.interface = Some(next_arg(args, &mut i, "--interface")?),
            "--bind-ip" => ov.bind_ip = Some(next_arg(args, &mut i, "--bind-ip")?),
            "--wol-repeat" => {
                let raw = next_arg(args, &mut i, "--wol-repeat")?;
                ov.wol_repeat = Some(raw.parse::<u8>().map_err(|_| "invalid --wol-repeat")?);
            }
            "--read-timeout" => {
                let raw = next_arg(args, &mut i, "--read-timeout")?;
                ov.read_timeout_secs =
                    Some(raw.parse::<u64>().map_err(|_| "invalid --read-timeout")?);
            }
            "--connect-timeout" => {
                let raw = next_arg(args, &mut i, "--connect-timeout")?;
                ov.connect_timeout_secs = Some(
                    raw.parse::<u64>()
                        .map_err(|_| "invalid --connect-timeout")?,
                );
            }
            "--keepalive" => {
                let raw = next_arg(args, &mut i, "--keepalive")?;
                ov.keepalive_idle_secs =
                    Some(raw.parse::<u64>().map_err(|_| "invalid --keepalive")?);
            }
            "--ca-cert" => {
                ov.ca_cert_path = Some(PathBuf::from(next_arg(args, &mut i, "--ca-cert")?))
            }
            "--tls-verify" => ov.tls_verify = Some(next_arg(args, &mut i, "--tls-verify")?),
            "--tls-pin" => ov.tls_pin_sha256 = Some(next_arg(args, &mut i, "--tls-pin")?),
            "--log-level" => ov.log_level = Some(next_arg(args, &mut i, "--log-level")?),
            "--use-report" => ov.use_report = Some(true),
            "--no-use-report" => ov.use_report = Some(false),
            "--strict-permissions" => ov.strict_permissions = Some(true),
            "--no-strict-permissions" => ov.strict_permissions = Some(false),
            "-h" | "--help" => return Ok(None),
            unknown => return Err(format!("unknown argument: {unknown}")),
        }
        i += 1;
    }
    Ok(Some(ov))
}

struct WakeArgs {
    mac: [u8; 6],
    broadcast: Ipv4Addr,
    port: u16,
    options: WolOptions,
}

fn parse_wake_args(args: &[String]) -> Result<Option<WakeArgs>, String> {
    let mut mac_raw: Option<String> = None;
    let mut bcast_raw: Option<String> = None;
    let mut port_raw: i64 = 9;
    let mut interface: Option<String> = None;
    let mut bind_ip_raw: Option<String> = None;
    let mut repeat: u8 = 1;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--mac" => mac_raw = Some(next_arg(args, &mut i, "--mac")?),
            "--broadcast" => bcast_raw = Some(next_arg(args, &mut i, "--broadcast")?),
            "--port" => {
                let s = next_arg(args, &mut i, "--port")?;
                port_raw = s.parse::<i64>().map_err(|_| "invalid --port")?;
            }
            "--interface" => interface = Some(next_arg(args, &mut i, "--interface")?),
            "--bind-ip" => bind_ip_raw = Some(next_arg(args, &mut i, "--bind-ip")?),
            "--repeat" => {
                let s = next_arg(args, &mut i, "--repeat")?;
                repeat = s.parse::<u8>().map_err(|_| "invalid --repeat")?;
                if !(1..=5).contains(&repeat) {
                    return Err("--repeat must be between 1 and 5".into());
                }
            }
            "-h" | "--help" => return Ok(None),
            other => return Err(format!("unknown wake argument: {other}")),
        }
        i += 1;
    }

    let mac_s = mac_raw.ok_or("--mac is required")?;
    let bcast_s = bcast_raw.ok_or("--broadcast is required")?;
    let mac = parse_unicast_mac(&mac_s).map_err(|e| e.to_string())?;
    let broadcast = validate_broadcast_ipv4(&bcast_s).map_err(|e| e.to_string())?;
    let port = validate_port(port_raw).map_err(|e| e.to_string())?;
    let bind_ip = match bind_ip_raw {
        Some(s) => Some(
            s.parse::<Ipv4Addr>()
                .map_err(|_| format!("invalid --bind-ip '{s}'"))?,
        ),
        None => None,
    };

    Ok(Some(WakeArgs {
        mac,
        broadcast,
        port,
        options: WolOptions {
            bind_ip,
            interface,
            repeat,
        },
    }))
}

fn cmd_wake(args: &[String]) -> ExitCode {
    let wake = match parse_wake_args(args) {
        Ok(Some(w)) => w,
        Ok(None) => {
            print_usage();
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    let sender = UdpWolSender::new(wake.options);
    let pkt = build_magic_packet(wake.mac);
    match sender.send_wol(wake.broadcast, wake.port, &pkt) {
        Ok(()) => {
            println!(
                "OK: sent 102-byte WOL magic packet for {} to {}:{} (x{})",
                format_mac(&wake.mac),
                wake.broadcast,
                wake.port,
                sender.options.effective_repeat()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: failed to send WOL packet: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_tls_pin(args: &[String]) -> ExitCode {
    if matches!(args.first().map(String::as_str), Some("-h" | "--help")) {
        print_usage();
        return ExitCode::SUCCESS;
    }
    #[cfg(not(feature = "tls"))]
    {
        let _ = args;
        eprintln!("error: binary was built without TLS support");
        ExitCode::FAILURE
    }
    #[cfg(feature = "tls")]
    {
        if args.len() != 1 {
            eprintln!("usage: aegiswol-client tls-pin <https://host[:port]>");
            return ExitCode::from(2);
        }
        let raw_url = &args[0];
        let url_str = if raw_url.contains("://") {
            raw_url.clone()
        } else {
            format!("https://{raw_url}")
        };
        let parsed = match aegiswol_client::http::parse_url(&url_str) {
            Ok(p) if p.is_https => p,
            Ok(_) => {
                eprintln!("error: tls-pin requires an https:// URL");
                return ExitCode::from(2);
            }
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
        };
        let chain = match aegiswol_client::tls::fetch_server_chain(
            &parsed.host,
            parsed.port,
            std::time::Duration::from_secs(10),
        ) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        };
        for (idx, cert) in chain.iter().enumerate() {
            let role = if idx == 0 { "leaf" } else { "intermediate" };
            match aegiswol_client::tls::spki_sha256(cert.as_ref()) {
                Some(h) => println!("{role}[{idx}]: {}", aegiswol_client::tls::format_pin(&h)),
                None => eprintln!("{role}[{idx}]: <failed to extract SPKI>"),
            }
        }
        ExitCode::SUCCESS
    }
}

fn main() -> ExitCode {
    // Install before config/TLS setup so SIGTERM during slow startup is not fatal.
    install_signal_handlers();

    let raw_args: Vec<String> = env::args().skip(1).collect();
    if raw_args.is_empty() {
        // Allow zero-arg startup if AEGISWOL_CONFIG or AEGISWOL_SERVER_URL is set
        if env::var_os("AEGISWOL_CONFIG").is_none() && env::var_os("AEGISWOL_SERVER_URL").is_none()
        {
            print_usage();
            return ExitCode::from(2);
        }
    }

    let (cmd, rest): (&str, &[String]) = match raw_args.first().map(String::as_str) {
        Some("run") => ("run", &raw_args[1..]),
        Some("check-config") => ("check-config", &raw_args[1..]),
        Some("tls-pin") => ("tls-pin", &raw_args[1..]),
        Some("wake") => ("wake", &raw_args[1..]),
        Some("version" | "--version" | "-V") => ("version", &[]),
        Some("help" | "--help" | "-h") => {
            print_usage();
            return ExitCode::SUCCESS;
        }
        _ => ("run", &raw_args[..]),
    };

    match cmd {
        "version" => {
            println!("{}", build_info::version_line());
            return ExitCode::SUCCESS;
        }
        "tls-pin" => return cmd_tls_pin(rest),
        "wake" => return cmd_wake(rest),
        _ => {}
    }

    let overrides = match parse_client_args(rest) {
        Ok(Some(o)) => o,
        Ok(None) => {
            print_usage();
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    #[cfg(not(feature = "tls"))]
    if overrides.tls_verify.is_some()
        || overrides.tls_pin_sha256.is_some()
        || overrides.ca_cert_path.is_some()
    {
        eprintln!(
            "warning: this binary was built without TLS; --tls-verify/--tls-pin/--ca-cert are ignored"
        );
    }

    let cfg = match load_config(&overrides) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config error: {e}");
            return ExitCode::FAILURE;
        }
    };

    log::init(cfg.log_level);

    for warn in &cfg.permission_warnings {
        log::emit(LogLevel::Warn, "insecure_permissions", &[("detail", warn)]);
    }

    let need_tls = cfg.server_url.starts_with("https://");
    if need_tls && !cfg!(feature = "tls") {
        eprintln!(
            "config error: server_url uses https:// but this binary was compiled without TLS"
        );
        return ExitCode::FAILURE;
    }

    if need_tls && cfg.tls_verify != TlsVerifyMode::Strict {
        log::emit(
            LogLevel::Warn,
            "tls_relaxed_verification",
            &[("mode", cfg.tls_verify.as_str())],
        );
    }

    let http_opts = HttpClientOptions {
        connect_timeout: cfg.connect_timeout,
        read_timeout: cfg.read_timeout,
        keepalive_idle: cfg.keepalive_idle,
        #[cfg(feature = "tls")]
        tls: aegiswol_client::tls::TlsOptions {
            mode: cfg.tls_verify,
            ca_cert_path: cfg.ca_cert_path.clone(),
            pins: cfg.tls_pins.clone(),
        },
    };

    let http = match StdHttpClient::new(http_opts, need_tls) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("http/tls init error: {e}");
            return ExitCode::FAILURE;
        }
    };

    if cmd == "check-config" {
        println!(
            "OK: client_id={} server_url={} read_timeout={}s connect_timeout={}s keepalive={}s tls={} tls_verify={}",
            cfg.client_id,
            cfg.server_url,
            cfg.read_timeout.as_secs(),
            cfg.connect_timeout.as_secs(),
            cfg.keepalive_idle.map(|d| d.as_secs()).unwrap_or(0),
            cfg!(feature = "tls"),
            cfg.tls_verify.as_str()
        );
        // `none` returns before pin verification, so surface the ineffective
        // setting even at log_level=error (where the runtime WARN is filtered).
        if cfg.tls_verify == TlsVerifyMode::None && !cfg.tls_pins.is_empty() {
            eprintln!(
                "warning: tls_verify=none ignores {} configured tls_pin_sha256 value(s); use tls_verify=pin to enforce them",
                cfg.tls_pins.len()
            );
        }
        return ExitCode::SUCCESS;
    }

    let wol = UdpWolSender::new(cfg.wol.clone());
    let mut client = AegisClient::from_config(&cfg, http, wol);
    client.run_forever(&SHUTDOWN_SIGNAL);

    ExitCode::SUCCESS
}
