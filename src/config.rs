//! Lightweight key=value configuration loader with CLI/env/file overrides and 0600 permission checks.
//! Keeps dependencies minimal by avoiding heavy YAML/TOML parsers.

use std::collections::BTreeMap;
use std::env;
use std::fmt;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use zeroize::{Zeroize, Zeroizing};

use crate::crypto::Psk;
use crate::http::parse_url;
use crate::validators::{b64_decode_strict, validate_client_id};
use crate::wol::WolOptions;

pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_READ_TIMEOUT_SECS: u64 = 35;
pub const DEFAULT_KEEPALIVE_IDLE_SECS: u64 = 55;
pub const DEFAULT_HISTORY_SIZE: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TlsVerifyMode {
    #[default]
    Strict,
    Auto,
    NoTime,
    Pin,
    None,
}

impl TlsVerifyMode {
    pub fn parse(s: &str) -> Result<Self, ConfigError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "strict" => Ok(Self::Strict),
            "auto" => Ok(Self::Auto),
            "no_time" | "notime" | "no-time" => Ok(Self::NoTime),
            "pin" => Ok(Self::Pin),
            "none" | "insecure" => Ok(Self::None),
            _ => Err(ConfigError::new(format!(
                "invalid tls_verify '{s}' (expected strict|auto|no_time|pin|none)"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Auto => "auto",
            Self::NoTime => "no_time",
            Self::Pin => "pin",
            Self::None => "none",
        }
    }
}

pub fn parse_tls_pin_sha256(raw: &str) -> Result<[u8; 32], ConfigError> {
    let s = raw.trim();
    let b64 = s
        .strip_prefix("sha256//")
        .or_else(|| s.strip_prefix("sha256/"))
        .unwrap_or(s);
    let bytes = b64_decode_strict(b64, Some(64), Some(32), None, None)
        .map_err(|e| ConfigError::new(format!("invalid tls_pin_sha256 '{s}': {e}")))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn parse_tls_pins(raw: &str) -> Result<Vec<[u8; 32]>, ConfigError> {
    let mut pins = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if !trimmed.is_empty() {
            pins.push(parse_tls_pin_sha256(trimmed)?);
        }
    }
    Ok(pins)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
}

impl LogLevel {
    pub fn parse(s: &str) -> Result<Self, ConfigError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "error" => Ok(Self::Error),
            "warn" | "warning" => Ok(Self::Warn),
            "info" => Ok(Self::Info),
            "debug" => Ok(Self::Debug),
            _ => Err(ConfigError::new(format!(
                "invalid log_level '{s}' (expected error|warn|info|debug)"
            ))),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub server_url: String,
    pub client_id: String,
    pub psk: Psk,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub keepalive_idle: Option<Duration>,
    pub wol: WolOptions,
    pub use_report: bool,
    pub ca_cert_path: Option<PathBuf>,
    pub tls_verify: TlsVerifyMode,
    pub tls_pins: Vec<[u8; 32]>,
    pub log_level: LogLevel,
    pub permission_warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    pub message: String,
}

impl ConfigError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ConfigError {}

#[derive(Debug, Default, Clone)]
pub struct CliOverrides {
    pub config_path: Option<PathBuf>,
    pub server_url: Option<String>,
    pub client_id: Option<String>,
    pub psk_file: Option<PathBuf>,
    pub interface: Option<String>,
    pub bind_ip: Option<String>,
    pub wol_repeat: Option<u8>,
    pub read_timeout_secs: Option<u64>,
    pub connect_timeout_secs: Option<u64>,
    pub keepalive_idle_secs: Option<u64>,
    pub ca_cert_path: Option<PathBuf>,
    pub tls_verify: Option<String>,
    pub tls_pin_sha256: Option<String>,
    pub log_level: Option<String>,
    pub use_report: Option<bool>,
    pub strict_permissions: Option<bool>,
}

/// Parse simple `key = value` lines (ignoring blank lines and whole-line `#`/`;`
/// comments; strips matching quotes). Inline comments are intentionally NOT
/// stripped: a value may legitimately contain `#`, so `key = value # note`
/// keeps the whole `value # note`.
pub fn parse_kv_config(content: &str) -> Result<BTreeMap<String, String>, ConfigError> {
    let mut map = BTreeMap::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(ConfigError::new(format!(
                "config syntax error on line {}: expected key=value",
                idx + 1
            )));
        };
        let key = k.trim().to_ascii_lowercase();
        let mut val = v.trim().to_owned();
        if val.len() >= 2
            && ((val.starts_with('"') && val.ends_with('"'))
                || (val.starts_with('\'') && val.ends_with('\'')))
        {
            val = val[1..val.len() - 1].to_owned();
        }
        if key.is_empty() {
            return Err(ConfigError::new(format!("empty key on line {}", idx + 1)));
        }
        map.insert(key, val);
    }
    Ok(map)
}

#[cfg(unix)]
fn check_secret_file_permissions(path: &Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    match fs::metadata(path) {
        Ok(meta) => {
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                Some(format!(
                    "secret file '{}' has permissive mode {:04o}; recommend chmod 0600",
                    path.display(),
                    mode
                ))
            } else {
                None
            }
        }
        Err(_) => None,
    }
}

#[cfg(not(unix))]
fn check_secret_file_permissions(_path: &Path) -> Option<String> {
    None
}

/// Read a PSK file while also collecting its permission warning. Shared by the
/// CLI/env path and the config-file `psk_file` path so both are checked identically.
/// A PSK is a single 44-byte base64 line. Refuse anything substantially larger
/// before `read_to_string` slurps a misconfigured path (or a special file such
/// as /dev/zero) into the router's limited RAM.
const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;

fn read_secret_file(path: &Path, warnings: &mut Vec<String>) -> Result<String, ConfigError> {
    if let Some(warn) = check_secret_file_permissions(path) {
        warnings.push(warn);
    }
    if let Ok(meta) = fs::metadata(path) {
        if !meta.is_file() {
            return Err(ConfigError::new(format!(
                "psk_file '{}' is not a regular file",
                path.display()
            )));
        }
        if meta.len() > MAX_SECRET_FILE_BYTES {
            return Err(ConfigError::new(format!(
                "psk_file '{}' is too large ({} bytes); expected a single base64 key",
                path.display(),
                meta.len()
            )));
        }
    }
    fs::read_to_string(path)
        .map_err(|e| ConfigError::new(format!("failed to read psk_file '{}': {e}", path.display())))
}

fn parse_bool(s: &str, field: &str) -> Result<bool, ConfigError> {
    match s.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(ConfigError::new(format!(
            "invalid boolean for {field}: '{s}'"
        ))),
    }
}

fn lookup_str(
    file_kv: &BTreeMap<String, String>,
    cli_val: Option<&str>,
    env_key: &str,
    file_key: &str,
) -> Option<String> {
    cli_val
        .map(str::to_owned)
        .or_else(|| env::var(env_key).ok().filter(|s| !s.trim().is_empty()))
        .or_else(|| {
            file_kv
                .get(file_key)
                .cloned()
                .filter(|s| !s.trim().is_empty())
        })
}

fn lookup_path(
    file_kv: &BTreeMap<String, String>,
    cli_val: Option<&PathBuf>,
    env_key: &str,
    file_key: &str,
) -> Option<PathBuf> {
    cli_val
        .cloned()
        .or_else(|| {
            env::var_os(env_key)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .or_else(|| {
            file_kv
                .get(file_key)
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
        })
}

fn lookup_parsed<T: FromStr>(
    file_kv: &BTreeMap<String, String>,
    cli_val: Option<T>,
    env_key: &str,
    file_key: &str,
    default: T,
) -> Result<T, ConfigError> {
    if let Some(v) = cli_val {
        return Ok(v);
    }
    match lookup_str(file_kv, None, env_key, file_key) {
        Some(s) => s
            .trim()
            .parse::<T>()
            .map_err(|_| ConfigError::new(format!("invalid {file_key}"))),
        None => Ok(default),
    }
}

fn lookup_bool(
    file_kv: &BTreeMap<String, String>,
    cli_val: Option<bool>,
    env_key: &str,
    file_key: &str,
    default: bool,
) -> Result<bool, ConfigError> {
    if let Some(v) = cli_val {
        return Ok(v);
    }
    match lookup_str(file_kv, None, env_key, file_key) {
        Some(s) => parse_bool(&s, file_key),
        None => Ok(default),
    }
}

/// Resolve configuration with precedence: CLI flags > environment variables > config file > defaults.
pub fn load_config(cli: &CliOverrides) -> Result<ClientConfig, ConfigError> {
    let mut permission_warnings = Vec::new();
    let config_path = cli
        .config_path
        .clone()
        .or_else(|| env::var_os("AEGISWOL_CONFIG").map(PathBuf::from));

    let mut file_kv = if let Some(ref path) = config_path {
        let raw = fs::read_to_string(path).map_err(|e| {
            ConfigError::new(format!("failed to read config '{}': {e}", path.display()))
        })?;
        let kv = parse_kv_config(&raw)?;
        if kv.contains_key("psk") {
            if let Some(warn) = check_secret_file_permissions(path) {
                permission_warnings.push(warn);
            }
        }
        kv
    } else {
        BTreeMap::new()
    };

    let strict_permissions = lookup_bool(
        &file_kv,
        cli.strict_permissions,
        "AEGISWOL_STRICT_PERMISSIONS",
        "strict_permissions",
        false,
    )?;

    let server_url_raw = lookup_str(
        &file_kv,
        cli.server_url.as_deref(),
        "AEGISWOL_SERVER_URL",
        "server_url",
    )
    .ok_or_else(|| {
        ConfigError::new(
            "missing server_url (set --server-url, AEGISWOL_SERVER_URL, or config file)",
        )
    })?;
    let server_url = validate_server_url(&server_url_raw)?;

    let client_id = lookup_str(
        &file_kv,
        cli.client_id.as_deref(),
        "AEGISWOL_CLIENT_ID",
        "client_id",
    )
    .ok_or_else(|| {
        ConfigError::new("missing client_id (set --client-id, AEGISWOL_CLIENT_ID, or config file)")
    })?;
    validate_client_id(&client_id).map_err(|e| ConfigError::new(e.message))?;

    // Resolve PSK with ONE explicit precedence chain:
    //   --psk-file > AEGISWOL_PSK_FILE > AEGISWOL_PSK > config psk_file > config psk
    // Do not use `lookup_path` for this: it folds the config-file `psk_file` into the
    // same slot as the CLI/env path, which silently lets a config file override
    // AEGISWOL_PSK (contradicting "CLI > env > file").
    let explicit_psk_file = cli.psk_file.clone().or_else(|| {
        env::var_os("AEGISWOL_PSK_FILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    let file_psk_file = file_kv
        .get("psk_file")
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);

    // `Zeroizing` wipes the base64 secret on every exit path, including errors.
    let psk_b64: Zeroizing<String> = if let Some(pf) = explicit_psk_file {
        Zeroizing::new(read_secret_file(&pf, &mut permission_warnings)?)
    } else if let Ok(v) = env::var("AEGISWOL_PSK") {
        if v.trim().is_empty() {
            return Err(ConfigError::new("AEGISWOL_PSK is empty"));
        }
        Zeroizing::new(v)
    } else if let Some(pf) = file_psk_file {
        Zeroizing::new(read_secret_file(&pf, &mut permission_warnings)?)
    } else if let Some(v) = file_kv.get("psk") {
        Zeroizing::new(v.clone())
    } else {
        return Err(ConfigError::new(
            "missing PSK (set --psk-file, AEGISWOL_PSK_FILE, AEGISWOL_PSK, or config psk/psk_file)",
        ));
    };

    if strict_permissions && !permission_warnings.is_empty() {
        return Err(ConfigError::new(permission_warnings.join("; ")));
    }

    let psk = Psk::from_base64(psk_b64.as_str()).map_err(|e| ConfigError::new(e.to_string()))?;

    let read_timeout_secs = lookup_parsed(
        &file_kv,
        cli.read_timeout_secs,
        "AEGISWOL_READ_TIMEOUT_SECS",
        "read_timeout_secs",
        DEFAULT_READ_TIMEOUT_SECS,
    )?;
    if !(5..=120).contains(&read_timeout_secs) {
        return Err(ConfigError::new(
            "read_timeout_secs must be between 5 and 120 (recommended: 35)",
        ));
    }

    let connect_timeout_secs = lookup_parsed(
        &file_kv,
        cli.connect_timeout_secs,
        "AEGISWOL_CONNECT_TIMEOUT_SECS",
        "connect_timeout_secs",
        DEFAULT_CONNECT_TIMEOUT_SECS,
    )?;
    if !(1..=60).contains(&connect_timeout_secs) {
        return Err(ConfigError::new(
            "connect_timeout_secs must be between 1 and 60",
        ));
    }

    let interface = lookup_str(
        &file_kv,
        cli.interface.as_deref(),
        "AEGISWOL_INTERFACE",
        "interface",
    );
    let bind_ip = match lookup_str(
        &file_kv,
        cli.bind_ip.as_deref(),
        "AEGISWOL_BIND_IP",
        "bind_ip",
    ) {
        Some(s) => Some(
            s.parse::<Ipv4Addr>()
                .map_err(|_| ConfigError::new(format!("invalid bind_ip '{s}'")))?,
        ),
        None => None,
    };
    let wol_repeat = lookup_parsed(
        &file_kv,
        cli.wol_repeat,
        "AEGISWOL_WOL_REPEAT",
        "wol_repeat",
        1u8,
    )?;
    if !(1..=5).contains(&wol_repeat) {
        return Err(ConfigError::new("wol_repeat must be between 1 and 5"));
    }

    let use_report = lookup_bool(
        &file_kv,
        cli.use_report,
        "AEGISWOL_USE_REPORT",
        "use_report",
        false,
    )?;

    let ca_cert_path = lookup_path(
        &file_kv,
        cli.ca_cert_path.as_ref(),
        "AEGISWOL_CA_CERT",
        "ca_cert",
    );

    let keepalive_idle_secs = lookup_parsed(
        &file_kv,
        cli.keepalive_idle_secs,
        "AEGISWOL_KEEPALIVE_IDLE_SECS",
        "keepalive_idle_secs",
        DEFAULT_KEEPALIVE_IDLE_SECS,
    )?;
    let keepalive_idle =
        (keepalive_idle_secs > 0).then(|| Duration::from_secs(keepalive_idle_secs));

    let tls_verify = match lookup_str(
        &file_kv,
        cli.tls_verify.as_deref(),
        "AEGISWOL_TLS_VERIFY",
        "tls_verify",
    ) {
        Some(s) => TlsVerifyMode::parse(&s)?,
        None => TlsVerifyMode::Strict,
    };

    let tls_pins = match lookup_str(
        &file_kv,
        cli.tls_pin_sha256.as_deref(),
        "AEGISWOL_TLS_PIN_SHA256",
        "tls_pin_sha256",
    ) {
        Some(s) => parse_tls_pins(&s)?,
        None => Vec::new(),
    };
    if tls_verify == TlsVerifyMode::Pin && tls_pins.is_empty() {
        return Err(ConfigError::new(
            "tls_verify=pin requires tls_pin_sha256 (run `aegiswol-client tls-pin <url>` to inspect)",
        ));
    }

    let log_level = match lookup_str(
        &file_kv,
        cli.log_level.as_deref(),
        "AEGISWOL_LOG_LEVEL",
        "log_level",
    ) {
        Some(s) => LogLevel::parse(&s)?,
        None => LogLevel::Info,
    };

    // `file_kv` still owns a plaintext copy of an inline `psk`. Wipe it before the
    // map is dropped so the secret does not linger on the heap for the process
    // lifetime. (`psk_b64` is a `Zeroizing<String>` and wipes itself.)
    if let Some(secret) = file_kv.get_mut("psk") {
        secret.zeroize();
    }

    Ok(ClientConfig {
        server_url,
        client_id,
        psk,
        connect_timeout: Duration::from_secs(connect_timeout_secs),
        read_timeout: Duration::from_secs(read_timeout_secs),
        keepalive_idle,
        wol: WolOptions {
            bind_ip,
            interface,
            repeat: wol_repeat,
        },
        use_report,
        ca_cert_path,
        tls_verify,
        tls_pins,
        log_level,
        permission_warnings,
    })
}

pub fn validate_server_url(raw: &str) -> Result<String, ConfigError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.contains('?') || trimmed.contains('#') {
        return Err(ConfigError::new(
            "server_url must not contain query string or fragment",
        ));
    }
    parse_url(trimmed).map_err(|e| ConfigError::new(format!("invalid server_url: {e}")))?;
    Ok(trimmed.to_owned())
}
