//! TLS configuration and certificate verification policies.
//!
//! Policies (`tls_verify`), from strongest to weakest:
//! - `strict`  : CA chain + hostname + validity period checked against the system clock (default).
//! - `auto`    : `strict` while the system clock looks plausible; transparently degrades to
//!   `no_time` when the clock is obviously wrong (earlier than this binary's build date),
//!   e.g. a router without RTC that booted at 1970-01-01 and has not synced NTP yet.
//! - `no_time` : CA chain + hostname are checked, certificate validity period is NOT.
//! - `pin`     : only the presented chain's SPKI SHA-256 pins are checked (leaf or any
//!   intermediate, matching `strict`/`auto`/`no_time` + pin). No CA, no hostname, no
//!   clock. Works with self-signed certificates.
//! - `none`    : no server authentication at all (encryption against passive eavesdroppers only).
//!
//! `tls_pin_sha256` may also be combined with `strict` / `auto` / `no_time` as an extra check.
//! In every mode the AegisWOL ChaCha20-Poly1305 application-layer AEAD still authenticates
//! all device payloads, so a weaker TLS policy never enables forged or replayed wake commands.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{Resumption, WebPkiServerVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};

use crate::config::TlsVerifyMode;
use crate::log;
use crate::validators::b64_encode;

/// Unix timestamp (seconds) at which this binary was built (see `build.rs`).
pub const BUILD_EPOCH_SECS: u64 = match u64::from_str_radix(env!("AEGISWOL_BUILD_EPOCH"), 10) {
    Ok(v) => v,
    Err(_) => 0,
};

/// Allow some slack so a slightly-behind clock is not considered broken.
const CLOCK_PLAUSIBILITY_SLACK_SECS: u64 = 2 * 24 * 3600;

/// Lower bound for the "is the system clock plausible" check.
///
/// `BUILD_EPOCH_SECS` can legitimately be 0 (or an old source-tarball timestamp)
/// when reproducible builds pin `SOURCE_DATE_EPOCH`. Using it verbatim would make
/// a router stuck at 1970 look like it has a *correct* clock, so `auto` would
/// stay in `strict` and fail every certificate validation before NTP syncs.
const MIN_PLAUSIBLE_EPOCH_SECS: u64 = 1_577_836_800; // 2020-01-01T00:00:00Z

/// Build epoch actually used by `auto` mode (always >= the plausible-clock floor).
pub fn effective_build_epoch() -> u64 {
    BUILD_EPOCH_SECS.max(MIN_PLAUSIBLE_EPOCH_SECS)
}

/// Max number of re-verifications at shifted reference times in `no_time` mode.
const MAX_TIME_SHIFT_ATTEMPTS: usize = 6;

/// Session-ticket cache slots. One server -> a handful is plenty and saves heap.
const SESSION_CACHE_SLOTS: usize = 4;

/// Returns true when the given wall-clock time cannot possibly be correct
/// (it is earlier than the moment this binary was compiled).
pub fn clock_is_plausible(now_secs: u64, build_epoch_secs: u64) -> bool {
    now_secs.saturating_add(CLOCK_PLAUSIBILITY_SLACK_SECS) >= build_epoch_secs
}

/// Format a SPKI SHA-256 pin in curl-compatible `sha256//<base64>` form.
pub fn format_pin(hash: &[u8; 32]) -> String {
    format!("sha256//{}", b64_encode(hash))
}

/// Read one DER TLV; returns (tag, content, total_len).
fn der_tlv(input: &[u8]) -> Option<(u8, &[u8], usize)> {
    let tag = *input.first()?;
    let first_len = *input.get(1)?;
    let (len, hdr) = if first_len < 0x80 {
        (first_len as usize, 2usize)
    } else {
        let n = (first_len & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | (*input.get(2 + i)? as usize);
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    let content = input.get(hdr..end)?;
    Some((tag, content, end))
}

/// Extract the DER-encoded SubjectPublicKeyInfo from an X.509 certificate.
pub fn extract_spki(cert_der: &[u8]) -> Option<&[u8]> {
    let (tag, cert, used) = der_tlv(cert_der)?;
    // DER forbids trailing bytes after the outer SEQUENCE.
    if tag != 0x30 || used != cert_der.len() {
        return None;
    }
    let (tag, tbs, _) = der_tlv(cert)?;
    if tag != 0x30 {
        return None;
    }
    let mut rest = tbs;
    // Optional explicit [0] version
    if rest.first() == Some(&0xA0) {
        let (_, _, used) = der_tlv(rest)?;
        rest = &rest[used..];
    }
    // serialNumber, signature, issuer, validity, subject
    for _ in 0..5 {
        let (_, _, used) = der_tlv(rest)?;
        rest = &rest[used..];
    }
    let (tag, _, used) = der_tlv(rest)?;
    if tag != 0x30 {
        return None;
    }
    Some(&rest[..used])
}

/// SHA-256 over the certificate's SubjectPublicKeyInfo.
pub fn spki_sha256(cert_der: &[u8]) -> Option<[u8; 32]> {
    let spki = extract_spki(cert_der)?;
    Some(Sha256::digest(spki).into())
}

#[derive(Debug)]
struct AegisVerifier {
    mode: TlsVerifyMode,
    webpki: Option<Arc<WebPkiServerVerifier>>,
    pins: Vec<[u8; 32]>,
    supported: WebPkiSupportedAlgorithms,
    /// When set, every presented chain is recorded (used by `tls-pin` discovery).
    capture: Option<Arc<Mutex<Vec<CertificateDer<'static>>>>>,
}

impl AegisVerifier {
    fn check_pins(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Result<(), TlsError> {
        if self.pins.is_empty() {
            return Ok(());
        }
        // `tls-pin` prints pins for the whole chain, so pinning must accept any
        // certificate in it. Previously `pin` mode filtered out intermediates while
        // `strict`+pin did not, making the same config behave differently per mode.
        for cert in std::iter::once(end_entity).chain(intermediates.iter()) {
            if let Some(h) = spki_sha256(cert.as_ref()) {
                if self
                    .pins
                    .iter()
                    .any(|p| crate::crypto::constant_time_eq(p, &h))
                {
                    return Ok(());
                }
            }
        }
        Err(TlsError::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ))
    }

    fn verify_chain_ignoring_time(
        &self,
        webpki: &WebPkiServerVerifier,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        // Re-run full webpki validation at a reference time inside the reported validity window.
        // All other checks (signatures, chain to trusted root, name, key usage) still apply.
        let mut at = now;
        let mut tried: Vec<u64> = Vec::with_capacity(MAX_TIME_SHIFT_ATTEMPTS);
        for _ in 0..MAX_TIME_SHIFT_ATTEMPTS {
            match webpki.verify_server_cert(end_entity, intermediates, server_name, ocsp, at) {
                Ok(v) => return Ok(v),
                Err(TlsError::InvalidCertificate(CertificateError::NotValidYetContext {
                    not_before,
                    ..
                })) => at = not_before,
                Err(TlsError::InvalidCertificate(CertificateError::ExpiredContext {
                    not_after,
                    ..
                })) => at = not_after,
                Err(e) => return Err(e),
            }
            if tried.contains(&at.as_secs()) {
                break;
            }
            tried.push(at.as_secs());
        }
        // No single instant at which the whole chain is valid -> reject.
        Err(TlsError::InvalidCertificate(CertificateError::Expired))
    }
}

impl ServerCertVerifier for AegisVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if let Some(cap) = &self.capture {
            if let Ok(mut v) = cap.lock() {
                v.clear();
                v.push(end_entity.clone().into_owned());
                v.extend(intermediates.iter().map(|c| c.clone().into_owned()));
            }
        }

        let check_time = match self.mode {
            TlsVerifyMode::None => return Ok(ServerCertVerified::assertion()),
            TlsVerifyMode::Pin => {
                self.check_pins(end_entity, intermediates)?;
                return Ok(ServerCertVerified::assertion());
            }
            TlsVerifyMode::Strict => true,
            TlsVerifyMode::NoTime => false,
            TlsVerifyMode::Auto => {
                if clock_is_plausible(now.as_secs(), effective_build_epoch()) {
                    true
                } else {
                    log::emit(
                        crate::config::LogLevel::Warn,
                        "tls_clock_implausible",
                        &[
                            ("action", "certificate validity period not checked"),
                            ("system_unix_time", &now.as_secs().to_string()),
                        ],
                    );
                    false
                }
            }
        };

        let webpki = self.webpki.as_ref().ok_or(TlsError::InvalidCertificate(
            CertificateError::UnknownIssuer,
        ))?;
        let verified = if check_time {
            webpki.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?
        } else {
            self.verify_chain_ignoring_time(
                webpki,
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            )?
        };
        self.check_pins(end_entity, intermediates)?;
        Ok(verified)
    }

    // Handshake signatures are ALWAYS verified: they prove the server holds the private key
    // of the presented (pinned / CA-validated) certificate.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

#[derive(Debug, Clone, Default)]
pub struct TlsOptions {
    pub mode: TlsVerifyMode,
    pub ca_cert_path: Option<std::path::PathBuf>,
    pub pins: Vec<[u8; 32]>,
}

fn load_roots(ca_cert_path: Option<&std::path::Path>) -> Result<rustls::RootCertStore, String> {
    let mut roots = rustls::RootCertStore::empty();
    match ca_cert_path {
        Some(path) => {
            use rustls::pki_types::pem::PemObject;
            let mut loaded = 0usize;
            for cert in CertificateDer::pem_file_iter(path)
                .map_err(|e| format!("failed to read CA file '{}': {e}", path.display()))?
            {
                let cert = cert.map_err(|e| format!("invalid PEM in '{}': {e}", path.display()))?;
                // Skip individual unparsable anchors in large system bundles instead of failing.
                if roots.add(cert).is_ok() {
                    loaded += 1;
                }
            }
            if loaded == 0 {
                return Err(format!("no usable certificates in '{}'", path.display()));
            }
        }
        None => {
            // Bundled Mozilla roots are static data inside the binary: no file I/O, no PEM
            // parsing, and they stay current even on routers with a stale /etc/ssl bundle.
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
    }
    Ok(roots)
}

fn build_config(
    opts: &TlsOptions,
    capture: Option<Arc<Mutex<Vec<CertificateDer<'static>>>>>,
) -> Result<Arc<rustls::ClientConfig>, String> {
    // `none` returns before `check_pins`, so configured pins would be silently
    // ignored. Do not change behaviour (that would break existing deployments on
    // upgrade), but make the ineffective setting impossible to miss.
    if opts.mode == TlsVerifyMode::None && !opts.pins.is_empty() {
        log::emit(
            crate::config::LogLevel::Warn,
            "tls_pins_ignored",
            &[
                ("mode", "none"),
                (
                    "hint",
                    "tls_pin_sha256 is not enforced in this mode; use tls_verify=pin",
                ),
            ],
        );
    }
    let provider = Arc::new(rustls_rustcrypto::provider());
    let supported = provider.signature_verification_algorithms;

    let needs_webpki = matches!(
        opts.mode,
        TlsVerifyMode::Strict | TlsVerifyMode::Auto | TlsVerifyMode::NoTime
    );
    let webpki = if needs_webpki {
        let roots = load_roots(opts.ca_cert_path.as_deref())?;
        Some(
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .map_err(|e| format!("failed to build certificate verifier: {e}"))?,
        )
    } else {
        None
    };

    if opts.mode == TlsVerifyMode::Pin && opts.pins.is_empty() {
        return Err("tls_verify=pin requires at least one tls_pin_sha256".into());
    }

    let verifier = Arc::new(AegisVerifier {
        mode: opts.mode,
        webpki,
        pins: opts.pins.clone(),
        supported,
        capture,
    });

    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.resumption = Resumption::in_memory_sessions(SESSION_CACHE_SLOTS);
    Ok(Arc::new(config))
}

pub fn build_tls_config(opts: &TlsOptions) -> Result<Arc<rustls::ClientConfig>, String> {
    build_config(opts, None)
}

/// Connect to `host:port`, complete a TLS handshake WITHOUT authenticating the server,
/// and return the presented certificate chain (leaf first). Used for trust-on-first-use pinning.
pub fn fetch_server_chain(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<Vec<CertificateDer<'static>>, String> {
    use std::net::{TcpStream, ToSocketAddrs};

    let capture = Arc::new(Mutex::new(Vec::new()));
    let opts = TlsOptions {
        mode: TlsVerifyMode::None,
        ..TlsOptions::default()
    };
    let config = build_config(&opts, Some(capture.clone()))?;
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS lookup failed: {e}"))?
        .next()
        .ok_or("DNS returned no addresses")?;
    let mut tcp = TcpStream::connect_timeout(&addr, timeout).map_err(|e| e.to_string())?;
    tcp.set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    tcp.set_write_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    let name = ServerName::try_from(host.to_owned()).map_err(|_| "invalid server name")?;
    let mut conn = rustls::ClientConnection::new(config, name).map_err(|e| e.to_string())?;
    // A single socket read timeout is enough for one IO call, but a handshake needs several.
    let deadline = Instant::now() + timeout;
    while conn.is_handshaking() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("TLS handshake timed out".into());
        }
        tcp.set_read_timeout(Some(remaining))
            .map_err(|e| e.to_string())?;
        tcp.set_write_timeout(Some(remaining))
            .map_err(|e| e.to_string())?;
        conn.complete_io(&mut tcp)
            .map_err(|e| format!("TLS handshake failed: {e}"))?;
    }
    let chain = capture.lock().map(|v| v.clone()).unwrap_or_default();
    if chain.is_empty() {
        return Err("server presented no certificate".into());
    }
    Ok(chain)
}
