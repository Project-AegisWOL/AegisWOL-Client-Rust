//! Minimal, zero-bloat RFC 9112 HTTP/1.1 (+ optional pure-Rust TLS) client.
//!
//! Strictly enforces AegisWOL v1 transport invariants:
//! - Zero automatic retries, zero 3xx redirect following
//! - Hard streaming response body cap (`MAX_DEVICE_BODY_BYTES`, 64 KiB) BEFORE full allocation
//! - Explicit connect timeout and read/write timeout (default 35s)
//!
//! Performance on weak routers:
//! - TLS state is only initialised when the server URL is `https://`.
//! - Optional HTTP/1.1 keep-alive reuses one TCP/TLS connection across consecutive polls, so the
//!   steady-state long-poll loop does zero TCP or TLS handshakes. A cached connection is only
//!   reused if it has been idle for less than `keepalive_idle` and a non-blocking liveness probe
//!   shows the peer has not closed it; otherwise a fresh connection is opened (still no request
//!   retries: a failure on a reused connection is reported like any network error).

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::validators::MAX_DEVICE_BODY_BYTES;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_HEADER_COUNT: usize = 128;
/// Maximum delay we are willing to honour from `Retry-After` (5 minutes).
pub const MAX_RETRY_AFTER_SECS: f64 = 300.0;
/// Fallback for an HTTP-date `Retry-After`. Clockless routers have no reliable
/// wall clock to compare against, so use a conservative fixed delay instead of
/// retrying almost immediately.
const HTTP_DATE_RETRY_SECS: f64 = 60.0;

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status_code: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Header lookup is case-insensitive. Internal callers pass lowercase names, but
    /// this is a public API and silently returning `None` for "Retry-After" is a trap.
    /// The fast path avoids allocating when the caller already used lowercase.
    pub fn header(&self, name: &str) -> Option<&str> {
        if name.bytes().any(|b| b.is_ascii_uppercase()) {
            return self
                .headers
                .get(&name.to_ascii_lowercase())
                .map(String::as_str);
        }
        self.headers.get(name).map(String::as_str)
    }

    pub fn parse_retry_after(&self) -> f64 {
        let Some(raw) = self.header("retry-after") else {
            return 1.0;
        };
        let raw = raw.trim();
        if let Ok(val) = raw.parse::<f64>() {
            if val.is_finite() {
                return val.clamp(1.0, MAX_RETRY_AFTER_SECS);
            }
        }
        // RFC 9110 also allows an IMF-fixdate ("Sun, 06 Nov 1994 08:49:37 GMT").
        // Resolving it needs a trustworthy wall clock, which RTC-less routers do
        // not have; a conservative fixed delay beats an almost immediate retry.
        if raw.contains(',') && raw.to_ascii_uppercase().ends_with("GMT") {
            return HTTP_DATE_RETRY_SECS;
        }
        1.0
    }
}

#[derive(Debug)]
pub enum HttpError {
    InvalidUrl(String),
    TlsUnsupported,
    TlsError(String),
    Io(io::Error),
    MalformedResponse(String),
    ResponseTooLarge,
    Timeout,
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(m) => write!(f, "invalid URL: {m}"),
            Self::TlsUnsupported => write!(f, "HTTPS requested but TLS is not available"),
            Self::TlsError(m) => write!(f, "TLS error: {m}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::MalformedResponse(m) => write!(f, "malformed HTTP response: {m}"),
            Self::ResponseTooLarge => write!(f, "response body exceeds 64 KiB cap"),
            Self::Timeout => write!(f, "HTTP request timed out"),
        }
    }
}

impl std::error::Error for HttpError {}

impl From<io::Error> for HttpError {
    fn from(err: io::Error) -> Self {
        match err.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Self::Timeout,
            _ => Self::Io(err),
        }
    }
}

pub trait HttpTransport {
    fn request(
        &self,
        method: &str,
        url: &str,
        body: Option<&[u8]>,
        content_type: Option<&str>,
    ) -> Result<HttpResponse, HttpError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub is_https: bool,
    pub host: String,
    pub port: u16,
    pub host_header: String,
    pub path_and_query: String,
}

pub fn parse_url(raw: &str) -> Result<ParsedUrl, HttpError> {
    let (is_https, rest) = if let Some(r) = raw.strip_prefix("http://") {
        (false, r)
    } else if let Some(r) = raw.strip_prefix("https://") {
        (true, r)
    } else {
        return Err(HttpError::InvalidUrl(
            "URL must start with http:// or https://".into(),
        ));
    };

    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };

    if authority.is_empty() || authority.contains('@') {
        return Err(HttpError::InvalidUrl(
            "invalid authority (empty or contains userinfo)".into(),
        ));
    }

    let default_port = if is_https { 443 } else { 80 };
    let parse_port = |raw: &str| -> Result<u16, HttpError> {
        let port = raw
            .parse::<u16>()
            .map_err(|_| HttpError::InvalidUrl("invalid port".into()))?;
        if port == 0 {
            return Err(HttpError::InvalidUrl(
                "port must be between 1 and 65535".into(),
            ));
        }
        Ok(port)
    };
    let (host, port, is_ipv6) = if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or_else(|| HttpError::InvalidUrl("unclosed IPv6 bracket".into()))?;
        let host = &authority[1..close];
        let tail = &authority[close + 1..];
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p) = tail.strip_prefix(':') {
            parse_port(p)?
        } else {
            return Err(HttpError::InvalidUrl("invalid IPv6 authority".into()));
        };
        (host.to_owned(), port, true)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        // A bare IPv6 literal would otherwise be split into host "2001:db8:" and
        // port 1, producing a confusing DNS failure instead of a clear error.
        if h.contains(':') {
            return Err(HttpError::InvalidUrl(
                "IPv6 literals must be enclosed in [ ]".into(),
            ));
        }
        (h.to_owned(), parse_port(p)?, false)
    } else {
        (authority.to_owned(), default_port, false)
    };

    if host.is_empty()
        || host
            .bytes()
            .any(|b| b <= b' ' || b == b'/' || b == b'?' || b == b'#')
    {
        return Err(HttpError::InvalidUrl("invalid host".into()));
    }
    // RFC 9112 forbids SP and control bytes in the request-target. The host check
    // above uses `<= b' '`, but this check used `< b' '`, so a space in the path
    // produced a syntactically invalid request line (and an endless 400/backoff loop).
    if path_and_query.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(HttpError::InvalidUrl(
            "space or control character in path".into(),
        ));
    }

    let host_header = if port == default_port {
        if is_ipv6 {
            format!("[{host}]")
        } else {
            host.clone()
        }
    } else if is_ipv6 {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    Ok(ParsedUrl {
        is_https,
        host,
        port,
        host_header,
        path_and_query: path_and_query.to_owned(),
    })
}

/// A plain TCP or TLS-wrapped connection.
enum Conn {
    Plain(TcpStream),
    #[cfg(feature = "tls")]
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl Conn {
    fn tcp(&self) -> &TcpStream {
        match self {
            Conn::Plain(s) => s,
            #[cfg(feature = "tls")]
            Conn::Tls(s) => &s.sock,
        }
    }
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Conn::Plain(s) => s.read(buf),
            #[cfg(feature = "tls")]
            Conn::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Conn::Plain(s) => s.write(buf),
            #[cfg(feature = "tls")]
            Conn::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Conn::Plain(s) => s.flush(),
            #[cfg(feature = "tls")]
            Conn::Tls(s) => s.flush(),
        }
    }
}

/// Bounds EVERY socket read by the remaining global deadline instead of giving
/// each `read()` a fresh full `read_timeout`. Without this wrapper a slow-drip
/// peer can make one response take almost twice the configured timeout: one
/// read that blocks until just before the deadline, followed by another read
/// that gets a whole new timeout window.
struct DeadlineReader<'a, R: Read> {
    inner: &'a mut R,
    /// A cloned handle to the same socket; `set_read_timeout` applies to the
    /// underlying file description, so this also bounds `inner`'s reads.
    tcp: &'a TcpStream,
    deadline: Instant,
}

impl<R: Read> Read for DeadlineReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP read deadline exceeded",
            ));
        }
        self.tcp.set_read_timeout(Some(remaining))?;
        self.inner.read(buf)
    }
}

struct CachedConn {
    conn: Conn,
    is_https: bool,
    host: String,
    port: u16,
    idle_since: Instant,
}

/// Non-blocking probe: true if the connection may be reused.
///
/// `is_tls` matters. On a TLS connection the bytes visible on the raw socket are
/// usually post-handshake records (e.g. TLS 1.3 `NewSessionTicket`, which we
/// explicitly enable via session resumption) that rustls consumes transparently
/// on the next `read`. They are NOT unsolicited HTTP bytes, so discarding the
/// connection for them forces a full handshake on every poll. We still require
/// the first byte to be a valid TLS record content type: a plaintext byte on a
/// TLS socket means the stream is desynchronised. Plain HTTP keeps the
/// conservative rule, where any stray byte would corrupt the next response.
fn connection_looks_alive(tcp: &TcpStream, is_tls: bool) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let mut probe = [0u8; 1];
        let n = unsafe {
            libc::recv(
                tcp.as_raw_fd(),
                probe.as_mut_ptr().cast(),
                probe.len(),
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        if n == 0 {
            return false; // peer closed
        }
        if n > 0 {
            // Only legitimate TLS record content types (0x14 CCS .. 0x17
            // application data) are safe to leave for rustls to consume. A
            // plaintext byte on a TLS socket means the connection is
            // desynchronised and must not be reused.
            return is_tls && matches!(probe[0], 0x14..=0x17);
        }
        // EAGAIN/EWOULDBLOCK => no pending data and still connected.
        n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock
    }
    #[cfg(not(unix))]
    {
        if tcp.set_nonblocking(true).is_err() {
            return false;
        }
        let mut probe = [0u8; 1];
        let alive = match tcp.peek(&mut probe) {
            Ok(0) => false,
            Ok(_) => is_tls && matches!(probe[0], 0x14..=0x17),
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => true,
            Err(_) => false,
        };
        tcp.set_nonblocking(false).is_ok() && alive
    }
}

#[derive(Debug, Clone, Default)]
pub struct HttpClientOptions {
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    /// `None` disables keep-alive (one connection per request).
    pub keepalive_idle: Option<Duration>,
    #[cfg(feature = "tls")]
    pub tls: crate::tls::TlsOptions,
}

struct DnsCacheEntry {
    host: String,
    port: u16,
    addrs: Vec<SocketAddr>,
    resolved_at: Instant,
}

pub struct StdHttpClient {
    connect_timeout: Duration,
    read_timeout: Duration,
    keepalive_idle: Option<Duration>,
    cached: RefCell<Option<CachedConn>>,
    /// Short-lived DNS result cache. libc `getaddrinfo` is blocking and cannot
    /// be interrupted by a socket timeout, so avoiding a lookup on every
    /// reconnect is the main mitigation available inside the standard library.
    dns_cache: RefCell<Option<DnsCacheEntry>>,
    #[cfg(feature = "tls")]
    tls_config: Option<std::sync::Arc<rustls::ClientConfig>>,
}

impl StdHttpClient {
    /// `need_tls`: initialise the TLS stack (only when the server URL is `https://`).
    pub fn new(opts: HttpClientOptions, need_tls: bool) -> Result<Self, HttpError> {
        #[cfg(feature = "tls")]
        let tls_config = if need_tls {
            Some(crate::tls::build_tls_config(&opts.tls).map_err(HttpError::TlsError)?)
        } else {
            None
        };
        #[cfg(not(feature = "tls"))]
        if need_tls {
            return Err(HttpError::TlsUnsupported);
        }

        Ok(Self {
            connect_timeout: opts.connect_timeout,
            read_timeout: opts.read_timeout,
            keepalive_idle: opts.keepalive_idle,
            cached: RefCell::new(None),
            dns_cache: RefCell::new(None),
            #[cfg(feature = "tls")]
            tls_config,
        })
    }

    /// Resolve `host:port`, reusing a recent answer. The cache is bounded to a
    /// single entry and expires after 60s so DNS changes still take effect.
    fn resolve_addrs(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, HttpError> {
        const DNS_CACHE_TTL: Duration = Duration::from_secs(60);
        {
            let cached = self.dns_cache.borrow();
            if let Some(entry) = cached.as_ref() {
                if entry.host == host
                    && entry.port == port
                    && entry.resolved_at.elapsed() < DNS_CACHE_TTL
                {
                    return Ok(entry.addrs.clone());
                }
            }
        }
        let addrs: Vec<SocketAddr> = (host, port)
            .to_socket_addrs()
            .map_err(HttpError::Io)?
            .collect();
        if addrs.is_empty() {
            return Err(HttpError::Io(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "DNS returned no addresses",
            )));
        }
        *self.dns_cache.borrow_mut() = Some(DnsCacheEntry {
            host: host.to_owned(),
            port,
            addrs: addrs.clone(),
            resolved_at: Instant::now(),
        });
        Ok(addrs)
    }

    fn connect_tcp(&self, host: &str, port: u16) -> Result<TcpStream, HttpError> {
        // One global deadline covering DNS *and* every resolved address. DNS
        // resolution itself is a blocking libc call that cannot be interrupted,
        // but starting the clock first means a slow lookup can no longer add a
        // full extra connect timeout on top.
        let deadline = Instant::now() + self.connect_timeout;
        let addrs = self.resolve_addrs(host, port)?;
        let mut last_err: Option<io::Error> = None;
        for addr in addrs {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match TcpStream::connect_timeout(&addr, remaining) {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    // POST bodies are small but slow uplinks need more than the connect budget.
                    stream.set_write_timeout(Some(self.read_timeout.max(self.connect_timeout)))?;
                    return Ok(stream);
                }
                Err(err) => last_err = Some(err),
            }
        }
        Err(HttpError::from(last_err.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "failed to connect")
        })))
    }

    fn open_conn(&self, parsed: &ParsedUrl) -> Result<Conn, HttpError> {
        let tcp = self.connect_tcp(&parsed.host, parsed.port)?;
        if !parsed.is_https {
            return Ok(Conn::Plain(tcp));
        }
        #[cfg(feature = "tls")]
        {
            let config = self.tls_config.clone().ok_or(HttpError::TlsError(
                "TLS not initialised for this client".into(),
            ))?;
            let name = rustls::pki_types::ServerName::try_from(parsed.host.clone())
                .map_err(|_| HttpError::TlsError("invalid TLS server name".into()))?;
            let conn = rustls::ClientConnection::new(config, name)
                .map_err(|e| HttpError::TlsError(e.to_string()))?;
            Ok(Conn::Tls(Box::new(rustls::StreamOwned::new(conn, tcp))))
        }
        #[cfg(not(feature = "tls"))]
        {
            drop(tcp);
            Err(HttpError::TlsUnsupported)
        }
    }

    fn take_reusable(&self, parsed: &ParsedUrl) -> Option<Conn> {
        let idle_limit = self.keepalive_idle?;
        let cached = self.cached.borrow_mut().take()?;
        let same_target = cached.is_https == parsed.is_https
            && cached.host == parsed.host
            && cached.port == parsed.port;
        if same_target
            && cached.idle_since.elapsed() < idle_limit
            && connection_looks_alive(cached.conn.tcp(), cached.is_https)
        {
            Some(cached.conn)
        } else {
            None
        }
    }
}

impl HttpTransport for StdHttpClient {
    fn request(
        &self,
        method: &str,
        url: &str,
        body: Option<&[u8]>,
        content_type: Option<&str>,
    ) -> Result<HttpResponse, HttpError> {
        let parsed = parse_url(url)?;
        let keep_alive = self.keepalive_idle.is_some();

        let mut conn = match self.take_reusable(&parsed) {
            Some(c) => c,
            None => self.open_conn(&parsed)?,
        };
        let deadline = Instant::now() + self.read_timeout;
        let tcp_for_timeout = conn.tcp().try_clone()?;
        conn.tcp().set_read_timeout(Some(self.read_timeout))?;

        let req_bytes = build_http_request(method, &parsed, body, content_type, keep_alive);
        conn.write_all(&req_bytes)?;
        conn.flush()?;

        let (resp, reusable) = {
            let mut bounded = DeadlineReader {
                inner: &mut conn,
                tcp: &tcp_for_timeout,
                deadline,
            };
            read_http_response_inner(&mut bounded, deadline)?
        };
        if keep_alive && reusable {
            *self.cached.borrow_mut() = Some(CachedConn {
                conn,
                is_https: parsed.is_https,
                host: parsed.host,
                port: parsed.port,
                idle_since: Instant::now(),
            });
        }
        Ok(resp)
    }
}

fn build_http_request(
    method: &str,
    parsed: &ParsedUrl,
    body: Option<&[u8]>,
    content_type: Option<&str>,
    keep_alive: bool,
) -> Vec<u8> {
    let body_bytes = body.unwrap_or(&[]);
    let mut buf = Vec::with_capacity(256 + body_bytes.len());
    let _ = write!(
        buf,
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: aegiswol-client-rust/{}\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: {}\r\n",
        parsed.path_and_query,
        parsed.host_header,
        env!("CARGO_PKG_VERSION"),
        if keep_alive { "keep-alive" } else { "close" },
    );
    if let Some(ct) = content_type {
        let _ = write!(buf, "Content-Type: {ct}\r\n");
    }
    if body.is_some() {
        let _ = write!(buf, "Content-Length: {}\r\n", body_bytes.len());
    }
    buf.extend_from_slice(b"\r\n");
    buf.extend_from_slice(body_bytes);
    buf
}

fn check_deadline(deadline: Instant) -> Result<(), HttpError> {
    if Instant::now() >= deadline {
        Err(HttpError::Timeout)
    } else {
        Ok(())
    }
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_len: usize,
    deadline: Instant,
) -> Result<Vec<u8>, HttpError> {
    let mut out = Vec::new();
    loop {
        check_deadline(deadline)?;
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            return Err(HttpError::MalformedResponse(
                "unexpected EOF while reading headers/chunk line".into(),
            ));
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len() + take > max_len {
                return Err(HttpError::MalformedResponse(
                    "HTTP header line exceeds limit".into(),
                ));
            }
            out.extend_from_slice(&avail[..take]);
            reader.consume(take);
            return Ok(out);
        }
        let len = avail.len();
        if out.len() + len > max_len {
            return Err(HttpError::MalformedResponse(
                "HTTP header line exceeds limit".into(),
            ));
        }
        out.extend_from_slice(avail);
        reader.consume(len);
    }
}

pub fn read_http_response<R: Read>(
    stream: &mut R,
    deadline: Instant,
) -> Result<HttpResponse, HttpError> {
    read_http_response_inner(stream, deadline).map(|(r, _)| r)
}

/// Returns the response plus whether the connection may be reused for another request.
fn read_http_response_inner<R: Read>(
    stream: &mut R,
    deadline: Instant,
) -> Result<(HttpResponse, bool), HttpError> {
    let mut reader = BufReader::with_capacity(4096, stream);
    let mut total_header_bytes = 0usize;

    // A 1xx response is interim: skip its status line AND its header block,
    // then parse the final response. Treating one as final leaves the real
    // response in the socket and can poison a reused keep-alive connection.
    let (status_code, is_http11) = loop {
        let status_line_raw = read_bounded_line(&mut reader, 4096, deadline)?;
        total_header_bytes += status_line_raw.len();
        if total_header_bytes > MAX_HEADER_BYTES {
            return Err(HttpError::MalformedResponse(
                "HTTP response headers exceed 16 KiB".into(),
            ));
        }
        let status_line = std::str::from_utf8(&status_line_raw)
            .map_err(|_| HttpError::MalformedResponse("non-UTF-8 status line".into()))?
            .trim_end_matches(['\r', '\n']);

        let mut parts = status_line.splitn(3, ' ');
        let version = parts
            .next()
            .ok_or_else(|| HttpError::MalformedResponse("missing HTTP version".into()))?;
        if !version.starts_with("HTTP/1.") {
            return Err(HttpError::MalformedResponse(format!(
                "unsupported HTTP version: {version}"
            )));
        }
        let status_str = parts
            .next()
            .ok_or_else(|| HttpError::MalformedResponse("missing status code".into()))?;
        let code: u16 = status_str
            .parse()
            .map_err(|_| HttpError::MalformedResponse("invalid status code".into()))?;
        // `parse::<u16>()` also accepts "+200" and "0200"; RFC 9112 requires
        // exactly three digits.
        if status_str.len() != 3 || !status_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(HttpError::MalformedResponse("invalid status code".into()));
        }

        if (100..200).contains(&code) {
            loop {
                let interim = read_bounded_line(&mut reader, 4096, deadline)?;
                total_header_bytes += interim.len();
                if total_header_bytes > MAX_HEADER_BYTES {
                    return Err(HttpError::MalformedResponse(
                        "HTTP response headers exceed 16 KiB".into(),
                    ));
                }
                if interim == b"\r\n" || interim == b"\n" {
                    break;
                }
            }
            continue;
        }
        break (code, version == "HTTP/1.1");
    };

    let mut headers = BTreeMap::new();
    let mut header_count = 0usize;
    loop {
        let line_raw = read_bounded_line(&mut reader, 4096, deadline)?;
        total_header_bytes += line_raw.len();
        if total_header_bytes > MAX_HEADER_BYTES {
            return Err(HttpError::MalformedResponse(
                "HTTP response headers exceed 16 KiB".into(),
            ));
        }
        if line_raw == b"\r\n" || line_raw == b"\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADER_COUNT {
            return Err(HttpError::MalformedResponse(
                "too many HTTP response headers".into(),
            ));
        }
        let line = std::str::from_utf8(&line_raw)
            .map_err(|_| HttpError::MalformedResponse("non-UTF-8 header".into()))?
            .trim_end_matches(['\r', '\n']);
        let Some((name, val)) = line.split_once(':') else {
            return Err(HttpError::MalformedResponse("malformed header line".into()));
        };
        let key = name.trim().to_ascii_lowercase();
        let val = val.trim().to_owned();
        headers
            .entry(key)
            .and_modify(|existing: &mut String| {
                existing.push_str(", ");
                existing.push_str(&val);
            })
            .or_insert(val);
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .map(|v| {
            v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
        })
        .unwrap_or(false);
    // Ambiguous framing must be rejected instead of silently preferring one header.
    if is_chunked && headers.contains_key("content-length") {
        return Err(HttpError::MalformedResponse(
            "conflicting Transfer-Encoding and Content-Length".into(),
        ));
    }

    let mut delimited = true;
    let body = if is_chunked {
        read_chunked_body(&mut reader, MAX_DEVICE_BODY_BYTES, deadline)?
    } else if let Some(cl_raw) = headers.get("content-length") {
        let content_len: usize = cl_raw
            .trim()
            .parse()
            .map_err(|_| HttpError::MalformedResponse("invalid Content-Length".into()))?;
        if content_len > MAX_DEVICE_BODY_BYTES {
            return Err(HttpError::ResponseTooLarge);
        }
        read_exact_bounded(&mut reader, content_len, deadline)?
    } else if status_code == 204 || status_code == 304 || status_code == 205 {
        Vec::new()
    } else {
        delimited = false;
        read_to_eof_bounded(&mut reader, MAX_DEVICE_BODY_BYTES, deadline)?
    };

    let server_wants_close = headers
        .get("connection")
        .map(|v| {
            v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
        })
        .unwrap_or(false);
    let reusable = is_http11 && delimited && !server_wants_close && reader.buffer().is_empty();

    Ok((
        HttpResponse {
            status_code,
            headers,
            body,
        },
        reusable,
    ))
}

fn read_exact_into<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    deadline: Instant,
    eof_msg: &str,
) -> Result<(), HttpError> {
    let mut offset = 0usize;
    while offset < buf.len() {
        check_deadline(deadline)?;
        let n = reader.read(&mut buf[offset..])?;
        if n == 0 {
            return Err(HttpError::MalformedResponse(eof_msg.to_owned()));
        }
        offset += n;
    }
    Ok(())
}

fn read_exact_bounded<R: Read>(
    reader: &mut R,
    len: usize,
    deadline: Instant,
) -> Result<Vec<u8>, HttpError> {
    let mut body = vec![0u8; len];
    read_exact_into(
        reader,
        &mut body,
        deadline,
        "unexpected EOF before Content-Length reached",
    )?;
    Ok(body)
}

fn read_to_eof_bounded<R: Read>(
    reader: &mut R,
    max_bytes: usize,
    deadline: Instant,
) -> Result<Vec<u8>, HttpError> {
    let mut body = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        check_deadline(deadline)?;
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        if body.len() + n > max_bytes {
            return Err(HttpError::ResponseTooLarge);
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok(body)
}

fn read_chunked_body<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    deadline: Instant,
) -> Result<Vec<u8>, HttpError> {
    let mut body = Vec::new();
    loop {
        let size_line_raw = read_bounded_line(reader, 1024, deadline)?;
        let size_line = std::str::from_utf8(&size_line_raw)
            .map_err(|_| HttpError::MalformedResponse("non-UTF-8 chunk size".into()))?
            .trim_end_matches(['\r', '\n']);
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| HttpError::MalformedResponse("invalid chunk size".into()))?;

        if chunk_len == 0 {
            // Bound the whole trailer section, not just each individual line: a peer
            // could otherwise stream an unbounded number of small trailer headers
            // within the read deadline.
            let mut trailer_bytes = 0usize;
            loop {
                let trailer = read_bounded_line(reader, 4096, deadline)?;
                trailer_bytes += trailer.len();
                if trailer_bytes > MAX_HEADER_BYTES {
                    return Err(HttpError::MalformedResponse(
                        "chunked trailer section exceeds 16 KiB".into(),
                    ));
                }
                if trailer == b"\r\n" || trailer == b"\n" {
                    break;
                }
            }
            break;
        }

        if body.len().saturating_add(chunk_len) > max_bytes {
            return Err(HttpError::ResponseTooLarge);
        }
        let start = body.len();
        body.resize(start + chunk_len, 0);
        read_exact_into(
            reader,
            &mut body[start..start + chunk_len],
            deadline,
            "unexpected EOF inside chunk",
        )?;

        let crlf = read_bounded_line(reader, 4, deadline)?;
        if crlf != b"\r\n" && crlf != b"\n" {
            return Err(HttpError::MalformedResponse(
                "missing CRLF after chunk payload".into(),
            ));
        }
    }
    Ok(body)
}
