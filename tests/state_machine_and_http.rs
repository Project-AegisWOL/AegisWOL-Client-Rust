use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Cursor};
use std::net::Ipv4Addr;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use aegiswol_client::client::{AegisClient, JitterSource, MonotonicClock, StdMonotonicClock};
use aegiswol_client::config::{load_config, parse_kv_config, validate_server_url, CliOverrides};
use aegiswol_client::crypto::{
    open_envelope, parse_outer_envelope, seal_envelope, Psk, AAD_POLL_REQUEST, AAD_POLL_RESPONSE,
    AAD_REPORT_REQUEST, AAD_REPORT_RESPONSE,
};
use aegiswol_client::http::{
    parse_url, read_http_response, HttpError, HttpResponse, HttpTransport,
};
use aegiswol_client::wol::{WolSender, MAGIC_PACKET_LEN};

const TEST_CLIENT_ID: &str = "test-router-01";
const TEST_SERVER_URL: &str = "http://192.0.2.10:8080";
const TEST_PSK_B64: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

#[derive(Clone)]
struct FakeClock {
    now_ms: Rc<RefCell<u64>>,
}

impl FakeClock {
    fn new(start: u64) -> Self {
        Self {
            now_ms: Rc::new(RefCell::new(start)),
        }
    }

    fn advance(&self, delta_ms: u64) {
        *self.now_ms.borrow_mut() += delta_ms;
    }
}

impl MonotonicClock for FakeClock {
    fn now_ms(&self) -> u64 {
        *self.now_ms.borrow()
    }
}

struct ZeroJitter;
impl JitterSource for ZeroJitter {
    fn next_jitter(&self) -> f64 {
        0.0
    }
}

type SentWolRecord = (Ipv4Addr, u16, [u8; MAGIC_PACKET_LEN]);

struct RecordingWol {
    sent: RefCell<Vec<SentWolRecord>>,
    fail_next: RefCell<bool>,
}

impl RecordingWol {
    fn new() -> Self {
        Self {
            sent: RefCell::new(Vec::new()),
            fail_next: RefCell::new(false),
        }
    }
}

impl WolSender for &RecordingWol {
    fn send_wol(
        &self,
        broadcast_ipv4: Ipv4Addr,
        port: u16,
        packet: &[u8; MAGIC_PACKET_LEN],
    ) -> Result<(), io::Error> {
        if *self.fail_next.borrow() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "simulated broadcast error",
            ));
        }
        self.sent.borrow_mut().push((broadcast_ipv4, port, *packet));
        Ok(())
    }
}

type HandlerFn = Box<dyn Fn(&str, &str, Option<&[u8]>) -> Result<HttpResponse, HttpError>>;

struct ScriptedHttp {
    handlers: RefCell<VecDeque<HandlerFn>>,
    urls: RefCell<Vec<String>>,
}

impl ScriptedHttp {
    fn new() -> Self {
        Self {
            handlers: RefCell::new(VecDeque::new()),
            urls: RefCell::new(Vec::new()),
        }
    }

    fn urls(&self) -> Vec<String> {
        self.urls.borrow().clone()
    }

    fn push<F>(&self, f: F)
    where
        F: Fn(&str, &str, Option<&[u8]>) -> Result<HttpResponse, HttpError> + 'static,
    {
        self.handlers.borrow_mut().push_back(Box::new(f));
    }
}

impl HttpTransport for &ScriptedHttp {
    fn request(
        &self,
        method: &str,
        url: &str,
        body: Option<&[u8]>,
        _content_type: Option<&str>,
    ) -> Result<HttpResponse, HttpError> {
        self.urls.borrow_mut().push(url.to_owned());
        let handler = self
            .handlers
            .borrow_mut()
            .pop_front()
            .expect("unexpected HTTP call");
        handler(method, url, body)
    }
}

fn ok_json(val: Value) -> HttpResponse {
    HttpResponse {
        status_code: 200,
        headers: BTreeMap::new(),
        body: serde_json::to_vec(&val).unwrap(),
    }
}

fn decrypt_client_req(psk: &Psk, body: Option<&[u8]>, aad: &str) -> Value {
    let env = parse_outer_envelope(body.expect("POST body")).unwrap();
    assert_eq!(env.client_id, TEST_CLIENT_ID);
    let pt = open_envelope(psk, &env, aad).unwrap();
    serde_json::from_slice(&pt).unwrap()
}

fn encrypt_server_resp(psk: &Psk, aad: &str, inner: Value) -> HttpResponse {
    let pt = serde_json::to_vec(&inner).unwrap();
    let env = seal_envelope(psk, TEST_CLIENT_ID, aad, &pt).unwrap();
    ok_json(env)
}

#[test]
fn test_full_wake_dedup_ack_and_report_lifecycle() {
    let psk = Psk::from_base64(TEST_PSK_B64).unwrap();
    let http = ScriptedHttp::new();
    let wol = RecordingWol::new();
    let clock = FakeClock::new(10_000);

    // 1. Cold start GET /challenge
    http.push(|method, url, _| {
        assert_eq!(method, "GET");
        assert!(url.ends_with("/api/v1/client/challenge?client_id=test-router-01"));
        Ok(ok_json(json!({"challenge": "ch-1", "expires_in": 30})))
    });

    // 2. First POST /poll -> delivers 1 wake task
    let psk_c = psk.clone();
    http.push(move |method, url, body| {
        assert_eq!(method, "POST");
        assert!(url.ends_with("/api/v1/client/poll"));
        let inner = decrypt_client_req(&psk_c, body, AAD_POLL_REQUEST);
        assert_eq!(inner["challenge"], "ch-1");
        assert_eq!(inner["ack_task_ids"], json!([]));
        Ok(encrypt_server_resp(
            &psk_c,
            AAD_POLL_RESPONSE,
            json!({
                "v": 1,
                "kind": "poll_response",
                "req_nonce": inner["req_nonce"],
                "next_challenge": "ch-2",
                "ack_received": [],
                "tasks": [{
                    "task_id": "11111111-1111-1111-1111-111111111111",
                    "action": "wake",
                    "mac": "aa:bb:cc:dd:ee:ff",
                    "broadcast_ipv4": "10.0.0.255",
                    "port": 9,
                    "attempt": 1,
                    "execute_within_ms": 5000
                }]
            }),
        ))
    });

    // 3. Second POST /poll -> carries ACK for task-1, server omits it from ack_received AND re-dispatches task-1 (dedup test!)
    let psk_c = psk.clone();
    http.push(move |_, _, body| {
        let inner = decrypt_client_req(&psk_c, body, AAD_POLL_REQUEST);
        assert_eq!(inner["challenge"], "ch-2");
        assert_eq!(
            inner["ack_task_ids"],
            json!(["11111111-1111-1111-1111-111111111111"])
        );
        Ok(encrypt_server_resp(
            &psk_c,
            AAD_POLL_RESPONSE,
            json!({
                "v": 1,
                "kind": "poll_response",
                "req_nonce": inner["req_nonce"],
                "next_challenge": "ch-3",
                "ack_received": [],
                "tasks": [{
                    "task_id": "11111111-1111-1111-1111-111111111111",
                    "action": "wake",
                    "mac": "aa:bb:cc:dd:ee:ff",
                    "broadcast_ipv4": "10.0.0.255",
                    "port": 9,
                    "attempt": 2,
                    "execute_within_ms": 4000
                }]
            }),
        ))
    });

    // 4. POST /report -> carries ACK for task-1, server confirms it in ack_received
    let psk_c = psk.clone();
    http.push(move |_, url, body| {
        assert!(url.ends_with("/api/v1/client/report"));
        let inner = decrypt_client_req(&psk_c, body, AAD_REPORT_REQUEST);
        assert_eq!(inner["challenge"], "ch-3");
        assert_eq!(
            inner["ack_task_ids"],
            json!(["11111111-1111-1111-1111-111111111111"])
        );
        Ok(encrypt_server_resp(
            &psk_c,
            AAD_REPORT_RESPONSE,
            json!({
                "v": 1,
                "kind": "report_response",
                "req_nonce": inner["req_nonce"],
                "next_challenge": "ch-4",
                "ack_received": ["11111111-1111-1111-1111-111111111111"]
            }),
        ))
    });

    let mut client = AegisClient::new(
        TEST_SERVER_URL.into(),
        TEST_CLIENT_ID.into(),
        psk,
        &http,
        &wol,
        clock,
        ZeroJitter,
        false,
        32,
    );

    let o1 = client.poll_once();
    assert!(o1.ok);
    assert_eq!(
        o1.tasks_executed,
        vec!["11111111-1111-1111-1111-111111111111"]
    );
    assert_eq!(wol.sent.borrow().len(), 1);
    assert_eq!(
        client.pending_acks().to_vec(),
        vec!["11111111-1111-1111-1111-111111111111"]
    );
    assert_eq!(client.current_challenge(), Some("ch-2"));

    // Second poll: re-dispatched task-1 must be deduped (no second UDP send!) and stay in pending_acks
    let o2 = client.poll_once();
    assert!(o2.ok);
    assert!(o2.tasks_executed.is_empty());
    assert_eq!(
        o2.tasks_deduped,
        vec!["11111111-1111-1111-1111-111111111111"]
    );
    assert_eq!(wol.sent.borrow().len(), 1);
    assert_eq!(
        client.pending_acks().to_vec(),
        vec!["11111111-1111-1111-1111-111111111111"]
    );

    // Report confirms ACK -> cleared from pending_acks
    let o3 = client.report_once();
    assert!(o3.ok);
    assert_eq!(
        o3.acks_confirmed,
        vec!["11111111-1111-1111-1111-111111111111"]
    );
    assert!(client.pending_acks().is_empty());
    assert_eq!(client.current_challenge(), Some("ch-4"));
}

#[test]
fn test_expired_window_udp_failure_and_security_rejections() {
    let psk = Psk::from_base64(TEST_PSK_B64).unwrap();
    let http = ScriptedHttp::new();
    let wol = RecordingWol::new();
    let clock = FakeClock::new(1000);

    // Challenge
    http.push(|_, _, _| Ok(ok_json(json!({"challenge": "ch-a", "expires_in": 30}))));

    // Poll 1: req_nonce mismatch -> MUST reject & clear challenge & back off
    let psk_c = psk.clone();
    http.push(move |_, _, _| {
        Ok(encrypt_server_resp(
            &psk_c,
            AAD_POLL_RESPONSE,
            json!({
                "v": 1,
                "kind": "poll_response",
                "req_nonce": "AAAAAAAAAAAAAAAAAAAAAA==",
                "next_challenge": "ch-bad",
                "ack_received": [],
                "tasks": []
            }),
        ))
    });

    // Re-fetch challenge (200 MUST NOT reset backoff!)
    http.push(|_, _, _| Ok(ok_json(json!({"challenge": "ch-b", "expires_in": 30}))));

    // Poll 2: HTTP 429 with Retry-After: 9
    http.push(|_, _, _| {
        let mut headers = BTreeMap::new();
        headers.insert("retry-after".into(), "9".into());
        Ok(HttpResponse {
            status_code: 429,
            headers,
            body: Vec::new(),
        })
    });

    // Poll 3: returns an expired task (execute_within_ms <= elapsed) and a valid task whose UDP fails
    let psk_c = psk.clone();
    let clock_c = clock.clone();
    http.push(move |_, _, body| {
        let inner = decrypt_client_req(&psk_c, body, AAD_POLL_REQUEST);
        // Simulate 2500ms network round-trip latency before response arrives
        clock_c.advance(2500);
        Ok(encrypt_server_resp(
            &psk_c,
            AAD_POLL_RESPONSE,
            json!({
                "v": 1,
                "kind": "poll_response",
                "req_nonce": inner["req_nonce"],
                "next_challenge": "ch-c",
                "ack_received": [],
                "tasks": [
                    {
                        "task_id": "22222222-2222-2222-2222-222222222222",
                        "action": "wake",
                        "mac": "aa:bb:cc:dd:ee:ff",
                        "broadcast_ipv4": "10.0.0.255",
                        "port": 9,
                        "attempt": 1,
                        "execute_within_ms": 2000
                    },
                    {
                        "task_id": "33333333-3333-3333-3333-333333333333",
                        "action": "wake",
                        "mac": "aa:bb:cc:dd:ee:ff",
                        "broadcast_ipv4": "10.0.0.255",
                        "port": 9,
                        "attempt": 1,
                        "execute_within_ms": 10000
                    }
                ]
            }),
        ))
    });

    // Poll 4: verifies failure code is reported and cleared on verified 200
    let psk_c = psk.clone();
    http.push(move |_, _, body| {
        let inner = decrypt_client_req(&psk_c, body, AAD_POLL_REQUEST);
        assert_eq!(inner["ack_task_ids"], json!([]));
        assert_eq!(
            inner["failures"],
            json!([{"task_id": "33333333-3333-3333-3333-333333333333", "error_code": "udp_send_failed"}])
        );
        Ok(encrypt_server_resp(
            &psk_c,
            AAD_POLL_RESPONSE,
            json!({
                "v": 1,
                "kind": "poll_response",
                "req_nonce": inner["req_nonce"],
                "next_challenge": "ch-d",
                "ack_received": [],
                "tasks": []
            }),
        ))
    });

    let mut client = AegisClient::new(
        TEST_SERVER_URL.into(),
        TEST_CLIENT_ID.into(),
        psk,
        &http,
        &wol,
        clock,
        ZeroJitter,
        false,
        32,
    );

    // 1. Nonce mismatch -> cleared challenge, backoff doubled to 2.0s
    let o1 = client.poll_once();
    assert!(!o1.ok);
    assert_eq!(o1.error.as_deref(), Some("inner_verification_failed"));
    assert!(client.current_challenge().is_none());
    assert_eq!(o1.suggested_sleep, Duration::from_secs(1));
    assert_eq!(client.backoff_seconds(), 2.0);

    // 2. Re-fetch challenge (does NOT reset backoff) + 429 Retry-After: 9 -> sleeps 9s, backoff doubles to 4s
    let o2 = client.poll_once();
    assert!(!o2.ok);
    assert_eq!(o2.status_code, Some(429));
    assert_eq!(o2.suggested_sleep, Duration::from_secs(9));
    assert_eq!(client.backoff_seconds(), 4.0);

    // 3. Verified 200 resets backoff to 1.0s; expired-task skipped; udp-fail-task fails without ACK
    *wol.fail_next.borrow_mut() = true;
    let o3 = client.poll_once();
    assert!(o3.ok);
    assert_eq!(client.backoff_seconds(), 1.0);
    assert_eq!(
        o3.tasks_skipped_expired,
        vec!["22222222-2222-2222-2222-222222222222"]
    );
    assert_eq!(
        o3.tasks_failed,
        vec!["33333333-3333-3333-3333-333333333333"]
    );
    assert!(client.pending_acks().is_empty());
    assert_eq!(
        client
            .pending_failures()
            .get("33333333-3333-3333-3333-333333333333")
            .map(String::as_str),
        Some("udp_send_failed")
    );

    // 4. Failure reported on next poll and cleared after verified 200
    let o4 = client.poll_once();
    assert!(o4.ok);
    assert!(client.pending_failures().is_empty());
}

#[test]
fn test_http_parser_and_config_parser() {
    let u = parse_url("http://192.0.2.10:8080/api/v1/client/poll").unwrap();
    assert!(!u.is_https);
    assert_eq!(u.host, "192.0.2.10");
    assert_eq!(u.port, 8080);
    assert_eq!(u.host_header, "192.0.2.10:8080");
    assert_eq!(u.path_and_query, "/api/v1/client/poll");

    let u6 = parse_url("https://[2001:db8::1]:8443/api/v1/client/poll").unwrap();
    assert!(u6.is_https);
    assert_eq!(u6.host, "2001:db8::1");
    assert_eq!(u6.port, 8443);
    assert_eq!(u6.host_header, "[2001:db8::1]:8443");

    // Server URL validation delegates authority/port checks consistently
    assert_eq!(
        validate_server_url("https://wol.example.com/").unwrap(),
        "https://wol.example.com"
    );
    assert!(validate_server_url("http://user@wol.example.com").is_err());
    assert!(validate_server_url("http://wol.example.com:badport").is_err());
    assert!(validate_server_url("http://wol.example.com?q=1").is_err());

    // Chunked transfer decoding
    let raw_chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    let mut cur = Cursor::new(&raw_chunked[..]);
    let resp = read_http_response(&mut cur, Instant::now() + Duration::from_secs(5)).unwrap();
    assert_eq!(resp.status_code, 200);
    assert_eq!(resp.body, b"hello world");

    // Enforce 64 KiB body cap before buffering
    let oversized_hdr = b"HTTP/1.1 200 OK\r\nContent-Length: 70000\r\n\r\n";
    let mut cur2 = Cursor::new(&oversized_hdr[..]);
    let err = read_http_response(&mut cur2, Instant::now() + Duration::from_secs(5)).unwrap_err();
    assert!(matches!(err, HttpError::ResponseTooLarge));

    // Config parser
    let kv = parse_kv_config(
        "# comment\nserver_url = \"http://192.0.2.10:8080\"\nclient_id=test-router-01\ninterface='br-lan'\n",
    )
    .unwrap();
    assert_eq!(kv["server_url"], "http://192.0.2.10:8080");
    assert_eq!(kv["client_id"], "test-router-01");
    assert_eq!(kv["interface"], "br-lan");
}

#[test]
fn test_401_409_301_backoff_and_ring_buffer_eviction() {
    let psk = Psk::from_base64(TEST_PSK_B64).unwrap();
    let http = ScriptedHttp::new();
    let wol = RecordingWol::new();
    let clock = FakeClock::new(100);

    let mut client = AegisClient::new(
        TEST_SERVER_URL.into(),
        TEST_CLIENT_ID.into(),
        psk.clone(),
        &http,
        &wol,
        clock,
        ZeroJitter,
        false,
        2, // small ring buffer of 2 to verify FIFO eviction
    );
    client.add_pending_ack("44444444-4444-4444-4444-444444444444");

    // Cold start fetches ch-0, then the first POST returns 401.
    http.push(|_, _, _| Ok(ok_json(json!({"challenge": "ch-0", "expires_in": 30}))));

    // 401 clears challenge, preserves pending_acks, backoff 1 -> 2
    http.push(|_, _, _| {
        Ok(HttpResponse {
            status_code: 401,
            headers: BTreeMap::new(),
            body: Vec::new(),
        })
    });
    let o1 = client.poll_once();
    assert!(!o1.ok);
    assert_eq!(o1.status_code, Some(401));
    assert!(client.current_challenge().is_none());
    assert_eq!(
        client.pending_acks().to_vec(),
        vec!["44444444-4444-4444-4444-444444444444"]
    );
    assert_eq!(o1.suggested_sleep, Duration::from_secs(1));

    // Re-fetch challenge + 409 clears challenge, backoff 2 -> 4
    http.push(|_, _, _| Ok(ok_json(json!({"challenge": "ch-1", "expires_in": 30}))));
    http.push(|_, _, _| {
        Ok(HttpResponse {
            status_code: 409,
            headers: BTreeMap::new(),
            body: Vec::new(),
        })
    });
    let o2 = client.poll_once();
    assert!(!o2.ok);
    assert_eq!(o2.status_code, Some(409));
    assert!(client.current_challenge().is_none());
    assert_eq!(
        client.pending_acks().to_vec(),
        vec!["44444444-4444-4444-4444-444444444444"]
    );
    assert_eq!(o2.suggested_sleep, Duration::from_secs(2));

    // Re-fetch challenge + 301 redirect NOT followed -> clears challenge, backoff 4 -> 8
    http.push(|_, _, _| Ok(ok_json(json!({"challenge": "ch-2", "expires_in": 30}))));
    http.push(|_, _, _| {
        let mut h = BTreeMap::new();
        h.insert("location".into(), "https://evil.example/".into());
        Ok(HttpResponse {
            status_code: 301,
            headers: h,
            body: Vec::new(),
        })
    });
    let o3 = client.poll_once();
    assert!(!o3.ok);
    assert_eq!(o3.status_code, Some(301));
    assert!(client.current_challenge().is_none());
    assert_eq!(o3.suggested_sleep, Duration::from_secs(4));

    // Verified 200 with 3 tasks (1 invalid multicast MAC + 3 valid -> tests FIFO ring size 2)
    http.push(|_, _, _| Ok(ok_json(json!({"challenge": "ch-3", "expires_in": 30}))));
    let psk_c = psk.clone();
    http.push(move |_, _, body| {
        let inner = decrypt_client_req(&psk_c, body, AAD_POLL_REQUEST);
        Ok(encrypt_server_resp(
            &psk_c,
            AAD_POLL_RESPONSE,
            json!({
                "v": 1,
                "kind": "poll_response",
                "req_nonce": inner["req_nonce"],
                "next_challenge": "ch-4",
                "ack_received": ["44444444-4444-4444-4444-444444444444"],
                "tasks": [
                    {"task_id": "55555555-5555-5555-5555-555555555555", "action": "wake", "mac": "01:00:5e:00:00:01", "broadcast_ipv4": "10.0.0.255", "port": 9, "attempt": 1, "execute_within_ms": 5000},
                    {"task_id": "66666666-6666-6666-6666-666666666666", "action": "wake", "mac": "aa:bb:cc:dd:ee:01", "broadcast_ipv4": "10.0.0.255", "port": 9, "attempt": 1, "execute_within_ms": 5000},
                    {"task_id": "77777777-7777-7777-7777-777777777777", "action": "wake", "mac": "aa:bb:cc:dd:ee:02", "broadcast_ipv4": "10.0.0.255", "port": 9, "attempt": 1, "execute_within_ms": 5000},
                    {"task_id": "88888888-8888-8888-8888-888888888888", "action": "wake", "mac": "aa:bb:cc:dd:ee:03", "broadcast_ipv4": "10.0.0.255", "port": 9, "attempt": 1, "execute_within_ms": 5000}
                ]
            }),
        ))
    });
    let o4 = client.poll_once();
    assert!(o4.ok);
    assert_eq!(client.backoff_seconds(), 1.0);
    assert_eq!(
        o4.acks_confirmed,
        vec!["44444444-4444-4444-4444-444444444444"]
    );
    assert_eq!(
        o4.tasks_failed,
        vec!["55555555-5555-5555-5555-555555555555"]
    );
    assert_eq!(
        client
            .pending_failures()
            .get("55555555-5555-5555-5555-555555555555")
            .map(String::as_str),
        Some("invalid_task_params")
    );
    assert_eq!(
        o4.tasks_executed,
        vec![
            "66666666-6666-6666-6666-666666666666",
            "77777777-7777-7777-7777-777777777777",
            "88888888-8888-8888-8888-888888888888"
        ]
    );
    // Ring size is 2 -> t1 evicted, t2 and t3 remain
    assert_eq!(client.executed_history().len(), 2);
    assert_eq!(
        client.executed_history()[0],
        "77777777-7777-7777-7777-777777777777"
    );
    assert_eq!(
        client.executed_history()[1],
        "88888888-8888-8888-8888-888888888888"
    );
}

#[test]
fn test_tls_verify_modes_pins_and_keepalive_reuse() {
    use aegiswol_client::config::{parse_tls_pins, TlsVerifyMode};
    use aegiswol_client::http::{HttpClientOptions, StdHttpClient};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    assert_eq!(
        TlsVerifyMode::parse("strict").unwrap(),
        TlsVerifyMode::Strict
    );
    assert_eq!(TlsVerifyMode::parse("auto").unwrap(), TlsVerifyMode::Auto);
    assert_eq!(
        TlsVerifyMode::parse("no_time").unwrap(),
        TlsVerifyMode::NoTime
    );
    assert_eq!(TlsVerifyMode::parse("pin").unwrap(), TlsVerifyMode::Pin);
    assert_eq!(TlsVerifyMode::parse("none").unwrap(), TlsVerifyMode::None);
    assert!(TlsVerifyMode::parse("bogus").is_err());

    let pins = parse_tls_pins("sha256//AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=, AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=").unwrap();
    assert_eq!(pins.len(), 2);
    assert!(parse_tls_pins("sha256//bad").is_err());

    // Real TCP keep-alive test: two sequential requests should accept only ONE TCP connection
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let accept_count = Arc::new(AtomicUsize::new(0));
    let accept_count_srv = accept_count.clone();

    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        accept_count_srv.fetch_add(1, Ordering::SeqCst);
        let mut buf = [0u8; 4096];
        for i in 0..2 {
            let n = stream.read(&mut buf).unwrap();
            assert!(n > 0);
            let body = if i == 0 { b"one" } else { b"two" };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                std::str::from_utf8(body).unwrap()
            );
            stream.write_all(resp.as_bytes()).unwrap();
            stream.flush().unwrap();
        }
    });

    let client = StdHttpClient::new(
        HttpClientOptions {
            connect_timeout: Duration::from_secs(2),
            read_timeout: Duration::from_secs(2),
            keepalive_idle: Some(Duration::from_secs(30)),
            #[cfg(feature = "tls")]
            tls: Default::default(),
        },
        false,
    )
    .unwrap();

    let url = format!("http://{addr}/api/v1/client/challenge?client_id=test");
    let r1 = client.request("GET", &url, None, None).unwrap();
    assert_eq!(r1.body, b"one");
    let r2 = client.request("GET", &url, None, None).unwrap();
    assert_eq!(r2.body, b"two");
    assert_eq!(accept_count.load(Ordering::SeqCst), 1);

    handle.join().unwrap();
}

#[test]
fn test_run_forever_cools_down_after_success() {
    let psk = Psk::from_base64(TEST_PSK_B64).unwrap();
    let http = ScriptedHttp::new();
    let wol = RecordingWol::new();
    let shutdown = Arc::new(AtomicBool::new(false));

    http.push(|_, _, _| Ok(ok_json(json!({"challenge": "ch-spin", "expires_in": 30}))));

    let poll_count = Rc::new(RefCell::new(0usize));
    for i in 0..3 {
        let psk_c = psk.clone();
        let count_c = poll_count.clone();
        let shutdown_c = shutdown.clone();
        http.push(move |_, _, body| {
            *count_c.borrow_mut() += 1;
            if i == 2 {
                shutdown_c.store(true, Ordering::SeqCst);
            }
            let inner = decrypt_client_req(&psk_c, body, AAD_POLL_REQUEST);
            Ok(encrypt_server_resp(
                &psk_c,
                AAD_POLL_RESPONSE,
                json!({
                    "v": 1,
                    "kind": "poll_response",
                    "req_nonce": inner["req_nonce"],
                    "next_challenge": "ch-spin",
                    "ack_received": [],
                    "tasks": []
                }),
            ))
        });
    }

    let mut client = AegisClient::new(
        TEST_SERVER_URL.into(),
        TEST_CLIENT_ID.into(),
        psk,
        &http,
        &wol,
        StdMonotonicClock::new(),
        ZeroJitter,
        false,
        32,
    );

    let started = Instant::now();
    client.run_forever(shutdown.as_ref());
    let elapsed = started.elapsed();

    assert_eq!(*poll_count.borrow(), 3);
    // Two inter-response cooldowns of 100ms must be observable.
    assert!(
        elapsed >= Duration::from_millis(190),
        "successful responses were not rate-limited: {elapsed:?}"
    );
}

#[test]
fn test_pending_ack_is_dropped_after_ttl() {
    const ACK_TASK: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    let psk = Psk::from_base64(TEST_PSK_B64).unwrap();
    let http = ScriptedHttp::new();
    let wol = RecordingWol::new();
    let clock = FakeClock::new(1_000);

    http.push(|_, _, _| Ok(ok_json(json!({"challenge": "ch-1", "expires_in": 30}))));

    let psk_c = psk.clone();
    http.push(move |_, _, body| {
        let inner = decrypt_client_req(&psk_c, body, AAD_POLL_REQUEST);
        Ok(encrypt_server_resp(
            &psk_c,
            AAD_POLL_RESPONSE,
            json!({
                "v": 1, "kind": "poll_response",
                "req_nonce": inner["req_nonce"],
                "next_challenge": "ch-2",
                "ack_received": [],
                "tasks": [{
                    "task_id": ACK_TASK,
                    "action": "wake",
                    "mac": "aa:bb:cc:dd:ee:ff",
                    "broadcast_ipv4": "10.0.0.255",
                    "port": 9,
                    "attempt": 1,
                    "execute_within_ms": 5000
                }]
            }),
        ))
    });

    let psk_c = psk.clone();
    http.push(move |_, _, body| {
        let inner = decrypt_client_req(&psk_c, body, AAD_POLL_REQUEST);
        assert_eq!(
            inner["ack_task_ids"],
            json!([]),
            "stale ACK must be dropped"
        );
        Ok(encrypt_server_resp(
            &psk_c,
            AAD_POLL_RESPONSE,
            json!({
                "v": 1, "kind": "poll_response",
                "req_nonce": inner["req_nonce"],
                "next_challenge": "ch-3",
                "ack_received": [],
                "tasks": []
            }),
        ))
    });

    let mut client = AegisClient::new(
        TEST_SERVER_URL.into(),
        TEST_CLIENT_ID.into(),
        psk,
        &http,
        &wol,
        clock.clone(),
        ZeroJitter,
        false,
        32,
    );
    let o1 = client.poll_once();
    assert!(o1.ok);
    assert_eq!(client.pending_acks().to_vec(), vec![ACK_TASK]);

    clock.advance(60_001);
    let o2 = client.poll_once();
    assert!(o2.ok);
    assert!(client.pending_acks().is_empty());
}

#[test]
fn test_unrelated_ack_receipt_is_rejected() {
    const ACKED: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
    const FORGED: &str = "cccccccc-cccc-cccc-cccc-cccccccccccc";
    let psk = Psk::from_base64(TEST_PSK_B64).unwrap();
    let http = ScriptedHttp::new();
    let wol = RecordingWol::new();

    http.push(|_, _, _| Ok(ok_json(json!({"challenge": "ch-1", "expires_in": 30}))));

    let psk_c = psk.clone();
    http.push(move |_, _, body| {
        let inner = decrypt_client_req(&psk_c, body, AAD_POLL_REQUEST);
        Ok(encrypt_server_resp(
            &psk_c,
            AAD_POLL_RESPONSE,
            json!({
                "v": 1, "kind": "poll_response",
                "req_nonce": inner["req_nonce"],
                "next_challenge": "ch-2",
                "ack_received": [FORGED],
                "tasks": []
            }),
        ))
    });

    let mut client = AegisClient::new(
        TEST_SERVER_URL.into(),
        TEST_CLIENT_ID.into(),
        psk,
        &http,
        &wol,
        FakeClock::new(0),
        ZeroJitter,
        false,
        32,
    );
    client.add_pending_ack(ACKED);

    let o = client.poll_once();
    assert!(!o.ok);
    assert_eq!(o.error.as_deref(), Some("inner_verification_failed"));
    assert_eq!(client.pending_acks().to_vec(), vec![ACKED]);
}

/// Regression: `--use-report` used to REPLACE `/poll` whenever any ACK was pending.
/// With one unacknowledged ACK the client then sent nothing but `/report` for the
/// whole 60s ACK TTL and could not receive new wake tasks. `/poll` must run on
/// every cycle; `/report` is only an extra flush for freshly produced work.
#[test]
fn test_use_report_never_starves_poll() {
    const STALE_ACK: &str = "dddddddd-dddd-dddd-dddd-dddddddddddd";
    const TASK: &str = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee";

    let psk = Psk::from_base64(TEST_PSK_B64).unwrap();
    let http = ScriptedHttp::new();
    let wol = RecordingWol::new();
    let shutdown = Arc::new(AtomicBool::new(false));

    http.push(|_, _, _| Ok(ok_json(json!({"challenge": "ch-1"}))));

    // Encrypted request order will be: poll, report, poll, poll.
    // Responses NEVER receipt an ACK, which is exactly the starvation trigger.
    for i in 0..4 {
        let p = psk.clone();
        let sh = shutdown.clone();
        http.push(move |_, url, body| {
            let is_report = url.ends_with("/api/v1/client/report");
            let req_aad = if is_report {
                AAD_REPORT_REQUEST
            } else {
                AAD_POLL_REQUEST
            };
            let resp_aad = if is_report {
                AAD_REPORT_RESPONSE
            } else {
                AAD_POLL_RESPONSE
            };
            let inner = decrypt_client_req(&p, body, req_aad);
            if i == 3 {
                sh.store(true, Ordering::SeqCst);
            }
            let mut resp = json!({
                "v": 1,
                "kind": if is_report { "report_response" } else { "poll_response" },
                "req_nonce": inner["req_nonce"],
                "next_challenge": "ch-2",
                "ack_received": [],
            });
            if !is_report {
                resp["tasks"] = if i == 0 {
                    json!([{
                        "task_id": TASK,
                        "action": "wake",
                        "mac": "aa:bb:cc:dd:ee:ff",
                        "broadcast_ipv4": "10.0.0.255",
                        "port": 9,
                        "execute_within_ms": 5000
                    }])
                } else {
                    json!([])
                };
            }
            Ok(encrypt_server_resp(&p, resp_aad, resp))
        });
    }

    let mut client = AegisClient::new(
        TEST_SERVER_URL.into(),
        TEST_CLIENT_ID.into(),
        psk,
        &http,
        &wol,
        FakeClock::new(1_000),
        ZeroJitter,
        true, // use_report = true
        32,
    );
    client.add_pending_ack(STALE_ACK);
    client.run_forever(shutdown.as_ref());

    let urls = http.urls();
    let polls = urls.iter().filter(|u| u.contains("/poll")).count();
    let reports = urls.iter().filter(|u| u.contains("/report")).count();
    assert_eq!(polls, 3, "poll was starved: {urls:?}");
    assert_eq!(reports, 1, "report should flush only fresh work: {urls:?}");
    assert_eq!(wol.sent.borrow().len(), 1);
}

// Serialise tests that touch process-wide environment variables.
static ENV_LOCK: Mutex<()> = Mutex::new(());

/// Regression: config `psk_file` used to take precedence over `AEGISWOL_PSK`,
/// contradicting the documented "CLI > env > file" chain.
#[test]
fn test_load_config_env_psk_beats_config_psk_file() {
    let _guard = ENV_LOCK.lock().unwrap();
    let dir = std::env::temp_dir().join(format!("aegiswol-cfg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let bad_psk = dir.join("bad.psk");
    std::fs::write(&bad_psk, "AAAA").unwrap();
    let conf = dir.join("client.conf");
    std::fs::write(
        &conf,
        format!(
            "server_url = http://127.0.0.1:9\nclient_id = test-router-01\npsk_file = {}\n",
            bad_psk.display()
        ),
    )
    .unwrap();

    for key in [
        "AEGISWOL_PSK_FILE",
        "AEGISWOL_SERVER_URL",
        "AEGISWOL_CLIENT_ID",
        "AEGISWOL_CONFIG",
    ] {
        std::env::remove_var(key);
    }
    let ov = CliOverrides {
        config_path: Some(conf.clone()),
        ..CliOverrides::default()
    };

    // 1. Environment PSK must win over the (invalid) config psk_file.
    std::env::set_var("AEGISWOL_PSK", TEST_PSK_B64);
    let with_env = load_config(&ov);
    std::env::remove_var("AEGISWOL_PSK");
    assert!(
        with_env.is_ok(),
        "AEGISWOL_PSK must override config psk_file: {with_env:?}"
    );
    assert_eq!(with_env.unwrap().client_id, TEST_CLIENT_ID);

    // 2. Without the env var the config psk_file is still honoured (and fails
    //    because it contains an invalid PSK).
    let without_env = load_config(&ov);
    assert!(without_env.is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_url_rejects_illegal_request_targets() {
    // A space in the path used to pass validation and produce an invalid request line.
    assert!(validate_server_url("http://127.0.0.1:8080/my path").is_err());
    assert!(parse_url("http://127.0.0.1:9/a\tb").is_err());
    assert!(validate_server_url("http://127.0.0.1:0").is_err());
    assert!(validate_server_url("http://2001:db8::1").is_err());

    // Path prefixes remain supported (reverse-proxy sub-path deployments).
    let u = parse_url("http://127.0.0.1:9/prefix").unwrap();
    assert_eq!(u.path_and_query, "/prefix");

    // Header lookup is case-insensitive for external callers of the public API.
    let mut headers = BTreeMap::new();
    headers.insert("retry-after".to_owned(), "9".to_owned());
    let resp = HttpResponse {
        status_code: 429,
        headers,
        body: Vec::new(),
    };
    assert_eq!(resp.parse_retry_after(), 9.0);
    assert_eq!(resp.header("Retry-After"), Some("9"));
}

// ---------------------------------------------------------------------------
// Regression tests for the second review round (time semantics, ordering,
// interim HTTP responses, Retry-After, and secret-file bounds).
// ---------------------------------------------------------------------------

/// Answers every poll/report with a fully verified 200 that NEVER receipts an
/// ACK. Used to prove ACK lifetime depends on monotonic time, not request count.
struct NeverAckHttp {
    psk: Psk,
    seen_acks: RefCell<Vec<Vec<String>>>,
    seen_failures: RefCell<Vec<Vec<String>>>,
}

impl NeverAckHttp {
    fn new(psk: Psk) -> Self {
        Self {
            psk,
            seen_acks: RefCell::new(Vec::new()),
            seen_failures: RefCell::new(Vec::new()),
        }
    }
}

impl HttpTransport for &NeverAckHttp {
    fn request(
        &self,
        _method: &str,
        url: &str,
        body: Option<&[u8]>,
        _ct: Option<&str>,
    ) -> Result<HttpResponse, HttpError> {
        if url.contains("/challenge") {
            return Ok(ok_json(json!({"challenge": "ch-loop"})));
        }
        let is_report = url.ends_with("/api/v1/client/report");
        let (req_aad, resp_aad, kind) = if is_report {
            (AAD_REPORT_REQUEST, AAD_REPORT_RESPONSE, "report_response")
        } else {
            (AAD_POLL_REQUEST, AAD_POLL_RESPONSE, "poll_response")
        };
        let inner = decrypt_client_req(&self.psk, body, req_aad);
        let acks: Vec<String> = inner["ack_task_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        let failures: Vec<String> = inner["failures"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["task_id"].as_str().unwrap().to_owned())
            .collect();
        self.seen_acks.borrow_mut().push(acks);
        self.seen_failures.borrow_mut().push(failures);
        let mut resp = json!({
            "v": 1, "kind": kind,
            "req_nonce": inner["req_nonce"],
            "next_challenge": "ch-loop",
            "ack_received": [],
        });
        if !is_report {
            resp["tasks"] = json!([]);
        }
        Ok(encrypt_server_resp(&self.psk, resp_aad, resp))
    }
}

fn loop_client<'a>(
    psk: Psk,
    http: &'a NeverAckHttp,
    wol: &'a RecordingWol,
    clock: FakeClock,
    use_report: bool,
) -> AegisClient<&'a NeverAckHttp, &'a RecordingWol, FakeClock, ZeroJitter> {
    AegisClient::new(
        TEST_SERVER_URL.into(),
        TEST_CLIENT_ID.into(),
        psk,
        http,
        wol,
        clock,
        ZeroJitter,
        use_report,
        32,
    )
}

/// A request-count budget used to retire an ACK after 50 requests (~5s at the
/// fixed 100ms cooldown, ~2.5s with --use-report) even though the 60s TTL had
/// barely started. Time must be the only expiry criterion.
#[test]
fn test_ack_lifetime_is_time_based_not_request_count_based() {
    const TID: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    let psk = Psk::from_base64(TEST_PSK_B64).unwrap();
    let http = NeverAckHttp::new(psk.clone());
    let wol = RecordingWol::new();
    let clock = FakeClock::new(1_000);
    let mut client = loop_client(psk, &http, &wol, clock.clone(), false);

    client.add_pending_ack(TID);
    for _ in 0..120 {
        client.poll_once();
    }
    let seen = http.seen_acks.borrow();
    assert_eq!(seen.len(), 120);
    assert!(
        seen.iter().all(|acks| acks == &[TID.to_owned()]),
        "ACK disappeared before its 60s TTL"
    );
    assert_eq!(client.pending_acks(), &[TID.to_owned()]);
    drop(seen);

    // The TTL still works: it is now the sole expiry criterion.
    clock.advance(60_001);
    client.poll_once();
    assert!(client.pending_acks().is_empty());
    assert!(http.seen_acks.borrow().last().unwrap().is_empty());
}

/// `/report` is a supplementary flush, not a new delivery attempt, so it must
/// not shorten the ACK lifetime either.
#[test]
fn test_use_report_does_not_shorten_ack_lifetime() {
    const TID: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
    let psk = Psk::from_base64(TEST_PSK_B64).unwrap();
    let http = NeverAckHttp::new(psk.clone());
    let wol = RecordingWol::new();
    let mut client = loop_client(psk, &http, &wol, FakeClock::new(1_000), true);

    client.add_pending_ack(TID);
    for _ in 0..80 {
        assert!(client.poll_once().ok);
        assert!(client.report_once().ok);
    }
    assert_eq!(http.seen_acks.borrow().len(), 160);
    assert!(
        http.seen_acks
            .borrow()
            .iter()
            .all(|acks| acks == &[TID.to_owned()]),
        "--use-report consumed the ACK lifetime twice as fast"
    );
    assert_eq!(client.pending_acks(), &[TID.to_owned()]);
}

/// Consecutive fast, progress-free responses must back off instead of holding
/// a flat 10 QPS. Real long-poll cycles (>=500ms) reset the counter.
#[test]
fn test_immediate_replies_back_off_instead_of_spinning() {
    let psk = Psk::from_base64(TEST_PSK_B64).unwrap();
    let http = ScriptedHttp::new();
    let wol = RecordingWol::new();
    let shutdown = Arc::new(AtomicBool::new(false));

    http.push(|_, _, _| Ok(ok_json(json!({"challenge": "ch"}))));
    for i in 0..6 {
        let p = psk.clone();
        let sh = shutdown.clone();
        http.push(move |_, _, body| {
            let inner = decrypt_client_req(&p, body, AAD_POLL_REQUEST);
            if i == 5 {
                sh.store(true, Ordering::SeqCst);
            }
            Ok(encrypt_server_resp(
                &p,
                AAD_POLL_RESPONSE,
                json!({
                    "v": 1, "kind": "poll_response",
                    "req_nonce": inner["req_nonce"],
                    "next_challenge": "ch",
                    "ack_received": [],
                    "tasks": [],
                }),
            ))
        });
    }

    let mut client = AegisClient::new(
        TEST_SERVER_URL.into(),
        TEST_CLIENT_ID.into(),
        psk,
        &http,
        &wol,
        StdMonotonicClock::new(),
        ZeroJitter,
        false,
        32,
    );
    let started = Instant::now();
    client.run_forever(shutdown.as_ref());
    let elapsed = started.elapsed();
    // 100 + 200 + 400 + 800 + 1600 = 3100ms before the shutdown cycle.
    assert!(
        elapsed >= Duration::from_millis(2_700),
        "cooldown did not grow: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(8),
        "cooldown too slow: {elapsed:?}"
    );
}

/// Failures must be reported in arrival (FIFO) order, not BTreeMap key order.
#[test]
fn test_failures_are_reported_in_arrival_order() {
    let psk = Psk::from_base64(TEST_PSK_B64).unwrap();
    let http = ScriptedHttp::new();
    let wol = RecordingWol::new();

    // Arrival order is descending lexicographically, so the two orders differ.
    let ids: Vec<String> = (1..=70u32)
        .rev()
        .map(|n| format!("{n:08x}-0000-0000-0000-000000000000"))
        .collect();
    let tasks: Vec<Value> = ids
        .iter()
        .map(|id| {
            json!({
                "task_id": id,
                "action": "wake",
                "mac": "00:00:00:00:00:00", // invalid -> record_failure
                "broadcast_ipv4": "10.0.0.255",
                "port": 9,
                "execute_within_ms": 5000,
            })
        })
        .collect();

    http.push(|_, _, _| Ok(ok_json(json!({"challenge": "ch-1"}))));
    let p = psk.clone();
    http.push(move |_, _, body| {
        let inner = decrypt_client_req(&p, body, AAD_POLL_REQUEST);
        Ok(encrypt_server_resp(
            &p,
            AAD_POLL_RESPONSE,
            json!({
                "v": 1, "kind": "poll_response",
                "req_nonce": inner["req_nonce"],
                "next_challenge": "ch-2",
                "ack_received": [],
                "tasks": tasks,
            }),
        ))
    });
    let expected = ids[..64].to_vec();
    let p = psk.clone();
    http.push(move |_, _, body| {
        let inner = decrypt_client_req(&p, body, AAD_POLL_REQUEST);
        let reported: Vec<String> = inner["failures"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["task_id"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(reported, expected, "failures were not sent FIFO");
        Ok(encrypt_server_resp(
            &p,
            AAD_POLL_RESPONSE,
            json!({
                "v": 1, "kind": "poll_response",
                "req_nonce": inner["req_nonce"],
                "next_challenge": "ch-3",
                "ack_received": [],
                "tasks": [],
            }),
        ))
    });

    let mut client = AegisClient::new(
        TEST_SERVER_URL.into(),
        TEST_CLIENT_ID.into(),
        psk,
        &http,
        &wol,
        FakeClock::new(1_000),
        ZeroJitter,
        false,
        32,
    );
    assert!(client.poll_once().ok);
    assert!(client.poll_once().ok);
}

#[test]
fn test_retry_after_above_backoff_ceiling_is_honoured() {
    let psk = Psk::from_base64(TEST_PSK_B64).unwrap();
    let http = ScriptedHttp::new();
    let wol = RecordingWol::new();
    http.push(|_, _, _| Ok(ok_json(json!({"challenge": "ch-1"}))));
    http.push(|_, _, _| {
        let mut headers = BTreeMap::new();
        headers.insert("retry-after".to_owned(), "120".to_owned());
        Ok(HttpResponse {
            status_code: 429,
            headers,
            body: Vec::new(),
        })
    });
    let mut client = AegisClient::new(
        TEST_SERVER_URL.into(),
        TEST_CLIENT_ID.into(),
        psk,
        &http,
        &wol,
        FakeClock::new(1_000),
        ZeroJitter,
        false,
        32,
    );
    let out = client.poll_once();
    assert_eq!(out.status_code, Some(429));
    assert_eq!(out.suggested_sleep, Duration::from_secs(120));
}

#[test]
fn test_http_parser_interim_responses_and_retry_after_date() {
    // 1xx is interim: its header block must be skipped and the final response
    // parsed, or a keep-alive connection would be reused out of sync.
    let raw = b"HTTP/1.1 100 Continue\r\nX-Interim: 1\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
    let mut cur = Cursor::new(&raw[..]);
    let resp = read_http_response(&mut cur, Instant::now() + Duration::from_secs(5)).unwrap();
    assert_eq!(resp.status_code, 200);
    assert_eq!(resp.body, b"abc");
    assert_eq!(resp.header("X-Interim"), None);

    // RFC 9112 requires exactly three digits; parse::<u16>() alone accepts 0200.
    let bad = b"HTTP/1.1 0200 OK\r\nContent-Length: 0\r\n\r\n";
    let mut cur2 = Cursor::new(&bad[..]);
    assert!(matches!(
        read_http_response(&mut cur2, Instant::now() + Duration::from_secs(5)),
        Err(HttpError::MalformedResponse(_))
    ));

    let mut h = BTreeMap::new();
    h.insert(
        "retry-after".to_owned(),
        "Sun, 06 Nov 1994 08:49:37 GMT".to_owned(),
    );
    let date_resp = HttpResponse {
        status_code: 429,
        headers: h,
        body: Vec::new(),
    };
    assert_eq!(date_resp.parse_retry_after(), 60.0);

    let mut h2 = BTreeMap::new();
    h2.insert("retry-after".to_owned(), "120".to_owned());
    let large = HttpResponse {
        status_code: 429,
        headers: h2,
        body: Vec::new(),
    };
    assert_eq!(large.parse_retry_after(), 120.0);
}

#[test]
fn test_oversized_psk_file_is_rejected() {
    let _guard = ENV_LOCK.lock().unwrap();
    for key in [
        "AEGISWOL_PSK",
        "AEGISWOL_PSK_FILE",
        "AEGISWOL_SERVER_URL",
        "AEGISWOL_CLIENT_ID",
        "AEGISWOL_CONFIG",
    ] {
        std::env::remove_var(key);
    }
    let dir = std::env::temp_dir().join(format!("aegiswol-size-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let big = dir.join("big.psk");
    std::fs::write(&big, vec![b'A'; 70 * 1024]).unwrap();
    let conf = dir.join("client.conf");
    std::fs::write(
        &conf,
        format!(
            "server_url = http://127.0.0.1:9\nclient_id = test-router-01\npsk_file = {}\n",
            big.display()
        ),
    )
    .unwrap();
    let ov = CliOverrides {
        config_path: Some(conf),
        ..CliOverrides::default()
    };
    let err = load_config(&ov).unwrap_err();
    assert!(err.message.contains("too large"), "{}", err.message);
    let _ = std::fs::remove_dir_all(&dir);
}
