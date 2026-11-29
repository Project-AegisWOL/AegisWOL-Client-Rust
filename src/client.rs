//! AegisWOL v1 Client state machine (zero wall-clock dependency, RAM-only state).
//!
//! Protocol invariants:
//! - Single in-flight HTTP request at a time
//! - Monotonic clock only (`Instant` / `CLOCK_MONOTONIC`)
//! - `pending_acks`: ordered set, max 64 per request; confirmed by `ack_received` or expired
//!   after a bounded lifetime/retry budget so an unacknowledged task cannot be retried forever
//! - `executed_history`: 32-entry FIFO ring buffer for local deduplication
//! - Backoff: 1 -> 2 -> 4 -> 8 -> 16 -> 30s with +/-25% CSPRNG jitter, reset ONLY after verified
//!   encrypted HTTP 200 response.
//! - Successful responses also observe a short cooldown so `immediate` server replies cannot
//!   turn the client into a busy loop.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::config::{ClientConfig, LogLevel, DEFAULT_HISTORY_SIZE};
use crate::crypto::{
    constant_time_eq, fill_random, open_envelope, parse_outer_envelope, random_req_nonce_b64,
    seal_envelope, Psk, AAD_POLL_REQUEST, AAD_POLL_RESPONSE, AAD_REPORT_REQUEST,
    AAD_REPORT_RESPONSE, PROTOCOL_VERSION,
};
use crate::http::{HttpResponse, HttpTransport, MAX_RETRY_AFTER_SECS};
use crate::log;
use crate::validators::{
    as_strict_i64, format_mac, parse_strict_json_object, parse_unicast_mac,
    validate_broadcast_ipv4, validate_port, validate_task_id, MAX_ACK_ITEMS, MAX_CHALLENGE_LEN,
    MAX_DEVICE_BODY_BYTES, MAX_FAILURE_ITEMS,
};
use crate::wol::{build_magic_packet, WolSender};

const MAX_BACKOFF_SECS: f64 = 30.0;
const MIN_BACKOFF_SECS: f64 = 0.05;
const MAX_PENDING_ACKS_RAM: usize = 4096;
const MAX_PENDING_FAILURES_RAM: usize = 512;
/// Minimum idle gap after a verified 200 response. Grows when the server keeps
/// answering immediately without any progress (see `idle_successes`).
const SUCCESS_COOLDOWN: Duration = Duration::from_millis(100);
const MAX_SUCCESS_COOLDOWN: Duration = Duration::from_millis(2_000);
/// A poll that took at least this long was a real long-poll, not an immediate
/// reply, so it does not need an extra client-side cooldown.
const SLOW_CYCLE_THRESHOLD: Duration = Duration::from_millis(500);
/// Drop an ACK that the server never receipts after this monotonic lifetime.
/// This is the SOLE ACK expiry criterion: request-count budgets made the
/// lifetime collapse to a few seconds whenever the server replied immediately.
const ACK_TTL_MS: u64 = 60_000;
/// Maximum accepted `execute_within_ms` value (matches the server's dispatch window).
const MAX_EXECUTE_WITHIN_MS: i64 = 300_000;

pub trait MonotonicClock {
    fn now_ms(&self) -> u64;
}

pub struct StdMonotonicClock {
    epoch: Instant,
}

impl StdMonotonicClock {
    pub fn new() -> Self {
        Self {
            epoch: Instant::now(),
        }
    }
}

impl Default for StdMonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MonotonicClock for StdMonotonicClock {
    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }
}

pub trait JitterSource {
    /// Return a random factor in `[-0.25, +0.25]`.
    fn next_jitter(&self) -> f64;
}

#[derive(Default)]
pub struct OsJitterSource;

impl JitterSource for OsJitterSource {
    fn next_jitter(&self) -> f64 {
        let mut buf = [0u8; 4];
        if fill_random(&mut buf).is_err() {
            return 0.0;
        }
        let unit = (u32::from_le_bytes(buf) as f64) / (u32::MAX as f64); // [0.0, 1.0]
        (unit * 0.5) - 0.25
    }
}

#[derive(Debug, Clone, Default)]
pub struct StepOutcome {
    pub ok: bool,
    pub status_code: Option<u16>,
    pub tasks_executed: Vec<String>,
    pub tasks_skipped_expired: Vec<String>,
    pub tasks_deduped: Vec<String>,
    pub tasks_failed: Vec<String>,
    pub acks_confirmed: Vec<String>,
    pub suggested_sleep: Duration,
    pub error: Option<String>,
}

impl StepOutcome {
    fn failure(error: impl Into<String>, status_code: Option<u16>, sleep_secs: f64) -> Self {
        Self {
            ok: false,
            status_code,
            suggested_sleep: Duration::from_secs_f64(sleep_secs.clamp(0.0, MAX_RETRY_AFTER_SECS)),
            error: Some(error.into()),
            ..Self::default()
        }
    }
}

struct EncryptedPostResult {
    response: HttpResponse,
    req_nonce_b64: String,
    started_mono_ms: u64,
    sent_acks: Vec<String>,
    sent_failure_ids: Vec<String>,
}

struct VerifiedResponse {
    inner: BTreeMap<String, Value>,
    acks_confirmed: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    Poll,
    Report,
}

#[derive(Clone, Copy)]
struct AckMeta {
    first_seen_ms: u64,
}

pub struct AegisClient<H, W, C = StdMonotonicClock, J = OsJitterSource> {
    server_url: String,
    client_id: String,
    psk: Psk,
    http: H,
    wol: W,
    clock: C,
    jitter: J,
    use_report: bool,
    history_size: usize,

    // State machine internals stay private so callers cannot break monotonicity.
    current_challenge: Option<String>,
    pending_acks: Vec<String>,
    pending_failures: BTreeMap<String, String>,
    executed_history: VecDeque<String>,
    backoff_seconds: f64,
    ack_meta: BTreeMap<String, AckMeta>,
    failure_order: VecDeque<String>,
    /// Consecutive verified-200 cycles that made no progress and returned fast.
    /// Drives the adaptive success cooldown so an `immediate` server cannot
    /// turn the client into a 10 QPS busy loop.
    idle_successes: u32,
}

impl<H, W> AegisClient<H, W, StdMonotonicClock, OsJitterSource>
where
    H: HttpTransport,
    W: WolSender,
{
    pub fn from_config(cfg: &ClientConfig, http: H, wol: W) -> Self {
        Self::new(
            cfg.server_url.clone(),
            cfg.client_id.clone(),
            cfg.psk.clone(),
            http,
            wol,
            StdMonotonicClock::new(),
            OsJitterSource,
            cfg.use_report,
            DEFAULT_HISTORY_SIZE,
        )
    }
}

impl<H, W, C, J> AegisClient<H, W, C, J>
where
    H: HttpTransport,
    W: WolSender,
    C: MonotonicClock,
    J: JitterSource,
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        server_url: String,
        client_id: String,
        psk: Psk,
        http: H,
        wol: W,
        clock: C,
        jitter: J,
        use_report: bool,
        history_size: usize,
    ) -> Self {
        Self {
            server_url: server_url.trim_end_matches('/').to_owned(),
            client_id,
            psk,
            http,
            wol,
            clock,
            jitter,
            use_report,
            history_size: history_size.max(1),
            current_challenge: None,
            pending_acks: Vec::new(),
            pending_failures: BTreeMap::new(),
            executed_history: VecDeque::with_capacity(history_size.max(1)),
            backoff_seconds: 1.0,
            ack_meta: BTreeMap::new(),
            failure_order: VecDeque::new(),
            idle_successes: 0,
        }
    }

    pub fn current_challenge(&self) -> Option<&str> {
        self.current_challenge.as_deref()
    }

    pub fn pending_acks(&self) -> &[String] {
        &self.pending_acks
    }

    pub fn pending_failures(&self) -> &BTreeMap<String, String> {
        &self.pending_failures
    }

    pub fn executed_history(&self) -> &VecDeque<String> {
        &self.executed_history
    }

    pub fn backoff_seconds(&self) -> f64 {
        self.backoff_seconds
    }

    fn next_backoff(&mut self, min_delay: f64) -> f64 {
        // `min_delay` comes from Retry-After and is a server-mandated lower bound,
        // NOT part of our own exponential ladder. Keeping them separate stops a
        // `Retry-After: 120` from being silently clipped to 30s.
        let factor = 1.0 + self.jitter.next_jitter().clamp(-0.25, 0.25);
        let mut delay = (self.backoff_seconds * factor).clamp(MIN_BACKOFF_SECS, MAX_BACKOFF_SECS);
        if min_delay > delay {
            delay = min_delay.min(MAX_RETRY_AFTER_SECS);
        }
        self.backoff_seconds = (self.backoff_seconds * 2.0).min(MAX_BACKOFF_SECS);
        delay
    }

    /// Cooldown after a verified 200. Fast, progress-free cycles back off
    /// exponentially (100ms -> 2s); a genuine long-poll resets the counter.
    fn success_cooldown(&self) -> Duration {
        let shift = self.idle_successes.saturating_sub(1).min(5);
        SUCCESS_COOLDOWN
            .saturating_mul(1u32 << shift)
            .min(MAX_SUCCESS_COOLDOWN)
    }

    fn fail_step(
        &mut self,
        clear_challenge: bool,
        min_delay: f64,
        error: impl Into<String>,
        status_code: Option<u16>,
    ) -> StepOutcome {
        if clear_challenge {
            self.current_challenge = None;
        }
        let delay = self.next_backoff(min_delay);
        StepOutcome::failure(error, status_code, delay)
    }

    /// Queue a task ID for acknowledgement on the next request.
    pub fn add_pending_ack(&mut self, task_id: &str) {
        if self.ack_meta.contains_key(task_id) {
            return;
        }
        if self.pending_acks.len() >= MAX_PENDING_ACKS_RAM {
            // Dropping a new ACK silently would make the server re-dispatch the task forever
            // and, once it falls out of the 32-entry dedup ring, wake the device twice.
            log::emit(
                LogLevel::Warn,
                "ack_queue_full",
                &[
                    ("client_id", &self.client_id),
                    ("task_id", task_id),
                    ("capacity", &MAX_PENDING_ACKS_RAM.to_string()),
                ],
            );
            return;
        }
        self.ack_meta.insert(
            task_id.to_owned(),
            AckMeta {
                first_seen_ms: self.clock.now_ms(),
            },
        );
        self.pending_acks.push(task_id.to_owned());
    }

    /// Drop ACKs that exceeded their monotonic lifetime, then synchronise metadata for
    /// entries injected directly into `pending_acks` (used by embedders and tests).
    ///
    /// Time is the only budget. A request-count budget used to live here too, but
    /// with an immediate-reply server (100ms cooldown) it expired ACKs after ~5s,
    /// or ~2.5s with `--use-report`, even though the 60s TTL had barely started.
    fn prune_stale_acks(&mut self) {
        let now = self.clock.now_ms();
        // `contains_key` avoids cloning every task ID on every single request.
        for tid in &self.pending_acks {
            if !self.ack_meta.contains_key(tid) {
                self.ack_meta
                    .insert(tid.clone(), AckMeta { first_seen_ms: now });
            }
        }
        let expired: Vec<String> = self
            .ack_meta
            .iter()
            .filter(|(_, m)| now.saturating_sub(m.first_seen_ms) > ACK_TTL_MS)
            .map(|(k, _)| k.clone())
            .collect();
        for key in expired {
            self.ack_meta.remove(&key);
        }
        self.pending_acks
            .retain(|tid| self.ack_meta.contains_key(tid));
    }

    fn record_executed(&mut self, task_id: &str) {
        if self.executed_history.len() >= self.history_size {
            self.executed_history.pop_front();
        }
        self.executed_history.push_back(task_id.to_owned());
    }

    fn record_failure(&mut self, task_id: &str, code: &str) {
        if !self.pending_failures.contains_key(task_id) {
            self.failure_order.push_back(task_id.to_owned());
            if self.pending_failures.len() >= MAX_PENDING_FAILURES_RAM {
                while let Some(oldest) = self.failure_order.pop_front() {
                    if self.pending_failures.remove(&oldest).is_some() {
                        break;
                    }
                }
            }
        }
        self.pending_failures
            .insert(task_id.to_owned(), code.to_owned());
    }

    /// Keep the map and the FIFO queue in sync on every removal, not just when a
    /// verified response happens to be processed. The queue is the send-order
    /// source of truth, so a stale entry would silently reorder later batches.
    fn remove_failure(&mut self, task_id: &str) {
        if self.pending_failures.remove(task_id).is_some() {
            self.failure_order.retain(|tid| tid != task_id);
        }
    }

    /// `GET /api/v1/client/challenge?client_id=<id>`
    /// Note: HTTP 200 on `/challenge` does NOT reset network backoff.
    // Failures are rare; returning the outcome by value avoids a heap allocation.
    #[allow(clippy::result_large_err)]
    pub fn fetch_challenge(&mut self) -> Result<(), StepOutcome> {
        let url = format!(
            "{}/api/v1/client/challenge?client_id={}",
            self.server_url, self.client_id
        );
        let resp = match self.http.request("GET", &url, None, None) {
            Ok(r) => r,
            Err(e) => {
                let err = self.fail_step(false, 0.0, "challenge_failed", None);
                log::emit(
                    LogLevel::Warn,
                    "challenge_network_error",
                    &[
                        ("client_id", &self.client_id),
                        ("reason", &e.to_string()),
                        ("backoff_ms", &err.suggested_sleep.as_millis().to_string()),
                    ],
                );
                return Err(err);
            }
        };

        if resp.status_code == 429 {
            let retry_after = resp.parse_retry_after();
            return Err(self.fail_step(false, retry_after, "challenge_failed", Some(429)));
        }

        if resp.status_code != 200 || resp.body.len() > MAX_DEVICE_BODY_BYTES {
            return Err(self.fail_step(false, 0.0, "challenge_failed", Some(resp.status_code)));
        }

        let obj = match parse_strict_json_object(&resp.body) {
            Ok(o) => o,
            Err(_) => return Err(self.fail_step(false, 0.0, "challenge_failed", Some(200))),
        };

        let ch = match obj.get("challenge").and_then(Value::as_str) {
            Some(s) if !s.is_empty() && s.len() <= MAX_CHALLENGE_LEN => s.to_owned(),
            _ => return Err(self.fail_step(false, 0.0, "challenge_failed", Some(200))),
        };

        self.current_challenge = Some(ch);
        log::emit(
            LogLevel::Debug,
            "challenge_fetched",
            &[("client_id", &self.client_id)],
        );
        Ok(())
    }

    #[allow(clippy::result_large_err)]
    fn send_encrypted_post(
        &mut self,
        endpoint: &str,
        kind: &str,
        request_aad: &str,
    ) -> Result<EncryptedPostResult, StepOutcome> {
        if self.current_challenge.is_none() {
            self.fetch_challenge()?;
        }
        let Some(challenge) = self.current_challenge.clone() else {
            return Err(self.fail_step(false, 0.0, "challenge_missing", None));
        };

        let Ok(req_nonce_b64) = random_req_nonce_b64() else {
            return Err(self.fail_step(false, 1.0, "rng_failed", None));
        };

        // Record monotonic t0 BEFORE sending /poll for execute_within_ms window enforcement.
        let started_mono_ms = self.clock.now_ms();

        // Never let an ACK that the server does not recognise live forever.
        self.prune_stale_acks();
        let sent_acks: Vec<String> = self
            .pending_acks
            .iter()
            .take(MAX_ACK_ITEMS)
            .cloned()
            .collect();
        let sent_ack_set: BTreeSet<&str> = sent_acks.iter().map(String::as_str).collect();

        // Report failures in FIFO (arrival) order, NOT in `BTreeMap` key order:
        // with time-prefixed or sequential task IDs the oldest failures would
        // otherwise sit just outside the 64-item window forever.
        let mut sent_failures_json = Vec::new();
        let mut sent_failure_ids = Vec::new();
        for tid in &self.failure_order {
            if sent_failures_json.len() >= MAX_FAILURE_ITEMS {
                break;
            }
            if sent_ack_set.contains(tid.as_str()) {
                continue;
            }
            let Some(code) = self.pending_failures.get(tid) else {
                continue;
            };
            sent_failure_ids.push(tid.clone());
            sent_failures_json.push(json!({
                "task_id": tid,
                "error_code": code,
            }));
        }

        let inner_val = json!({
            "v": PROTOCOL_VERSION,
            "kind": kind,
            "challenge": challenge,
            "req_nonce": req_nonce_b64,
            "ack_task_ids": sent_acks,
            "failures": sent_failures_json,
        });
        let Ok(inner_bytes) = serde_json::to_vec(&inner_val) else {
            return Err(self.fail_step(false, 1.0, "serialize_failed", None));
        };

        let Ok(envelope) = seal_envelope(&self.psk, &self.client_id, request_aad, &inner_bytes)
        else {
            return Err(self.fail_step(false, 1.0, "seal_failed", None));
        };
        let Ok(outer_bytes) = serde_json::to_vec(&envelope) else {
            return Err(self.fail_step(false, 1.0, "serialize_failed", None));
        };

        let url = format!("{}{}", self.server_url, endpoint);
        match self
            .http
            .request("POST", &url, Some(&outer_bytes), Some("application/json"))
        {
            Ok(response) => Ok(EncryptedPostResult {
                response,
                req_nonce_b64,
                started_mono_ms,
                sent_acks,
                sent_failure_ids,
            }),
            Err(e) => {
                let err = self.fail_step(true, 0.0, "network_error", None);
                log::emit(
                    LogLevel::Warn,
                    "post_network_error",
                    &[
                        ("client_id", &self.client_id),
                        ("endpoint", endpoint),
                        ("reason", &e.to_string()),
                        ("backoff_ms", &err.suggested_sleep.as_millis().to_string()),
                    ],
                );
                Err(err)
            }
        }
    }

    #[allow(clippy::result_large_err)]
    fn verify_and_decrypt_response(
        &mut self,
        post: &EncryptedPostResult,
        response_aad: &str,
        expected_kind: &str,
        require_tasks_list: bool,
    ) -> Result<VerifiedResponse, StepOutcome> {
        let resp = &post.response;
        let req_nonce_b64 = &post.req_nonce_b64;
        let sent_ack_ids = &post.sent_acks;
        let sent_failure_ids = &post.sent_failure_ids;
        match resp.status_code {
            200 => {}
            401 => {
                let err = self.fail_step(true, 1.0, "unauthorized", Some(401));
                log::emit(
                    LogLevel::Warn,
                    "http_unauthorized",
                    &[
                        ("client_id", &self.client_id),
                        ("backoff_ms", &err.suggested_sleep.as_millis().to_string()),
                    ],
                );
                return Err(err);
            }
            409 => {
                let err = self.fail_step(true, 0.0, "poll_superseded", Some(409));
                log::emit(
                    LogLevel::Warn,
                    "poll_superseded",
                    &[
                        ("client_id", &self.client_id),
                        ("backoff_ms", &err.suggested_sleep.as_millis().to_string()),
                    ],
                );
                return Err(err);
            }
            429 => {
                let retry_after = resp.parse_retry_after();
                let err = self.fail_step(false, retry_after, "rate_limited", Some(429));
                log::emit(
                    LogLevel::Warn,
                    "http_rate_limited",
                    &[
                        ("client_id", &self.client_id),
                        ("retry_after", &format!("{retry_after:.1}")),
                        ("backoff_ms", &err.suggested_sleep.as_millis().to_string()),
                    ],
                );
                return Err(err);
            }
            other => {
                let clear_challenge = (300..400).contains(&other);
                let err =
                    self.fail_step(clear_challenge, 0.0, format!("http_{other}"), Some(other));
                log::emit(
                    LogLevel::Warn,
                    "http_error",
                    &[
                        ("client_id", &self.client_id),
                        ("status", &other.to_string()),
                        ("backoff_ms", &err.suggested_sleep.as_millis().to_string()),
                    ],
                );
                return Err(err);
            }
        }

        if resp.body.len() > MAX_DEVICE_BODY_BYTES {
            return Err(self.fail_step(true, 1.0, "response_too_large", Some(200)));
        }

        let outer = match parse_outer_envelope(&resp.body) {
            Ok(o) if o.client_id == self.client_id => o,
            _ => {
                log::emit(
                    LogLevel::Warn,
                    "envelope_verification_failed",
                    &[("client_id", &self.client_id), ("stage", "outer")],
                );
                return Err(self.fail_step(true, 1.0, "envelope_verification_failed", Some(200)));
            }
        };

        // The decrypted inner JSON carries challenge tokens and nonces; wipe it on drop.
        let plaintext = match open_envelope(&self.psk, &outer, response_aad) {
            Ok(pt) => Zeroizing::new(pt),
            Err(_) => {
                log::emit(
                    LogLevel::Warn,
                    "envelope_verification_failed",
                    &[("client_id", &self.client_id), ("stage", "aead")],
                );
                return Err(self.fail_step(true, 1.0, "envelope_verification_failed", Some(200)));
            }
        };

        let inner = match parse_strict_json_object(plaintext.as_slice()) {
            Ok(m) => m,
            Err(_) => {
                return Err(self.fail_step(true, 1.0, "envelope_verification_failed", Some(200)));
            }
        };

        let version_ok = inner.get("v").and_then(as_strict_i64) == Some(PROTOCOL_VERSION);
        let kind_ok = inner.get("kind").and_then(Value::as_str) == Some(expected_kind);
        let nonce_ok = inner
            .get("req_nonce")
            .and_then(Value::as_str)
            .map(|rn| constant_time_eq(rn.as_bytes(), req_nonce_b64.as_bytes()))
            .unwrap_or(false);
        let next_ch = inner
            .get("next_challenge")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= MAX_CHALLENGE_LEN)
            .map(str::to_owned);
        // The server only receipts ACKs from the current request; reject anything else so a
        // forged/stale receipt cannot clear unrelated pending state.
        let sent_ack_set: BTreeSet<&str> = sent_ack_ids.iter().map(String::as_str).collect();
        let ack_list_ok = inner
            .get("ack_received")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .all(|v| v.as_str().is_some_and(|id| sent_ack_set.contains(id)))
            })
            .unwrap_or(false);
        let tasks_ok = !require_tasks_list || inner.get("tasks").is_some_and(Value::is_array);

        let Some(next_challenge) = next_ch else {
            return Err(self.fail_step(true, 1.0, "inner_verification_failed", Some(200)));
        };

        if !(version_ok && kind_ok && nonce_ok && ack_list_ok && tasks_ok) {
            log::emit(
                LogLevel::Warn,
                "inner_verification_failed",
                &[("client_id", &self.client_id)],
            );
            return Err(self.fail_step(true, 1.0, "inner_verification_failed", Some(200)));
        }

        // Only reset backoff after a fully verified encrypted HTTP 200 response.
        self.backoff_seconds = 1.0;
        self.current_challenge = Some(next_challenge);

        // Remove ONLY the task IDs explicitly echoed in ack_received. Use `get` rather than
        // indexing (which would panic if the validation order above is ever refactored), and
        // de-duplicate so repeated receipts cannot inflate reported counts.
        let mut acks_confirmed: Vec<String> = Vec::new();
        let mut confirmed_set: BTreeSet<&str> = BTreeSet::new();
        if let Some(arr) = inner.get("ack_received").and_then(Value::as_array) {
            for id in arr.iter().filter_map(Value::as_str) {
                if confirmed_set.insert(id) {
                    acks_confirmed.push(id.to_owned());
                }
            }
        }

        self.pending_acks
            .retain(|tid| !confirmed_set.contains(tid.as_str()));
        for tid in &acks_confirmed {
            self.pending_failures.remove(tid);
            self.ack_meta.remove(tid);
        }
        // A verified 200 echoes our random `req_nonce`, which the server can only know after
        // decrypting this exact POST. That is a cryptographic delivery proof for the ACKs and
        // failures carried in that request, so clearing them here is safe without a separate
        // failure receipt (AegisWOL v1 has none). If the response is lost, the entries simply
        // stay queued for the next request -- at worst an idempotent duplicate.
        for tid in sent_failure_ids {
            self.pending_failures.remove(tid);
        }
        // Keep the eviction queue in sync with the map. Without this, `failure_order`
        // grows with the total number of tasks ever seen (the 512-entry cap only
        // bounds `pending_failures`, not the queue) and leaks RAM on long-running
        // routers.
        self.failure_order
            .retain(|tid| self.pending_failures.contains_key(tid));

        Ok(VerifiedResponse {
            inner,
            acks_confirmed,
        })
    }

    /// Silently ignoring a malformed task makes the server re-dispatch it forever.
    /// We deliberately do NOT invent new `error_code` values here (that would require a
    /// protocol change on the server); local observability is the compatible fix.
    fn log_task_ignored(&self, reason: &str) {
        log::emit(
            LogLevel::Warn,
            "task_ignored",
            &[("client_id", &self.client_id), ("reason", reason)],
        );
    }

    fn execute_wake_task(&mut self, task: &Value, t0_ms: u64, outcome: &mut StepOutcome) {
        let Some(obj) = task.as_object() else {
            self.log_task_ignored("task_is_not_an_object");
            return;
        };
        if obj.get("action").and_then(Value::as_str) != Some("wake") {
            self.log_task_ignored("unsupported_or_missing_action");
            return;
        }
        let Some(task_id) = obj
            .get("task_id")
            .and_then(Value::as_str)
            .filter(|id| validate_task_id(id).is_ok())
        else {
            self.log_task_ignored("missing_or_invalid_task_id");
            return;
        };
        let Some(execute_within_ms) = obj.get("execute_within_ms").and_then(as_strict_i64) else {
            self.log_task_ignored("missing_execute_within_ms");
            return;
        };
        if !(0..=MAX_EXECUTE_WITHIN_MS).contains(&execute_within_ms) {
            self.record_failure(task_id, "invalid_task_params");
            outcome.tasks_failed.push(task_id.to_owned());
            log::emit(
                LogLevel::Warn,
                "task_invalid_params",
                &[("client_id", &self.client_id), ("task_id", task_id)],
            );
            return;
        }

        if self.executed_history.iter().any(|t| t == task_id) {
            self.add_pending_ack(task_id);
            outcome.tasks_deduped.push(task_id.to_owned());
            log::emit(
                LogLevel::Info,
                "task_deduped",
                &[("client_id", &self.client_id), ("task_id", task_id)],
            );
            return;
        }

        let elapsed_ms = self.clock.now_ms().saturating_sub(t0_ms);
        if elapsed_ms >= execute_within_ms as u64 {
            // Deliberately do NOT queue an ACK or a failure here. An ACK means
            // "executed", and acknowledging a task we skipped would tell the
            // server the device was woken when it was not. AegisWOL v1 has no
            // `expired` error_code either, and inventing one would break
            // interoperability. Retiring an out-of-window task is the server's
            // responsibility; the client only logs the skip (see README).
            outcome.tasks_skipped_expired.push(task_id.to_owned());
            log::emit(
                LogLevel::Warn,
                "task_skipped_expired",
                &[
                    ("client_id", &self.client_id),
                    ("task_id", task_id),
                    ("elapsed_ms", &elapsed_ms.to_string()),
                ],
            );
            return;
        }

        let parsed = (|| -> Result<([u8; 6], std::net::Ipv4Addr, u16), ()> {
            let mac_str = obj.get("mac").and_then(Value::as_str).ok_or(())?;
            let bcast_str = obj
                .get("broadcast_ipv4")
                .and_then(Value::as_str)
                .ok_or(())?;
            let port_i64 = obj.get("port").and_then(as_strict_i64).ok_or(())?;

            let mac = parse_unicast_mac(mac_str).map_err(|_| ())?;
            let bcast = validate_broadcast_ipv4(bcast_str).map_err(|_| ())?;
            let port = validate_port(port_i64).map_err(|_| ())?;
            Ok((mac, bcast, port))
        })();

        let (mac, bcast, port) = match parsed {
            Ok(v) => v,
            Err(()) => {
                self.record_failure(task_id, "invalid_task_params");
                outcome.tasks_failed.push(task_id.to_owned());
                log::emit(
                    LogLevel::Warn,
                    "task_invalid_params",
                    &[("client_id", &self.client_id), ("task_id", task_id)],
                );
                return;
            }
        };

        let packet = build_magic_packet(mac);
        match self.wol.send_wol(bcast, port, &packet) {
            Ok(()) => {
                self.record_executed(task_id);
                self.add_pending_ack(task_id);
                self.remove_failure(task_id);
                outcome.tasks_executed.push(task_id.to_owned());
                log::emit(
                    LogLevel::Info,
                    "wol_sent",
                    &[
                        ("client_id", &self.client_id),
                        ("task_id", task_id),
                        ("mac", &format_mac(&mac)),
                        ("broadcast", &bcast.to_string()),
                        ("port", &port.to_string()),
                    ],
                );
            }
            Err(err) => {
                self.record_failure(task_id, "udp_send_failed");
                outcome.tasks_failed.push(task_id.to_owned());
                log::emit(
                    LogLevel::Error,
                    "wol_send_failed",
                    &[
                        ("client_id", &self.client_id),
                        ("task_id", task_id),
                        ("reason", &err.to_string()),
                    ],
                );
            }
        }
    }

    /// Execute one complete challenge (if needed) + `/api/v1/client/poll` cycle.
    pub fn poll_once(&mut self) -> StepOutcome {
        self.step(Operation::Poll)
    }

    /// Execute one immediate `/api/v1/client/report` call to flush ACKs/failures.
    pub fn report_once(&mut self) -> StepOutcome {
        self.step(Operation::Report)
    }

    fn step(&mut self, operation: Operation) -> StepOutcome {
        let (endpoint, kind, request_aad, response_kind, response_aad) = match operation {
            Operation::Poll => (
                "/api/v1/client/poll",
                "poll",
                AAD_POLL_REQUEST,
                "poll_response",
                AAD_POLL_RESPONSE,
            ),
            Operation::Report => (
                "/api/v1/client/report",
                "report",
                AAD_REPORT_REQUEST,
                "report_response",
                AAD_REPORT_RESPONSE,
            ),
        };
        let is_poll = operation == Operation::Poll;
        let post = match self.send_encrypted_post(endpoint, kind, request_aad) {
            Ok(p) => p,
            Err(outcome) => return outcome,
        };

        let verified =
            match self.verify_and_decrypt_response(&post, response_aad, response_kind, is_poll) {
                Ok(v) => v,
                Err(outcome) => return outcome,
            };

        let mut outcome = StepOutcome {
            ok: true,
            status_code: Some(200),
            acks_confirmed: verified.acks_confirmed,
            ..StepOutcome::default()
        };

        if !is_poll {
            return outcome;
        }

        if let Some(tasks) = verified.inner.get("tasks").and_then(Value::as_array) {
            for task in tasks {
                self.execute_wake_task(task, post.started_mono_ms, &mut outcome);
            }
        }

        log::emit(
            LogLevel::Debug,
            "poll_ok",
            &[
                ("client_id", &self.client_id),
                ("executed", &outcome.tasks_executed.len().to_string()),
                ("acks_confirmed", &outcome.acks_confirmed.len().to_string()),
                ("pending_acks", &self.pending_acks.len().to_string()),
            ],
        );

        outcome
    }

    fn has_pending_delivery(&self) -> bool {
        !self.pending_acks.is_empty() || !self.pending_failures.is_empty()
    }

    /// Run continuous long-poll loop until `shutdown` flag becomes true.
    pub fn run_forever(&mut self, shutdown: &AtomicBool) {
        log::emit(
            LogLevel::Info,
            "client_started",
            &[
                ("client_id", &self.client_id),
                ("server_url", &self.server_url),
            ],
        );

        while !shutdown.load(Ordering::SeqCst) {
            // `/poll` is the ONLY channel that delivers new wake tasks, so it must run on
            // every cycle. `use_report` is an *additional* flush, never a replacement:
            // previously a single unacknowledged ACK made the client send nothing but
            // `/report` for the whole 60s ACK TTL (and ~10 QPS at that).
            let cycle_started = Instant::now();
            let outcome = self.poll_once();
            let cycle_elapsed = cycle_started.elapsed();

            // Only flush when this poll actually produced fresh ACKs/failures. Everything
            // queued *before* the request was already carried in `ack_task_ids`/`failures`
            // of the poll we just sent; re-sending those via /report every 100ms would
            // double the request rate without adding information.
            let produced_new_delivery = !outcome.tasks_executed.is_empty()
                || !outcome.tasks_deduped.is_empty()
                || !outcome.tasks_failed.is_empty();
            if outcome.ok && self.use_report && produced_new_delivery && self.has_pending_delivery()
            {
                let report = self.report_once();
                if !report.ok {
                    log::emit(
                        LogLevel::Warn,
                        "report_flush_failed",
                        &[
                            ("client_id", &self.client_id),
                            ("reason", report.error.as_deref().unwrap_or("unknown")),
                        ],
                    );
                }
            }

            // A successful 200 may be an `immediate` reply to a still-unreceipted ACK.
            // A fixed 100ms cooldown made that a permanent ~10 QPS loop. Back off
            // only across *fast, progress-free* cycles; a real 25s long-poll needs
            // no extra delay and resets the counter.
            let progressed = produced_new_delivery || !outcome.acks_confirmed.is_empty();
            if outcome.ok {
                if progressed || cycle_elapsed >= SLOW_CYCLE_THRESHOLD {
                    self.idle_successes = 0;
                } else {
                    self.idle_successes = self.idle_successes.saturating_add(1);
                }
            } else {
                self.idle_successes = 0;
            }
            let sleep_for = if outcome.ok {
                self.success_cooldown()
            } else {
                outcome.suggested_sleep
            };
            if !sleep_for.is_zero() {
                sleep_interruptible(sleep_for, shutdown);
            }
        }

        log::emit(
            LogLevel::Info,
            "client_stopped",
            &[("client_id", &self.client_id)],
        );
    }
}

fn sleep_interruptible(total: Duration, shutdown: &AtomicBool) {
    let start = Instant::now();
    let step = Duration::from_millis(100);
    while !shutdown.load(Ordering::SeqCst) {
        let elapsed = start.elapsed();
        if elapsed >= total {
            break;
        }
        let rem = total - elapsed;
        thread::sleep(rem.min(step));
    }
}
