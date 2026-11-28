//! Minimal structured single-line logger using monotonic uptime (zero wall-clock dependency).
//! Never logs secrets (PSK, challenge tokens, or raw decrypted payloads).

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::OnceLock;
use std::time::Instant;

use crate::config::LogLevel;

static START_INSTANT: OnceLock<Instant> = OnceLock::new();
static MAX_LEVEL: AtomicU8 = AtomicU8::new(LogLevel::Info as u8);

pub fn init(level: LogLevel) {
    let _ = START_INSTANT.get_or_init(Instant::now);
    MAX_LEVEL.store(level as u8, Ordering::Relaxed);
}

#[inline]
pub fn enabled(level: LogLevel) -> bool {
    (level as u8) <= MAX_LEVEL.load(Ordering::Relaxed)
}

pub fn emit(level: LogLevel, event: &str, fields: &[(&str, &str)]) {
    if !enabled(level) {
        return;
    }
    let start = START_INSTANT.get_or_init(Instant::now);
    let elapsed = start.elapsed();
    let lvl = match level {
        LogLevel::Error => "ERROR",
        LogLevel::Warn => "WARN",
        LogLevel::Info => "INFO",
        LogLevel::Debug => "DEBUG",
    };

    let mut line = format!(
        "t=+{}.{:03}s level={} event={}",
        elapsed.as_secs(),
        elapsed.subsec_millis(),
        lvl,
        event
    );
    for (k, v) in fields {
        line.push(' ');
        line.push_str(k);
        line.push('=');
        if v.is_empty()
            || v.bytes()
                .any(|b| b <= b' ' || b == b'"' || b == b'\\' || b == b'=')
        {
            line.push('"');
            for ch in v.chars() {
                match ch {
                    '"' => line.push_str("\\\""),
                    '\\' => line.push_str("\\\\"),
                    '\n' => line.push_str("\\n"),
                    '\r' => line.push_str("\\r"),
                    c if c.is_control() => line.push('?'),
                    c => line.push(c),
                }
            }
            line.push('"');
        } else {
            line.push_str(v);
        }
    }
    eprintln!("{line}");
}
