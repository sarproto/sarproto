//! Structured event emitter (`json` or `text`) for desktop/mobile supervisors.

use std::sync::atomic::{AtomicBool, Ordering};

use serde::Serialize;

static JSON_MODE: AtomicBool = AtomicBool::new(false);

pub fn set_json_mode(enabled: bool) {
    JSON_MODE.store(enabled, Ordering::Relaxed);
}

pub fn is_json_mode() -> bool {
    JSON_MODE.load(Ordering::Relaxed)
}

#[derive(Serialize)]
struct StateEvent<'a> {
    event: &'static str,
    state: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    transport: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<&'a str>,
}

#[derive(Serialize)]
struct ListenerEvent<'a> {
    event: &'static str,
    kind: &'a str,
    addr: &'a str,
}

#[derive(Serialize)]
struct StatsEvent<'a> {
    event: &'static str,
    bytes_up: u64,
    bytes_down: u64,
    active_streams: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    rtt_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    transport: Option<&'a str>,
}

#[derive(Serialize)]
struct AuthErrorEvent<'a> {
    event: &'static str,
    reason: &'a str,
    detail: &'a str,
}

#[derive(Serialize)]
struct LogEvent<'a> {
    event: &'static str,
    level: &'a str,
    message: &'a str,
}

pub fn emit_state(state: &str, transport: Option<&str>, detail: Option<&str>) {
    if is_json_mode() {
        let line = serde_json::to_string(&StateEvent {
            event: "state",
            state,
            transport,
            detail,
        })
        .unwrap_or_default();
        println!("{line}");
    } else {
        match (transport, detail) {
            (Some(t), Some(d)) => println!("state={state} transport={t} ({d})"),
            (Some(t), None) => println!("state={state} transport={t}"),
            (None, Some(d)) => println!("state={state} ({d})"),
            (None, None) => println!("state={state}"),
        }
    }
}

pub fn emit_listener(kind: &str, addr: &str) {
    if is_json_mode() {
        let line = serde_json::to_string(&ListenerEvent {
            event: "listener",
            kind,
            addr,
        })
        .unwrap_or_default();
        println!("{line}");
    } else {
        println!("saturn-client {kind} listening on {addr}");
    }
}

pub fn emit_stats(
    bytes_up: u64,
    bytes_down: u64,
    active_streams: u32,
    rtt_ms: Option<u64>,
    transport: Option<&str>,
) {
    if is_json_mode() {
        let line = serde_json::to_string(&StatsEvent {
            event: "stats",
            bytes_up,
            bytes_down,
            active_streams,
            rtt_ms,
            transport,
        })
        .unwrap_or_default();
        println!("{line}");
    }
}

pub fn emit_auth_error(reason: &str, detail: &str) {
    if is_json_mode() {
        let line = serde_json::to_string(&AuthErrorEvent {
            event: "auth_error",
            reason,
            detail,
        })
        .unwrap_or_default();
        println!("{line}");
    } else {
        eprintln!("auth_error={reason}: {detail}");
    }
}

pub fn emit_log(level: &str, message: &str) {
    if is_json_mode() {
        let line = serde_json::to_string(&LogEvent {
            event: "log",
            level,
            message,
        })
        .unwrap_or_default();
        println!("{line}");
    } else if level == "error" || level == "warn" {
        eprintln!("[{level}] {message}");
    } else {
        println!("[{level}] {message}");
    }
}
