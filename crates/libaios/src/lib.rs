//! Compiled C ABI library for `libaios`.
//!
//! Exposes `aios_rpc_call` and `aios_evaluate_intent` over a stable FFI contract
//! matching `sdk/c/libaios.h`. All domain logic delegates to `ai_osd_core`
//! (pure-`std`, serde-free); this crate adds no third-party dependencies.
//!
//! # Safety
//!
//! All exported functions are `extern "C"` with `#[no_mangle]`. They never
//! panic across the FFI boundary: every exported entry point is wrapped in
//! `std::panic::catch_unwind` and returns a documented negative error code
//! instead of unwinding into C.

use std::ffi::CStr;
use std::os::raw::{c_char, c_int, c_uint};
use std::panic;

use ai_osd_core::intent::{IntentGate, IntentRequest, IntentVerb, TrustLevel};
use ai_osd_core::protocol::{format_request_json, format_response_json, RpcMethod, RequestPriority};

/// Negative error codes returned across the FFI boundary.
///
/// C callers should treat any value `< 0` as an error; `0` means success
/// and the response was written into `out_buf`.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiosError {
    /// Operation succeeded; response written to `out_buf`.
    Ok = 0,
    /// One or more required pointers were null.
    NullPointer = -1,
    /// `method` string did not match a known RPC method.
    InvalidMethod = -2,
    /// `priority` value was not 1, 2, or 3.
    InvalidPriority = -3,
    /// `out_buf` was too small to hold the response.
    BufferTooSmall = -4,
    /// Unix domain sockets are not supported on this platform (Windows).
    PlatformNotSupported = -5,
    /// Failed to open/connect the Unix socket (Unix only).
    SocketError = -6,
    /// Failed to read or parse the daemon response.
    ResponseError = -7,
}

impl From<i32> for AiosError {
    fn from(v: i32) -> Self {
        match v {
            0 => AiosError::Ok,
            -1 => AiosError::NullPointer,
            -2 => AiosError::InvalidMethod,
            -3 => AiosError::InvalidPriority,
            -4 => AiosError::BufferTooSmall,
            -5 => AiosError::PlatformNotSupported,
            -6 => AiosError::SocketError,
            -7 => AiosError::ResponseError,
            _ => AiosError::ResponseError,
        }
    }
}

/// Convert a C `aios_priority_t` (1/2/3) into `RequestPriority`.
fn priority_from_c(value: c_int) -> Option<RequestPriority> {
    match value {
        1 => Some(RequestPriority::BackgroundIndex),
        2 => Some(RequestPriority::InteractiveUser),
        3 => Some(RequestPriority::GameYield),
        _ => None,
    }
}

/// Convert a C `bool` (0 / non-zero) into a `bool`.
fn bool_from_c(value: c_int) -> bool {
    value != 0
}

/// Convert `&[TrustLevel]` context taints from two C booleans.
fn context_taints_from_c(tainted: bool, secret_read: bool) -> Vec<TrustLevel> {
    let mut taints: Vec<TrustLevel> = Vec::with_capacity(2);
    if secret_read {
        taints.push(TrustLevel::TaintedSecretRead);
    }
    if tainted {
        taints.push(TrustLevel::TaintedExternal);
    }
    taints
}

/// Read a null-terminated C string safely, returning `None` if the pointer is
/// null or the bytes are not valid UTF-8.
unsafe fn c_str_to_str(ptr: *const c_char) -> Option<&'static str> {
    if ptr.is_null() {
        return None;
    }
    // Safety: the caller guarantees `ptr` points to a valid null-terminated
    // C string for the duration of the call.
    let bytes = unsafe { CStr::from_ptr(ptr).to_bytes() };
    std::str::from_utf8(bytes).ok()
}

/// Write a null-terminated response into `out_buf`, returning the number of
/// bytes written (including NUL) or `AiosError::BufferTooSmall` as a negative.
fn write_out_buf(out_buf: *mut c_char, out_buf_size: c_uint, text: &str) -> c_int {
    if out_buf.is_null() || out_buf_size == 0 {
        return AiosError::NullPointer as c_int;
    }
    // Need room for the NUL terminator.
    let needed = text.len() + 1;
    if needed > out_buf_size as usize {
        return AiosError::BufferTooSmall as c_int;
    }
    // Safety: `out_buf` points to `out_buf_size` valid bytes for writing.
    unsafe {
        std::ptr::copy_nonoverlapping(text.as_ptr(), out_buf.cast::<u8>(), text.len());
        *out_buf.add(text.len()) = 0; // NUL terminator
    }
    needed as c_int
}

/// Execute a single FFI operation, catching any panic and returning an error
/// code instead of unwinding into C.
fn run_safe<F: FnOnce() -> c_int + std::panic::UnwindSafe>(f: F) -> c_int {
    match panic::catch_unwind(f) {
        Ok(code) => code,
        Err(_) => AiosError::ResponseError as c_int,
    }
}

// ---------------------------------------------------------------------------
// Public FFI API
// ---------------------------------------------------------------------------

/// Send one newline-delimited JSON-RPC frame to `ai-osd` over a Unix domain
/// socket and copy the first response line into `out_buf`.
///
/// # Parameters
/// - `socket_path`: null-terminated path to the `ai-osd` socket.
/// - `method`: null-terminated RPC method name (e.g. `"org.aios.Engine.GetStatus"`).
/// - `priority`: `aios_priority_t` (1=background, 2=interactive, 3=game yield).
/// - `params_json`: null-terminated JSON object string for the `params` field.
/// - `out_buf`: caller-allocated buffer receiving the NUL-terminated response.
/// - `out_buf_size`: size of `out_buf` in bytes.
///
/// # Returns
/// Number of bytes written to `out_buf` (including NUL) on success (`>= 0`),
/// or a negative `AiosError` code on failure.
///
/// # Safety
/// Caller must ensure all non-null pointers are valid for the duration of the
/// call and `out_buf` has at least `out_buf_size` bytes of writable memory.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[no_mangle]
pub unsafe extern "C" fn aios_rpc_call(
    socket_path: *const c_char,
    method: *const c_char,
    priority: c_int,
    params_json: *const c_char,
    out_buf: *mut c_char,
    out_buf_size: c_uint,
) -> c_int {
    run_safe(|| {
        let socket_path = match unsafe { c_str_to_str(socket_path) } {
            Some(s) => s,
            None => return AiosError::NullPointer as c_int,
        };
        let method_str = match unsafe { c_str_to_str(method) } {
            Some(s) => s,
            None => return AiosError::NullPointer as c_int,
        };
        let params = match unsafe { c_str_to_str(params_json) } {
            Some(s) => s,
            None => return AiosError::NullPointer as c_int,
        };

        let rpc_method = match RpcMethod::parse(method_str) {
            Some(m) => m,
            None => return AiosError::InvalidMethod as c_int,
        };
        let req_priority = match priority_from_c(priority) {
            Some(p) => p,
            None => return AiosError::InvalidPriority as c_int,
        };

        // Sanitize params so embedded newlines cannot split the JSON-RPC frame.
        let params_clean = params.replace(['\n', '\r'], "");

        // Validate output buffer before any socket I/O.
        if out_buf.is_null() || out_buf_size == 0 {
            return AiosError::NullPointer as c_int;
        }

        let req = ai_osd_core::protocol::RpcRequest {
            method: rpc_method,
            priority: req_priority,
            payload_json: params_clean,
        };
        let frame = format_request_json(&req);

        #[cfg(unix)]
        {
            use std::io::{BufRead, Write};
            use std::os::unix::net::UnixStream;

            let mut stream = match UnixStream::connect(socket_path) {
                Ok(s) => s,
                Err(_) => return AiosError::SocketError as c_int,
            };
            // Bound the socket I/O wait so a hung daemon cannot block forever.
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .ok();
            stream
                .set_write_timeout(Some(std::time::Duration::from_secs(5)))
                .ok();
            if stream.write_all(frame.as_bytes()).is_err() {
                return AiosError::SocketError as c_int;
            }
            if stream.write_all(b"\n").is_err() {
                return AiosError::SocketError as c_int;
            }
            let mut reader = std::io::BufReader::new(stream);
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() {
                return AiosError::ResponseError as c_int;
            }
            let line = line.trim_end_matches('\n').trim_end_matches('\r');
            write_out_buf(out_buf, out_buf_size, line)
        }

        #[cfg(not(unix))]
        {
            let _ = socket_path;
            let _ = frame;
            let _ = out_buf;
            let _ = out_buf_size;
            AiosError::PlatformNotSupported as c_int
        }
    })
}

/// Evaluate one allowlisted `IntentGate` request and copy the decision into
/// `out_buf` as a JSON-RPC response envelope.
///
/// # Parameters
/// - `socket_path`: reserved for future use; must be non-null (validated but unused).
/// - `verb`: null-terminated intent verb (e.g. `"yield_vram_for_game"`).
/// - `target`: null-terminated intent target path/identifier.
/// - `tainted`: C bool — context is tainted by external data.
/// - `secret_read`: C bool — context has read sensitive credential material.
/// - `out_buf`: caller-allocated buffer receiving the NUL-terminated response.
/// - `out_buf_size`: size of `out_buf` in bytes.
///
/// # Returns
/// Number of bytes written to `out_buf` (including NUL) on success (`>= 0`),
/// or a negative `AiosError` code on failure.
///
/// # Safety
/// Caller must ensure all non-null pointers are valid for the duration of the
/// call and `out_buf` has at least `out_buf_size` bytes of writable memory.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[no_mangle]
pub unsafe extern "C" fn aios_evaluate_intent(
    socket_path: *const c_char,
    verb: *const c_char,
    target: *const c_char,
    tainted: c_int,
    secret_read: c_int,
    out_buf: *mut c_char,
    out_buf_size: c_uint,
) -> c_int {
    run_safe(|| {
        // Validate socket_path is present even though reserved for future use.
        if socket_path.is_null() {
            return AiosError::NullPointer as c_int;
        }
        let _socket_path = unsafe { c_str_to_str(socket_path) };
        let _ = _socket_path; // reserved for future socket-based intent evaluation
        let verb_str = match unsafe { c_str_to_str(verb) } {
            Some(s) => s,
            None => return AiosError::NullPointer as c_int,
        };
        let target_str = match unsafe { c_str_to_str(target) } {
            Some(s) => s,
            None => return AiosError::NullPointer as c_int,
        };

        let intent_verb = match IntentVerb::parse(verb_str) {
            Some(v) => v,
            None => return AiosError::InvalidMethod as c_int,
        };

        let req = IntentRequest {
            verb: intent_verb,
            target: target_str.to_string(),
        };
        let taints = context_taints_from_c(bool_from_c(tainted), bool_from_c(secret_read));

        let gate = IntentGate::new(3);
        let decision = gate.evaluate(&req, &taints);

        let ok = matches!(
            decision,
            ai_osd_core::intent::IntentDecision::AllowCached
                | ai_osd_core::intent::IntentDecision::AllowExecute
        );
        let payload = format!("{{\"decision\":\"{}\"}}", decision.as_str());
        let response = format_response_json(
            ai_osd_core::protocol::RpcMethod::EvaluateIntent,
            ok,
            &payload,
        );

        write_out_buf(out_buf, out_buf_size, &response);
        0
    })
}

// ---------------------------------------------------------------------------
// Unit tests (deterministic, run on all platforms)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priority_from_c_maps_values() {
        assert_eq!(priority_from_c(1), Some(RequestPriority::BackgroundIndex));
        assert_eq!(priority_from_c(2), Some(RequestPriority::InteractiveUser));
        assert_eq!(priority_from_c(3), Some(RequestPriority::GameYield));
        assert_eq!(priority_from_c(0), None);
        assert_eq!(priority_from_c(4), None);
        assert_eq!(priority_from_c(255), None);
    }

    #[test]
    fn bool_from_c_maps_values() {
        assert!(!bool_from_c(0));
        assert!(bool_from_c(1));
        assert!(bool_from_c(42));
    }

    #[test]
    fn context_taints_from_c_builds_correctly() {
        let none = context_taints_from_c(false, false);
        assert_eq!(none.len(), 0);

        let only_tainted = context_taints_from_c(true, false);
        assert_eq!(only_tainted, vec![TrustLevel::TaintedExternal]);

        let only_secret = context_taints_from_c(false, true);
        assert_eq!(only_secret, vec![TrustLevel::TaintedSecretRead]);

        let both = context_taints_from_c(true, true);
        assert_eq!(both, vec![TrustLevel::TaintedSecretRead, TrustLevel::TaintedExternal]);
    }

    #[test]
    fn write_out_buf_rejects_null_and_small_buffers() {
        let mut buf = [0u8; 8];
        assert_eq!(write_out_buf(buf.as_mut_ptr() as *mut c_char, 0, "hi"), AiosError::NullPointer as c_int);
        assert_eq!(write_out_buf(std::ptr::null_mut(), 10, "hi"), AiosError::NullPointer as c_int);
        assert_eq!(
            write_out_buf(buf.as_mut_ptr() as *mut c_char, 2, "hi"),
            AiosError::BufferTooSmall as c_int
        );
    }

    #[test]
    fn write_out_buf_writes_and_null_terminates() {
        let mut buf = [0u8; 16];
        let n = write_out_buf(buf.as_mut_ptr() as *mut c_char, 16, "ok");
        assert_eq!(n, 3); // "ok" + NUL
        assert_eq!(buf[..3], *b"ok\0");
    }

    #[test]
    fn write_out_buf_buffer_too_small() {
        let mut buf = [0u8; 2];
        let n = write_out_buf(buf.as_mut_ptr() as *mut c_char, 2, "hello world");
        assert_eq!(n, AiosError::BufferTooSmall as c_int);
    }

    #[test]
    fn c_str_to_str_rejects_null() {
        assert!(unsafe { c_str_to_str(std::ptr::null()) }.is_none());
    }

    #[test]
    fn aios_error_from_i32_roundtrips() {
        assert_eq!(AiosError::from(0), AiosError::Ok);
        assert_eq!(AiosError::from(-1), AiosError::NullPointer);
        assert_eq!(AiosError::from(-4), AiosError::BufferTooSmall);
        assert_eq!(AiosError::from(-99), AiosError::ResponseError);
    }

    #[test]
    fn run_safe_catches_panic() {
        let code = run_safe(|| {
            panic!("boom");
        });
        assert_eq!(code, AiosError::ResponseError as c_int);
    }

    #[test]
    fn intent_verb_parse_matches_header() {
        // All header-corresponding verbs are in the allowlist.
        assert_eq!(IntentVerb::parse("query_status"), Some(IntentVerb::QueryStatus));
        assert_eq!(IntentVerb::parse("read_logs"), Some(IntentVerb::ReadLogs));
        assert_eq!(IntentVerb::parse("search_memory"), Some(IntentVerb::SearchMemory));
        assert_eq!(
            IntentVerb::parse("yield_vram_for_game"),
            Some(IntentVerb::YieldVramForGame)
        );
        // Unknown verbs are rejected.
        assert_eq!(IntentVerb::parse("non_existent_verb"), None);
        assert_eq!(IntentVerb::parse(""), None);
    }
}

// ---------------------------------------------------------------------------
// Integration test for Unix round-trip (Unix only)
// ---------------------------------------------------------------------------

#[cfg(all(test, unix))]
mod unix_tests {
    use super::*;
    use std::ffi::CString;
    use std::io::{BufRead, Write};
    use std::os::unix::net::UnixListener;
    use std::thread;

    fn spawn_mock_daemon(socket_path: &str) -> thread::JoinHandle<()> {
        let path = socket_path.to_string();
        thread::spawn(move || {
            let _ = std::fs::remove_file(&path);
            let listener = UnixListener::bind(&path).expect("bind mock daemon");
            for stream in listener.incoming() {
                match stream {
                    Ok(mut conn) => {
                        let mut reader = std::io::BufReader::new(&conn);
                        let mut line = String::new();
                        if reader.read_line(&mut line).is_ok() {
                            let resp = if line.contains("GetStatus") {
                                format_response_json(
                                    ai_osd_core::protocol::RpcMethod::GetStatus,
                                    true,
                                    "{\"ready\":true,\"version\":\"0.1.0\"}",
                                )
                            } else if line.contains("EvaluateIntent") {
                                format_response_json(
                                    ai_osd_core::protocol::RpcMethod::EvaluateIntent,
                                    true,
                                    "{\"decision\":\"ALLOW_EXECUTE\"}",
                                )
                            } else {
                                format_response_json(
                                    ai_osd_core::protocol::RpcMethod::GetStatus,
                                    false,
                                    "{\"error\":\"unknown method\"}",
                                )
                            };
                            let _ = conn.write_all(resp.as_bytes());
                            let _ = conn.write_all(b"\n");
                        }
                    }
                    Err(_) => break,
                }
            }
        })
    }

    #[test]
    fn aios_rpc_call_round_trip_get_status() {
        let socket_path = "/tmp/libaios_test_getstatus.sock";
        let _handle = spawn_mock_daemon(socket_path);

        // Poll for socket readiness instead of a blind sleep.
        let mut ready = false;
        for _ in 0..100 {
            if std::path::Path::new(socket_path).exists() {
                ready = true;
                break;
            }
            thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(ready, "socket {socket_path} never became ready");

        let mut buf = [0u8; 256];
        let n = unsafe {
            aios_rpc_call(
                CString::new(socket_path).unwrap().as_ptr(),
                c"org.aios.Engine.GetStatus".as_ptr() as *const c_char,
                2,
                c"{}".as_ptr() as *const c_char,
                buf.as_mut_ptr() as *mut c_char,
                buf.len() as c_uint,
            )
        };
        assert!(n > 0, "expected positive byte count, got {n}");
        let response = std::str::from_utf8(&buf[..(n as usize - 1)]).unwrap();
        assert!(response.contains("\"ok\":true"));
        assert!(response.contains("\"ready\":true"));
    }

    #[test]
    fn aios_rpc_call_rejects_invalid_method() {
        let socket_path = "/tmp/libaios_test_invalid.sock";
        let _handle = spawn_mock_daemon(socket_path);

        // Poll for socket readiness instead of a blind sleep.
        let mut ready = false;
        for _ in 0..100 {
            if std::path::Path::new(socket_path).exists() {
                ready = true;
                break;
            }
            thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(ready, "socket {socket_path} never became ready");

        let mut buf = [0u8; 256];
        let n = unsafe {
            aios_rpc_call(
                CString::new(socket_path).unwrap().as_ptr(),
                c"org.aios.Engine.NonExistent".as_ptr() as *const c_char,
                2,
                c"{}".as_ptr() as *const c_char,
                buf.as_mut_ptr() as *mut c_char,
                buf.len() as c_uint,
            )
        };
        assert!(n < 0, "expected negative error code, got {n}");
    }

    #[test]
    fn aios_rpc_call_rejects_null_pointer() {
        let mut buf = [0u8; 256];
        let n = unsafe {
            aios_rpc_call(
                std::ptr::null(),
                c"org.aios.Engine.GetStatus".as_ptr() as *const c_char,
                2,
                c"{}".as_ptr() as *const c_char,
                buf.as_mut_ptr() as *mut c_char,
                buf.len() as c_uint,
            )
        };
        assert_eq!(n, AiosError::NullPointer as c_int);
    }

    #[test]
    fn aios_rpc_call_buffer_too_small() {
        let socket_path = "/tmp/libaios_test_small.sock";
        let _handle = spawn_mock_daemon(socket_path);

        // Poll for socket readiness instead of a blind sleep.
        let mut ready = false;
        for _ in 0..100 {
            if std::path::Path::new(socket_path).exists() {
                ready = true;
                break;
            }
            thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(ready, "socket {socket_path} never became ready");

        let mut buf = [0u8; 2];
        let n = unsafe {
            aios_rpc_call(
                CString::new(socket_path).unwrap().as_ptr(),
                c"org.aios.Engine.GetStatus".as_ptr() as *const c_char,
                2,
                c"{}".as_ptr() as *const c_char,
                buf.as_mut_ptr() as *mut c_char,
                buf.len() as c_uint,
            )
        };
        assert!(n < 0, "expected negative error code for small buffer, got {n}");
    }
}
