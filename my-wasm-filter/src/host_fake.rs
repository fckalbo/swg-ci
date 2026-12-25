//! W11 (CTO ruling W11 S5): a fake Proxy-Wasm host for host-side tests. The filter's real hostcalls end in the
//! ABI functions below, so a test drives `on_http_request_headers`, `on_http_request_body`, `on_log` and the root
//! flushes for real and sees every call the filter dispatches (headers and body), every local answer and every log
//! line. State is per test thread; call tokens are unique in the process (the SDK dispatcher refuses a repeat).
//! Test builds only: nothing here is in the Wasm binary.
// The SDK's own `extern` declarations use these enums; the definitions match them.
#![allow(improper_ctypes_definitions)]

use proxy_wasm::types::{BufferType, LogLevel, MapType, MetricType, Status, StreamType};
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Once;

/// One `dispatch_http_call`, as the host received it. `refused` when the host was told to fail it.
#[derive(Clone, Debug)]
pub struct Call {
    pub upstream: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub timeout_ms: u32,
    pub token: u32,
    pub refused: bool,
}

impl Call {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn path(&self) -> &str {
        self.header(":path").unwrap_or("")
    }

    pub fn json(&self) -> Option<serde_json::Value> {
        serde_json::from_slice(&self.body).ok()
    }
}

/// One `send_http_response`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub status: u32,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Header values are bytes, as the host hands them over: a client may send any byte (W11 round 2: 0xFF).
type HeaderMap = Vec<(String, Vec<u8>)>;

#[derive(Default)]
struct Host {
    request_headers: HeaderMap,
    response_headers: HeaderMap,
    call_response_headers: HeaderMap,
    call_response_body: Vec<u8>,
    request_body: Vec<u8>,
    plugin_config: Vec<u8>,
    properties: BTreeMap<String, Vec<u8>>,
    shared: BTreeMap<String, (Vec<u8>, u32)>,
    queue: VecDeque<Vec<u8>>,
    calls: Vec<Call>,
    replies: Vec<Reply>,
    resumed: u32,
    refuse_calls: bool,
    capture_logs: bool,
    logs: Vec<(log::Level, String)>,
    now_ns: u64,
}

thread_local! {
    static HOST: RefCell<Host> = RefCell::new(Host::default());
}

static NEXT_TOKEN: AtomicU32 = AtomicU32::new(1);

/// 2026-12-01T00:00:00Z: a fixed clock, so record timestamps and cache expiries are the same on every run.
pub const FAKE_NOW_NS: u64 = 1_796_083_200_000_000_000;

fn with<R>(f: impl FnOnce(&mut Host) -> R) -> R {
    HOST.with(|h| f(&mut h.borrow_mut()))
}

/// A fresh host for this thread (shared data, queue, calls, answers and logs all empty) that captures logs.
pub fn reset() {
    install_logger();
    with(|h| {
        *h = Host::default();
        h.capture_logs = true;
        h.now_ns = FAKE_NOW_NS;
    });
}

pub fn set_plugin_config(bytes: &[u8]) {
    with(|h| h.plugin_config = bytes.to_vec());
}

pub fn set_request_headers(headers: &[(&str, &str)]) {
    with(|h| h.request_headers = headers.iter().map(|(k, v)| (k.to_string(), v.as_bytes().to_vec())).collect());
}

/// Set one request header to raw bytes (replacing any of that name).
pub fn set_request_header_bytes(name: &str, value: &[u8]) {
    with(|h| put(&mut h.request_headers, name, value));
}

/// Set one response header (what the upstream answered) to raw bytes.
pub fn set_response_header_bytes(name: &str, value: &[u8]) {
    with(|h| put(&mut h.response_headers, name, value));
}

/// The request headers as text (a byte that is not UTF-8 shows as U+FFFD).
pub fn request_headers() -> Vec<(String, String)> {
    with(|h| {
        h.request_headers
            .iter()
            .map(|(k, v)| (k.clone(), String::from_utf8_lossy(v).into_owned()))
            .collect()
    })
}

fn put(map: &mut HeaderMap, name: &str, value: &[u8]) {
    map.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    map.push((name.to_string(), value.to_vec()));
}

pub fn set_request_body(body: &[u8]) {
    with(|h| h.request_body = body.to_vec());
}

pub fn set_property(path: &[&str], value: &[u8]) {
    with(|h| {
        h.properties.insert(path.join("\0"), value.to_vec());
    });
}

pub fn set_call_response(status: &str, body: &[u8]) {
    set_call_response_bytes(status.as_bytes(), body);
}

/// The answer to the next call the test delivers, with a raw `:status` value.
pub fn set_call_response_bytes(status: &[u8], body: &[u8]) {
    with(|h| {
        h.call_response_headers = vec![(":status".to_string(), status.to_vec())];
        h.call_response_body = body.to_vec();
    });
}

/// From now on every `dispatch_http_call` fails (`BadArgument`, as Envoy answers for a call it cannot make).
pub fn refuse_calls(refuse: bool) {
    with(|h| h.refuse_calls = refuse);
}

pub fn calls() -> Vec<Call> {
    with(|h| h.calls.clone())
}

pub fn replies() -> Vec<Reply> {
    with(|h| h.replies.clone())
}

pub fn resumed() -> u32 {
    with(|h| h.resumed)
}

/// The edge-decision records waiting in the shared queue.
pub fn queued_items() -> Vec<Vec<u8>> {
    with(|h| h.queue.iter().cloned().collect())
}

pub fn logs() -> Vec<(log::Level, String)> {
    with(|h| h.logs.clone())
}

// ---- log capture: the `log` facade goes to this thread's host (no proxy-wasm logger, no panic hook change).

struct CaptureLogger;

impl log::Log for CaptureLogger {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }

    fn log(&self, record: &log::Record) {
        let _ = HOST.try_with(|h| {
            if let Ok(mut h) = h.try_borrow_mut() {
                if h.capture_logs {
                    h.logs.push((record.level(), record.args().to_string()));
                }
            }
        });
    }

    fn flush(&self) {}
}

static LOGGER: CaptureLogger = CaptureLogger;
static LOGGER_INIT: Once = Once::new();

fn install_logger() {
    LOGGER_INIT.call_once(|| {
        if log::set_logger(&LOGGER).is_ok() {
            log::set_max_level(log::LevelFilter::Trace);
        }
    });
}

// ---- wire formats (as the SDK's private utils)

fn serialize_map(map: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = (map.len() as u32).to_le_bytes().to_vec();
    for (k, v) in map {
        out.extend_from_slice(&(k.len() as u32).to_le_bytes());
        out.extend_from_slice(&(v.len() as u32).to_le_bytes());
    }
    for (k, v) in map {
        out.extend_from_slice(k.as_bytes());
        out.push(0);
        out.extend_from_slice(v);
        out.push(0);
    }
    out
}

fn deserialize_map(bytes: &[u8]) -> HeaderMap {
    if bytes.len() < 4 {
        return Vec::new();
    }
    let n = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
    let mut out = Vec::with_capacity(n);
    let mut p = 4 + n * 8;
    for i in 0..n {
        let s = 4 + i * 8;
        let kl = u32::from_le_bytes(bytes[s..s + 4].try_into().unwrap()) as usize;
        let vl = u32::from_le_bytes(bytes[s + 4..s + 8].try_into().unwrap()) as usize;
        let k = String::from_utf8_lossy(&bytes[p..p + kl]).into_owned();
        p += kl + 1;
        let v = bytes[p..p + vl].to_vec();
        p += vl + 1;
        out.push((k, v));
    }
    out
}

/// Headers the filter sends (a local reply, a call): text, as the filter builds them from `&str`.
fn deserialize_text_map(bytes: &[u8]) -> Vec<(String, String)> {
    deserialize_map(bytes)
        .into_iter()
        .map(|(k, v)| (k, String::from_utf8_lossy(&v).into_owned()))
        .collect()
}

unsafe fn bytes_in<'a>(data: *const u8, size: usize) -> &'a [u8] {
    if data.is_null() || size == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(data, size)
    }
}

unsafe fn str_in(data: *const u8, size: usize) -> String {
    String::from_utf8_lossy(bytes_in(data, size)).into_owned()
}

/// Hand bytes to the SDK, which takes them back with `Vec::from_raw_parts(p, len, len)`.
unsafe fn give(bytes: &[u8], data: *mut *mut u8, size: *mut usize) {
    let b: Box<[u8]> = bytes.to_vec().into_boxed_slice();
    *size = b.len();
    *data = Box::into_raw(b) as *mut u8;
}

fn map_of(h: &mut Host, map_type: MapType) -> Option<&mut HeaderMap> {
    match map_type {
        MapType::HttpRequestHeaders => Some(&mut h.request_headers),
        MapType::HttpResponseHeaders => Some(&mut h.response_headers),
        MapType::HttpCallResponseHeaders => Some(&mut h.call_response_headers),
        _ => None,
    }
}

// ---- the ABI the SDK links against (proxy-wasm 0.2.4 `hostcalls.rs`)

#[unsafe(no_mangle)]
pub extern "C" fn proxy_log(_level: LogLevel, _data: *const u8, _size: usize) -> Status {
    Status::Ok
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_get_log_level(return_level: *mut LogLevel) -> Status {
    unsafe { *return_level = LogLevel::Trace };
    Status::Ok
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_get_current_time_nanoseconds(return_time: *mut u64) -> Status {
    unsafe { *return_time = with(|h| h.now_ns) };
    Status::Ok
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_set_tick_period_milliseconds(_period: u32) -> Status {
    Status::Ok
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_get_buffer_bytes(
    buffer_type: BufferType,
    start: usize,
    max_size: usize,
    return_data: *mut *mut u8,
    return_size: *mut usize,
) -> Status {
    let buf = with(|h| match buffer_type {
        BufferType::PluginConfiguration => Some(h.plugin_config.clone()),
        BufferType::HttpRequestBody => Some(h.request_body.clone()),
        BufferType::HttpCallResponseBody => Some(h.call_response_body.clone()),
        _ => None,
    });
    let Some(buf) = buf else {
        return Status::NotFound;
    };
    let from = start.min(buf.len());
    let to = from.saturating_add(max_size).min(buf.len());
    if from == to {
        unsafe { *return_data = std::ptr::null_mut() };
        return Status::Ok;
    }
    unsafe { give(&buf[from..to], return_data, return_size) };
    Status::Ok
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_set_buffer_bytes(
    _buffer_type: BufferType,
    _start: usize,
    _size: usize,
    _data: *const u8,
    _data_size: usize,
) -> Status {
    Status::Ok
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_get_header_map_pairs(
    map_type: MapType,
    return_data: *mut *mut u8,
    return_size: *mut usize,
) -> Status {
    let bytes = with(|h| map_of(h, map_type).map(|m| serialize_map(m)).unwrap_or_default());
    unsafe { give(&bytes, return_data, return_size) };
    Status::Ok
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_set_header_map_pairs(map_type: MapType, data: *const u8, size: usize) -> Status {
    let pairs = deserialize_map(unsafe { bytes_in(data, size) });
    with(|h| {
        if let Some(m) = map_of(h, map_type) {
            *m = pairs;
        }
    });
    Status::Ok
}

/// Envoy header maps are case-insensitive: a lookup finds the header whatever case the client wrote.
#[unsafe(no_mangle)]
pub extern "C" fn proxy_get_header_map_value(
    map_type: MapType,
    key_data: *const u8,
    key_size: usize,
    return_data: *mut *mut u8,
    return_size: *mut usize,
) -> Status {
    let key = unsafe { str_in(key_data, key_size) };
    let found = with(|h| {
        map_of(h, map_type).and_then(|m| m.iter().find(|(k, _)| k.eq_ignore_ascii_case(&key)).map(|(_, v)| v.clone()))
    });
    match found {
        Some(v) => {
            unsafe { give(&v, return_data, return_size) };
            Status::Ok
        }
        None => Status::NotFound,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_remove_header_map_value(map_type: MapType, key_data: *const u8, key_size: usize) -> Status {
    let key = unsafe { str_in(key_data, key_size) };
    with(|h| {
        if let Some(m) = map_of(h, map_type) {
            m.retain(|(k, _)| !k.eq_ignore_ascii_case(&key));
        }
    });
    Status::Ok
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_replace_header_map_value(
    map_type: MapType,
    key_data: *const u8,
    key_size: usize,
    value_data: *const u8,
    value_size: usize,
) -> Status {
    let key = unsafe { str_in(key_data, key_size) };
    let value = unsafe { bytes_in(value_data, value_size) }.to_vec();
    with(|h| {
        if let Some(m) = map_of(h, map_type) {
            m.retain(|(k, _)| !k.eq_ignore_ascii_case(&key));
            m.push((key, value));
        }
    });
    Status::Ok
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_add_header_map_value(
    map_type: MapType,
    key_data: *const u8,
    key_size: usize,
    value_data: *const u8,
    value_size: usize,
) -> Status {
    let key = unsafe { str_in(key_data, key_size) };
    let value = unsafe { bytes_in(value_data, value_size) }.to_vec();
    with(|h| {
        if let Some(m) = map_of(h, map_type) {
            m.push((key, value));
        }
    });
    Status::Ok
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_get_property(
    path_data: *const u8,
    path_size: usize,
    return_data: *mut *mut u8,
    return_size: *mut usize,
) -> Status {
    let path = unsafe { str_in(path_data, path_size) };
    match with(|h| h.properties.get(&path).cloned()) {
        Some(v) => {
            unsafe { give(&v, return_data, return_size) };
            Status::Ok
        }
        None => Status::NotFound,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_set_property(_path: *const u8, _path_size: usize, _value: *const u8, _value_size: usize) -> Status {
    Status::Ok
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_get_shared_data(
    key_data: *const u8,
    key_size: usize,
    return_data: *mut *mut u8,
    return_size: *mut usize,
    return_cas: *mut u32,
) -> Status {
    let key = unsafe { str_in(key_data, key_size) };
    match with(|h| h.shared.get(&key).cloned()) {
        Some((v, cas)) => {
            unsafe {
                give(&v, return_data, return_size);
                *return_cas = cas;
            }
            Status::Ok
        }
        None => Status::NotFound,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_set_shared_data(
    key_data: *const u8,
    key_size: usize,
    value_data: *const u8,
    value_size: usize,
    cas: u32,
) -> Status {
    let key = unsafe { str_in(key_data, key_size) };
    let value = unsafe { bytes_in(value_data, value_size) }.to_vec();
    with(|h| {
        let current = h.shared.get(&key).map(|(_, c)| *c).unwrap_or(0);
        if cas != 0 && cas != current {
            return Status::CasMismatch;
        }
        if value_data.is_null() {
            h.shared.remove(&key);
        } else {
            h.shared.insert(key, (value, current + 1));
        }
        Status::Ok
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_register_shared_queue(_name: *const u8, _name_size: usize, return_id: *mut u32) -> Status {
    unsafe { *return_id = 1 };
    Status::Ok
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_dequeue_shared_queue(_queue_id: u32, return_data: *mut *mut u8, return_size: *mut usize) -> Status {
    match with(|h| h.queue.pop_front()) {
        Some(v) => {
            unsafe { give(&v, return_data, return_size) };
            Status::Ok
        }
        None => Status::Empty,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_enqueue_shared_queue(_queue_id: u32, value_data: *const u8, value_size: usize) -> Status {
    let v = unsafe { bytes_in(value_data, value_size) }.to_vec();
    with(|h| h.queue.push_back(v));
    Status::Ok
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_continue_stream(_stream_type: StreamType) -> Status {
    with(|h| h.resumed += 1);
    Status::Ok
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_close_stream(_stream_type: StreamType) -> Status {
    Status::Ok
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_send_local_response(
    status_code: u32,
    _details: *const u8,
    _details_size: usize,
    body_data: *const u8,
    body_size: usize,
    headers_data: *const u8,
    headers_size: usize,
    _grpc_status: i32,
) -> Status {
    let body = unsafe { bytes_in(body_data, body_size) }.to_vec();
    let headers = deserialize_text_map(unsafe { bytes_in(headers_data, headers_size) });
    with(|h| h.replies.push(Reply { status: status_code, headers, body }));
    Status::Ok
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_http_call(
    upstream_data: *const u8,
    upstream_size: usize,
    headers_data: *const u8,
    headers_size: usize,
    body_data: *const u8,
    body_size: usize,
    _trailers_data: *const u8,
    _trailers_size: usize,
    timeout: u32,
    return_token: *mut u32,
) -> Status {
    let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
    let call = Call {
        upstream: unsafe { str_in(upstream_data, upstream_size) },
        headers: deserialize_text_map(unsafe { bytes_in(headers_data, headers_size) }),
        body: unsafe { bytes_in(body_data, body_size) }.to_vec(),
        timeout_ms: timeout,
        token,
        refused: false,
    };
    with(|h| {
        let refuse = h.refuse_calls;
        h.calls.push(Call { refused: refuse, ..call });
        if refuse {
            return Status::BadArgument;
        }
        unsafe { *return_token = token };
        Status::Ok
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_define_metric(
    _metric_type: MetricType,
    _name: *const u8,
    _name_size: usize,
    return_id: *mut u32,
) -> Status {
    unsafe { *return_id = 1 };
    Status::Ok
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_increment_metric(_metric_id: u32, _offset: i64) -> Status {
    Status::Ok
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_record_metric(_metric_id: u32, _value: u64) -> Status {
    Status::Ok
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_get_metric(_metric_id: u32, return_value: *mut u64) -> Status {
    unsafe { *return_value = 0 };
    Status::Ok
}

// ---- ABI symbols the filter never calls: present so the test binary links; each fails loudly if reached.

#[unsafe(no_mangle)]
pub extern "C" fn proxy_resolve_shared_queue(
    _vm_id_data: *const u8,
    _vm_id_size: usize,
    _name_data: *const u8,
    _name_size: usize,
    _return_id: *mut u32,
) -> Status {
    unreachable!("fake host: proxy_resolve_shared_queue")
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn proxy_grpc_call(
    _upstream_data: *const u8,
    _upstream_size: usize,
    _service_name_data: *const u8,
    _service_name_size: usize,
    _method_name_data: *const u8,
    _method_name_size: usize,
    _initial_metadata_data: *const u8,
    _initial_metadata_size: usize,
    _message_data_data: *const u8,
    _message_data_size: usize,
    _timeout: u32,
    _return_callout_id: *mut u32,
) -> Status {
    unreachable!("fake host: proxy_grpc_call")
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn proxy_grpc_stream(
    _upstream_data: *const u8,
    _upstream_size: usize,
    _service_name_data: *const u8,
    _service_name_size: usize,
    _method_name_data: *const u8,
    _method_name_size: usize,
    _initial_metadata_data: *const u8,
    _initial_metadata_size: usize,
    _return_stream_id: *mut u32,
) -> Status {
    unreachable!("fake host: proxy_grpc_stream")
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_grpc_send(_token: u32, _message_ptr: *const u8, _message_len: usize, _end_stream: bool) -> Status {
    unreachable!("fake host: proxy_grpc_send")
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_grpc_cancel(_token_id: u32) -> Status {
    unreachable!("fake host: proxy_grpc_cancel")
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_grpc_close(_token_id: u32) -> Status {
    unreachable!("fake host: proxy_grpc_close")
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_get_status(
    _return_code: *mut u32,
    _return_message_data: *mut *mut u8,
    _return_message_size: *mut usize,
) -> Status {
    unreachable!("fake host: proxy_get_status")
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_done() -> Status {
    unreachable!("fake host: proxy_done")
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_call_foreign_function(
    _function_name_data: *const u8,
    _function_name_size: usize,
    _arguments_data: *const u8,
    _arguments_size: usize,
    _results_data: *mut *mut u8,
    _results_size: *mut usize,
) -> Status {
    unreachable!("fake host: proxy_call_foreign_function")
}
