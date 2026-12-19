pub use crate::runtime::ProxyRuntimeState;
mod ops_trace;
use ops_trace::{AttemptObserver, FailoverTelemetry, TraceAdmission};

use crate::models::{
    sanitize_slot_name_header, AccountState, ApiUsageTokens, AppEventSink, ErrorCode, ErrorPayload,
    FailoverEvent, FailoverReason, ModelObject, OpenAiModelsListResponse, ProxyHealthResponse,
    ProxyServerState, StoredCodexAccount,
};
use crate::refresh::{
    read_codex_auth_info, run_isolated_refresh, IsolatedRefreshJob, IsolatedRefreshStatus,
    RefreshReason, TOKEN_PRE_EXPIRY_SKEW_SECS,
};
use crate::runtime::{
    apply_codex_upstream_headers, build_no_redirect_http_client, eligible_codex_accounts,
    emit_latest_snapshot_and_tray_async, emit_snapshot_and_tray, parse_retry_after_secs,
    persist_codex_needs_login, read_response_bytes_bounded, resolve_codex_config_dir, AppLocks,
    CodexForwardHeaders, RateLimitedAuthOutcome, ValidKeyHashes,
};
use crate::store::{Store, StoredState};
use crate::win_lan::{is_rfc1918_ipv4, scan_active_lan_ipv4s, unwrap_ipv4_peer};
use crate::platform::vault::sha256_secret;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use flate2::read::GzDecoder;
use futures_util::StreamExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use tower::ServiceExt as _;
use zstd::stream::read::Decoder as ZstdDecoder;

const DEFAULT_FALLBACK_MODELS: &[&str] = &[
    "gpt-5.3-codex",
    "gpt-5.2-codex",
    "gpt-5.1-codex",
    "gpt-5-codex",
    "gpt-5.4",
];

const MAX_NON_STREAM_BUFFER_BYTES: usize = 67_108_864; // 64 MB
const MAX_SSE_BUFFER_BYTES: usize = 16 * 1024 * 1024; // 16 MB
const MAX_LOOPBACK_CONNECTIONS: usize = 128;
const MAX_NON_LOOPBACK_CONNECTIONS: usize = 64;
const MAX_NON_LOOPBACK_PER_IP_CONNECTIONS: usize = 8;
const HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const BODY_CHUNK_READ_TIMEOUT: Duration = Duration::from_secs(30);
const BODY_TOTAL_READ_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_AFFINITY_KEY_BYTES: usize = 256;

#[derive(Clone, Copy)]
struct ProxyServerLimits {
    max_loopback: usize,
    max_non_loopback: usize,
    max_non_loopback_per_ip: usize,
    header_read_timeout: Duration,
}

impl Default for ProxyServerLimits {
    fn default() -> Self {
        Self {
            max_loopback: MAX_LOOPBACK_CONNECTIONS,
            max_non_loopback: MAX_NON_LOOPBACK_CONNECTIONS,
            max_non_loopback_per_ip: MAX_NON_LOOPBACK_PER_IP_CONNECTIONS,
            header_read_timeout: HTTP_HEADER_READ_TIMEOUT,
        }
    }
}

#[derive(Default)]
struct ConnLimiterInner {
    loopback_active: usize,
    non_loopback_active: usize,
    non_loopback_per_ip: HashMap<std::net::IpAddr, usize>,
}

#[derive(Clone)]
struct ConnectionLimiter {
    limits: ProxyServerLimits,
    inner: Arc<std::sync::Mutex<ConnLimiterInner>>,
}

struct ConnPermit {
    inner: Arc<std::sync::Mutex<ConnLimiterInner>>,
    ip: std::net::IpAddr,
    is_loopback: bool,
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_loopback {
            guard.loopback_active = guard.loopback_active.saturating_sub(1);
        } else {
            guard.non_loopback_active = guard.non_loopback_active.saturating_sub(1);
            if let Some(count) = guard.non_loopback_per_ip.get_mut(&self.ip) {
                if *count <= 1 {
                    guard.non_loopback_per_ip.remove(&self.ip);
                } else {
                    *count -= 1;
                }
            }
        }
    }
}

impl ConnectionLimiter {
    fn new(limits: ProxyServerLimits) -> Self {
        Self {
            limits,
            inner: Arc::new(std::sync::Mutex::new(ConnLimiterInner::default())),
        }
    }

    fn try_acquire(&self, peer_addr: SocketAddr) -> Option<ConnPermit> {
        let canonical_ip = unwrap_ipv4_peer(peer_addr.ip())
            .map(std::net::IpAddr::V4)
            .unwrap_or_else(|| peer_addr.ip());
        let is_loopback = canonical_ip == std::net::IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if is_loopback {
            if guard.loopback_active >= self.limits.max_loopback {
                return None;
            }
            guard.loopback_active += 1;
        } else {
            if guard.non_loopback_active >= self.limits.max_non_loopback {
                return None;
            }
            let per_ip = guard
                .non_loopback_per_ip
                .get(&canonical_ip)
                .copied()
                .unwrap_or(0);
            if per_ip >= self.limits.max_non_loopback_per_ip {
                return None;
            }
            guard.non_loopback_active += 1;
            *guard.non_loopback_per_ip.entry(canonical_ip).or_insert(0) += 1;
        }
        Some(ConnPermit {
            inner: Arc::clone(&self.inner),
            ip: canonical_ip,
            is_loopback,
        })
    }
}

#[derive(Clone)]
pub struct ProxyRouterState {
    pub store: Store,
    pub runtime: Arc<ProxyRuntimeState>,
    pub locks: Arc<AppLocks>,
    pub sink: Arc<dyn AppEventSink>,
    pub client: reqwest::Client,
    pub wham_client: reqwest::Client,
    pub stream_cancel_tx: watch::Sender<bool>,
    pub decompress_semaphore: Arc<tokio::sync::Semaphore>,
    pub health_semaphore: Arc<tokio::sync::Semaphore>,
}

impl ProxyRouterState {
    pub fn new(
        store: Store,
        runtime: Arc<ProxyRuntimeState>,
        locks: Arc<AppLocks>,
        sink: Arc<dyn AppEventSink>,
    ) -> Result<Self, ErrorPayload> {
        let client = build_no_redirect_http_client(
            Duration::from_secs(15),
            Duration::from_secs(300),
        )?;
        let wham_client = build_no_redirect_http_client(
            Duration::from_secs(15),
            Duration::from_secs(15),
        )?;
        let (stream_cancel_tx, _) = watch::channel(false);
        Ok(Self {
            store,
            runtime,
            locks,
            sink,
            client,
            wham_client,
            stream_cancel_tx,
            decompress_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            health_semaphore: Arc::new(tokio::sync::Semaphore::new(16)),
        })
    }
}

pub struct ProxyServerHandle {
    address: Option<SocketAddr>,
    stream_cancel_tx: Option<watch::Sender<bool>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<tokio::task::JoinHandle<()>>,
}

impl ProxyServerHandle {
    pub(crate) fn bound_config(&self) -> Option<(bool, u16)> {
        if !self
            .join_handle
            .as_ref()
            .is_some_and(|handle| !handle.is_finished())
        {
            return None;
        }
        self.address.map(|addr| {
            let allow_lan = addr.ip() == std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED);
            (allow_lan, addr.port())
        })
    }

    pub(crate) fn owns_listener(&self, port: u16, allow_lan: bool) -> bool {
        let expected_ip = if allow_lan {
            std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)
        };
        self.address
            .is_some_and(|address| address.ip() == expected_ip && address.port() == port)
            && self.join_handle.as_ref().is_some_and(|handle| !handle.is_finished())
    }

    pub async fn bind_for_mode(port: u16, allow_lan: bool) -> Result<TcpListener, ErrorPayload> {
        let host = if allow_lan {
            Ipv4Addr::UNSPECIFIED
        } else {
            Ipv4Addr::LOCALHOST
        };
        let addr = SocketAddr::V4(SocketAddrV4::new(host, port));
        let conflict_err = || {
            ErrorPayload::new(
                ErrorCode::ErrConflict,
                format!("Cổng {port} đang được tiến trình khác sử dụng. Hãy chọn cổng khác trong Settings."),
            )
        };
        let socket = tokio::net::TcpSocket::new_v4().map_err(|_| conflict_err())?;
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawSocket;
            use windows_sys::Win32::Networking::WinSock::{
                setsockopt, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
            };
            let exclusive: i32 = 1;
            let rc = unsafe {
                setsockopt(
                    socket.as_raw_socket() as usize,
                    SOL_SOCKET,
                    SO_EXCLUSIVEADDRUSE,
                    (&exclusive as *const i32).cast::<u8>(),
                    std::mem::size_of::<i32>() as i32,
                )
            };
            if rc != 0 {
                return Err(conflict_err());
            }
        }
        socket.bind(addr).map_err(|_| conflict_err())?;
        socket.listen(1024).map_err(|_| conflict_err())
    }

    pub async fn bind_loopback(port: u16) -> Result<TcpListener, ErrorPayload> {
        Self::bind_for_mode(port, false).await
    }

    pub fn spawn_with_listener(listener: TcpListener, state: ProxyRouterState) -> Self {
        Self::spawn_with_listener_limits(listener, state, ProxyServerLimits::default())
    }

    fn spawn_with_listener_limits(
        listener: TcpListener,
        state: ProxyRouterState,
        limits: ProxyServerLimits,
    ) -> Self {
        let address = listener.local_addr().ok();
        let stream_cancel_tx = state.stream_cancel_tx.clone();
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let router = build_router(state);
        let limiter = ConnectionLimiter::new(limits);
        let join_handle = tokio::spawn(async move {
            let (conn_shutdown_tx, _) = watch::channel(false);
            let mut conn_tasks = tokio::task::JoinSet::new();
            loop {
                while conn_tasks.try_join_next().is_some() {}
                tokio::select! {
                    biased;
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, remote_addr)) => {
                                let Some(permit) = limiter.try_acquire(remote_addr) else {
                                    drop(stream);
                                    continue;
                                };
                                let _ = stream.set_nodelay(true);
                                let router_clone = router.clone();
                                let mut conn_cancel = conn_shutdown_tx.subscribe();
                                let header_read_timeout = limits.header_read_timeout;
                                conn_tasks.spawn(async move {
                                    let _permit = permit;
                                    let io = hyper_util::rt::TokioIo::new(stream);
                                    let service = hyper::service::service_fn(
                                        move |mut req: hyper::Request<hyper::body::Incoming>| {
                                            let router_inner = router_clone.clone();
                                            req.extensions_mut().insert(ConnectInfo(remote_addr));
                                            let axum_req: axum::extract::Request =
                                                req.map(Body::new);
                                            async move {
                                                Ok::<_, std::convert::Infallible>(
                                                    router_inner
                                                        .oneshot(axum_req)
                                                        .await
                                                        .into_response(),
                                                )
                                            }
                                        },
                                    );
                                    let conn = hyper::server::conn::http1::Builder::new()
                                        .timer(hyper_util::rt::TokioTimer::new())
                                        .header_read_timeout(header_read_timeout)
                                        .serve_connection(io, service);
                                    let mut pinned = std::pin::pin!(conn);
                                    tokio::select! {
                                        biased;
                                        _ = &mut pinned => {}
                                        _ = conn_cancel.changed() => {
                                            pinned.as_mut().graceful_shutdown();
                                            let _ = tokio::time::timeout(
                                                Duration::from_millis(500),
                                                &mut pinned,
                                            )
                                            .await;
                                        }
                                    }
                                });
                            }
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(20)).await;
                            }
                        }
                    }
                }
            }
            drop(listener);
            let _ = conn_shutdown_tx.send(true);
            let _ = tokio::time::timeout(Duration::from_millis(1200), async {
                while conn_tasks.join_next().await.is_some() {}
            })
            .await;
            conn_tasks.abort_all();
            while conn_tasks.join_next().await.is_some() {}
        });
        Self {
            address,
            stream_cancel_tx: Some(stream_cancel_tx),
            shutdown_tx: Some(shutdown_tx),
            join_handle: Some(join_handle),
        }
    }

    pub async fn stop(&mut self) {
        if let Some(tx) = self.stream_cancel_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(mut handle) = self.join_handle.take() {
            if tokio::time::timeout(Duration::from_secs(3), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
                let _ = handle.await;
            }
        }
    }
}

pub fn build_router(state: ProxyRouterState) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/v1/models", get(models_handler))
        .route("/v1/chat/completions", post(chat_completions_handler))
        .route("/v1/responses", post(responses_handler))
        .route("/backend-api/codex/responses", post(codex_responses_handler))
        .route("/backend-api/wham/usage", get(wham_usage_handler))
        .route("/backend-api/wham/accounts/check", get(wham_accounts_check_handler))
        .fallback(not_found_handler)
        .layer(DefaultBodyLimit::disable())
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            proxy_security_gate_middleware,
        ))
        .with_state(state)
}

fn openai_error_response(code: ErrorCode, message: impl Into<String>) -> Response {
    let status = StatusCode::from_u16(code.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let payload = ErrorPayload::new(code, message);
    (status, Json(payload.to_openai_error_json())).into_response()
}

fn openai_rate_limited_response(retry_after_secs: u64) -> Response {
    let mut resp = openai_error_response(
        ErrorCode::ErrRateLimited,
        "Too many failed authentication attempts from this peer IP",
    );
    if let Ok(val) = HeaderValue::from_str(&retry_after_secs.clamp(1, 60).to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, val);
    }
    resp
}

async fn not_found_handler() -> Response {
    openai_error_response(ErrorCode::ErrNotFound, "Route not found")
}

fn parse_rfc1918_host_with_port(host_str: &str, expected_port: u16) -> Option<Ipv4Addr> {
    let (ip_part, port_part) = host_str.split_once(':')?;
    if port_part != expected_port.to_string() {
        return None;
    }
    let ip = ip_part.parse::<Ipv4Addr>().ok()?;
    is_rfc1918_ipv4(ip).then_some(ip)
}

fn is_loopback_host(host_str: &str, port: u16) -> bool {
    let expected_ip = format!("127.0.0.1:{port}");
    let expected_localhost = format!("localhost:{port}");
    host_str == expected_ip || host_str.eq_ignore_ascii_case(&expected_localhost)
}

fn extract_candidate_token_hash(headers: &HeaderMap) -> Option<[u8; 32]> {
    let auth_headers: Vec<_> = headers.get_all(header::AUTHORIZATION).iter().collect();
    let x_api_keys: Vec<_> = headers.get_all("x-api-key").iter().collect();
    if auth_headers.len() > 1 || x_api_keys.len() > 1 {
        return None;
    }

    if let Some(auth_val) = auth_headers.first() {
        let raw = auth_val.to_str().ok()?;
        let token = raw.strip_prefix("Bearer ").map(str::trim).filter(|s| !s.is_empty())?;
        return Some(sha256_secret(token));
    }

    if let Some(key_val) = x_api_keys.first() {
        let token = key_val.to_str().ok()?.trim();
        if !token.is_empty() {
            return Some(sha256_secret(token));
        }
    }

    None
}

fn verify_hashes_ct(
    candidate_hash: Option<[u8; 32]>,
    valid_hashes: &ValidKeyHashes,
) -> Option<Option<String>> {
    let has_candidate = u8::from(candidate_hash.is_some());
    let probe = candidate_hash.unwrap_or([0u8; 32]);

    let primary_hit = match valid_hashes.primary_hash {
        Some(ref primary) => probe.ct_eq(primary).unwrap_u8() & has_candidate,
        None => {
            let dummy = [0u8; 32];
            let _ = probe.ct_eq(&dummy);
            0u8
        }
    };

    let mut matched_extra: Option<String> = None;
    for (key_id, extra_hash) in &valid_hashes.extra_hashes {
        let eq = probe.ct_eq(extra_hash).unwrap_u8() & has_candidate;
        if eq == 1 && primary_hit == 0 && matched_extra.is_none() {
            matched_extra = Some(key_id.clone());
        }
    }

    if has_candidate == 0 {
        return None;
    }
    if primary_hit == 1 {
        Some(None)
    } else {
        matched_extra.map(Some)
    }
}

async fn validate_lan_host_with_throttled_scan(
    state: &ProxyRouterState,
    host_ip: Ipv4Addr,
    expected_port: u16,
) -> bool {
    let mut emit_change = false;
    let allowed = {
        let _throttle_guard = state.runtime.lan_scan_throttle_lock.lock().await;
        let fresh_lan = state.runtime.lan_snapshot();
        if !fresh_lan.allow_lan || fresh_lan.port != expected_port {
            false
        } else if fresh_lan.allowed_lan_ips.contains(&host_ip) {
            true
        } else {
            let now = std::time::Instant::now();
            let can_scan = fresh_lan
                .last_scan
                .is_none_or(|prev| now.saturating_duration_since(prev) >= Duration::from_secs(30));
            if !can_scan {
                false
            } else {
                let scan_started_at = std::time::Instant::now();
                let scanned_ips = tokio::task::spawn_blocking(scan_active_lan_ipv4s)
                    .await
                    .unwrap_or_default();
                emit_change = state.runtime.update_lan_scan_if_fresh(
                    fresh_lan.port,
                    scanned_ips,
                    scan_started_at,
                );
                let post_scan = state.runtime.lan_snapshot();
                post_scan.allow_lan
                    && post_scan.port == expected_port
                    && post_scan.allowed_lan_ips.contains(&host_ip)
            }
        }
    };

    // Always emit outside both `lan_state` and `lan_scan_throttle_lock`.
    if emit_change {
        emit_latest_snapshot_and_tray_async(&state.store, &state.runtime, state.sink.as_ref())
            .await;
    }
    allowed
}

async fn enforce_proxy_security_gate(
    peer_addr: SocketAddr,
    state: &ProxyRouterState,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> Option<Response> {
    let lan = state.runtime.lan_snapshot();

    // Step 1: Enforce raw TCP peer IP allowlist (ignoring X-Forwarded-For / Forwarded).
    let Some(peer_ip) = unwrap_ipv4_peer(peer_addr.ip()) else {
        return Some(openai_error_response(
            ErrorCode::ErrUnauthorized,
            "Peer address is not allowed",
        ));
    };
    let peer_allowed = if lan.allow_lan {
        peer_ip == Ipv4Addr::LOCALHOST || is_rfc1918_ipv4(peer_ip)
    } else {
        peer_ip == Ipv4Addr::LOCALHOST
    };
    if !peer_allowed {
        return Some(openai_error_response(
            ErrorCode::ErrUnauthorized,
            "Peer IP is not allowed",
        ));
    }

    // Step 2: Single Host header check (DNS rebinding guard) + throttled 30s LAN adapter rescan.
    let hosts: Vec<_> = headers.get_all(header::HOST).iter().collect();
    if hosts.len() != 1 {
        return Some(openai_error_response(
            ErrorCode::ErrUnauthorized,
            "Invalid or missing Host header",
        ));
    }
    let Ok(host_str) = hosts[0].to_str() else {
        return Some(openai_error_response(
            ErrorCode::ErrUnauthorized,
            "Invalid Host header",
        ));
    };

    let host_allowed = if is_loopback_host(host_str, lan.port) {
        true
    } else if lan.allow_lan {
        match parse_rfc1918_host_with_port(host_str, lan.port) {
            Some(host_ip) if lan.allowed_lan_ips.contains(&host_ip) => true,
            Some(host_ip) => validate_lan_host_with_throttled_scan(state, host_ip, lan.port).await,
            None => false,
        }
    } else {
        false
    };
    if !host_allowed {
        return Some(openai_error_response(
            ErrorCode::ErrUnauthorized,
            "Host header does not match an allowed proxy endpoint",
        ));
    }

    // Step 3 & Step 4: Loopback GET /health exemption; non-loopback rate limit + constant-time multi-key SHA-256 auth.
    let is_loopback_health =
        *method == Method::GET && path == "/health" && peer_ip == Ipv4Addr::LOCALHOST;

    if !is_loopback_health {
        let candidate_hash = extract_candidate_token_hash(headers);
        let valid_hashes = state.runtime.snapshot_valid_key_hashes();

        if peer_ip == Ipv4Addr::LOCALHOST {
            match verify_hashes_ct(candidate_hash, &valid_hashes) {
                Some(Some(key_id)) => {
                    state.runtime.record_extra_key_last_used(&key_id, Utc::now());
                }
                Some(None) => {}
                None => {
                    return Some(openai_error_response(
                        ErrorCode::ErrUnauthorized,
                        "Missing or invalid API key",
                    ));
                }
            }
        } else {
            let outcome = {
                let mut limiter = state
                    .runtime
                    .rate_limiter
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                limiter.check_and_verify(peer_ip, std::time::Instant::now(), || {
                    verify_hashes_ct(candidate_hash, &valid_hashes)
                })
            };
            match outcome {
                RateLimitedAuthOutcome::RateLimited { retry_after_secs } => {
                    return Some(openai_rate_limited_response(retry_after_secs));
                }
                RateLimitedAuthOutcome::Unauthorized => {
                    return Some(openai_error_response(
                        ErrorCode::ErrUnauthorized,
                        "Missing or invalid API key",
                    ));
                }
                RateLimitedAuthOutcome::Allowed(Some(key_id)) => {
                    state.runtime.record_extra_key_last_used(&key_id, Utc::now());
                }
                RateLimitedAuthOutcome::Allowed(None) => {}
            }
        }
    }

    None
}

async fn proxy_security_gate_middleware(
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    State(state): State<ProxyRouterState>,
    req: Request,
    next: Next,
) -> Response {
    if let Some(mut rejection) = enforce_proxy_security_gate(
        peer_addr,
        &state,
        req.method(),
        req.uri().path(),
        req.headers(),
    )
    .await
    {
        rejection
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
        return rejection;
    }

    let mut response = next.run(req).await;
    // Strip all CORS headers across every proxy route and error response.
    let cors_headers: Vec<HeaderName> = response
        .headers()
        .keys()
        .filter(|name| name.as_str().to_ascii_lowercase().starts_with("access-control-"))
        .cloned()
        .collect();
    for header_name in cors_headers {
        response.headers_mut().remove(header_name);
    }
    response
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyEncoding {
    Identity,
    Gzip,
    Zstd,
}

fn parse_content_encoding(headers: &HeaderMap) -> Result<BodyEncoding, ErrorPayload> {
    let mut encodings = Vec::new();
    for val in headers.get_all(header::CONTENT_ENCODING) {
        let Ok(raw) = val.to_str() else {
            return Err(ErrorPayload::new(
                ErrorCode::ErrUnsupportedMediaType,
                "Invalid Content-Encoding header",
            ));
        };
        let trimmed_all = raw.trim();
        if trimmed_all.is_empty() {
            continue;
        }
        for part in trimmed_all.split(',') {
            encodings.push(part.trim().to_ascii_lowercase());
        }
    }

    match encodings.as_slice() {
        [] => Ok(BodyEncoding::Identity),
        [s] if s == "identity" => Ok(BodyEncoding::Identity),
        [s] if s == "gzip" => Ok(BodyEncoding::Gzip),
        [s] if s == "zstd" => Ok(BodyEncoding::Zstd),
        _ => Err(ErrorPayload::new(
            ErrorCode::ErrUnsupportedMediaType,
            "Unsupported or stacked Content-Encoding; only identity, gzip, and zstd are accepted",
        )),
    }
}

fn read_bounded_decoder<R: Read>(
    reader: R,
    limit: usize,
    invalid_msg: &str,
) -> Result<Vec<u8>, ErrorPayload> {
    let max_take = (limit as u64).saturating_add(1);
    let mut limited = reader.take(max_take);
    let mut out = Vec::new();
    let mut buf = [0u8; 16_384];
    loop {
        match limited.read(&mut buf) {
            Ok(0) => return Ok(out),
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.len() > limit {
                    return Err(ErrorPayload::new(
                        ErrorCode::ErrPayloadTooLarge,
                        "Decompressed request body exceeds maxBodyBytes",
                    ));
                }
            }
            Err(_) => {
                return Err(ErrorPayload::new(ErrorCode::ErrValidation, invalid_msg));
            }
        }
    }
}

fn decompress_bounded(
    compressed: &[u8],
    encoding: BodyEncoding,
    limit: usize,
) -> Result<Vec<u8>, ErrorPayload> {
    if encoding == BodyEncoding::Identity {
        return Ok(compressed.to_vec());
    }
    if compressed.is_empty() {
        return Err(ErrorPayload::new(
            ErrorCode::ErrValidation,
            "Empty compressed request body",
        ));
    }

    match encoding {
        BodyEncoding::Gzip => {
            read_bounded_decoder(GzDecoder::new(compressed), limit, "Invalid gzip request body")
        }
        BodyEncoding::Zstd => {
            let mut decoder = ZstdDecoder::new(compressed).map_err(|_| {
                ErrorPayload::new(ErrorCode::ErrValidation, "Invalid zstd request body")
            })?;
            let window_log = limit
                .max(2 * 1024 * 1024)
                .checked_next_power_of_two()
                .map_or(28, usize::trailing_zeros)
                .clamp(21, 28);
            if decoder.window_log_max(window_log).is_err() {
                return Err(ErrorPayload::new(
                    ErrorCode::ErrValidation,
                    "Invalid zstd window size",
                ));
            }
            read_bounded_decoder(decoder, limit, "Invalid zstd request body")
        }
        BodyEncoding::Identity => Ok(compressed.to_vec()),
    }
}

async fn read_and_decode_json_body(
    runtime: &ProxyRuntimeState,
    decompress_semaphore: &tokio::sync::Semaphore,
    stream_cancel_tx: &watch::Sender<bool>,
    headers: &HeaderMap,
    body: Body,
) -> Result<(Value, Vec<u8>), ErrorPayload> {
    let encoding = parse_content_encoding(headers)?;
    let limit = runtime.max_body_bytes.load(Ordering::Acquire);

    let content_lengths: Vec<_> = headers.get_all(header::CONTENT_LENGTH).iter().collect();
    if content_lengths.len() > 1 {
        return Err(ErrorPayload::new(
            ErrorCode::ErrValidation,
            "Duplicate Content-Length header",
        ));
    }
    if let Some(cl_val) = content_lengths.first() {
        let parsed = cl_val
            .to_str()
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .ok_or_else(|| {
                ErrorPayload::new(ErrorCode::ErrValidation, "Invalid Content-Length header")
            })?;
        if parsed > limit as u64 {
            return Err(ErrorPayload::new(
                ErrorCode::ErrPayloadTooLarge,
                "Request Content-Length exceeds maxBodyBytes",
            ));
        }
    }

    let mut cancel_rx = stream_cancel_tx.subscribe();
    let deadline = tokio::time::Instant::now() + BODY_TOTAL_READ_TIMEOUT;
    let mut stream = body.into_data_stream();
    let mut compressed = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(ErrorPayload::new(
                ErrorCode::ErrValidation,
                "Timed out reading request body",
            ));
        }
        let wait = remaining.min(BODY_CHUNK_READ_TIMEOUT);
        let next_chunk = tokio::select! {
            biased;
            changed = cancel_rx.changed() => {
                if changed.is_err() || *cancel_rx.borrow() {
                    return Err(ErrorPayload::new(
                        ErrorCode::ErrUpstream,
                        "Proxy shutting down while reading request body",
                    ));
                }
                continue;
            }
            res = tokio::time::timeout(wait, stream.next()) => res,
        };
        let Some(chunk_res) = next_chunk.map_err(|_| {
            ErrorPayload::new(ErrorCode::ErrValidation, "Timed out reading request body")
        })?
        else {
            break;
        };
        let chunk = chunk_res.map_err(|_| {
            ErrorPayload::new(ErrorCode::ErrValidation, "Failed reading request body")
        })?;
        if compressed.len().saturating_add(chunk.len()) > limit {
            return Err(ErrorPayload::new(
                ErrorCode::ErrPayloadTooLarge,
                "Request body exceeds maxBodyBytes",
            ));
        }
        compressed.extend_from_slice(&chunk);
    }

    let raw_bytes = match encoding {
        BodyEncoding::Identity => compressed,
        BodyEncoding::Gzip | BodyEncoding::Zstd => {
            let _permit = tokio::time::timeout(
                Duration::from_secs(5),
                decompress_semaphore.acquire(),
            )
            .await
            .map_err(|_| ErrorPayload::new(ErrorCode::ErrRateLimited, "Decompression queue busy"))?
            .map_err(|_| ErrorPayload::new(ErrorCode::ErrUpstream, "Decompression queue closed"))?;
            tokio::task::spawn_blocking(move || {
                decompress_bounded(&compressed, encoding, limit)
            })
            .await
            .map_err(|_| {
                ErrorPayload::new(ErrorCode::ErrUpstream, "Decompression worker failed")
            })??
        }
    };

    let parsed: Value = serde_json::from_slice(&raw_bytes).map_err(|_| {
        ErrorPayload::new(ErrorCode::ErrValidation, "Request body must be valid JSON")
    })?;
    if !parsed.is_object() {
        return Err(ErrorPayload::new(
            ErrorCode::ErrValidation,
            "Request body must be a JSON object",
        ));
    }

    let valid_model = parsed
        .get("model")
        .and_then(Value::as_str)
        .map(str::trim)
        .is_some_and(|m| !m.is_empty());
    if !valid_model {
        return Err(ErrorPayload::new(
            ErrorCode::ErrValidation,
            "Field 'model' must be a non-empty string",
        ));
    }

    Ok((parsed, raw_bytes))
}

async fn health_handler(State(state): State<ProxyRouterState>) -> Response {
    let Ok(_permit) = state.health_semaphore.try_acquire() else {
        return openai_error_response(ErrorCode::ErrRateLimited, "Health check busy");
    };
    let proxy_state = *state
        .runtime
        .status_state
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let running = proxy_state == ProxyServerState::Running;
    Json(ProxyHealthResponse {
        ok: running,
        state: proxy_state,
        serving_account_id: if running {
            state.runtime.serving_id()
        } else {
            None
        },
        enabled_pool_count: state.runtime.enabled_pool_count.load(Ordering::Acquire),
        failover_remaining_pct: state.runtime.failover_remaining_pct.load(Ordering::Acquire),
    })
    .into_response()
}

async fn models_handler(State(state): State<ProxyRouterState>) -> Response {
    let cached = state
        .runtime
        .model_registry
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let ids: Vec<String> = if cached.is_empty() {
        DEFAULT_FALLBACK_MODELS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        cached
    };

    Json(OpenAiModelsListResponse {
        object: "list".to_string(),
        data: ids
            .into_iter()
            .map(|id| ModelObject {
                id,
                object: "model".to_string(),
                created: None,
                owned_by: Some("openai".to_string()),
            })
            .collect(),
    })
    .into_response()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClientProtocol {
    OpenAiChat,
    OpenAiResponses,
}

async fn chat_completions_handler(
    State(state): State<ProxyRouterState>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    handle_codex_inference(state, headers, body, ClientProtocol::OpenAiChat).await
}

async fn responses_handler(
    State(state): State<ProxyRouterState>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    handle_codex_inference(state, headers, body, ClientProtocol::OpenAiResponses).await
}

async fn codex_responses_handler(
    State(state): State<ProxyRouterState>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    handle_codex_inference(state, headers, body, ClientProtocol::OpenAiResponses).await
}

fn bound_session_key(raw: &str) -> String {
    if raw.len() <= MAX_AFFINITY_KEY_BYTES {
        return raw.to_string();
    }
    let digest = Sha256::digest(raw.as_bytes());
    let mut hex = String::with_capacity(7 + 64);
    hex.push_str("sha256:");
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

pub fn extract_session_id(headers: &HeaderMap, body: &Value, raw_bytes: &[u8]) -> String {
    if let Some(pck) = body
        .get("prompt_cache_key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return bound_session_key(pck);
    }
    for name in [
        "session_id",
        "x-session-id",
        "session-id",
        "openai-session-id",
    ] {
        if let Some(val) = headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return bound_session_key(val);
        }
    }
    if let Some(meta_sid) = body
        .pointer("/metadata/session_id")
        .or_else(|| body.pointer("/metadata/sessionId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return bound_session_key(meta_sid);
    }

    let mut hasher = Sha256::new();
    if let Some(input) = body.get("input") {
        hasher.update(input.to_string().as_bytes());
    } else if let Some(messages) = body.get("messages") {
        hasher.update(messages.to_string().as_bytes());
    } else {
        hasher.update(raw_bytes);
    }
    let digest = hasher.finalize();
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3]
    )
}

fn message_text_from_chat(message: &Value) -> String {
    match message.get("content") {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(parts)) => parts
            .iter()
            .filter_map(|part| {
                part.get("text")
                    .or_else(|| part.get("input_text"))
                    .or_else(|| part.get("output_text"))
                    .or_else(|| part.get("content"))
                    .and_then(Value::as_str)
            })
            .collect::<Vec<_>>()
            .join("\n"),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

fn chat_content_to_responses(role: &str, content: Option<&Value>) -> Value {
    match content {
        Some(Value::String(text)) => Value::String(text.clone()),
        Some(Value::Array(parts)) => {
            let text_type = if role == "assistant" {
                "output_text"
            } else {
                "input_text"
            };
            let converted: Vec<Value> = parts
                .iter()
                .filter_map(|part| {
                    let ptype = part.get("type").and_then(Value::as_str).unwrap_or("");
                    match ptype {
                        "text" | "input_text" | "output_text" => {
                            let text = part
                                .get("text")
                                .or_else(|| part.get("input_text"))
                                .or_else(|| part.get("output_text"))
                                .or_else(|| part.get("content"))
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            Some(json!({ "type": text_type, "text": text }))
                        }
                        "image_url" | "input_image" => {
                            let url = part
                                .pointer("/image_url/url")
                                .or_else(|| part.get("image_url"))
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())?;
                            let mut obj = json!({
                                "type": "input_image",
                                "image_url": url
                            });
                            if let Some(detail) = part
                                .pointer("/image_url/detail")
                                .or_else(|| part.get("detail"))
                                .and_then(Value::as_str)
                            {
                                obj["detail"] = Value::String(detail.to_string());
                            }
                            Some(obj)
                        }
                        _ => Some(part.clone()),
                    }
                })
                .collect();
            Value::Array(converted)
        }
        Some(Value::Null) | None => Value::String(String::new()),
        Some(other) => other.clone(),
    }
}

fn has_non_empty_content(content: &Value) -> bool {
    match content {
        Value::String(s) => !s.is_empty(),
        Value::Array(arr) => !arr.is_empty(),
        Value::Null => false,
        _ => true,
    }
}

pub fn openai_chat_to_responses(mut body: Value) -> Value {
    let mut instructions = Vec::new();
    let mut input = Vec::new();
    for message in body
        .get("messages")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
    {
        let role = message
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or("user");
        if role == "system" || role == "developer" {
            let text = message_text_from_chat(&message);
            if !text.trim().is_empty() {
                instructions.push(text);
            }
        } else if role == "tool" {
            input.push(json!({
                "type": "function_call_output",
                "call_id": message.get("tool_call_id").and_then(Value::as_str).unwrap_or(""),
                "output": message_text_from_chat(&message),
            }));
        } else {
            let mapped_role = if role == "assistant" {
                "assistant"
            } else {
                "user"
            };
            let converted_content = chat_content_to_responses(mapped_role, message.get("content"));
            if has_non_empty_content(&converted_content) || message.get("tool_calls").is_none() {
                input.push(json!({
                    "role": mapped_role,
                    "content": converted_content,
                }));
            }
            if let Some(tool_calls) = message.get("tool_calls").and_then(Value::as_array) {
                for tc in tool_calls {
                    let func = tc.get("function").unwrap_or(tc);
                    input.push(json!({
                        "type": "function_call",
                        "call_id": tc.get("id").and_then(Value::as_str).unwrap_or(""),
                        "name": func.get("name").and_then(Value::as_str).unwrap_or(""),
                        "arguments": func.get("arguments").cloned().unwrap_or_else(|| Value::String("{}".to_string())),
                    }));
                }
            }
        }
    }

    let tools = body.get("tools").and_then(Value::as_array).map(|tools| {
        tools
            .iter()
            .filter_map(|tool| {
                let function = tool.get("function").unwrap_or(tool);
                let name = function
                    .get("name")
                    .or_else(|| tool.get("name"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|n| !n.is_empty())?;
                Some(json!({
                    "type": "function",
                    "name": name,
                    "description": function.get("description").cloned().unwrap_or_else(|| Value::String(String::new())),
                    "parameters": function.get("parameters").cloned().unwrap_or_else(|| json!({"type": "object"})),
                }))
            })
            .collect::<Vec<_>>()
    });

    if let Some(object) = body.as_object_mut() {
        object.remove("messages");
        object.insert("input".to_string(), Value::Array(input));
        let existing_instructions = object
            .get("instructions")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        if !existing_instructions {
            object.insert(
                "instructions".to_string(),
                Value::String(if instructions.is_empty() {
                    "You are a helpful coding assistant.".to_string()
                } else {
                    instructions.join("\n\n")
                }),
            );
        }
        match tools {
            Some(t) if !t.is_empty() => {
                object.insert("tools".to_string(), Value::Array(t));
            }
            _ => {
                object.remove("tools");
            }
        }
    }
    body
}

pub fn sanitize_codex_body(body: &mut Value) {
    const UNSUPPORTED_FIELDS: &[&str] = &[
        "messages",
        "max_tokens",
        "max_completion_tokens",
        "max_output_tokens",
        "top_p",
        "top_k",
        "temperature",
        "system",
        "stop_sequences",
        "metadata",
        "thinking",
        "tool_choice",
    ];
    if let Some(object) = body.as_object_mut() {
        object.insert("store".to_string(), Value::Bool(false));
        object.insert("stream".to_string(), Value::Bool(true));
        if object
            .get("instructions")
            .and_then(Value::as_str)
            .is_none_or(|s| s.trim().is_empty())
        {
            object.insert(
                "instructions".to_string(),
                Value::String("You are a helpful coding assistant.".to_string()),
            );
        }
        for key in UNSUPPORTED_FIELDS {
            object.remove(*key);
        }
    }
}

fn safe_ascii_header_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let val = headers.get(name)?.to_str().ok()?.trim();
    if val.is_empty() || !val.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return None;
    }
    Some(val.to_string())
}

fn copy_safe_upstream_headers(src: &reqwest::header::HeaderMap) -> HeaderMap {
    let mut dst = HeaderMap::new();
    for (name, value) in src.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if lower.starts_with("access-control-")
            || matches!(
                lower.as_str(),
                "connection"
                    | "keep-alive"
                    | "proxy-connection"
                    | "proxy-authenticate"
                    | "proxy-authorization"
                    | "te"
                    | "trailers"
                    | "transfer-encoding"
                    | "upgrade"
                    | "set-cookie"
                    | "set-cookie2"
                    | "content-length"
                    | "content-encoding"
                    | "x-aisw-slot-id"
                    | "x-aisw-slot-name"
            )
        {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(name.as_str().as_bytes()),
            HeaderValue::from_bytes(value.as_bytes()),
        ) {
            dst.insert(hn, hv);
        }
    }
    dst
}

fn emit_proxy_failover(
    state: &ProxyRouterState,
    stored: &StoredState,
    from_slot: &StoredCodexAccount,
    tried: &HashSet<String>,
    reason: FailoverReason,
    telemetry: FailoverTelemetry<'_>,
) {
    let now = Utc::now();
    let eligible = eligible_codex_accounts(stored, &state.runtime, tried, now);
    let next_slot = eligible.first();

    state.runtime.remove_affinity_for_account(&from_slot.id);
    if state.runtime.serving_id().as_deref() == Some(from_slot.id.as_str())
        || state.runtime.serving_id().is_none()
    {
        state
            .runtime
            .set_serving_id(next_slot.map(|a| a.id.clone()));
    }

    let event = FailoverEvent {
        from_account_id: from_slot.id.clone(),
        from_account_name: from_slot.name.clone(),
        to_account_id: next_slot.map(|a| a.id.clone()),
        to_account_name: next_slot.map(|a| a.name.clone()),
        reason,
        timestamp: now.to_rfc3339(),
    };
    telemetry.publish(&event);
    state.sink.emit_auto_switched(&event);
    emit_snapshot_and_tray(stored, &state.runtime, state.sink.as_ref());
}

async fn emit_proxy_failover_fresh(
    state: &ProxyRouterState,
    fallback_stored: &StoredState,
    from_slot: &StoredCodexAccount,
    tried: &HashSet<String>,
    reason: FailoverReason,
    telemetry: FailoverTelemetry<'_>,
) {
    let st_clone = state.store.clone();
    let latest = tokio::task::spawn_blocking(move || st_clone.load_state_resilient())
        .await
        .ok()
        .and_then(Result::ok)
        .map(|o| o.state)
        .unwrap_or_else(|| fallback_stored.clone());
    emit_proxy_failover(state, &latest, from_slot, tried, reason, telemetry);
}

fn extract_usage_tokens_from_obj(usage: &Value) -> ApiUsageTokens {
    let input_tokens = usage
        .get("input_tokens")
        .or_else(|| usage.get("prompt_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let output_tokens = usage
        .get("output_tokens")
        .or_else(|| usage.get("completion_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cache_read_tokens = usage
        .pointer("/input_tokens_details/cached_tokens")
        .or_else(|| usage.get("cached_input_tokens"))
        .or_else(|| usage.pointer("/prompt_tokens_details/cached_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    ApiUsageTokens {
        input_tokens,
        cache_read_tokens,
        output_tokens,
    }
}

fn event_usage_object(event: &Value) -> Option<&Value> {
    event
        .pointer("/response/usage")
        .or_else(|| event.get("usage"))
        .filter(|u| u.is_object())
}

fn merge_usage_tokens(acc: &mut ApiUsageTokens, next: ApiUsageTokens) {
    acc.input_tokens = acc.input_tokens.max(next.input_tokens);
    acc.cache_read_tokens = acc.cache_read_tokens.max(next.cache_read_tokens);
    acc.output_tokens = acc.output_tokens.max(next.output_tokens);
}

struct UsageRecorder {
    store: Store,
    runtime: Arc<ProxyRuntimeState>,
    account_id: String,
    model: String,
    tokens: ApiUsageTokens,
    armed: bool,
    recorded: bool,
}

impl UsageRecorder {
    fn new(
        store: Store,
        runtime: Arc<ProxyRuntimeState>,
        account_id: String,
        model: String,
        armed: bool,
    ) -> Self {
        Self {
            store,
            runtime,
            account_id,
            model,
            tokens: ApiUsageTokens::default(),
            armed,
            recorded: false,
        }
    }

    fn arm(&mut self) {
        self.armed = true;
    }

    fn observe_event(&mut self, event: &Value) {
        if let Some(usage) = event_usage_object(event) {
            merge_usage_tokens(&mut self.tokens, extract_usage_tokens_from_obj(usage));
        }
    }

    fn spawn_persist(&mut self) {
        if !self.armed || self.recorded {
            return;
        }
        self.recorded = true;
        let store = self.store.clone();
        let runtime = Arc::clone(&self.runtime);
        let account_id = self.account_id.clone();
        let model = self.model.clone();
        let tokens = self.tokens.clone();
        let guard = runtime.begin_usage_write();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let st = store.clone();
            let acc = account_id.clone();
            let mdl = model.clone();
            let tok = tokens.clone();
            drop(handle.spawn_blocking(move || {
                let _guard = guard;
                let _ = st.record_api_usage_entry(&acc, &mdl, tok, None);
            }));
        } else {
            let _guard = guard;
            let _ = store.record_api_usage_entry(&account_id, &model, tokens, None);
        }
    }
}

impl Drop for UsageRecorder {
    fn drop(&mut self) {
        self.spawn_persist();
    }
}

fn find_next_sse_frame_end(buf: &[u8]) -> Option<(usize, usize)> {
    let mut line_start = 0usize;
    for (idx, &b) in buf.iter().enumerate() {
        if b == b'\n' {
            let line_end = if idx > line_start && buf[idx - 1] == b'\r' {
                idx - 1
            } else {
                idx
            };
            if line_end == line_start {
                let frame_end = if line_start > 0 && buf[line_start - 1] == b'\n' {
                    if line_start >= 2 && buf[line_start - 2] == b'\r' {
                        line_start - 2
                    } else {
                        line_start - 1
                    }
                } else {
                    line_start
                };
                return Some((frame_end, idx + 1));
            }
            line_start = idx + 1;
        }
    }
    None
}

fn extract_sse_frame_payload(frame: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(frame);
    let mut data_lines = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some(after_colon) = line.strip_prefix("data:") {
            let val = after_colon.strip_prefix(' ').unwrap_or(after_colon);
            data_lines.push(val);
        }
    }
    if data_lines.is_empty() {
        None
    } else {
        Some(data_lines.join("\n"))
    }
}

struct SnifferTranslator {
    client_protocol: ClientProtocol,
    model: String,
    recorder: UsageRecorder,
    tool_call_indices: HashMap<u64, u64>,
    next_tool_index: u64,
}

impl SnifferTranslator {
    fn new(client_protocol: ClientProtocol, model: String, recorder: UsageRecorder) -> Self {
        Self {
            client_protocol,
            model,
            recorder,
            tool_call_indices: HashMap::new(),
            next_tool_index: 0,
        }
    }

    fn map_tool_index(&mut self, output_index: u64) -> u64 {
        if let Some(&idx) = self.tool_call_indices.get(&output_index) {
            idx
        } else {
            let idx = self.next_tool_index;
            self.next_tool_index += 1;
            self.tool_call_indices.insert(output_index, idx);
            idx
        }
    }

    fn translate_responses_event_to_chat(&mut self, value: &Value) -> Vec<Value> {
        let event_type = value.get("type").and_then(Value::as_str).unwrap_or("");
        let now = Utc::now().timestamp();
        let id = format!("chatcmpl-{now}");

        match event_type {
            "response.output_text.delta" => {
                let delta_text = value
                    .get("delta")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if delta_text.is_empty() {
                    return Vec::new();
                }
                vec![json!({
                    "id": id,
                    "object": "chat.completion.chunk",
                    "created": now,
                    "model": self.model,
                    "choices": [{"index": 0, "delta": {"content": delta_text}, "finish_reason": null}]
                })]
            }
            "response.output_item.added"
                if value.pointer("/item/type").and_then(Value::as_str) == Some("function_call") =>
            {
                let out_idx = value
                    .get("output_index")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let chat_idx = self.map_tool_index(out_idx);
                vec![json!({
                    "id": id,
                    "object": "chat.completion.chunk",
                    "created": now,
                    "model": self.model,
                    "choices": [{
                        "index": 0,
                        "delta": {
                            "tool_calls": [{
                                "index": chat_idx,
                                "id": value.pointer("/item/call_id").or_else(|| value.pointer("/item/id")).cloned().unwrap_or_else(|| Value::String(String::new())),
                                "type": "function",
                                "function": {
                                    "name": value.pointer("/item/name").cloned().unwrap_or_else(|| Value::String(String::new())),
                                    "arguments": ""
                                }
                            }]
                        },
                        "finish_reason": null
                    }]
                })]
            }
            "response.function_call_arguments.delta" => {
                let out_idx = value
                    .get("output_index")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let chat_idx = self.map_tool_index(out_idx);
                vec![json!({
                    "id": id,
                    "object": "chat.completion.chunk",
                    "created": now,
                    "model": self.model,
                    "choices": [{
                        "index": 0,
                        "delta": {
                            "tool_calls": [{
                                "index": chat_idx,
                                "function": {
                                    "arguments": value.get("delta").cloned().unwrap_or_else(|| Value::String(String::new()))
                                }
                            }]
                        },
                        "finish_reason": null
                    }]
                })]
            }
            "response.completed" => {
                let has_calls = self.next_tool_index > 0
                    || value
                        .pointer("/response/output")
                        .and_then(Value::as_array)
                        .is_some_and(|arr| {
                            arr.iter().any(|i| {
                                i.get("type").and_then(Value::as_str) == Some("function_call")
                            })
                        });
                let mut chunk = json!({
                    "id": id,
                    "object": "chat.completion.chunk",
                    "created": now,
                    "model": self.model,
                    "choices": [{
                        "index": 0,
                        "delta": {},
                        "finish_reason": if has_calls { "tool_calls" } else { "stop" }
                    }]
                });
                if let Some(usage) = value.pointer("/response/usage") {
                    chunk["usage"] = usage.clone();
                }
                vec![chunk]
            }
            _ => Vec::new(),
        }
    }

    fn handle_frame(&mut self, frame: &[u8], chat_out: &mut String) {
        let Some(payload) = extract_sse_frame_payload(frame) else {
            return;
        };
        let trimmed = payload.trim();
        if trimmed.is_empty() {
            return;
        }
        if trimmed == "[DONE]" {
            if self.client_protocol == ClientProtocol::OpenAiChat {
                chat_out.push_str("data: [DONE]\n\n");
            }
            return;
        }
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            self.recorder.observe_event(&val);
            if self.client_protocol == ClientProtocol::OpenAiChat {
                for translated in self.translate_responses_event_to_chat(&val) {
                    chat_out.push_str("data: ");
                    chat_out.push_str(&translated.to_string());
                    chat_out.push_str("\n\n");
                }
            }
        }
    }
}

struct StreamSniffer {
    pending: Vec<u8>,
    scan_offset: usize,
    translator: SnifferTranslator,
}

impl StreamSniffer {
    fn new(client_protocol: ClientProtocol, model: String, recorder: UsageRecorder) -> Self {
        Self {
            pending: Vec::new(),
            scan_offset: 0,
            translator: SnifferTranslator::new(client_protocol, model, recorder),
        }
    }

    fn process_chunk(&mut self, chunk: &[u8]) -> Result<Bytes, ErrorPayload> {
        if self.pending.len().saturating_add(chunk.len()) > MAX_SSE_BUFFER_BYTES {
            return Err(ErrorPayload::new(
                ErrorCode::ErrUpstream,
                "SSE event exceeded 16 MB buffer limit",
            ));
        }
        self.pending.extend_from_slice(chunk);

        let mut cursor = 0usize;
        let mut scan_start = self.scan_offset.saturating_sub(3);
        if scan_start > 0 && self.pending[scan_start] == b'\n' {
            scan_start -= 1;
        }
        if scan_start > 0
            && self.pending[scan_start] == b'\r'
            && scan_start + 1 < self.pending.len()
            && self.pending[scan_start + 1] == b'\n'
        {
            scan_start -= 1;
        }

        let mut chat_out = String::new();
        while let Some((rel_end, rel_next)) = find_next_sse_frame_end(&self.pending[scan_start..]) {
            let frame_end = scan_start + rel_end;
            let next_cursor = scan_start + rel_next;
            self.translator
                .handle_frame(&self.pending[cursor..frame_end], &mut chat_out);
            cursor = next_cursor;
            scan_start = cursor;
        }

        if cursor > 0 {
            let remaining = self.pending.len() - cursor;
            self.pending.copy_within(cursor.., 0);
            self.pending.truncate(remaining);
        }
        self.scan_offset = self.pending.len();

        if self.translator.client_protocol == ClientProtocol::OpenAiResponses {
            Ok(Bytes::copy_from_slice(chunk))
        } else {
            Ok(Bytes::from(chat_out))
        }
    }

    fn flush_trailing(&mut self) -> Bytes {
        self.scan_offset = 0;
        if self.pending.is_empty() {
            return Bytes::new();
        }
        let leftover = std::mem::take(&mut self.pending);
        let mut chat_out = String::new();
        self.translator.handle_frame(&leftover, &mut chat_out);
        if self.translator.client_protocol == ClientProtocol::OpenAiChat {
            Bytes::from(chat_out)
        } else {
            Bytes::new()
        }
    }
}

fn aggregate_sse_responses_json(body: &[u8]) -> Option<Value> {
    let mut events = Vec::new();
    let mut saw_done = false;
    let mut cursor = 0usize;

    let mut process_payload = |frame: &[u8]| {
        if let Some(payload) = extract_sse_frame_payload(frame) {
            let trimmed = payload.trim();
            if trimmed == "[DONE]" {
                saw_done = true;
            } else if !trimmed.is_empty() {
                if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                    events.push(val);
                }
            }
        }
    };

    while let Some((rel_end, rel_next)) = find_next_sse_frame_end(&body[cursor..]) {
        process_payload(&body[cursor..cursor + rel_end]);
        cursor += rel_next;
    }
    if cursor < body.len() {
        process_payload(&body[cursor..]);
    }

    let completed = events.iter().rev().find_map(|ev| {
        if ev.get("type").and_then(Value::as_str) == Some("response.completed") {
            ev.get("response").cloned()
        } else {
            None
        }
    });

    if let Some(mut resp) = completed {
        if resp
            .get("output")
            .and_then(Value::as_array)
            .is_none_or(|o| o.is_empty())
        {
            let assembled = collect_responses_output(&events);
            if !assembled.is_empty() {
                resp["output"] = Value::Array(assembled);
            }
        }
        return Some(resp);
    }

    if saw_done && !events.is_empty() {
        let usage = events
            .iter()
            .rev()
            .find_map(|ev| event_usage_object(ev).cloned())
            .unwrap_or(Value::Null);
        return Some(json!({
            "object": "response",
            "status": "completed",
            "output": collect_responses_output(&events),
            "usage": usage
        }));
    }

    None
}

fn collect_responses_output(events: &[Value]) -> Vec<Value> {
    let mut text = String::new();
    let mut calls = Vec::new();
    for event in events {
        match event.get("type").and_then(Value::as_str) {
            Some("response.output_text.delta") => {
                if let Some(delta) = event.get("delta").and_then(Value::as_str) {
                    text.push_str(delta);
                }
            }
            Some("response.output_item.done") => {
                if let Some(item) = event.get("item") {
                    if item.get("type").and_then(Value::as_str) == Some("function_call") {
                        calls.push(item.clone());
                    }
                }
            }
            _ => {}
        }
    }
    let mut output = Vec::new();
    if !text.is_empty() {
        output.push(json!({
            "type": "message",
            "role": "assistant",
            "content": [{"type": "output_text", "text": text}]
        }));
    }
    output.extend(calls);
    output
}

fn responses_json_to_chat(value: Value, model: &str) -> Value {
    let text = if let Some(t) = value.get("output_text").and_then(Value::as_str) {
        t.to_string()
    } else {
        value
            .get("output")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .flat_map(|item| {
                        item.get("content")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default()
                    })
                    .filter_map(|part| {
                        part.get("text")
                            .or_else(|| part.get("output_text"))
                            .and_then(Value::as_str)
                            .map(ToString::to_string)
                    })
                    .collect::<Vec<_>>()
                    .join("")
            })
            .unwrap_or_default()
    };

    let tool_calls: Vec<Value> = value
        .get("output")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|item| item.get("type").and_then(Value::as_str) == Some("function_call"))
        .map(|item| {
            json!({
                "id": item.get("call_id").or_else(|| item.get("id")).cloned().unwrap_or_else(|| Value::String(String::new())),
                "type": "function",
                "function": {
                    "name": item.get("name").cloned().unwrap_or_else(|| Value::String(String::new())),
                    "arguments": item.get("arguments").cloned().unwrap_or_else(|| Value::String("{}".to_string()))
                }
            })
        })
        .collect();

    let finish_reason = if tool_calls.is_empty() {
        "stop"
    } else {
        "tool_calls"
    };
    let mut message = json!({
        "role": "assistant",
        "content": text
    });
    if !tool_calls.is_empty() {
        message["tool_calls"] = Value::Array(tool_calls);
    }

    let usage = value.get("usage").cloned().unwrap_or(Value::Null);
    json!({
        "id": value.get("id").cloned().unwrap_or_else(|| Value::String(format!("chatcmpl-{}", Utc::now().timestamp_millis()))),
        "object": "chat.completion",
        "created": Utc::now().timestamp(),
        "model": model,
        "choices": [{"index": 0, "message": message, "finish_reason": finish_reason}],
        "usage": usage
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PreExpiryMode {
    Inference,
    WhamMetadata,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PreExpiryOutcome {
    Proceed,
    SkipSlot,
}

async fn maybe_pre_expiry_refresh(
    state: &ProxyRouterState,
    stored_state: &StoredState,
    slot: &StoredCodexAccount,
    config_dir: &std::path::Path,
    tried: &HashSet<String>,
    mode: PreExpiryMode,
    telemetry: FailoverTelemetry<'_>,
) -> PreExpiryOutcome {
    if slot.is_default || !stored_state.settings.auto_refresh_codex_oauth {
        return PreExpiryOutcome::Proceed;
    }
    let dir_pre = config_dir.to_path_buf();
    let pre_info = tokio::task::spawn_blocking(move || read_codex_auth_info(&dir_pre))
        .await
        .ok()
        .flatten();
    let now_ts = Utc::now().timestamp();
    let needs_pre = pre_info
        .as_ref()
        .and_then(|i| i.jwt_exp)
        .is_some_and(|exp| exp <= now_ts + TOKEN_PRE_EXPIRY_SKEW_SECS);
    if !needs_pre {
        return PreExpiryOutcome::Proceed;
    }
    let refresh_res = run_isolated_refresh(
        &state.store,
        &state.runtime,
        &state.locks,
        state.sink.as_ref(),
        IsolatedRefreshJob {
            account_id: slot.id.clone(),
            config_dir: config_dir.to_path_buf(),
            is_default: slot.is_default,
            reason: RefreshReason::PreExpiry,
            known_last_refresh: pre_info.and_then(|i| i.last_refresh.clone()),
        },
    )
    .await;
    match refresh_res.status {
        IsolatedRefreshStatus::NeedsLogin => {
            if mode == PreExpiryMode::Inference
                || state.runtime.serving_id().as_deref() == Some(slot.id.as_str())
            {
                emit_proxy_failover_fresh(
                    state,
                    stored_state,
                    slot,
                    tried,
                    FailoverReason::Auth401,
                    telemetry,
                )
                .await;
            }
            PreExpiryOutcome::SkipSlot
        }
        IsolatedRefreshStatus::TransientError => {
            if mode == PreExpiryMode::Inference {
                state.runtime.set_cooldown(&slot.id, 60);
                emit_proxy_failover_fresh(
                    state,
                    stored_state,
                    slot,
                    tried,
                    FailoverReason::NetworkError,
                    telemetry,
                )
                .await;
            }
            PreExpiryOutcome::SkipSlot
        }
        _ => PreExpiryOutcome::Proceed,
    }
}

async fn read_inference_error_body(
    response: reqwest::Response,
    observer: &mut AttemptObserver,
) -> Result<Bytes, ErrorPayload> {
    let result = read_response_bytes_bounded(response, MAX_SSE_BUFFER_BYTES).await;
    match &result {
        Ok(body) => observer.body_complete(body),
        Err(_) => observer.network_error(),
    }
    result
}

async fn handle_codex_inference(
    state: ProxyRouterState,
    headers: HeaderMap,
    body: Body,
    protocol: ClientProtocol,
) -> Response {
    let admission = TraceAdmission::begin(&state.runtime);
    let (raw_body, raw_bytes) = match read_and_decode_json_body(
        &state.runtime,
        &state.decompress_semaphore,
        &state.stream_cancel_tx,
        &headers,
        body,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => return openai_error_response(err.code, err.message),
    };

    let model = raw_body
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_string();
    let client_wants_stream = raw_body
        .get("stream")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut trace = admission.map(|admission| {
        admission.accept_with_session(&state.runtime, &model, &headers, &raw_body)
    });
    let session_id = extract_session_id(&headers, &raw_body, &raw_bytes);

    let mut upstream_body = match protocol {
        ClientProtocol::OpenAiChat => openai_chat_to_responses(raw_body),
        ClientProtocol::OpenAiResponses => raw_body,
    };
    sanitize_codex_body(&mut upstream_body);

    let originator = safe_ascii_header_value(&headers, "originator")
        .unwrap_or_else(|| "Codex Desktop".to_string());
    let openai_beta =
        safe_ascii_header_value(&headers, "OpenAI-Beta").unwrap_or_else(|| "codex-1".to_string());
    let user_agent = safe_ascii_header_value(&headers, "User-Agent")
        .unwrap_or_else(|| "codex_cli_rs/0.0.0".to_string());
    let fwd_session_id = safe_ascii_header_value(&headers, "session_id");

    let st_init = state.store.clone();
    let Ok(Ok(initial_outcome)) =
        tokio::task::spawn_blocking(move || st_init.load_state_resilient()).await
    else {
        if let Some(trace) = &trace {
            trace.error();
        }
        return openai_error_response(ErrorCode::ErrUpstream, "Failed to read account state");
    };
    let initial_eligible = eligible_codex_accounts(
        &initial_outcome.state,
        &state.runtime,
        &HashSet::new(),
        Utc::now(),
    );
    if initial_eligible.is_empty() {
        if let Some(trace) = &trace {
            trace.error();
        }
        return openai_error_response(
            ErrorCode::ErrRateLimited,
            "No eligible Codex account available in pool",
        );
    }

    let max_distinct_slots = initial_eligible.len().min(3);
    let mut tried: HashSet<String> = HashSet::new();
    let mut last_upstream_error: Option<(StatusCode, HeaderMap, Bytes)> = None;

    for _attempt in 0..max_distinct_slots {
        let st_loop = state.store.clone();
        let Ok(Ok(outcome)) =
            tokio::task::spawn_blocking(move || st_loop.load_state_resilient()).await
        else {
            break;
        };
        let stored_state = outcome.state;
        let eligible = eligible_codex_accounts(&stored_state, &state.runtime, &tried, Utc::now());
        if eligible.is_empty() {
            break;
        }

        let selected = if let Some(bound_id) = state.runtime.get_affinity(&session_id) {
            if let Some(found) = eligible.iter().find(|a| a.id == bound_id) {
                found.clone()
            } else {
                let first = eligible[0].clone();
                state.runtime.bind_affinity(&session_id, &first.id);
                first
            }
        } else {
            let first = eligible[0].clone();
            state.runtime.bind_affinity(&session_id, &first.id);
            first
        };

        tried.insert(selected.id.clone());

        let Ok(config_dir) = resolve_codex_config_dir(&state.store, &stored_state, &selected)
        else {
            continue;
        };

        // Pre-expiry refresh for isolated profiles
        if maybe_pre_expiry_refresh(
            &state,
            &stored_state,
            &selected,
            &config_dir,
            &tried,
            PreExpiryMode::Inference,
            FailoverTelemetry::from_trace(trace.as_ref()),
        )
        .await
            == PreExpiryOutcome::SkipSlot
        {
            continue;
        }

        let mut retried_refresh = false;
        loop {
            let dir_read = config_dir.clone();
            let Some(auth) = tokio::task::spawn_blocking(move || read_codex_auth_info(&dir_read))
                .await
                .ok()
                .flatten()
            else {
                persist_codex_needs_login(
                    &state.store,
                    &state.runtime,
                    state.sink.as_ref(),
                    &selected.id,
                )
                .await;
                emit_proxy_failover_fresh(
                    &state,
                    &stored_state,
                    &selected,
                    &tried,
                    FailoverReason::Auth401,
                    FailoverTelemetry::from_trace(trace.as_ref()),
                )
                .await;
                break;
            };
            let Some(access_token) = auth.access_token.clone() else {
                persist_codex_needs_login(
                    &state.store,
                    &state.runtime,
                    state.sink.as_ref(),
                    &selected.id,
                )
                .await;
                emit_proxy_failover_fresh(
                    &state,
                    &stored_state,
                    &selected,
                    &tried,
                    FailoverReason::Auth401,
                    FailoverTelemetry::from_trace(trace.as_ref()),
                )
                .await;
                break;
            };

            let req_builder = apply_codex_upstream_headers(
                state
                    .client
                    .post(&state.runtime.endpoints.codex_responses_url),
                &access_token,
                "text/event-stream",
                auth.account_id.as_deref(),
                CodexForwardHeaders {
                    originator: Some(&originator),
                    openai_beta: Some(&openai_beta),
                    user_agent: Some(&user_agent),
                    session_id: fwd_session_id.as_deref(),
                },
            )
            .header(reqwest::header::CONTENT_TYPE, "application/json");

            let mut cancel_rx = state.stream_cancel_tx.subscribe();
            if *cancel_rx.borrow_and_update() {
                return openai_error_response(
                    ErrorCode::ErrUpstream,
                    "Proxy stopped before sending upstream request",
                );
            }

            let mut observer = AttemptObserver::new(trace.as_ref(), &selected.id);
            let resp = tokio::select! {
                biased;
                _ = cancel_rx.changed() => {
                    observer.cancelled();
                    return openai_error_response(
                        ErrorCode::ErrUpstream,
                        "Proxy stopped while awaiting upstream response",
                    );
                }
                res = req_builder.json(&upstream_body).send() => match res {
                    Ok(r) => r,
                    Err(_) => {
                        observer.network_error();
                        state.runtime.set_cooldown(&selected.id, 60);
                        emit_proxy_failover_fresh(
                            &state,
                            &stored_state,
                            &selected,
                            &tried,
                            FailoverReason::NetworkError, FailoverTelemetry::from_trace(trace.as_ref()),)
                        .await;
                        break;
                    }
                }
            };

            let req_status = resp.status();
            observer.http_status(req_status.as_u16());
            let axum_status =
                StatusCode::from_u16(req_status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            let resp_headers = copy_safe_upstream_headers(resp.headers());

            if matches!(req_status.as_u16(), 400 | 404 | 422) {
                let err_body = match read_inference_error_body(resp, &mut observer).await {
                    Ok(b) => b,
                    Err(e) => return openai_error_response(e.code, e.message),
                };
                observer.end_response();
                return (axum_status, resp_headers, err_body).into_response();
            }

            if req_status == reqwest::StatusCode::UNAUTHORIZED
                || req_status == reqwest::StatusCode::FORBIDDEN
            {
                if req_status == reqwest::StatusCode::UNAUTHORIZED
                    && !selected.is_default
                    && stored_state.settings.auto_refresh_codex_oauth
                    && !retried_refresh
                {
                    retried_refresh = true;
                    let refresh_res = run_isolated_refresh(
                        &state.store,
                        &state.runtime,
                        &state.locks,
                        state.sink.as_ref(),
                        IsolatedRefreshJob {
                            account_id: selected.id.clone(),
                            config_dir: config_dir.clone(),
                            is_default: selected.is_default,
                            reason: RefreshReason::Reactive401,
                            known_last_refresh: auth.last_refresh.clone(),
                        },
                    )
                    .await;
                    match refresh_res.status {
                        IsolatedRefreshStatus::Refreshed | IsolatedRefreshStatus::AlreadyFresh => {
                            continue;
                        }
                        IsolatedRefreshStatus::TransientError => {
                            if let Ok(err_body) =
                                read_inference_error_body(resp, &mut observer).await
                            {
                                last_upstream_error = Some((axum_status, resp_headers, err_body));
                            }
                            state.runtime.set_cooldown(&selected.id, 60);
                            emit_proxy_failover_fresh(
                                &state,
                                &stored_state,
                                &selected,
                                &tried,
                                FailoverReason::NetworkError,
                                FailoverTelemetry::from_trace(trace.as_ref()),
                            )
                            .await;
                            break;
                        }
                        IsolatedRefreshStatus::NeedsLogin
                        | IsolatedRefreshStatus::SkippedDefault => {
                            if let Ok(err_body) =
                                read_inference_error_body(resp, &mut observer).await
                            {
                                last_upstream_error = Some((axum_status, resp_headers, err_body));
                            }
                            if refresh_res.status == IsolatedRefreshStatus::SkippedDefault
                                && !selected.is_default
                            {
                                persist_codex_needs_login(
                                    &state.store,
                                    &state.runtime,
                                    state.sink.as_ref(),
                                    &selected.id,
                                )
                                .await;
                            }
                            emit_proxy_failover_fresh(
                                &state,
                                &stored_state,
                                &selected,
                                &tried,
                                FailoverReason::Auth401,
                                FailoverTelemetry::from_trace(trace.as_ref()),
                            )
                            .await;
                            break;
                        }
                    }
                }

                if let Ok(err_body) = read_inference_error_body(resp, &mut observer).await {
                    last_upstream_error = Some((axum_status, resp_headers, err_body));
                }
                persist_codex_needs_login(
                    &state.store,
                    &state.runtime,
                    state.sink.as_ref(),
                    &selected.id,
                )
                .await;
                emit_proxy_failover_fresh(
                    &state,
                    &stored_state,
                    &selected,
                    &tried,
                    FailoverReason::Auth401,
                    FailoverTelemetry::from_trace(trace.as_ref()),
                )
                .await;
                break;
            }

            if req_status == reqwest::StatusCode::TOO_MANY_REQUESTS || req_status.is_server_error()
            {
                let secs = if req_status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                    parse_retry_after_secs(resp.headers())
                } else {
                    60
                };
                let reason = if req_status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                    FailoverReason::RateLimit429
                } else {
                    FailoverReason::Upstream5xx
                };
                if let Ok(err_body) = read_inference_error_body(resp, &mut observer).await {
                    last_upstream_error = Some((axum_status, resp_headers, err_body));
                }
                state.runtime.set_cooldown(&selected.id, secs);
                emit_proxy_failover_fresh(
                    &state,
                    &stored_state,
                    &selected,
                    &tried,
                    reason,
                    FailoverTelemetry::from_trace(trace.as_ref()),
                )
                .await;
                break;
            }

            if !req_status.is_success() {
                let err_body = match read_inference_error_body(resp, &mut observer).await {
                    Ok(b) => b,
                    Err(e) => return openai_error_response(e.code, e.message),
                };
                observer.end_response();
                return (axum_status, resp_headers, err_body).into_response();
            }

            // 200 OK
            state.runtime.clear_errored_and_cooldown(&selected.id);
            let prev_serving = state.runtime.serving_id();
            state.runtime.set_serving_id(Some(selected.id.clone()));
            state
                .runtime
                .record_last_used_ram(&selected.id, Utc::now().to_rfc3339());
            if prev_serving.as_deref() != Some(selected.id.as_str()) {
                emit_snapshot_and_tray(&stored_state, &state.runtime, state.sink.as_ref());
            }

            let content_type = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();

            if client_wants_stream {
                if *cancel_rx.borrow_and_update() {
                    return openai_error_response(
                        ErrorCode::ErrUpstream,
                        "Proxy stopped while awaiting upstream stream",
                    );
                }
                let mut upstream_stream = resp.bytes_stream();
                let first = loop {
                    tokio::select! {
                        biased;
                        _ = cancel_rx.changed() => {
                            return openai_error_response(
                                ErrorCode::ErrUpstream,
                                "Proxy stopped while awaiting upstream stream",
                            );
                        }
                        next_item = upstream_stream.next() => {
                            match next_item {
                                Some(Ok(c)) if c.is_empty() => continue,
                                Some(Ok(c)) => break Some(c),
                                Some(Err(_)) => {
                                    observer.network_error();
                                    state.runtime.set_cooldown(&selected.id, 60);
                                    emit_proxy_failover_fresh(
                                        &state,
                                        &stored_state,
                                        &selected,
                                        &tried,
                                        FailoverReason::NetworkError, FailoverTelemetry::from_trace(trace.as_ref()),)
                                    .await;
                                    return openai_error_response(
                                        ErrorCode::ErrUpstream,
                                        "Upstream stream failed before first chunk",
                                    );
                                }
                                None => break None,
                            }
                        }
                    }
                };

                let mut recorder = UsageRecorder::new(
                    state.store.clone(),
                    Arc::clone(&state.runtime),
                    selected.id.clone(),
                    model.clone(),
                    false,
                );
                if first.is_some() {
                    recorder.arm();
                }
                if let Some(first) = first.as_ref() {
                    observer.chunk(first);
                }
                let sniffer = StreamSniffer::new(protocol, model.clone(), recorder);

                let state_for_stream = state.clone();
                let stored_for_stream = stored_state.clone();
                let slot_for_stream = selected.clone();
                let tried_for_stream = tried.clone();
                let stream = futures_util::stream::unfold(
                    (
                        upstream_stream,
                        sniffer,
                        first,
                        false,
                        cancel_rx,
                        observer,
                        trace.take(),
                    ),
                    move |(
                        mut upstream,
                        mut sniffer,
                        mut pending,
                        finished,
                        mut cancel_rx,
                        mut observer,
                        trace,
                    )| {
                        let st = state_for_stream.clone();
                        let stored_st = stored_for_stream.clone();
                        let slot = slot_for_stream.clone();
                        let tried_set = tried_for_stream.clone();
                        async move {
                            loop {
                                if finished {
                                    return None;
                                }
                                if *cancel_rx.borrow() {
                                    observer.cancelled();
                                    return None;
                                }
                                let was_pending = pending.is_some();
                                let next_item = if let Some(chunk) = pending.take() {
                                    Some(Ok(chunk))
                                } else {
                                    tokio::select! {
                                        biased;
                                        _ = cancel_rx.changed() => {
                                            observer.cancelled();
                                            return None;
                                        }
                                        item = upstream.next() => item,
                                    }
                                };
                                match next_item {
                                    Some(Ok(chunk)) => {
                                        if !was_pending {
                                            observer.chunk(&chunk);
                                        }
                                        match sniffer.process_chunk(&chunk) {
                                            Ok(out) => {
                                                if out.is_empty() {
                                                    continue;
                                                }
                                                return Some((
                                                    Ok::<Bytes, std::io::Error>(out),
                                                    (
                                                        upstream, sniffer, None, false, cancel_rx,
                                                        observer, trace,
                                                    ),
                                                ));
                                            }
                                            Err(err) => {
                                                observer.network_error();
                                                st.runtime.set_cooldown(&slot.id, 60);
                                                emit_proxy_failover_fresh(
                                                    &st,
                                                    &stored_st,
                                                    &slot,
                                                    &tried_set,
                                                    FailoverReason::NetworkError,
                                                    FailoverTelemetry::from_trace(trace.as_ref()),
                                                )
                                                .await;
                                                return Some((
                                                    Err(std::io::Error::other(err.message)),
                                                    (
                                                        upstream, sniffer, None, true, cancel_rx,
                                                        observer, trace,
                                                    ),
                                                ));
                                            }
                                        }
                                    }
                                    Some(Err(_)) => {
                                        observer.network_error();
                                        st.runtime.set_cooldown(&slot.id, 60);
                                        emit_proxy_failover_fresh(
                                            &st,
                                            &stored_st,
                                            &slot,
                                            &tried_set,
                                            FailoverReason::NetworkError,
                                            FailoverTelemetry::from_trace(trace.as_ref()),
                                        )
                                        .await;
                                        return None;
                                    }
                                    None => {
                                        observer.eof();
                                        let tail = sniffer.flush_trailing();
                                        if tail.is_empty() {
                                            return None;
                                        }
                                        return Some((
                                            Ok::<Bytes, std::io::Error>(tail),
                                            (
                                                upstream, sniffer, None, true, cancel_rx, observer,
                                                trace,
                                            ),
                                        ));
                                    }
                                }
                            }
                        }
                    },
                );

                return (
                    StatusCode::OK,
                    [(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/event-stream"),
                    )],
                    Body::from_stream(stream),
                )
                    .into_response();
            }

            // Non-streaming client: collect up to 64 MB
            if *cancel_rx.borrow_and_update() {
                return openai_error_response(
                    ErrorCode::ErrUpstream,
                    "Proxy stopped while reading upstream response",
                );
            }
            let mut upstream_stream = resp.bytes_stream();
            let mut collected = Vec::new();
            let mut stream_cut = false;
            loop {
                let chunk_opt = tokio::select! {
                    biased;
                    _ = cancel_rx.changed() => {
                        observer.cancelled();
                        return openai_error_response(
                            ErrorCode::ErrUpstream,
                            "Proxy stopped while reading upstream response",
                        );
                    }
                    next_item = upstream_stream.next() => next_item,
                };
                let Some(chunk_res) = chunk_opt else {
                    break;
                };
                match chunk_res {
                    Ok(chunk) => {
                        if collected.len().saturating_add(chunk.len()) > MAX_NON_STREAM_BUFFER_BYTES
                        {
                            observer.network_error();
                            return openai_error_response(
                                ErrorCode::ErrUpstream,
                                "Upstream response exceeded 64 MB limit",
                            );
                        }
                        observer.chunk(&chunk);
                        collected.extend_from_slice(&chunk);
                    }
                    Err(_) => {
                        stream_cut = true;
                        break;
                    }
                }
            }

            if stream_cut {
                observer.network_error();
                state.runtime.set_cooldown(&selected.id, 60);
                emit_proxy_failover_fresh(
                    &state,
                    &stored_state,
                    &selected,
                    &tried,
                    FailoverReason::NetworkError,
                    FailoverTelemetry::from_trace(trace.as_ref()),
                )
                .await;
                break;
            }

            let head = String::from_utf8_lossy(&collected[..collected.len().min(64)]);
            let head_trimmed = head.trim_start();
            let looks_like_sse = content_type.contains("text/event-stream")
                || head_trimmed.starts_with("event:")
                || head_trimmed.starts_with("data:");
            if looks_like_sse {
                observer.eof();
            }

            let final_json = if looks_like_sse {
                match aggregate_sse_responses_json(&collected) {
                    Some(v) => v,
                    None => {
                        // Premature SSE termination before completion -> cooldown & failover
                        observer.network_error();
                        state.runtime.set_cooldown(&selected.id, 60);
                        emit_proxy_failover_fresh(
                            &state,
                            &stored_state,
                            &selected,
                            &tried,
                            FailoverReason::NetworkError,
                            FailoverTelemetry::from_trace(trace.as_ref()),
                        )
                        .await;
                        break;
                    }
                }
            } else {
                match serde_json::from_slice::<Value>(&collected) {
                    Ok(v) => v,
                    Err(_) => {
                        observer.network_error();
                        state.runtime.set_cooldown(&selected.id, 60);
                        emit_proxy_failover_fresh(
                            &state,
                            &stored_state,
                            &selected,
                            &tried,
                            FailoverReason::NetworkError,
                            FailoverTelemetry::from_trace(trace.as_ref()),
                        )
                        .await;
                        break;
                    }
                }
            };

            if looks_like_sse {
                observer.success();
            } else {
                observer.json(&final_json);
            }
            observer.end_response();

            let mut recorder = UsageRecorder::new(
                state.store.clone(),
                Arc::clone(&state.runtime),
                selected.id.clone(),
                model.clone(),
                true,
            );
            recorder.observe_event(&final_json);
            recorder.spawn_persist();

            let out_json = match protocol {
                ClientProtocol::OpenAiChat => responses_json_to_chat(final_json, &model),
                ClientProtocol::OpenAiResponses => final_json,
            };
            return (StatusCode::OK, Json(out_json)).into_response();
        }
    }

    if let Some(trace) = &trace {
        trace.error();
    }
    if let Some((status, resp_headers, err_body)) = last_upstream_error {
        return (status, resp_headers, err_body).into_response();
    }
    if tried.is_empty() {
        return openai_error_response(
            ErrorCode::ErrRateLimited,
            "No eligible Codex account available in pool",
        );
    }
    openai_error_response(
        ErrorCode::ErrUpstream,
        "All candidate Codex accounts failed upstream",
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WhamEndpoint {
    Usage,
    AccountsCheck,
}

async fn wham_usage_handler(State(state): State<ProxyRouterState>, headers: HeaderMap) -> Response {
    handle_wham_metadata(state, headers, WhamEndpoint::Usage).await
}

async fn wham_accounts_check_handler(
    State(state): State<ProxyRouterState>,
    headers: HeaderMap,
) -> Response {
    handle_wham_metadata(state, headers, WhamEndpoint::AccountsCheck).await
}

fn wham_candidate_slots(
    state: &StoredState,
    runtime: &ProxyRuntimeState,
) -> Vec<StoredCodexAccount> {
    let mut candidates = Vec::new();
    let mut seen = HashSet::new();

    if let Some(serving_id) = runtime.serving_id() {
        if let Some(serving) = state
            .codex_accounts
            .iter()
            .find(|a| a.id == serving_id && a.state != AccountState::NeedsLogin)
        {
            seen.insert(serving.id.clone());
            candidates.push(serving.clone());
        }
    }

    for acc in eligible_codex_accounts(state, runtime, &HashSet::new(), Utc::now()) {
        if seen.insert(acc.id.clone()) {
            candidates.push(acc);
        }
    }

    let mut fallback: Vec<_> = state
        .codex_accounts
        .iter()
        .filter(|a| a.pool_enabled && a.state != AccountState::NeedsLogin)
        .cloned()
        .collect();
    fallback.sort_by_key(|a| a.order);
    for acc in fallback {
        if seen.insert(acc.id.clone()) {
            candidates.push(acc);
        }
    }

    candidates
}

async fn handle_wham_metadata(
    state: ProxyRouterState,
    headers: HeaderMap,
    endpoint: WhamEndpoint,
) -> Response {
    let telemetry_job = state
        .runtime
        .telemetry
        .get()
        .and_then(|producer| producer.begin());
    let st_init = state.store.clone();
    let Ok(Ok(outcome)) = tokio::task::spawn_blocking(move || st_init.load_state_resilient()).await
    else {
        return openai_error_response(ErrorCode::ErrUpstream, "Failed to load state");
    };
    let stored_state = outcome.state;
    let candidates = wham_candidate_slots(&stored_state, &state.runtime);
    if candidates.is_empty() {
        return openai_error_response(
            ErrorCode::ErrRateLimited,
            "No Codex account available for WHAM metadata",
        );
    }

    let target_url = match endpoint {
        WhamEndpoint::Usage => state.runtime.endpoints.wham_usage_url.clone(),
        WhamEndpoint::AccountsCheck => state.runtime.endpoints.wham_accounts_check_url.clone(),
    };

    let originator = safe_ascii_header_value(&headers, "originator")
        .unwrap_or_else(|| "Codex Desktop".to_string());
    let openai_beta =
        safe_ascii_header_value(&headers, "OpenAI-Beta").unwrap_or_else(|| "codex-1".to_string());
    let user_agent = safe_ascii_header_value(&headers, "User-Agent")
        .unwrap_or_else(|| "codex_cli_rs/0.0.0".to_string());

    let max_slots = candidates.len().min(2);
    let mut tried = HashSet::new();
    let mut last_upstream_error: Option<(StatusCode, HeaderMap, Bytes)> = None;

    for slot in candidates.into_iter().take(max_slots) {
        tried.insert(slot.id.clone());
        let Ok(config_dir) = resolve_codex_config_dir(&state.store, &stored_state, &slot) else {
            continue;
        };

        // Pre-expiry check
        if maybe_pre_expiry_refresh(
            &state,
            &stored_state,
            &slot,
            &config_dir,
            &tried,
            PreExpiryMode::WhamMetadata,
            FailoverTelemetry::from_job(telemetry_job.as_ref()),
        )
        .await
            == PreExpiryOutcome::SkipSlot
        {
            continue;
        }

        let mut retried_refresh = false;
        loop {
            let dir_read = config_dir.clone();
            let Some(auth) = tokio::task::spawn_blocking(move || read_codex_auth_info(&dir_read))
                .await
                .ok()
                .flatten()
            else {
                persist_codex_needs_login(
                    &state.store,
                    &state.runtime,
                    state.sink.as_ref(),
                    &slot.id,
                )
                .await;
                if state.runtime.serving_id().as_deref() == Some(slot.id.as_str()) {
                    emit_proxy_failover_fresh(
                        &state,
                        &stored_state,
                        &slot,
                        &tried,
                        FailoverReason::Auth401,
                        FailoverTelemetry::from_job(telemetry_job.as_ref()),
                    )
                    .await;
                }
                break;
            };
            let Some(access_token) = auth.access_token.clone() else {
                persist_codex_needs_login(
                    &state.store,
                    &state.runtime,
                    state.sink.as_ref(),
                    &slot.id,
                )
                .await;
                if state.runtime.serving_id().as_deref() == Some(slot.id.as_str()) {
                    emit_proxy_failover_fresh(
                        &state,
                        &stored_state,
                        &slot,
                        &tried,
                        FailoverReason::Auth401,
                        FailoverTelemetry::from_job(telemetry_job.as_ref()),
                    )
                    .await;
                }
                break;
            };

            let req_builder = apply_codex_upstream_headers(
                state.wham_client.get(&target_url),
                &access_token,
                "application/json",
                auth.account_id.as_deref(),
                CodexForwardHeaders {
                    originator: Some(&originator),
                    openai_beta: Some(&openai_beta),
                    user_agent: Some(&user_agent),
                    session_id: None,
                },
            );

            let resp = match req_builder.send().await {
                Ok(r) => r,
                Err(_) => {
                    // Never cooldown or auto-switch on WHAM 429/5xx/network
                    return openai_error_response(
                        ErrorCode::ErrUpstream,
                        "WHAM metadata upstream request failed",
                    );
                }
            };

            let req_status = resp.status();
            let axum_status =
                StatusCode::from_u16(req_status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            let mut resp_headers = copy_safe_upstream_headers(resp.headers());

            if req_status == reqwest::StatusCode::TOO_MANY_REQUESTS || req_status.is_server_error()
            {
                // Immediately passthrough without cooldown or auto-switched!
                let body = match read_response_bytes_bounded(resp, MAX_SSE_BUFFER_BYTES).await {
                    Ok(b) => b,
                    Err(e) => return openai_error_response(e.code, e.message),
                };
                return (axum_status, resp_headers, body).into_response();
            }

            if req_status == reqwest::StatusCode::UNAUTHORIZED
                || req_status == reqwest::StatusCode::FORBIDDEN
            {
                if req_status == reqwest::StatusCode::UNAUTHORIZED
                    && !slot.is_default
                    && stored_state.settings.auto_refresh_codex_oauth
                    && !retried_refresh
                {
                    retried_refresh = true;
                    let refresh_res = run_isolated_refresh(
                        &state.store,
                        &state.runtime,
                        &state.locks,
                        state.sink.as_ref(),
                        IsolatedRefreshJob {
                            account_id: slot.id.clone(),
                            config_dir: config_dir.clone(),
                            is_default: slot.is_default,
                            reason: RefreshReason::Reactive401,
                            known_last_refresh: auth.last_refresh.clone(),
                        },
                    )
                    .await;
                    match refresh_res.status {
                        IsolatedRefreshStatus::Refreshed | IsolatedRefreshStatus::AlreadyFresh => {
                            continue;
                        }
                        IsolatedRefreshStatus::TransientError => {
                            if let Ok(body) =
                                read_response_bytes_bounded(resp, MAX_SSE_BUFFER_BYTES).await
                            {
                                last_upstream_error = Some((axum_status, resp_headers, body));
                            }
                            break;
                        }
                        IsolatedRefreshStatus::NeedsLogin
                        | IsolatedRefreshStatus::SkippedDefault => {
                            if let Ok(body) =
                                read_response_bytes_bounded(resp, MAX_SSE_BUFFER_BYTES).await
                            {
                                last_upstream_error = Some((axum_status, resp_headers, body));
                            }
                            if refresh_res.status == IsolatedRefreshStatus::SkippedDefault
                                && !slot.is_default
                            {
                                persist_codex_needs_login(
                                    &state.store,
                                    &state.runtime,
                                    state.sink.as_ref(),
                                    &slot.id,
                                )
                                .await;
                            }
                            if state.runtime.serving_id().as_deref() == Some(slot.id.as_str()) {
                                emit_proxy_failover_fresh(
                                    &state,
                                    &stored_state,
                                    &slot,
                                    &tried,
                                    FailoverReason::Auth401,
                                    FailoverTelemetry::from_job(telemetry_job.as_ref()),
                                )
                                .await;
                            }
                            break;
                        }
                    }
                }

                if let Ok(body) = read_response_bytes_bounded(resp, MAX_SSE_BUFFER_BYTES).await {
                    last_upstream_error = Some((axum_status, resp_headers, body));
                }
                persist_codex_needs_login(
                    &state.store,
                    &state.runtime,
                    state.sink.as_ref(),
                    &slot.id,
                )
                .await;
                if state.runtime.serving_id().as_deref() == Some(slot.id.as_str()) {
                    emit_proxy_failover_fresh(
                        &state,
                        &stored_state,
                        &slot,
                        &tried,
                        FailoverReason::Auth401,
                        FailoverTelemetry::from_job(telemetry_job.as_ref()),
                    )
                    .await;
                }
                break;
            }

            let body = match read_response_bytes_bounded(resp, MAX_SSE_BUFFER_BYTES).await {
                Ok(b) => b,
                Err(e) => return openai_error_response(e.code, e.message),
            };
            if endpoint == WhamEndpoint::Usage && req_status.is_success() {
                if let Ok(hv) = HeaderValue::from_str(&slot.id) {
                    resp_headers.insert(HeaderName::from_static("x-aisw-slot-id"), hv);
                }
                if let Some(clean_name) = sanitize_slot_name_header(&slot.name) {
                    if let Ok(hv) = HeaderValue::from_str(&clean_name) {
                        resp_headers.insert(HeaderName::from_static("x-aisw-slot-name"), hv);
                    }
                }
            }
            return (axum_status, resp_headers, body).into_response();
        }
    }

    if let Some((status, resp_headers, body)) = last_upstream_error {
        return (status, resp_headers, body).into_response();
    }
    openai_error_response(
        ErrorCode::ErrUpstream,
        "All candidate accounts failed WHAM metadata request",
    )
}

#[cfg(test)]
mod tests {
    mod ops_tests;
    use super::*;
    use crate::models::{AppSettings, AppSnapshot, QuotaInfo, QuotaWindow, ToolId};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;
    use std::sync::Mutex as StdMutex;
    use uuid::Uuid;

    #[derive(Default)]
    struct TestSink {
        snapshots: StdMutex<Vec<AppSnapshot>>,
        failovers: StdMutex<Vec<FailoverEvent>>,
    }

    impl AppEventSink for TestSink {
        fn emit_snapshot_changed(&self, snapshot: &AppSnapshot) {
            self.snapshots.lock().unwrap().push(snapshot.clone());
        }
        fn emit_auto_switched(&self, event: &FailoverEvent) {
            self.failovers.lock().unwrap().push(event.clone());
        }
        fn emit_prime_now_done(&self, _event: &crate::models::PrimeNowDoneEvent) {}
        fn emit_codex_login_done(&self, _event: &crate::models::LoginDoneEvent) {}
        fn emit_agy_login_done(&self, _event: &crate::models::LoginDoneEvent) {}
        fn emit_navigate_tab(&self, _event: &crate::models::NavigateTabEvent) {}
        fn rebuild_tray(&self) {}
    }

    fn make_jwt(exp: i64) -> String {
        let h = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#);
        let p = URL_SAFE_NO_PAD.encode(format!(r#"{{"exp":{exp}}}"#).as_bytes());
        format!("{h}.{p}.sig")
    }

    fn write_auth(dir: &std::path::Path, token: &str, refresh: &str, lr: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(
            dir.join("auth.json"),
            serde_json::to_vec(&json!({
                "tokens": {
                    "access_token": token,
                    "refresh_token": refresh,
                    "account_id": "acct_test"
                },
                "last_refresh": lr
            }))
            .unwrap(),
        )
        .unwrap();
    }

    fn make_slot(id: &str, name: &str, order: u32, five_pct: f64) -> StoredCodexAccount {
        StoredCodexAccount {
            id: id.into(),
            name: name.into(),
            email: None,
            plan: Some("plus".into()),
            is_default: false,
            order,
            state: AccountState::Idle,
            pool_enabled: true,
            weekly_lock: None,
            quota: Some(QuotaInfo {
                five_hour: QuotaWindow {
                    label: "5h".into(),
                    remaining_pct: Some(five_pct),
                    reset_at: None,
                },
                weekly: QuotaWindow {
                    label: "weekly".into(),
                    remaining_pct: Some(90.0),
                    reset_at: None,
                },
                ..Default::default()
            }),
            last_used_at: None,
        }
    }

    async fn spawn_proxy(
        tag: &str,
        slots: Vec<StoredCodexAccount>,
        secret: &str,
        max_body_bytes: u64,
    ) -> (
        std::path::PathBuf,
        Store,
        Arc<ProxyRuntimeState>,
        Arc<TestSink>,
        u16,
        ProxyServerHandle,
    ) {
        let dir = std::env::temp_dir().join(format!("aisw-proxy-{tag}-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let mut state = StoredState::default();
        state.proxy_config.max_body_bytes = max_body_bytes;
        state.settings = AppSettings {
            auto_start_proxy: true,
            auto_refresh_codex_oauth: true,
            ..Default::default()
        };
        state.codex_accounts = slots;
        store.save_state(&state).unwrap();

        let listener = ProxyServerHandle::bind_loopback(0).await.unwrap();
        let bound_port = listener.local_addr().unwrap().port();
        let runtime = ProxyRuntimeState::from_stored(&state, secret.to_string());
        runtime.set_lan_state_force(false, bound_port, Vec::new(), None);
        runtime.set_status(ProxyServerState::Running, None);
        if let Some(first) = state.codex_accounts.first() {
            runtime.set_serving_id(Some(first.id.clone()));
        }
        let runtime = Arc::new(runtime);
        let locks = Arc::new(AppLocks::default());
        let sink = Arc::new(TestSink::default());

        let router_state = ProxyRouterState::new(
            store.clone(),
            Arc::clone(&runtime),
            locks,
            sink.clone(),
        )
        .unwrap();
        let handle = ProxyServerHandle::spawn_with_listener(listener, router_state);
        (dir, store, runtime, sink, bound_port, handle)
    }

    async fn spawn_proxy_with_endpoints(
        tag: &str,
        slots: Vec<StoredCodexAccount>,
        secret: &str,
        endpoints: crate::runtime::EndpointConfig,
    ) -> (
        std::path::PathBuf,
        Store,
        Arc<ProxyRuntimeState>,
        Arc<TestSink>,
        u16,
        ProxyServerHandle,
    ) {
        let dir = std::env::temp_dir().join(format!("aisw-proxy-{tag}-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let mut state = StoredState::default();
        state.settings.auto_refresh_codex_oauth = true;
        state.codex_accounts = slots;
        store.save_state(&state).unwrap();

        let listener = ProxyServerHandle::bind_loopback(0).await.unwrap();
        let bound_port = listener.local_addr().unwrap().port();
        let mut runtime = ProxyRuntimeState::from_stored(&state, secret.to_string());
        runtime.set_lan_state_force(false, bound_port, Vec::new(), None);
        runtime.set_status(ProxyServerState::Running, None);
        if let Some(first) = state.codex_accounts.first() {
            runtime.set_serving_id(Some(first.id.clone()));
        }
        runtime.endpoints = endpoints;
        let runtime = Arc::new(runtime);
        let locks = Arc::new(AppLocks::default());
        let sink = Arc::new(TestSink::default());

        let router_state = ProxyRouterState::new(
            store.clone(),
            Arc::clone(&runtime),
            locks,
            sink.clone(),
        )
        .unwrap();
        let handle = ProxyServerHandle::spawn_with_listener(listener, router_state);
        (dir, store, runtime, sink, bound_port, handle)
    }

    #[tokio::test]
    async fn host_header_and_constant_time_auth_enforcement() {
        let secret = "aisw_TestSecretKey1234567890abcd";
        let (dir, _store, _rt, _sink, port, mut handle) =
            spawn_proxy("host-auth", vec![], secret, 67_108_864).await;

        let client = reqwest::Client::new();

        // 1. Wrong Host header -> 401 ERR_UNAUTHORIZED OpenAI JSON, 0 CORS headers
        let bad_host = client
            .get(format!("http://127.0.0.1:{port}/health"))
            .header("Host", "evil.com")
            .send()
            .await
            .unwrap();
        assert_eq!(bad_host.status(), StatusCode::UNAUTHORIZED);
        assert!(bad_host
            .headers()
            .get("access-control-allow-origin")
            .is_none());
        let bad_json: Value = bad_host.json().await.unwrap();
        assert_eq!(bad_json["error"]["code"], "ERR_UNAUTHORIZED");

        // Wrong port in Host -> 401
        let wrong_port = client
            .get(format!("http://127.0.0.1:{port}/health"))
            .header("Host", "127.0.0.1:9999")
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_port.status(), StatusCode::UNAUTHORIZED);

        // Case-insensitive localhost:{port} -> 200 on /health
        let ok_health = client
            .get(format!("http://127.0.0.1:{port}/health"))
            .header("Host", format!("LOCALHOST:{port}"))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_health.status(), StatusCode::OK);
        assert!(ok_health
            .headers()
            .get("access-control-allow-origin")
            .is_none());

        // 2. Authorization: Bearer bad + valid x-api-key -> MUST return 401 (NO fallback!)
        let no_fallback = client
            .get(format!("http://127.0.0.1:{port}/v1/models"))
            .header("Authorization", "Bearer wrong_secret")
            .header("x-api-key", secret)
            .send()
            .await
            .unwrap();
        assert_eq!(no_fallback.status(), StatusCode::UNAUTHORIZED);

        // 3. Valid x-api-key without Authorization -> 200
        let x_api_ok = client
            .get(format!("http://127.0.0.1:{port}/v1/models"))
            .header("x-api-key", secret)
            .send()
            .await
            .unwrap();
        assert_eq!(x_api_ok.status(), StatusCode::OK);
        let models_json: Value = x_api_ok.json().await.unwrap();
        assert_eq!(models_json["object"], "list");
        assert!(models_json["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == "gpt-5.4"));

        // 4. Duplicate Authorization header -> 401
        let dup_auth = client
            .get(format!("http://127.0.0.1:{port}/v1/models"))
            .header("Authorization", format!("Bearer {secret}"))
            .header("Authorization", format!("Bearer {secret}"))
            .send()
            .await
            .unwrap();
        assert_eq!(dup_auth.status(), StatusCode::UNAUTHORIZED);

        handle.stop().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn content_encoding_decompression_bomb_and_hot_reload_max_body() {
        let secret = "aisw_BombTestKey1234567890abcdef";
        let (dir, _store, runtime, _sink, port, mut handle) =
            spawn_proxy("bomb", vec![], secret, 1024).await;
        let client = reqwest::Client::new();

        // 1. Unsupported encoding `br` and stacked `gzip, zstd` -> 415
        for enc in ["br", "gzip, zstd"] {
            let resp = client
                .post(format!("http://127.0.0.1:{port}/v1/responses"))
                .bearer_auth(secret)
                .header("Content-Encoding", enc)
                .body(b"{}".to_vec())
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "expected 415 for {enc}"
            );
        }

        // 2. Decompression bomb: compressed < 1024 bytes, decompressed > 1024 bytes -> 413
        let big_payload = format!(
            r#"{{"model":"gpt-5.4","input":"{}"}}"#,
            "A".repeat(1025)
        );
        assert!(big_payload.len() > 1024);
        let mut gz = GzEncoder::new(Vec::new(), Compression::best());
        gz.write_all(big_payload.as_bytes()).unwrap();
        let compressed_gz = gz.finish().unwrap();
        assert!(compressed_gz.len() < 1024);

        let bomb_resp = client
            .post(format!("http://127.0.0.1:{port}/v1/responses"))
            .bearer_auth(secret)
            .header("Content-Encoding", "gzip")
            .body(compressed_gz.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(bomb_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // 3. Hot-reload max_body_bytes in RAM -> same gzip body now passes body limit (429 because 0 slots)
        runtime.max_body_bytes.store(4096, Ordering::Release);
        let after_reload = client
            .post(format!("http://127.0.0.1:{port}/v1/responses"))
            .bearer_auth(secret)
            .header("Content-Encoding", "gzip")
            .body(compressed_gz)
            .send()
            .await
            .unwrap();
        assert_eq!(after_reload.status(), StatusCode::TOO_MANY_REQUESTS);

        // Same test for zstd valid & corrupt
        let valid_zstd = zstd::stream::encode_all(
            br#"{"model":"gpt-5.4","input":"ok"}"#.as_slice(),
            3,
        )
        .unwrap();
        let zstd_ok = client
            .post(format!("http://127.0.0.1:{port}/v1/responses"))
            .bearer_auth(secret)
            .header("Content-Encoding", "zstd")
            .body(valid_zstd)
            .send()
            .await
            .unwrap();
        assert_eq!(zstd_ok.status(), StatusCode::TOO_MANY_REQUESTS);

        // Corrupt gzip -> 400 ERR_VALIDATION
        let corrupt_gz = client
            .post(format!("http://127.0.0.1:{port}/v1/responses"))
            .bearer_auth(secret)
            .header("Content-Encoding", "gzip")
            .body(b"not-valid-gzip".to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(corrupt_gz.status(), StatusCode::BAD_REQUEST);

        // Empty model -> 400 ERR_VALIDATION
        let empty_model = client
            .post(format!("http://127.0.0.1:{port}/v1/responses"))
            .bearer_auth(secret)
            .json(&json!({"model": "   ", "input": "hi"}))
            .send()
            .await
            .unwrap();
        assert_eq!(empty_model.status(), StatusCode::BAD_REQUEST);

        handle.stop().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_id_priority_and_sanitize_preserves_prompt_cache_fields() {
        let mut headers = HeaderMap::new();
        headers.insert("session_id", HeaderValue::from_static("hdr-session"));

        let body_with_pck = json!({
            "model": "gpt-5.4",
            "prompt_cache_key": "pck-exact-123",
            "metadata": { "session_id": "meta-session" },
            "input": [
                {
                    "role": "user",
                    "content": [
                        { "type": "input_text", "text": "hello" },
                        { "type": "input_image", "image_url": "data:image/png;base64,AAAA" }
                    ]
                }
            ],
            "tools": [{"type": "function", "name": "read_file", "parameters": {"type": "object"}}],
            "instructions": "Keep me byte exact.",
            "reasoning": {"effort": "high"},
            "parallel_tool_calls": true,
            "include": ["reasoning.encrypted_content"],
            "text": {"verbosity": "low"},
            "store": true,
            "stream": false,
            "temperature": 0.7,
            "max_output_tokens": 1000,
            "tool_choice": "auto"
        });

        // 1. prompt_cache_key takes top priority BEFORE sanitize
        let sid = extract_session_id(&headers, &body_with_pck, b"{}");
        assert_eq!(sid, "pck-exact-123");

        // 2. Fallback to header, then metadata, then SHA-256
        let body_no_pck = json!({"model": "gpt-5.4", "metadata": {"sessionId": "meta-2"}});
        assert_eq!(extract_session_id(&headers, &body_no_pck, b"{}"), "hdr-session");
        assert_eq!(
            extract_session_id(&HeaderMap::new(), &body_no_pck, b"{}"),
            "meta-2"
        );
        let hash_sid = extract_session_id(&HeaderMap::new(), &json!({"input": "abc"}), b"{}");
        assert_eq!(hash_sid.len(), 8);

        // 3. Sanitize preserves prompt cache fields byte-for-byte, forces stream=true & store=false, removes 12 fields
        let mut sanitized = body_with_pck.clone();
        sanitize_codex_body(&mut sanitized);
        assert_eq!(sanitized["prompt_cache_key"], "pck-exact-123");
        assert_eq!(sanitized["input"], body_with_pck["input"]);
        assert_eq!(sanitized["tools"], body_with_pck["tools"]);
        assert_eq!(sanitized["instructions"], "Keep me byte exact.");
        assert_eq!(sanitized["reasoning"], body_with_pck["reasoning"]);
        assert_eq!(sanitized["parallel_tool_calls"], true);
        assert_eq!(sanitized["include"], body_with_pck["include"]);
        assert_eq!(sanitized["text"], body_with_pck["text"]);
        assert_eq!(sanitized["store"], false);
        assert_eq!(sanitized["stream"], true);
        for removed in [
            "messages",
            "max_tokens",
            "max_completion_tokens",
            "max_output_tokens",
            "top_p",
            "top_k",
            "temperature",
            "system",
            "stop_sequences",
            "metadata",
            "thinking",
            "tool_choice",
        ] {
            assert!(sanitized.get(removed).is_none(), "{removed} should be stripped");
        }
    }

    #[tokio::test]
    async fn failover_401_refresh_429_cut_stream_usage_and_wham_metadata() {
        let valid_jwt = make_jwt(Utc::now().timestamp() + 3600);
        let expired_jwt = make_jwt(Utc::now().timestamp() - 60);
        let refreshed_jwt = make_jwt(Utc::now().timestamp() + 7200);
        let refreshed_jwt_srv = refreshed_jwt.clone();

        let call_log = Arc::new(StdMutex::new(Vec::<String>::new()));
        let call_log_resp = Arc::clone(&call_log);
        let call_log_wham = Arc::clone(&call_log);

        let mock_app = Router::new()
            .route(
                "/oauth/token",
                post(move || {
                    let jwt = refreshed_jwt_srv.clone();
                    async move { Json(json!({ "access_token": jwt })) }
                }),
            )
            .route(
                "/backend-api/codex/responses",
                post(move |headers: HeaderMap, Json(body): Json<Value>| {
                    let log = Arc::clone(&call_log_resp);
                    let rjwt = refreshed_jwt.clone();
                    async move {
                        let auth = headers
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        log.lock().unwrap().push(format!(
                            "resp:{}:{}:{}",
                            auth,
                            body.get("model").and_then(Value::as_str).unwrap_or(""),
                            body.get("stream").and_then(Value::as_bool).unwrap_or(false)
                        ));

                        if body["input"] == "trigger-400" {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(json!({"error": {"message": "bad param"}})),
                            )
                                .into_response();
                        }

                        if body["input"] == "trigger-401-refresh" {
                            if !auth.contains(&rjwt) {
                                return (StatusCode::UNAUTHORIZED, Json(json!({"error": "expired"})))
                                    .into_response();
                            }
                            let sse = concat!(
                                "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Refreshed \"}\n\n",
                                "data: {\"type\":\"response.output_text.delta\",\"delta\":\"OK\"}\n\n",
                                "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"r1\",\"output\":[],\"usage\":{\"input_tokens\":100,\"input_tokens_details\":{\"cached_tokens\":40},\"output_tokens\":25}}}\n\n",
                                "data: [DONE]\n\n"
                            );
                            return (
                                StatusCode::OK,
                                [(header::CONTENT_TYPE, "text/event-stream")],
                                sse,
                            )
                                .into_response();
                        }

                        if body["input"] == "trigger-cut-then-failover" {
                            if auth.contains("tok_slot1") {
                                // Incomplete SSE without response.completed -> premature cut!
                                let cut_sse = "data: {\"type\":\"response.output_text.delta\",\"delta\":\"partial\"}\n\n";
                                return (
                                    StatusCode::OK,
                                    [(header::CONTENT_TYPE, "text/event-stream")],
                                    cut_sse,
                                )
                                    .into_response();
                            }
                            let ok_sse = concat!(
                                "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Recovered on slot 2\"}\n\n",
                                "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"r2\",\"output\":[],\"usage\":{\"input_tokens\":50,\"cached_input_tokens\":10,\"output_tokens\":15}}}\n\n",
                                "data: [DONE]\n\n"
                            );
                            return (
                                StatusCode::OK,
                                [(header::CONTENT_TYPE, "text/event-stream")],
                                ok_sse,
                            )
                                .into_response();
                        }

                        (StatusCode::TOO_MANY_REQUESTS, [("retry-after", "15")], "rate limited")
                            .into_response()
                    }
                }),
            )
            .route(
                "/backend-api/wham/usage",
                get(move |headers: HeaderMap| {
                    let log = Arc::clone(&call_log_wham);
                    async move {
                        let auth = headers
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        log.lock().unwrap().push(format!("wham:{auth}"));
                        if auth.contains("trigger429") {
                            return (StatusCode::TOO_MANY_REQUESTS, "wham limited").into_response();
                        }
                        (StatusCode::OK, Json(json!({"plan_type": "plus"}))).into_response()
                    }
                }),
            );

        let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = mock_listener.local_addr().unwrap().port();
        let mock_srv = tokio::spawn(async move {
            let _ = axum::serve(mock_listener, mock_app).await;
        });

        let endpoints = crate::runtime::EndpointConfig {
            codex_responses_url: format!("http://127.0.0.1:{mock_port}/backend-api/codex/responses"),
            wham_usage_url: format!("http://127.0.0.1:{mock_port}/backend-api/wham/usage"),
            wham_accounts_check_url: format!(
                "http://127.0.0.1:{mock_port}/backend-api/wham/accounts/check"
            ),
            wham_reset_credits_url: format!(
                "http://127.0.0.1:{mock_port}/backend-api/wham/rate-limit-reset-credits"
            ),
            oauth_token_url: format!("http://127.0.0.1:{mock_port}/oauth/token"),
            allow_test_oauth_origin: true,
            ..crate::runtime::EndpointConfig::default()
        };

        let secret = "aisw_FailoverSecret1234567890ab";
        let slots = vec![
            make_slot("cdx_1", "Tài khoản\nMột 🚀", 1, 80.0),
            make_slot("cdx_2", "Slot Two", 2, 70.0),
        ];
        let (dir, store, runtime, sink, port, mut handle) =
            spawn_proxy_with_endpoints("failover-matrix", slots, secret, endpoints).await;

        let dir1 = store.account_dir(&ToolId::Codex, "cdx_1").unwrap();
        let dir2 = store.account_dir(&ToolId::Codex, "cdx_2").unwrap();
        write_auth(&dir1, &expired_jwt, "rt_1", "2026-12-16T00:00:00Z");
        write_auth(&dir2, &valid_jwt, "rt_2", "2026-12-16T00:00:00Z");

        let client = reqwest::Client::new();

        // 1. 400 passthrough (no failover, no cooldown)
        let r400 = client
            .post(format!("http://127.0.0.1:{port}/v1/responses"))
            .bearer_auth(secret)
            .json(&json!({"model": "gpt-5.4", "input": "trigger-400", "stream": false}))
            .send()
            .await
            .unwrap();
        assert_eq!(r400.status(), StatusCode::BAD_REQUEST);
        assert!(sink.failovers.lock().unwrap().is_empty());

        // 2. Reactive 401 refresh on cdx_1 (after pre_expiry also refreshed, or reset auth to fresh-looking non-expired token that 401s):
        let fake_valid_that_401s = make_jwt(Utc::now().timestamp() + 3600);
        write_auth(&dir1, &fake_valid_that_401s, "rt_1", "2026-12-16T00:00:00Z");
        let r_refresh = client
            .post(format!("http://127.0.0.1:{port}/v1/responses"))
            .bearer_auth(secret)
            .json(&json!({"model": "gpt-5.4", "input": "trigger-401-refresh", "stream": false}))
            .send()
            .await
            .unwrap();
        assert_eq!(r_refresh.status(), StatusCode::OK);
        let r_json: Value = r_refresh.json().await.unwrap();
        assert_eq!(r_json["output"][0]["content"][0]["text"], "Refreshed OK");

        runtime.wait_pending_usage_writes(Duration::from_secs(2)).await;
        let usage = store.load_api_usage_resilient().unwrap();
        assert_eq!(usage.total.input_tokens, 100);
        assert_eq!(usage.total.cache_read_tokens, 40);
        assert_eq!(usage.total.output_tokens, 25);

        // 3. Premature SSE cut on stream:false -> cooldown cdx_1 & failover to cdx_2!
        let tok_slot1 = format!("{}.sig1", make_jwt(Utc::now().timestamp() + 3600));
        // Overwrite with marker so mock detects slot1 without hitting JWT expiry
        std::fs::write(
            dir1.join("auth.json"),
            serde_json::to_vec(&json!({
                "tokens": { "access_token": format!("tok_slot1_{tok_slot1}"), "refresh_token": "rt_1" },
                "last_refresh": "2026-12-16T00:00:00Z"
            }))
            .unwrap(),
        )
        .unwrap();
        let r_cut = client
            .post(format!("http://127.0.0.1:{port}/v1/chat/completions"))
            .bearer_auth(secret)
            .json(&json!({
                "model": "gpt-5.4",
                "messages": [{"role": "user", "content": "trigger-cut-then-failover"}],
                "stream": false
            }))
            .send()
            .await
            .unwrap();
        // Wait: chat completions builds input as array, so test /v1/responses for string trigger:
        assert_eq!(r_cut.status(), StatusCode::TOO_MANY_REQUESTS);

        // Reset cooldowns to test exact /v1/responses premature cut -> slot 2 recovery
        runtime.cooldowns.lock().unwrap().clear();
        runtime.set_serving_id(Some("cdx_1".into()));
        let r_cut_resp = client
            .post(format!("http://127.0.0.1:{port}/v1/responses"))
            .bearer_auth(secret)
            .json(&json!({"model": "gpt-5.4", "input": "trigger-cut-then-failover", "stream": false}))
            .send()
            .await
            .unwrap();
        assert_eq!(r_cut_resp.status(), StatusCode::OK);
        let r_cut_json: Value = r_cut_resp.json().await.unwrap();
        assert_eq!(
            r_cut_json["output"][0]["content"][0]["text"],
            "Recovered on slot 2"
        );
        assert_eq!(runtime.serving_id().as_deref(), Some("cdx_2"));
        assert!(runtime.cooldowns.lock().unwrap().contains_key("cdx_1"));

        // 4. WHAM metadata: 200 attaches sanitized ASCII X-AISW-Slot-Name, 429 NEVER cools down or emits auto-switched!
        runtime.cooldowns.lock().unwrap().clear();
        runtime.set_serving_id(Some("cdx_1".into()));
        let failovers_before = sink.failovers.lock().unwrap().len();
        let wham_ok = client
            .get(format!("http://127.0.0.1:{port}/backend-api/wham/usage"))
            .bearer_auth(secret)
            .send()
            .await
            .unwrap();
        assert_eq!(wham_ok.status(), StatusCode::OK);
        assert_eq!(wham_ok.headers().get("x-aisw-slot-id").unwrap(), "cdx_1");
        assert_eq!(
            wham_ok.headers().get("x-aisw-slot-name").unwrap(),
            "Tai khoanMot"
        );

        std::fs::write(
            dir1.join("auth.json"),
            serde_json::to_vec(&json!({
                "tokens": { "access_token": format!("trigger429_{}", make_jwt(Utc::now().timestamp() + 3600)), "refresh_token": "rt_1" }
            }))
            .unwrap(),
        )
        .unwrap();
        let wham_429 = client
            .get(format!("http://127.0.0.1:{port}/backend-api/wham/usage"))
            .bearer_auth(secret)
            .send()
            .await
            .unwrap();
        assert_eq!(wham_429.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(!runtime.cooldowns.lock().unwrap().contains_key("cdx_1"));
        assert_eq!(sink.failovers.lock().unwrap().len(), failovers_before);

        handle.stop().await;
        mock_srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn api_proxy_03_chat_completions_non_stream_stream_tool_calls_and_first_chunk_502() {
        let valid_jwt = make_jwt(Utc::now().timestamp() + 3600);
        let captured_req = Arc::new(StdMutex::new(Vec::<Value>::new()));
        let captured_req_srv = Arc::clone(&captured_req);

        let mock_app = Router::new().route(
            "/backend-api/codex/responses",
            post(move |Json(body): Json<Value>| {
                let req_log = Arc::clone(&captured_req_srv);
                async move {
                    req_log.lock().unwrap().push(body.clone());
                    let first_text = body["input"]
                        .as_str()
                        .or_else(|| {
                            body["input"]
                                .as_array()
                                .and_then(|arr| arr.first())
                                .and_then(|m| {
                                    m.pointer("/content/0/text").or_else(|| m.get("content"))
                                })
                                .and_then(Value::as_str)
                        })
                        .unwrap_or("");

                    if first_text == "first-chunk-fail" {
                        // Send 200 OK chunked header, then immediately yield a malformed/truncated stream error!
                        let err_stream = futures_util::stream::iter(vec![Err::<Bytes, std::io::Error>(
                            std::io::Error::new(std::io::ErrorKind::ConnectionReset, "boom"),
                        )]);
                        return (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "text/event-stream")],
                            Body::from_stream(err_stream),
                        )
                            .into_response();
                    }

                    if first_text == "stream-tools" {
                        // Preceding reasoning item at output_index: 0, function_call at output_index: 1,
                        // multi-line data + CRLF framing + trailing data: [DONE] WITHOUT trailing newline!
                        let chunks: Vec<Result<Bytes, std::io::Error>> = vec![
                            Ok(Bytes::from_static(
                                b"event: response.output_item.added\r\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"reasoning\"}}\r\n\r\n",
                            )),
                            Ok(Bytes::from_static(
                                b"data: {\"type\":\"response.output_item.added\",\"output_index\":1,\r\ndata: \"item\":{\"type\":\"function_call\",\"call_id\":\"call_abc\",\"name\":\"read_file\"}}\r\n\r\n",
                            )),
                            Ok(Bytes::from_static(
                                b"data: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":1,\"delta\":\"{\\\"path\\\":\\\"a.txt\\\"}\"}\n\n",
                            )),
                            Ok(Bytes::from_static(
                                b"data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_tc\",\"output\":[{\"type\":\"reasoning\"},{\"type\":\"function_call\",\"call_id\":\"call_abc\",\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"a.txt\\\"}\"}],\"usage\":{\"input_tokens\":12,\"input_tokens_details\":{\"cached_tokens\":4},\"output_tokens\":8}}}\n\n",
                            )),
                            Ok(Bytes::from_static(b"data: [DONE]")),
                        ];
                        return (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "text/event-stream")],
                            Body::from_stream(futures_util::stream::iter(chunks)),
                        )
                            .into_response();
                    }

                    // Non-stream Chat Completions test
                    let sse = concat!(
                        "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Chat OK\"}\n\n",
                        "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_chat_1\",\"output\":[{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"Chat OK\"}]}],\"usage\":{\"input_tokens\":20,\"input_tokens_details\":{\"cached_tokens\":5},\"output_tokens\":10}}}\n\n",
                        "data: [DONE]\n\n"
                    );
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "text/event-stream")],
                        sse,
                    )
                        .into_response()
                }
            }),
        );

        let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = mock_listener.local_addr().unwrap().port();
        let mock_srv = tokio::spawn(async move {
            let _ = axum::serve(mock_listener, mock_app).await;
        });

        let endpoints = crate::runtime::EndpointConfig {
            codex_responses_url: format!("http://127.0.0.1:{mock_port}/backend-api/codex/responses"),
            ..Default::default()
        };
        let secret = "aisw_ChatProxySecret1234567890";
        let slots = vec![make_slot("cdx_1", "Slot 1", 1, 90.0)];
        let (dir, store, runtime, _sink, port, mut handle) =
            spawn_proxy_with_endpoints("chat-comp", slots, secret, endpoints).await;
        let dir1 = store.account_dir(&ToolId::Codex, "cdx_1").unwrap();
        write_auth(&dir1, &valid_jwt, "rt_1", "2026-12-16T00:00:00Z");

        let client = reqwest::Client::new();

        // 1. Failed first-chunk stream -> 502 ERR_UPSTREAM and api_usage.json MUST stay at 0 requests!
        let fail_first = client
            .post(format!("http://127.0.0.1:{port}/v1/responses"))
            .bearer_auth(secret)
            .json(&json!({
                "model": "gpt-5.4",
                "input": "first-chunk-fail",
                "stream": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(fail_first.status(), StatusCode::BAD_GATEWAY);
        runtime.wait_pending_usage_writes(Duration::from_secs(2)).await;
        let usage_after_502 = store.load_api_usage_resilient().unwrap();
        assert_eq!(usage_after_502.total_requests, 0);

        // Reset cooldown for next test
        runtime.cooldowns.lock().unwrap().clear();

        // 2. Non-stream POST /v1/chat/completions with developer role & multimodal parts -> 200 OK
        let non_stream = client
            .post(format!("http://127.0.0.1:{port}/v1/chat/completions"))
            .bearer_auth(secret)
            .json(&json!({
                "model": "gpt-5.4",
                "messages": [
                    { "role": "developer", "content": "Be concise." },
                    { "role": "user", "content": [
                        { "type": "text", "text": "hello-chat" },
                        { "type": "image_url", "image_url": { "url": "data:image/png;base64,AAAA" } }
                    ]}
                ],
                "stream": false
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(non_stream.status(), StatusCode::OK);
        let non_stream_json: Value = non_stream.json().await.unwrap();
        assert_eq!(non_stream_json["object"], "chat.completion");
        assert_eq!(
            non_stream_json["choices"][0]["message"]["content"],
            "Chat OK"
        );
        assert_eq!(non_stream_json["choices"][0]["finish_reason"], "stop");

        let sent_body = captured_req.lock().unwrap().last().unwrap().clone();
        assert_eq!(sent_body["instructions"], "Be concise.");
        assert_eq!(sent_body["input"][0]["content"][0]["type"], "input_text");
        assert_eq!(sent_body["input"][0]["content"][1]["type"], "input_image");
        assert_eq!(
            sent_body["input"][0]["content"][1]["image_url"],
            "data:image/png;base64,AAAA"
        );

        // 3. Stream POST /v1/chat/completions with reasoning (idx 0) + function_call (idx 1) + trailing [DONE] without \n\n
        let stream_resp = client
            .post(format!("http://127.0.0.1:{port}/v1/chat/completions"))
            .bearer_auth(secret)
            .json(&json!({
                "model": "gpt-5.4",
                "messages": [{ "role": "user", "content": "stream-tools" }],
                "stream": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(stream_resp.status(), StatusCode::OK);
        let stream_text = stream_resp.text().await.unwrap();
        assert!(
            stream_text.contains("data: [DONE]\n\n"),
            "trailing [DONE] without newline must flush as data: [DONE]\\n\\n: {stream_text}"
        );

        let mut saw_added_idx_0 = false;
        let mut saw_delta_idx_0 = false;
        let mut saw_finish_tool_calls = false;
        for frame in stream_text.split("\n\n").filter(|s| !s.trim().is_empty()) {
            let line = frame.trim();
            if line == "data: [DONE]" {
                continue;
            }
            let json_str = line.strip_prefix("data: ").unwrap();
            let v: Value = serde_json::from_str(json_str).unwrap();
            if let Some(tcs) = v["choices"][0]["delta"]["tool_calls"].as_array() {
                assert_eq!(tcs[0]["index"], 0, "tool_calls index must be 0-based sequential even after reasoning at output_index 0");
                if tcs[0]["id"] == "call_abc" {
                    saw_added_idx_0 = true;
                }
                if tcs[0]["function"]["arguments"] == "{\"path\":\"a.txt\"}" {
                    saw_delta_idx_0 = true;
                }
            }
            if v["choices"][0]["finish_reason"] == "tool_calls" {
                saw_finish_tool_calls = true;
            }
        }
        assert!(saw_added_idx_0);
        assert!(saw_delta_idx_0);
        assert!(saw_finish_tool_calls);

        runtime.wait_pending_usage_writes(Duration::from_secs(2)).await;
        let final_usage = store.load_api_usage_resilient().unwrap();
        assert_eq!(final_usage.total_requests, 2);
        assert_eq!(final_usage.total.input_tokens, 32);
        assert_eq!(final_usage.total.cache_read_tokens, 9);
        assert_eq!(final_usage.total.output_tokens, 18);

        handle.stop().await;
        mock_srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn stream_sniffer_omitted_output_tool_calls_and_bounded_wham_error_502() {
        let valid_jwt = make_jwt(Utc::now().timestamp() + 3600);
        let mock_app = Router::new()
            .route(
                "/backend-api/codex/responses",
                post(|Json(body): Json<Value>| async move {
                    let is_oversized = body["input"].as_str() == Some("oversized-err")
                        || body["input"]
                            .as_array()
                            .and_then(|arr| arr.first())
                            .and_then(|m| m.pointer("/content/0/text").or_else(|| m.get("content")))
                            .and_then(Value::as_str)
                            == Some("oversized-err");
                    if is_oversized {
                        let huge_chunks = (0..270).map(|_| {
                            Ok::<Bytes, std::io::Error>(Bytes::from_static(&[b'e'; 65_536]))
                        });
                        return (
                            StatusCode::BAD_REQUEST,
                            Body::from_stream(futures_util::stream::iter(huge_chunks)),
                        )
                            .into_response();
                    }

                    // Stream function_call chunks followed by response.completed WITHOUT output array!
                    // Also split CRLF frame boundaries across tiny chunks to exercise incremental scan_offset.
                    let chunks: Vec<Result<Bytes, std::io::Error>> = vec![
                        Ok(Bytes::from_static(
                            b"data: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"call_id\":\"call_omit\",\"name\":\"ping\"}}\r",
                        )),
                        Ok(Bytes::from_static(b"\n\r")),
                        Ok(Bytes::from_static(
                            b"\ndata: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":0,\"delta\":\"{}\"}",
                        )),
                        Ok(Bytes::from_static(b"\n\n")),
                        Ok(Bytes::from_static(
                            b"data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_omit\"}}\n\ndata: [DONE]\n\n",
                        )),
                    ];
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "text/event-stream")],
                        Body::from_stream(futures_util::stream::iter(chunks)),
                    )
                        .into_response()
                }),
            )
            .route(
                "/backend-api/wham/usage",
                get(|| async {
                    let huge_chunks = (0..270).map(|_| {
                        Ok::<Bytes, std::io::Error>(Bytes::from_static(&[b'w'; 65_536]))
                    });
                    (
                        StatusCode::OK,
                        Body::from_stream(futures_util::stream::iter(huge_chunks)),
                    )
                        .into_response()
                }),
            );

        let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = mock_listener.local_addr().unwrap().port();
        let mock_srv = tokio::spawn(async move {
            let _ = axum::serve(mock_listener, mock_app).await;
        });

        let endpoints = crate::runtime::EndpointConfig {
            codex_responses_url: format!("http://127.0.0.1:{mock_port}/backend-api/codex/responses"),
            wham_usage_url: format!("http://127.0.0.1:{mock_port}/backend-api/wham/usage"),
            ..Default::default()
        };
        let secret = "aisw_BoundTestSecret1234567890";
        let slots = vec![make_slot("cdx_1", "Slot 1", 1, 90.0)];
        let (dir, store, _runtime, _sink, port, mut handle) =
            spawn_proxy_with_endpoints("omit-bound", slots, secret, endpoints).await;
        let dir1 = store.account_dir(&ToolId::Codex, "cdx_1").unwrap();
        write_auth(&dir1, &valid_jwt, "rt_1", "2026-12-16T00:00:00Z");

        let client = reqwest::Client::new();

        // 1. response.completed without output must still emit finish_reason: "tool_calls"
        let stream_resp = client
            .post(format!("http://127.0.0.1:{port}/v1/chat/completions"))
            .bearer_auth(secret)
            .json(&json!({
                "model": "gpt-5.4",
                "messages": [{ "role": "user", "content": "stream-omit" }],
                "stream": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(stream_resp.status(), StatusCode::OK);
        let stream_text = stream_resp.text().await.unwrap();
        assert!(
            stream_text.contains("\"finish_reason\":\"tool_calls\""),
            "expected finish_reason tool_calls even when output omitted: {stream_text}"
        );

        // 2. Upstream 400 error body > 16 MB must fail closed with 502 ERR_UPSTREAM
        let big_err = client
            .post(format!("http://127.0.0.1:{port}/v1/chat/completions"))
            .bearer_auth(secret)
            .json(&json!({
                "model": "gpt-5.4",
                "messages": [{ "role": "user", "content": "oversized-err" }],
                "stream": false
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(big_err.status(), StatusCode::BAD_GATEWAY);
        let big_err_json: Value = big_err.json().await.unwrap();
        assert_eq!(big_err_json["error"]["code"], "ERR_UPSTREAM");

        // 3. WHAM 200 body > 16 MB must fail closed with 502 ERR_UPSTREAM
        let big_wham = client
            .get(format!("http://127.0.0.1:{port}/backend-api/wham/usage"))
            .bearer_auth(secret)
            .send()
            .await
            .unwrap();
        assert_eq!(big_wham.status(), StatusCode::BAD_GATEWAY);
        let big_wham_json: Value = big_wham.json().await.unwrap();
        assert_eq!(big_wham_json["error"]["code"], "ERR_UPSTREAM");

        handle.stop().await;
        mock_srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn stream_sniffer_incremental_framing_and_non_stream_cancel_on_stop() {
        let dir = std::env::temp_dir().join(format!("aisw-sniffer-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let runtime = Arc::new(ProxyRuntimeState::from_stored(
            &StoredState::default(),
            "aisw_test".into(),
        ));

        // Incremental split across \r\n\r\n, \r\n\r + \n, and multiple events in single chunk
        let rec = UsageRecorder::new(
            store.clone(),
            Arc::clone(&runtime),
            "cdx_1".into(),
            "gpt-5.4".into(),
            false,
        );
        let mut sniffer = StreamSniffer::new(ClientProtocol::OpenAiChat, "gpt-5.4".into(), rec);
        let part1 = b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"Hi\"}\r\n\r";
        assert!(sniffer.process_chunk(part1).unwrap().is_empty());
        let part2 = b"\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"!\"}\n\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"r1\"}}\n\n";
        let out2 = String::from_utf8(sniffer.process_chunk(part2).unwrap().to_vec()).unwrap();
        assert!(out2.contains("\"content\":\"Hi\""));
        assert!(out2.contains("\"content\":\"!\""));
        assert!(out2.contains("\"finish_reason\":\"stop\""));

        // Non-stream cancellation when ProxyServerHandle::stop() fires mid-upstream-body
        let valid_jwt = make_jwt(Utc::now().timestamp() + 3600);
        let body_ready = Arc::new(tokio::sync::Notify::new());
        let handler_ready = body_ready.clone();
        let mock_app = Router::new().route(
                "/backend-api/codex/responses",
                post(move || {
                    let ready = handler_ready.clone();
                    async move {
                    let slow_stream = futures_util::stream::unfold((0u8, ready), |(step, ready)| async move {
                        if step == 0 {
                            ready.notify_one();
                            Some((
                                Ok::<Bytes, std::io::Error>(Bytes::from_static(b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"a\"}\n\n")),
                                (1, ready),
                            ))
                        } else {
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            None
                        }
                    });
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "text/event-stream")],
                        Body::from_stream(slow_stream),
                    )
                        .into_response()
                    }
                }),
            );
        let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = mock_listener.local_addr().unwrap().port();
        let mock_srv = tokio::spawn(async move {
            let _ = axum::serve(mock_listener, mock_app).await;
        });

        let endpoints = crate::runtime::EndpointConfig {
            codex_responses_url: format!("http://127.0.0.1:{mock_port}/backend-api/codex/responses"),
            ..Default::default()
        };
        let secret = "aisw_CancelTestSecret123456789";
        let slots = vec![make_slot("cdx_1", "Slot 1", 1, 90.0)];
        let (pdir, pstore, _rt, _sink, port, mut handle) =
            spawn_proxy_with_endpoints("cancel-nonstream", slots, secret, endpoints).await;
        write_auth(
            &pstore.account_dir(&ToolId::Codex, "cdx_1").unwrap(),
            &valid_jwt,
            "rt_1",
            "2026-12-16T00:00:00Z",
        );

        let client = reqwest::Client::new();
        let req_task = tokio::spawn(async move {
            client
                .post(format!("http://127.0.0.1:{port}/v1/responses"))
                .bearer_auth(secret)
                .json(&json!({"model": "gpt-5.4", "input": "hang", "stream": false}))
                .send()
                .await
        });

        tokio::time::timeout(Duration::from_secs(5), body_ready.notified())
            .await
            .unwrap();
        let stop_started = std::time::Instant::now();
        handle.stop().await;
        assert!(stop_started.elapsed() < Duration::from_secs(2));
        let resp = req_task.await.unwrap().unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);

        mock_srv.abort();
        let _ = std::fs::remove_dir_all(&pdir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn failover_continues_when_429_or_500_error_body_is_oversized_or_truncated() {
        let valid_jwt = make_jwt(Utc::now().timestamp() + 3600);
        let mock_app = Router::new().route(
            "/backend-api/codex/responses",
            post(|headers: HeaderMap, Json(body): Json<Value>| async move {
                let auth = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                if auth.contains("tok_slot1") {
                    if body["input"] == "oversized-429" {
                        let huge_chunks = (0..270).map(|_| {
                            Ok::<Bytes, std::io::Error>(Bytes::from_static(&[b'r'; 65_536]))
                        });
                        return (
                            StatusCode::TOO_MANY_REQUESTS,
                            [("retry-after", "12")],
                            Body::from_stream(futures_util::stream::iter(huge_chunks)),
                        )
                            .into_response();
                    }
                    if body["input"] == "truncated-500" {
                        let trunc_stream = futures_util::stream::unfold(0u8, |step| async move {
                            match step {
                                0 => Some((Ok(Bytes::from_static(b"{\"error\":")), 1)),
                                1 => {
                                    tokio::time::sleep(Duration::from_millis(20)).await;
                                    Some((
                                        Err(std::io::Error::new(
                                            std::io::ErrorKind::ConnectionReset,
                                            "truncated",
                                        )),
                                        2,
                                    ))
                                }
                                _ => None,
                            }
                        });
                        return (StatusCode::INTERNAL_SERVER_ERROR, Body::from_stream(trunc_stream))
                            .into_response();
                    }
                }
                let ok_sse = concat!(
                    "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Recovered slot 2\"}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"r2\",\"output\":[],\"usage\":{\"input_tokens\":10,\"cached_input_tokens\":0,\"output_tokens\":5}}}\n\n",
                    "data: [DONE]\n\n"
                );
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "text/event-stream")],
                    ok_sse,
                )
                    .into_response()
            }),
        );

        let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = mock_listener.local_addr().unwrap().port();
        let mock_srv = tokio::spawn(async move {
            let _ = axum::serve(mock_listener, mock_app).await;
        });

        let endpoints = crate::runtime::EndpointConfig {
            codex_responses_url: format!("http://127.0.0.1:{mock_port}/backend-api/codex/responses"),
            ..Default::default()
        };
        let secret = "aisw_OversizedFailover12345678";
        let slots = vec![
            make_slot("cdx_1", "Slot 1", 1, 90.0),
            make_slot("cdx_2", "Slot 2", 2, 80.0),
        ];
        let (dir, store, runtime, sink, port, mut handle) =
            spawn_proxy_with_endpoints("oversized-infer", slots, secret, endpoints).await;
        write_auth(
            &store.account_dir(&ToolId::Codex, "cdx_1").unwrap(),
            &format!("tok_slot1_{valid_jwt}"),
            "rt_1",
            "2026-12-16T00:00:00Z",
        );
        write_auth(
            &store.account_dir(&ToolId::Codex, "cdx_2").unwrap(),
            &format!("tok_slot2_{valid_jwt}"),
            "rt_2",
            "2026-12-16T00:00:00Z",
        );

        let client = reqwest::Client::new();

        // 1. 429 with >16MB error body -> cooldown slot 1, emit auto-switched, succeed on slot 2
        let r1 = client
            .post(format!("http://127.0.0.1:{port}/v1/responses"))
            .bearer_auth(secret)
            .json(&json!({"model": "gpt-5.4", "input": "oversized-429", "stream": false}))
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        let j1: Value = r1.json().await.unwrap();
        assert_eq!(j1["output"][0]["content"][0]["text"], "Recovered slot 2");
        assert!(runtime.cooldowns.lock().unwrap().contains_key("cdx_1"));
        assert_eq!(runtime.serving_id().as_deref(), Some("cdx_2"));
        {
            let failovers = sink.failovers.lock().unwrap();
            assert_eq!(failovers.len(), 1);
            assert_eq!(failovers[0].from_account_id, "cdx_1");
            assert_eq!(failovers[0].to_account_id.as_deref(), Some("cdx_2"));
            assert_eq!(failovers[0].reason, FailoverReason::RateLimit429);
        }

        // 2. 500 with truncated chunked error body -> cooldown slot 1, emit auto-switched, succeed on slot 2
        runtime.cooldowns.lock().unwrap().clear();
        runtime.set_serving_id(Some("cdx_1".into()));
        sink.failovers.lock().unwrap().clear();

        let r2 = client
            .post(format!("http://127.0.0.1:{port}/v1/responses"))
            .bearer_auth(secret)
            .json(&json!({"model": "gpt-5.4", "input": "truncated-500", "stream": false}))
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        let j2: Value = r2.json().await.unwrap();
        assert_eq!(j2["output"][0]["content"][0]["text"], "Recovered slot 2");
        assert!(runtime.cooldowns.lock().unwrap().contains_key("cdx_1"));
        assert_eq!(runtime.serving_id().as_deref(), Some("cdx_2"));
        {
            let failovers = sink.failovers.lock().unwrap();
            assert_eq!(failovers.len(), 1);
            assert_eq!(failovers[0].from_account_id, "cdx_1");
            assert_eq!(failovers[0].to_account_id.as_deref(), Some("cdx_2"));
            assert_eq!(failovers[0].reason, FailoverReason::Upstream5xx);
        }

        handle.stop().await;
        mock_srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wham_401_needs_login_with_oversized_error_body_persists_needs_login_and_retries_slot2() {
        let valid_jwt = make_jwt(Utc::now().timestamp() + 3600);
        let mock_app = Router::new()
            .route(
                "/backend-api/wham/usage",
                get(|headers: HeaderMap| async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    if auth.contains("tok_wham1") {
                        let huge_chunks = (0..270).map(|_| {
                            Ok::<Bytes, std::io::Error>(Bytes::from_static(&[b'u'; 65_536]))
                        });
                        return (
                            StatusCode::UNAUTHORIZED,
                            Body::from_stream(futures_util::stream::iter(huge_chunks)),
                        )
                            .into_response();
                    }
                    (StatusCode::OK, Json(json!({"plan_type": "pro"}))).into_response()
                }),
            )
            .route(
                "/oauth/token",
                post(|| async {
                    (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"error": "invalid_grant"})),
                    )
                }),
            );

        let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = mock_listener.local_addr().unwrap().port();
        let mock_srv = tokio::spawn(async move {
            let _ = axum::serve(mock_listener, mock_app).await;
        });

        let endpoints = crate::runtime::EndpointConfig {
            wham_usage_url: format!("http://127.0.0.1:{mock_port}/backend-api/wham/usage"),
            oauth_token_url: format!("http://127.0.0.1:{mock_port}/oauth/token"),
            allow_test_oauth_origin: true,
            ..Default::default()
        };
        let secret = "aisw_WhamOversizedSecret123456";
        let slots = vec![
            make_slot("cdx_1", "Slot 1", 1, 90.0),
            make_slot("cdx_2", "Slot 2", 2, 80.0),
        ];
        let (dir, store, runtime, sink, port, mut handle) =
            spawn_proxy_with_endpoints("oversized-wham", slots, secret, endpoints).await;
        write_auth(
            &store.account_dir(&ToolId::Codex, "cdx_1").unwrap(),
            &format!("tok_wham1_{valid_jwt}"),
            "rt_1",
            "2026-12-16T00:00:00Z",
        );
        write_auth(
            &store.account_dir(&ToolId::Codex, "cdx_2").unwrap(),
            &format!("tok_wham2_{valid_jwt}"),
            "rt_2",
            "2026-12-16T00:00:00Z",
        );

        let client = reqwest::Client::new();
        let resp = client
            .get(format!("http://127.0.0.1:{port}/backend-api/wham/usage"))
            .bearer_auth(secret)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get("x-aisw-slot-id").unwrap(), "cdx_2");

        let saved = store.load_state_resilient().unwrap().state;
        assert_eq!(
            saved
                .codex_accounts
                .iter()
                .find(|a| a.id == "cdx_1")
                .unwrap()
                .state,
            AccountState::NeedsLogin
        );
        assert_eq!(runtime.serving_id().as_deref(), Some("cdx_2"));
        {
            let failovers = sink.failovers.lock().unwrap();
            assert_eq!(failovers.len(), 1);
            assert_eq!(failovers[0].from_account_id, "cdx_1");
            assert_eq!(failovers[0].to_account_id.as_deref(), Some("cdx_2"));
            assert_eq!(failovers[0].reason, FailoverReason::Auth401);
        }

        handle.stop().await;
        mock_srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn zstd_decompress_bounded_enforces_window_log_max_and_reads_ram_health() {
        let small = serde_json::json!({"model":"gpt-5.4","input":"hello"}).to_string();
        let compressed_small = zstd::stream::encode_all(small.as_bytes(), 3).unwrap();
        let limit = 2 * 1024 * 1024;
        let decoded = decompress_bounded(&compressed_small, BodyEncoding::Zstd, limit).unwrap();
        assert_eq!(decoded, small.as_bytes());

        // Frame requesting a 16 MiB window (windowLog = 24) must be rejected under a 2 MiB limit (windowLog <= 21).
        let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
        encoder.window_log(24).unwrap();
        std::io::Write::write_all(&mut encoder, small.as_bytes()).unwrap();
        let huge_window_frame = encoder.finish().unwrap();
        let err = decompress_bounded(&huge_window_frame, BodyEncoding::Zstd, limit).unwrap_err();
        assert_eq!(err.code, ErrorCode::ErrValidation);

        let slots = vec![make_slot("cdx_1", "Slot 1", 1, 90.0)];
        let (dir, _store, runtime, _sink, port, mut handle) =
            spawn_proxy("ram-health", slots, "aisw_HealthRamSecret123456", limit as u64).await;
        // Corrupt on-disk state.json to prove GET /health reads cached RAM without disk I/O.
        std::fs::write(dir.join("state.json"), b"{not-json").unwrap();
        runtime.enabled_pool_count.store(3, Ordering::Release);
        let client = reqwest::Client::new();
        let health: ProxyHealthResponse = client
            .get(format!("http://127.0.0.1:{port}/health"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(health.ok);
        assert_eq!(health.enabled_pool_count, 3);
        assert_eq!(health.serving_account_id.as_deref(), Some("cdx_1"));
        handle.stop().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn lan_security_gate_enforces_multi_key_host_and_cors_and_binds_all_interfaces() {
        let dir = std::env::temp_dir().join(format!("aisw-proxy-lan-gate-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let mut state = StoredState::default();
        state.proxy_config.allow_lan = true;
        store.save_state(&state).unwrap();

        let listener = ProxyServerHandle::bind_for_mode(0, true).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let primary = format!("aisw_{}", "Aa11Bb22Cc33Dd44Ee55Ff66Gg77Hh88");
        let extra = format!("aisw_{}", "Zz99Yy88Xx77Ww66Vv55Uu44Tt33Ss22");
        let runtime = Arc::new(ProxyRuntimeState::from_stored(&state, primary.clone()));
        let lan_ip = Ipv4Addr::new(192, 168, 88, 99);
        runtime.set_lan_state_force(true, port, vec![lan_ip], Some(std::time::Instant::now()));
        runtime.set_running_keys(
            primary.clone(),
            sha256_secret(&primary),
            vec![("pkey_a1b2c3d4".to_string(), sha256_secret(&extra))],
        );
        runtime.set_status(ProxyServerState::Running, None);

        let sink = Arc::new(TestSink::default());
        let store_dir = dir.clone();
        let router_state = ProxyRouterState::new(
            store,
            Arc::clone(&runtime),
            Arc::new(AppLocks::default()),
            sink,
        )
        .unwrap();
        let mut handle = ProxyServerHandle::spawn_with_listener(listener, router_state.clone());
        assert!(handle.owns_listener(port, true));
        assert!(!handle.owns_listener(port, false));

        let client = reqwest::Client::new();
        // Loopback GET /health remains key-free even when allow_lan == true.
        let health_ok = client
            .get(format!("http://127.0.0.1:{port}/health"))
            .send()
            .await
            .unwrap();
        assert_eq!(health_ok.status(), StatusCode::OK);

        // Both Primary Key and enabled Extra Key authenticate and record extra_key_last_used.
        let primary_models = client
            .get(format!("http://127.0.0.1:{port}/v1/models"))
            .bearer_auth(&primary)
            .send()
            .await
            .unwrap();
        assert_eq!(primary_models.status(), StatusCode::OK);
        assert!(runtime.extra_key_last_used.lock().unwrap().is_empty());

        let extra_models = client
            .get(format!("http://127.0.0.1:{port}/v1/models"))
            .header("x-api-key", &extra)
            .header("Host", format!("{lan_ip}:{port}"))
            .send()
            .await
            .unwrap();
        assert_eq!(extra_models.status(), StatusCode::OK);
        assert!(extra_models
            .headers()
            .get("access-control-allow-origin")
            .is_none());
        assert!(runtime
            .extra_key_last_used
            .lock()
            .unwrap()
            .contains_key("pkey_a1b2c3d4"));

        // Unknown route with wrong key returns 401 BEFORE 404 fallback.
        let unauth_unknown = client
            .get(format!("http://127.0.0.1:{port}/unknown/route"))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_unknown.status(), StatusCode::UNAUTHORIZED);

        // Authenticated unknown route returns 404.
        let auth_unknown = client
            .get(format!("http://127.0.0.1:{port}/unknown/route"))
            .bearer_auth(&extra)
            .send()
            .await
            .unwrap();
        assert_eq!(auth_unknown.status(), StatusCode::NOT_FOUND);

        // Removing extra key hash from RAM immediately revokes it (401).
        runtime.remove_extra_key_hash("pkey_a1b2c3d4");
        let revoked = client
            .get(format!("http://127.0.0.1:{port}/v1/models"))
            .bearer_auth(&extra)
            .send()
            .await
            .unwrap();
        assert_eq!(revoked.status(), StatusCode::UNAUTHORIZED);

        // Verify RFC1918 & Host parsing helpers directly.
        assert_eq!(
            parse_rfc1918_host_with_port(&format!("10.1.2.3:{port}"), port),
            Some(Ipv4Addr::new(10, 1, 2, 3))
        );
        assert_eq!(
            parse_rfc1918_host_with_port(&format!("169.254.1.1:{port}"), port),
            None
        );
        assert_eq!(
            parse_rfc1918_host_with_port(&format!("evil.local:{port}"), port),
            None
        );
        assert_eq!(
            parse_rfc1918_host_with_port(&format!("192.168.1.5:+{port}"), port),
            None
        );
        assert_eq!(
            parse_rfc1918_host_with_port(&format!("192.168.1.5:0{port}"), port),
            None
        );

        // Non-loopback peer IP gate checks: RFC 1918 + ::ffff:RFC1918 allowed; spoofing X-Forwarded-For,
        // link-local, CGNAT, public IPv4, pure IPv6 rejected; LAN /health requires key; 31st failure -> 429.
        let mut valid_headers = HeaderMap::new();
        valid_headers.insert(header::HOST, HeaderValue::from_str(&format!("{lan_ip}:{port}")).unwrap());
        let mut unauth_headers = valid_headers.clone();
        unauth_headers.insert("x-forwarded-for", HeaderValue::from_static("127.0.0.1"));

        // Non-loopback GET /health WITHOUT API key must be rejected (401)!
        let lan_peer: SocketAddr = "192.168.88.50:41234".parse().unwrap();
        let health_no_key = enforce_proxy_security_gate(
            lan_peer,
            &router_state,
            &Method::GET,
            "/health",
            &unauth_headers,
        )
        .await
        .unwrap();
        assert_eq!(health_no_key.status(), StatusCode::UNAUTHORIZED);

        // IPv4-mapped IPv6 peer with Primary Key passes LAN /health.
        let mut authed_headers = valid_headers.clone();
        authed_headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {primary}")).unwrap(),
        );
        let mapped_lan_peer: SocketAddr = "[::ffff:10.0.0.8]:50000".parse().unwrap();
        assert!(enforce_proxy_security_gate(
            mapped_lan_peer,
            &router_state,
            &Method::GET,
            "/health",
            &authed_headers,
        )
        .await
        .is_none());

        // Rejected peer IPs even with X-Forwarded-For: 127.0.0.1 and valid API key:
        for bad_peer in [
            "169.254.1.5:1000",
            "100.64.1.1:1000",
            "8.8.8.8:1000",
            "[::1]:1000",
        ] {
            let mut spoofed = authed_headers.clone();
            spoofed.insert("x-forwarded-for", HeaderValue::from_static("127.0.0.1"));
            let resp = enforce_proxy_security_gate(
                bad_peer.parse().unwrap(),
                &router_state,
                &Method::GET,
                "/v1/models",
                &spoofed,
            )
            .await
            .unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "bad_peer={bad_peer}");
        }

        // Rate limiter across middleware boundary: 30 bad attempts -> 401, 31st -> 429 + Retry-After.
        let brute_peer: SocketAddr = "172.16.5.4:22222".parse().unwrap();
        let mut bad_auth_headers = valid_headers.clone();
        bad_auth_headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer wrong"));
        for _ in 0..30 {
            let r = enforce_proxy_security_gate(
                brute_peer,
                &router_state,
                &Method::GET,
                "/v1/models",
                &bad_auth_headers,
            )
            .await
            .unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        }
        let blocked = enforce_proxy_security_gate(
            brute_peer,
            &router_state,
            &Method::GET,
            "/v1/models",
            &authed_headers,
        )
        .await
        .unwrap();
        assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(blocked.headers().get(header::RETRY_AFTER).is_some());

        // Loopback GET /health remains exempt even without key despite LAN brute-force lock.
        let loopback_peer: SocketAddr = "127.0.0.1:51000".parse().unwrap();
        assert!(enforce_proxy_security_gate(
            loopback_peer,
            &router_state,
            &Method::GET,
            "/health",
            &unauth_headers,
        )
        .await
        .is_none());

        // Non-loopback peer is rejected when allow_lan is disabled.
        runtime.set_lan_state_force(false, port, Vec::new(), None);
        let rejected_when_off = enforce_proxy_security_gate(
            "10.0.0.8:51000".parse().unwrap(),
            &router_state,
            &Method::GET,
            "/v1/models",
            &authed_headers,
        )
        .await
        .unwrap();
        assert_eq!(rejected_when_off.status(), StatusCode::UNAUTHORIZED);

        handle.stop().await;
        let _ = std::fs::remove_dir_all(&store_dir);
    }

    #[tokio::test]
    async fn bind_for_mode_enforces_exclusive_port_ownership_between_lan_and_loopback() {
        // 1. Hold 0.0.0.0:{port} via bind_for_mode -> foreign 127.0.0.1:{port} bind must fail on Windows.
        // Unix std::net::TcpListener::bind sets SO_REUSEADDR, allowing more-specific 127.0.0.1 beside 0.0.0.0 on Darwin.
        #[cfg(windows)]
        {
            let lan_listener = ProxyServerHandle::bind_for_mode(0, true).await.unwrap();
            let lan_port = lan_listener.local_addr().unwrap().port();
            assert!(
                std::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], lan_port))).is_err(),
                "SO_EXCLUSIVEADDRUSE on 0.0.0.0:{lan_port} must block co-binding 127.0.0.1:{lan_port}"
            );
            drop(lan_listener);
        }

        // 2. Hold 127.0.0.1:{port} via bind_for_mode -> foreign 127.0.0.1:{port} and exclusive 0.0.0.0:{port} must fail.
        let lb_listener = ProxyServerHandle::bind_for_mode(0, false).await.unwrap();
        let lb_port = lb_listener.local_addr().unwrap().port();
        assert!(
            std::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], lb_port))).is_err(),
            "SO_EXCLUSIVEADDRUSE on 127.0.0.1:{lb_port} must block co-binding 127.0.0.1:{lb_port}"
        );
        let err_exclusive_lan = ProxyServerHandle::bind_for_mode(lb_port, true)
            .await
            .unwrap_err();
        assert_eq!(err_exclusive_lan.code, ErrorCode::ErrConflict);
        drop(lb_listener);

        // 3. Reverse: foreign 127.0.0.1:{port} occupied first -> bind_for_mode(port, true) returns ErrConflict.
        let foreign = std::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let conflict_port = foreign.local_addr().unwrap().port();
        let err = ProxyServerHandle::bind_for_mode(conflict_port, true)
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ErrConflict);
        drop(foreign);
    }

    #[tokio::test]
    async fn slowloris_header_timeout_and_non_loopback_conn_cap_preserve_loopback() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        // 1. Unit test ConnectionLimiter isolation, per-IP cap, IPv4-mapped IPv6 equivalence, and Drop cleanup.
        let limiter = ConnectionLimiter::new(ProxyServerLimits {
            max_loopback: 1,
            max_non_loopback: 3,
            max_non_loopback_per_ip: 2,
            header_read_timeout: Duration::from_secs(1),
        });
        let lan1_v4: SocketAddr = "192.168.1.10:1001".parse().unwrap();
        let lan1_v6_mapped: SocketAddr = "[::ffff:192.168.1.10]:1002".parse().unwrap();
        let lan1_third: SocketAddr = "192.168.1.10:1003".parse().unwrap();
        let lan2: SocketAddr = "10.0.0.20:2001".parse().unwrap();
        let lan3: SocketAddr = "172.16.0.30:3001".parse().unwrap();

        let p1 = limiter.try_acquire(lan1_v4).unwrap();
        let p2 = limiter.try_acquire(lan1_v6_mapped).unwrap();
        assert!(
            limiter.try_acquire(lan1_third).is_none(),
            "per-IP cap must reject 3rd concurrent socket from same LAN peer (including ::ffff:)"
        );
        let p3 = limiter.try_acquire(lan2).unwrap();
        assert!(
            limiter.try_acquire(lan3).is_none(),
            "global non-loopback cap must reject 4th LAN connection"
        );
        // Loopback still acquires cleanly from its isolated pool while LAN pool is 100% saturated!
        let lb = limiter
            .try_acquire("127.0.0.1:4001".parse().unwrap())
            .unwrap();
        assert!(limiter.try_acquire("127.0.0.1:4002".parse().unwrap()).is_none());
        drop(p1);
        drop(p2);
        drop(p3);
        drop(lb);
        assert!(limiter.inner.lock().unwrap().non_loopback_per_ip.is_empty());
        assert!(limiter.try_acquire(lan3).is_some());

        // 2. Live HTTP/1 Slowloris timeout closes incomplete header connection quickly without starving /health.
        let store_dir = std::env::temp_dir().join(format!("aisw-slowloris-{}", Uuid::new_v4()));
        let store = Store::for_test(store_dir.clone()).unwrap();
        let mut st = StoredState::default();
        let listener = ProxyServerHandle::bind_loopback(0).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        st.proxy_config.port = port;
        let runtime = Arc::new(ProxyRuntimeState::from_stored(&st, "aisw_test".into()));
        runtime.set_running_keys("aisw_test".into(), sha256_secret("aisw_test"), vec![]);
        runtime.set_lan_state_force(false, port, Vec::new(), None);
        runtime.set_status(ProxyServerState::Running, None);
        let router_state = ProxyRouterState::new(
            store,
            Arc::clone(&runtime),
            Arc::new(AppLocks::default()),
            Arc::new(crate::models::NoopEventSink),
        )
        .unwrap();
        let mut handle = ProxyServerHandle::spawn_with_listener_limits(
            listener,
            router_state,
            ProxyServerLimits {
                max_loopback: 16,
                max_non_loopback: 8,
                max_non_loopback_per_ip: 4,
                header_read_timeout: Duration::from_millis(250),
            },
        );

        let mut slow_sock = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        slow_sock
            .write_all(b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1")
            .await
            .unwrap();

        // /health on loopback works immediately while slowloris socket sits open
        let client = reqwest::Client::new();
        let health_resp = client
            .get(format!("http://127.0.0.1:{port}/health"))
            .send()
            .await
            .unwrap();
        assert_eq!(health_resp.status(), reqwest::StatusCode::OK);

        // Slowloris socket must be closed by server within 2s (well above 250ms header timeout)
        let mut buf = [0u8; 64];
        let eof_res = tokio::time::timeout(Duration::from_secs(2), slow_sock.read(&mut buf))
            .await
            .expect("server should close Slowloris socket on header timeout");
        assert_eq!(eof_res.unwrap(), 0);

        handle.stop().await;
        let _ = std::fs::remove_dir_all(&store_dir);
    }

    #[tokio::test]
    async fn lan_security_gate_rejections_send_connection_close_and_atomic_burst_rate_limit() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let store_dir =
            std::env::temp_dir().join(format!("aisw-conn-close-burst-{}", Uuid::new_v4()));
        let store = Store::for_test(store_dir.clone()).unwrap();
        let mut st = StoredState::default();
        let listener = ProxyServerHandle::bind_loopback(0).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        st.proxy_config.port = port;
        let runtime = Arc::new(ProxyRuntimeState::from_stored(&st, "aisw_valid".into()));
        runtime.set_running_keys("aisw_valid".into(), sha256_secret("aisw_valid"), vec![]);
        let lan_host_ip: Ipv4Addr = "192.168.100.1".parse().unwrap();
        runtime.set_lan_state_force(true, port, vec![lan_host_ip], None);
        runtime.set_status(ProxyServerState::Running, None);
        let router_state = ProxyRouterState::new(
            store,
            Arc::clone(&runtime),
            Arc::new(AppLocks::default()),
            Arc::new(crate::models::NoopEventSink),
        )
        .unwrap();
        let router = build_router(router_state.clone());

        // 1. Live HTTP/1 401 rejection sends `Connection: close` and closes socket immediately.
        let mut handle = ProxyServerHandle::spawn_with_listener_limits(
            listener,
            router_state,
            ProxyServerLimits {
                max_loopback: 16,
                max_non_loopback: 64,
                max_non_loopback_per_ip: MAX_NON_LOOPBACK_PER_IP_CONNECTIONS,
                header_read_timeout: Duration::from_secs(10),
            },
        );
        let mut sock = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let req_raw = format!(
            "GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer invalid\r\n\r\n"
        );
        sock.write_all(req_raw.as_bytes()).await.unwrap();
        let mut resp_bytes = Vec::new();
        let read_res = tokio::time::timeout(Duration::from_secs(2), sock.read_to_end(&mut resp_bytes))
            .await
            .expect("401 rejection must close TCP connection without waiting for header timeout");
        assert!(read_res.is_ok());
        let resp_text = String::from_utf8_lossy(&resp_bytes);
        assert!(resp_text.starts_with("HTTP/1.1 401 "), "got: {resp_text}");
        assert!(
            resp_text.to_ascii_lowercase().contains("\r\nconnection: close\r\n"),
            "missing Connection: close on 401 response: {resp_text}"
        );
        handle.stop().await;

        // 2. Bounded-pool concurrent burst (40 bad requests, <= 4 concurrent <= 8 per-IP cap) yields <= 30x401 and >= 10x429, all with Connection: close.
        let lan_peer: SocketAddr = "192.168.100.50:40000".parse().unwrap();
        let sem = Arc::new(tokio::sync::Semaphore::new(4));
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..40 {
            let r = router.clone();
            let s = Arc::clone(&sem);
            tasks.spawn(async move {
                let _permit = s.acquire_owned().await.unwrap();
                let mut req = axum::http::Request::builder()
                    .method("GET")
                    .uri("/v1/models")
                    .header(header::HOST, format!("{lan_host_ip}:{port}"))
                    .header(header::AUTHORIZATION, "Bearer invalid")
                    .body(Body::empty())
                    .unwrap();
                req.extensions_mut().insert(ConnectInfo(lan_peer));
                r.oneshot(req).await.unwrap()
            });
        }
        let mut count_401 = 0usize;
        let mut count_429 = 0usize;
        while let Some(res) = tasks.join_next().await {
            let resp = res.unwrap();
            assert_eq!(
                resp.headers()
                    .get(header::CONNECTION)
                    .and_then(|v| v.to_str().ok()),
                Some("close"),
                "security gate rejection must carry Connection: close"
            );
            match resp.status() {
                StatusCode::UNAUTHORIZED => count_401 += 1,
                StatusCode::TOO_MANY_REQUESTS => {
                    let retry_after: u64 = resp
                        .headers()
                        .get(header::RETRY_AFTER)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    assert!((1..=60).contains(&retry_after));
                    count_429 += 1;
                }
                other => panic!("unexpected status in burst test: {other}"),
            }
        }
        assert!(count_401 <= 30, "expected <= 30x401, got {count_401}");
        assert!(count_429 >= 10, "expected >= 10x429, got {count_429}");
        assert_eq!(count_401 + count_429, 40);

        // 3. Per-IP Slowloris cap drops the 9th concurrent socket while loopback stays unaffected.
        let limiter = ConnectionLimiter::new(ProxyServerLimits::default());
        let mut permits = Vec::new();
        for i in 0..MAX_NON_LOOPBACK_PER_IP_CONNECTIONS {
            let peer: SocketAddr = format!("192.168.100.60:{}", 50_000 + i).parse().unwrap();
            permits.push(limiter.try_acquire(peer).expect("within per-IP cap"));
        }
        assert!(
            limiter
                .try_acquire("192.168.100.60:59999".parse().unwrap())
                .is_none(),
            "9th concurrent socket from same LAN IP must be rejected"
        );
        assert!(
            limiter
                .try_acquire("127.0.0.1:59999".parse().unwrap())
                .is_some(),
            "loopback must stay unaffected when a LAN IP hits its cap"
        );
        drop(permits);
        let _ = std::fs::remove_dir_all(&store_dir);
    }
}

