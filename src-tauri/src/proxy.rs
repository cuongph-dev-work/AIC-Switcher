pub use crate::runtime::ProxyRuntimeState;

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
    build_app_snapshot, eligible_codex_accounts, resolve_codex_config_dir, AppLocks,
};
use crate::store::{Store, StoredState};
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use flate2::read::GzDecoder;
use zstd::stream::read::Decoder as ZstdDecoder;
use futures_util::StreamExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const DEFAULT_FALLBACK_MODELS: &[&str] = &[
    "gpt-5.3-codex",
    "gpt-5.2-codex",
    "gpt-5.1-codex",
    "gpt-5-codex",
    "gpt-5.4",
];

const MAX_NON_STREAM_BUFFER_BYTES: usize = 67_108_864; // 64 MB

#[derive(Clone)]
pub struct ProxyRouterState {
    pub store: Store,
    pub runtime: Arc<ProxyRuntimeState>,
    pub locks: Arc<AppLocks>,
    pub sink: Arc<dyn AppEventSink>,
    pub client: reqwest::Client,
    pub wham_client: reqwest::Client,
}

impl ProxyRouterState {
    pub fn new(
        store: Store,
        runtime: Arc<ProxyRuntimeState>,
        locks: Arc<AppLocks>,
        sink: Arc<dyn AppEventSink>,
    ) -> Self {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(15))
            .read_timeout(Duration::from_secs(300))
            .pool_idle_timeout(Duration::from_secs(90))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let wham_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(15))
            .pool_idle_timeout(Duration::from_secs(60))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            store,
            runtime,
            locks,
            sink,
            client,
            wham_client,
        }
    }
}

pub struct ProxyServerHandle {
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<tokio::task::JoinHandle<()>>,
}

impl ProxyServerHandle {
    pub async fn bind_loopback(port: u16) -> Result<TcpListener, ErrorPayload> {
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        TcpListener::bind(addr).await.map_err(|_| {
            ErrorPayload::new(
                ErrorCode::ErrConflict,
                format!("Cổng {port} đang được tiến trình khác sử dụng. Hãy chọn cổng khác trong Settings."),
            )
        })
    }

    pub fn spawn_with_listener(listener: TcpListener, state: ProxyRouterState) -> Self {
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let router = build_router(state);
        let join_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
        });
        Self {
            shutdown_tx: Some(shutdown_tx),
            join_handle: Some(join_handle),
        }
    }

    pub async fn stop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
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
            check_host_middleware,
        ))
        .with_state(state)
}

fn openai_error_response(code: ErrorCode, message: impl Into<String>) -> Response {
    let status = StatusCode::from_u16(code.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let payload = ErrorPayload::new(code, message);
    (status, Json(payload.to_openai_error_json())).into_response()
}

async fn not_found_handler() -> Response {
    openai_error_response(ErrorCode::ErrNotFound, "Route not found")
}

async fn check_host_middleware(
    State(state): State<ProxyRouterState>,
    req: Request,
    next: Next,
) -> Response {
    let hosts: Vec<_> = req.headers().get_all(header::HOST).iter().collect();
    if hosts.len() != 1 {
        return openai_error_response(ErrorCode::ErrUnauthorized, "Invalid or missing Host header");
    }
    let Ok(host_str) = hosts[0].to_str() else {
        return openai_error_response(ErrorCode::ErrUnauthorized, "Invalid Host header");
    };
    let port = state.runtime.port.load(Ordering::Acquire);
    let expected_ip = format!("127.0.0.1:{port}");
    let expected_localhost = format!("localhost:{port}");
    if host_str != expected_ip && !host_str.eq_ignore_ascii_case(&expected_localhost) {
        return openai_error_response(
            ErrorCode::ErrUnauthorized,
            "Host header must target loopback proxy port",
        );
    }
    next.run(req).await
}

fn verify_proxy_auth(runtime: &ProxyRuntimeState, headers: &HeaderMap) -> Result<(), ErrorPayload> {
    let auth_headers: Vec<_> = headers.get_all(header::AUTHORIZATION).iter().collect();
    let x_api_keys: Vec<_> = headers.get_all("x-api-key").iter().collect();
    if auth_headers.len() > 1 || x_api_keys.len() > 1 {
        return Err(ErrorPayload::new(
            ErrorCode::ErrUnauthorized,
            "Duplicate authentication headers are not allowed",
        ));
    }

    let expected_secret = runtime
        .api_key_secret
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if expected_secret.is_empty() {
        return Err(ErrorPayload::new(
            ErrorCode::ErrUnauthorized,
            "Proxy API key is not initialized",
        ));
    }

    if let Some(auth_val) = auth_headers.first() {
        let Ok(raw) = auth_val.to_str() else {
            return Err(ErrorPayload::new(
                ErrorCode::ErrUnauthorized,
                "Invalid Authorization header",
            ));
        };
        let Some(token) = raw.strip_prefix("Bearer ").map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(ErrorPayload::new(
                ErrorCode::ErrUnauthorized,
                "Authorization header must use Bearer scheme",
            ));
        };
        if bool::from(token.as_bytes().ct_eq(expected_secret.as_bytes())) {
            return Ok(());
        }
        return Err(ErrorPayload::new(
            ErrorCode::ErrUnauthorized,
            "Invalid Bearer token",
        ));
    }

    if let Some(key_val) = x_api_keys.first() {
        let Ok(raw) = key_val.to_str() else {
            return Err(ErrorPayload::new(
                ErrorCode::ErrUnauthorized,
                "Invalid x-api-key header",
            ));
        };
        let token = raw.trim();
        if !token.is_empty() && bool::from(token.as_bytes().ct_eq(expected_secret.as_bytes())) {
            return Ok(());
        }
    }

    Err(ErrorPayload::new(
        ErrorCode::ErrUnauthorized,
        "Missing or invalid API key",
    ))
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

    let max_take = (limit as u64).saturating_add(1);
    let mut out = Vec::new();
    let mut buf = [0u8; 16_384];

    match encoding {
        BodyEncoding::Gzip => {
            let decoder = GzDecoder::new(compressed);
            let mut limited = decoder.take(max_take);
            loop {
                match limited.read(&mut buf) {
                    Ok(0) => break,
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
                        return Err(ErrorPayload::new(
                            ErrorCode::ErrValidation,
                            "Invalid gzip request body",
                        ));
                    }
                }
            }
        }
        BodyEncoding::Zstd => {
            let decoder = ZstdDecoder::new(compressed).map_err(|_| {
                ErrorPayload::new(ErrorCode::ErrValidation, "Invalid zstd request body")
            })?;
            let mut limited = decoder.take(max_take);
            loop {
                match limited.read(&mut buf) {
                    Ok(0) => break,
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
                        return Err(ErrorPayload::new(
                            ErrorCode::ErrValidation,
                            "Invalid zstd request body",
                        ));
                    }
                }
            }
        }
        BodyEncoding::Identity => {}
    }

    Ok(out)
}

async fn read_and_decode_json_body(
    runtime: &ProxyRuntimeState,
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

    let mut stream = body.into_data_stream();
    let mut compressed = Vec::new();
    while let Some(chunk_res) = stream.next().await {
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
    let Ok(outcome) = state.store.load_state_resilient() else {
        return openai_error_response(ErrorCode::ErrUpstream, "Failed to load state");
    };
    let snapshot = build_app_snapshot(&outcome.state, &state.runtime, Vec::new());
    Json(ProxyHealthResponse {
        ok: snapshot.proxy_status.state == ProxyServerState::Running,
        state: snapshot.proxy_status.state,
        serving_account_id: snapshot.proxy_status.serving_account_id,
        enabled_pool_count: snapshot.enabled_pool_count,
        failover_remaining_pct: snapshot.proxy_config.failover_remaining_pct,
    })
    .into_response()
}

async fn models_handler(State(state): State<ProxyRouterState>, headers: HeaderMap) -> Response {
    if let Err(err) = verify_proxy_auth(&state.runtime, &headers) {
        return openai_error_response(err.code, err.message);
    }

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

pub fn extract_session_id(headers: &HeaderMap, body: &Value, raw_bytes: &[u8]) -> String {
    if let Some(pck) = body
        .get("prompt_cache_key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return pck.to_string();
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
            return val.to_string();
        }
    }
    if let Some(meta_sid) = body
        .pointer("/metadata/session_id")
        .or_else(|| body.pointer("/metadata/sessionId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return meta_sid.to_string();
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
        if role == "system" {
            let text = message_text_from_chat(&message);
            if !text.is_empty() {
                instructions.push(text);
            }
        } else if role == "tool" {
            input.push(json!({
                "type": "function_call_output",
                "call_id": message.get("tool_call_id").and_then(Value::as_str).unwrap_or(""),
                "output": message_text_from_chat(&message),
            }));
        } else {
            let text = message_text_from_chat(&message);
            if !text.is_empty() || message.get("tool_calls").is_none() {
                input.push(json!({
                    "role": if role == "assistant" { "assistant" } else { "user" },
                    "content": message.get("content").cloned().unwrap_or_else(|| Value::String(text)),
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
        if !object
            .get("instructions")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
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

fn parse_retry_after_seconds(headers: &reqwest::header::HeaderMap) -> u64 {
    headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(60)
        .clamp(1, 3600)
}

fn copy_safe_upstream_headers(src: &reqwest::header::HeaderMap) -> HeaderMap {
    let mut dst = HeaderMap::new();
    for (name, value) in src.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "trailers"
                | "transfer-encoding"
                | "upgrade"
                | "set-cookie"
                | "content-length"
                | "content-encoding"
                | "access-control-allow-origin"
                | "access-control-allow-credentials"
                | "access-control-allow-headers"
                | "access-control-allow-methods"
        ) {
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

fn persist_account_needs_login(state: &ProxyRouterState, account_id: &str) {
    let updated = state.store.update_state(|st| {
        if let Some(acc) = st.codex_accounts.iter_mut().find(|a| a.id == account_id) {
            acc.state = AccountState::NeedsLogin;
            Ok(Some(st.clone()))
        } else {
            Ok(None)
        }
    });
    if let Ok(Some(saved)) = updated {
        let snap = build_app_snapshot(&saved, &state.runtime, Vec::new());
        state.sink.emit_snapshot_changed(&snap);
        state.sink.rebuild_tray();
    }
}

fn emit_proxy_failover(
    state: &ProxyRouterState,
    stored: &StoredState,
    from_slot: &StoredCodexAccount,
    tried: &HashSet<String>,
    reason: FailoverReason,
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

    state.sink.emit_auto_switched(&FailoverEvent {
        from_account_id: from_slot.id.clone(),
        from_account_name: from_slot.name.clone(),
        to_account_id: next_slot.map(|a| a.id.clone()),
        to_account_name: next_slot.map(|a| a.name.clone()),
        reason,
        timestamp: now.to_rfc3339(),
    });
    let snap = build_app_snapshot(stored, &state.runtime, Vec::new());
    state.sink.emit_snapshot_changed(&snap);
    state.sink.rebuild_tray();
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
    recorded: bool,
}

impl UsageRecorder {
    fn new(
        store: Store,
        runtime: Arc<ProxyRuntimeState>,
        account_id: String,
        model: String,
    ) -> Self {
        Self {
            store,
            runtime,
            account_id,
            model,
            tokens: ApiUsageTokens::default(),
            recorded: false,
        }
    }

    fn observe_event(&mut self, event: &Value) {
        if let Some(usage) = event_usage_object(event) {
            merge_usage_tokens(&mut self.tokens, extract_usage_tokens_from_obj(usage));
        }
    }

    fn spawn_persist(&mut self) {
        if self.recorded {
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
            handle.spawn_blocking(move || {
                let _guard = guard;
                let _ = store.record_api_usage_entry(&account_id, &model, tokens, None);
            });
        } else {
            let _ = store.record_api_usage_entry(&account_id, &model, tokens, None);
        }
    }
}

impl Drop for UsageRecorder {
    fn drop(&mut self) {
        self.spawn_persist();
    }
}

fn parse_sse_json_line(line: &str) -> Option<Value> {
    let data = line.strip_prefix("data:")?.trim();
    if data.is_empty() || data == "[DONE]" {
        return None;
    }
    serde_json::from_str::<Value>(data).ok()
}

fn translate_responses_event_to_chat(value: &Value, model: &str) -> Vec<Value> {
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
                "model": model,
                "choices": [{"index": 0, "delta": {"content": delta_text}, "finish_reason": null}]
            })]
        }
        "response.output_item.added"
            if value.pointer("/item/type").and_then(Value::as_str) == Some("function_call") =>
        {
            vec![json!({
                "id": id,
                "object": "chat.completion.chunk",
                "created": now,
                "model": model,
                "choices": [{
                    "index": 0,
                    "delta": {
                        "tool_calls": [{
                            "index": value.get("output_index").and_then(Value::as_u64).unwrap_or(0),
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
            vec![json!({
                "id": id,
                "object": "chat.completion.chunk",
                "created": now,
                "model": model,
                "choices": [{
                    "index": 0,
                    "delta": {
                        "tool_calls": [{
                            "index": value.get("output_index").and_then(Value::as_u64).unwrap_or(0),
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
            let has_calls = value
                .pointer("/response/output")
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter()
                        .any(|i| i.get("type").and_then(Value::as_str) == Some("function_call"))
                });
            let mut chunk = json!({
                "id": id,
                "object": "chat.completion.chunk",
                "created": now,
                "model": model,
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

struct StreamSniffer {
    pending: Vec<u8>,
    client_protocol: ClientProtocol,
    model: String,
    recorder: UsageRecorder,
}

impl StreamSniffer {
    fn new(client_protocol: ClientProtocol, model: String, recorder: UsageRecorder) -> Self {
        Self {
            pending: Vec::new(),
            client_protocol,
            model,
            recorder,
        }
    }

    fn process_chunk(&mut self, chunk: &[u8]) -> Bytes {
        if self.client_protocol == ClientProtocol::OpenAiResponses {
            self.pending.extend_from_slice(chunk);
            let mut events = Vec::new();
            while let Some(nl) = self.pending.iter().position(|b| *b == b'\n') {
                let mut line = self.pending.drain(..=nl).collect::<Vec<_>>();
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                if let Some(val) = parse_sse_json_line(&String::from_utf8_lossy(&line)) {
                    events.push(val);
                }
            }
            for ev in &events {
                self.recorder.observe_event(ev);
            }
            return Bytes::copy_from_slice(chunk);
        }

        // OpenAiChat translation from upstream Responses SSE
        self.pending.extend_from_slice(chunk);
        let mut out = String::new();
        let mut events = Vec::new();
        while let Some(nl) = self.pending.iter().position(|b| *b == b'\n') {
            let mut line = self.pending.drain(..=nl).collect::<Vec<_>>();
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            let line_str = String::from_utf8_lossy(&line);
            if !line_str.starts_with("data:") {
                continue;
            }
            let data = line_str.trim_start_matches("data:").trim();
            if data == "[DONE]" {
                out.push_str("data: [DONE]\n\n");
                continue;
            }
            if let Ok(val) = serde_json::from_str::<Value>(data) {
                for translated in translate_responses_event_to_chat(&val, &self.model) {
                    out.push_str("data: ");
                    out.push_str(&translated.to_string());
                    out.push_str("\n\n");
                }
                events.push(val);
            }
        }
        for ev in &events {
            self.recorder.observe_event(ev);
        }
        Bytes::from(out)
    }

    fn flush_trailing(&mut self) -> Bytes {
        if self.pending.is_empty() {
            return Bytes::new();
        }
        let leftover = std::mem::take(&mut self.pending);
        let line = String::from_utf8_lossy(&leftover);
        if let Some(val) = parse_sse_json_line(line.trim()) {
            self.recorder.observe_event(&val);
            if self.client_protocol == ClientProtocol::OpenAiChat {
                let mut out = String::new();
                for translated in translate_responses_event_to_chat(&val, &self.model) {
                    out.push_str("data: ");
                    out.push_str(&translated.to_string());
                    out.push_str("\n\n");
                }
                return Bytes::from(out);
            }
        }
        Bytes::new()
    }
}

fn aggregate_sse_responses_json(body: &[u8]) -> Option<Value> {
    let text = String::from_utf8_lossy(body);
    let mut events = Vec::new();
    let mut saw_done = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(data) = trimmed.strip_prefix("data:").map(str::trim) {
            if data == "[DONE]" {
                saw_done = true;
                continue;
            }
            if let Ok(val) = serde_json::from_str::<Value>(data) {
                events.push(val);
            }
        }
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

async fn handle_codex_inference(
    state: ProxyRouterState,
    headers: HeaderMap,
    body: Body,
    protocol: ClientProtocol,
) -> Response {
    if let Err(err) = verify_proxy_auth(&state.runtime, &headers) {
        return openai_error_response(err.code, err.message);
    }
    let (raw_body, raw_bytes) = match read_and_decode_json_body(&state.runtime, &headers, body).await {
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

    let Ok(initial_outcome) = state.store.load_state_resilient() else {
        return openai_error_response(ErrorCode::ErrUpstream, "Failed to read account state");
    };
    let initial_eligible = eligible_codex_accounts(
        &initial_outcome.state,
        &state.runtime,
        &HashSet::new(),
        Utc::now(),
    );
    if initial_eligible.is_empty() {
        return openai_error_response(
            ErrorCode::ErrRateLimited,
            "No eligible Codex account available in pool",
        );
    }

    let max_distinct_slots = initial_eligible.len().min(3);
    let mut tried: HashSet<String> = HashSet::new();
    let mut last_upstream_error: Option<(StatusCode, HeaderMap, Bytes)> = None;

    for _attempt in 0..max_distinct_slots {
        let Ok(outcome) = state.store.load_state_resilient() else {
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

        let Ok(config_dir) = resolve_codex_config_dir(&state.store, &stored_state, &selected) else {
            continue;
        };

        // Pre-expiry refresh for isolated profiles
        if !selected.is_default && stored_state.settings.auto_refresh_codex_oauth {
            let pre_info = read_codex_auth_info(&config_dir);
            let now_ts = Utc::now().timestamp();
            let needs_pre = pre_info
                .as_ref()
                .and_then(|i| i.jwt_exp)
                .is_some_and(|exp| exp <= now_ts + TOKEN_PRE_EXPIRY_SKEW_SECS);
            if needs_pre {
                let refresh_res = run_isolated_refresh(
                    &state.store,
                    &state.runtime,
                    &state.locks,
                    state.sink.as_ref(),
                    IsolatedRefreshJob {
                        account_id: selected.id.clone(),
                        config_dir: config_dir.clone(),
                        is_default: selected.is_default,
                        reason: RefreshReason::PreExpiry,
                        known_last_refresh: pre_info.and_then(|i| i.last_refresh),
                    },
                )
                .await;
                match refresh_res.status {
                    IsolatedRefreshStatus::NeedsLogin => {
                        let latest = state
                            .store
                            .load_state_resilient()
                            .map(|o| o.state)
                            .unwrap_or(stored_state);
                        emit_proxy_failover(
                            &state,
                            &latest,
                            &selected,
                            &tried,
                            FailoverReason::Auth401,
                        );
                        continue;
                    }
                    IsolatedRefreshStatus::TransientError => {
                        state.runtime.set_cooldown(&selected.id, 60);
                        emit_proxy_failover(
                            &state,
                            &stored_state,
                            &selected,
                            &tried,
                            FailoverReason::NetworkError,
                        );
                        continue;
                    }
                    _ => {}
                }
            }
        }

        let mut retried_refresh = false;
        loop {
            let Some(auth) = read_codex_auth_info(&config_dir) else {
                persist_account_needs_login(&state, &selected.id);
                let latest = state
                    .store
                    .load_state_resilient()
                    .map(|o| o.state)
                    .unwrap_or(stored_state);
                emit_proxy_failover(&state, &latest, &selected, &tried, FailoverReason::Auth401);
                break;
            };
            let Some(access_token) = auth.access_token.clone() else {
                persist_account_needs_login(&state, &selected.id);
                let latest = state
                    .store
                    .load_state_resilient()
                    .map(|o| o.state)
                    .unwrap_or(stored_state);
                emit_proxy_failover(&state, &latest, &selected, &tried, FailoverReason::Auth401);
                break;
            };

            let mut req_builder = state
                .client
                .post(&state.runtime.endpoints.codex_responses_url)
                .bearer_auth(&access_token)
                .header(reqwest::header::ACCEPT, "text/event-stream")
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .header("originator", &originator)
                .header("OpenAI-Beta", &openai_beta)
                .header(reqwest::header::USER_AGENT, &user_agent);
            if let Some(ref sid) = fwd_session_id {
                req_builder = req_builder.header("session_id", sid);
            }
            if let Some(ref acct_id) = auth.account_id {
                req_builder = req_builder.header("ChatGPT-Account-Id", acct_id);
            }

            let resp = match req_builder.json(&upstream_body).send().await {
                Ok(r) => r,
                Err(_) => {
                    state.runtime.set_cooldown(&selected.id, 60);
                    emit_proxy_failover(
                        &state,
                        &stored_state,
                        &selected,
                        &tried,
                        FailoverReason::NetworkError,
                    );
                    break;
                }
            };

            let req_status = resp.status();
            let axum_status =
                StatusCode::from_u16(req_status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            let resp_headers = copy_safe_upstream_headers(resp.headers());

            if matches!(
                req_status.as_u16(),
                400 | 404 | 422
            ) {
                let err_body = resp.bytes().await.unwrap_or_default();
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
                            let err_body = resp.bytes().await.unwrap_or_default();
                            last_upstream_error = Some((axum_status, resp_headers, err_body));
                            state.runtime.set_cooldown(&selected.id, 60);
                            emit_proxy_failover(
                                &state,
                                &stored_state,
                                &selected,
                                &tried,
                                FailoverReason::NetworkError,
                            );
                            break;
                        }
                        IsolatedRefreshStatus::NeedsLogin | IsolatedRefreshStatus::SkippedDefault => {
                            let err_body = resp.bytes().await.unwrap_or_default();
                            last_upstream_error = Some((axum_status, resp_headers, err_body));
                            let latest = state
                                .store
                                .load_state_resilient()
                                .map(|o| o.state)
                                .unwrap_or(stored_state);
                            emit_proxy_failover(
                                &state,
                                &latest,
                                &selected,
                                &tried,
                                FailoverReason::Auth401,
                            );
                            break;
                        }
                    }
                }

                let err_body = resp.bytes().await.unwrap_or_default();
                last_upstream_error = Some((axum_status, resp_headers, err_body));
                persist_account_needs_login(&state, &selected.id);
                let latest = state
                    .store
                    .load_state_resilient()
                    .map(|o| o.state)
                    .unwrap_or(stored_state);
                emit_proxy_failover(&state, &latest, &selected, &tried, FailoverReason::Auth401);
                break;
            }

            if req_status == reqwest::StatusCode::TOO_MANY_REQUESTS || req_status.is_server_error() {
                let secs = if req_status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                    parse_retry_after_seconds(resp.headers())
                } else {
                    60
                };
                let reason = if req_status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                    FailoverReason::RateLimit429
                } else {
                    FailoverReason::Upstream5xx
                };
                let err_body = resp.bytes().await.unwrap_or_default();
                last_upstream_error = Some((axum_status, resp_headers, err_body));
                state.runtime.set_cooldown(&selected.id, secs);
                emit_proxy_failover(&state, &stored_state, &selected, &tried, reason);
                break;
            }

            if !req_status.is_success() {
                let err_body = resp.bytes().await.unwrap_or_default();
                return (axum_status, resp_headers, err_body).into_response();
            }

            // 200 OK
            state.runtime.clear_errored_and_cooldown(&selected.id);
            let prev_serving = state.runtime.serving_id();
            state
                .runtime
                .set_serving_id(Some(selected.id.clone()));
            state
                .runtime
                .record_last_used_ram(&selected.id, Utc::now().to_rfc3339());
            if prev_serving.as_deref() != Some(selected.id.as_str()) {
                let snap = build_app_snapshot(&stored_state, &state.runtime, Vec::new());
                state.sink.emit_snapshot_changed(&snap);
                state.sink.rebuild_tray();
            }

            let content_type = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();

            if client_wants_stream {
                let recorder = UsageRecorder::new(
                    state.store.clone(),
                    Arc::clone(&state.runtime),
                    selected.id.clone(),
                    model.clone(),
                );
                let sniffer = StreamSniffer::new(protocol, model.clone(), recorder);
                let mut upstream_stream = resp.bytes_stream();
                let first = loop {
                    match upstream_stream.next().await {
                        Some(Ok(c)) if c.is_empty() => continue,
                        Some(Ok(c)) => break Some(c),
                        Some(Err(_)) => {
                            state.runtime.set_cooldown(&selected.id, 60);
                            emit_proxy_failover(
                                &state,
                                &stored_state,
                                &selected,
                                &tried,
                                FailoverReason::NetworkError,
                            );
                            return openai_error_response(
                                ErrorCode::ErrUpstream,
                                "Upstream stream failed before first chunk",
                            );
                        }
                        None => break None,
                    }
                };

                let state_for_stream = state.clone();
                let stored_for_stream = stored_state.clone();
                let slot_for_stream = selected.clone();
                let tried_for_stream = tried.clone();
                let stream = futures_util::stream::unfold(
                    (upstream_stream, sniffer, first, false, false),
                    move |(mut upstream, mut sniffer, pending, failed, finished)| {
                        let st = state_for_stream.clone();
                        let stored_st = stored_for_stream.clone();
                        let slot = slot_for_stream.clone();
                        let tried_set = tried_for_stream.clone();
                        async move {
                            if failed || finished {
                                return None;
                            }
                            let next_item = match pending {
                                Some(chunk) => Some(Ok(chunk)),
                                None => upstream.next().await,
                            };
                            match next_item {
                                Some(Ok(chunk)) => {
                                    let out = sniffer.process_chunk(&chunk);
                                    Some((
                                        Ok::<Bytes, std::io::Error>(out),
                                        (upstream, sniffer, None, false, false),
                                    ))
                                }
                                Some(Err(_)) => {
                                    st.runtime.set_cooldown(&slot.id, 60);
                                    emit_proxy_failover(
                                        &st,
                                        &stored_st,
                                        &slot,
                                        &tried_set,
                                        FailoverReason::NetworkError,
                                    );
                                    None
                                }
                                None => {
                                    let tail = sniffer.flush_trailing();
                                    if tail.is_empty() {
                                        None
                                    } else {
                                        Some((
                                            Ok::<Bytes, std::io::Error>(tail),
                                            (upstream, sniffer, None, false, true),
                                        ))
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
            let mut upstream_stream = resp.bytes_stream();
            let mut collected = Vec::new();
            let mut stream_cut = false;
            while let Some(chunk_res) = upstream_stream.next().await {
                match chunk_res {
                    Ok(chunk) => {
                        if collected.len().saturating_add(chunk.len()) > MAX_NON_STREAM_BUFFER_BYTES
                        {
                            return openai_error_response(
                                ErrorCode::ErrUpstream,
                                "Upstream response exceeded 64 MB limit",
                            );
                        }
                        collected.extend_from_slice(&chunk);
                    }
                    Err(_) => {
                        stream_cut = true;
                        break;
                    }
                }
            }

            if stream_cut {
                state.runtime.set_cooldown(&selected.id, 60);
                emit_proxy_failover(
                    &state,
                    &stored_state,
                    &selected,
                    &tried,
                    FailoverReason::NetworkError,
                );
                break;
            }

            let head = String::from_utf8_lossy(&collected[..collected.len().min(64)]);
            let head_trimmed = head.trim_start();
            let looks_like_sse = content_type.contains("text/event-stream")
                || head_trimmed.starts_with("event:")
                || head_trimmed.starts_with("data:");

            let final_json = if looks_like_sse {
                match aggregate_sse_responses_json(&collected) {
                    Some(v) => v,
                    None => {
                        // Premature SSE termination before completion -> cooldown & failover
                        state.runtime.set_cooldown(&selected.id, 60);
                        emit_proxy_failover(
                            &state,
                            &stored_state,
                            &selected,
                            &tried,
                            FailoverReason::NetworkError,
                        );
                        break;
                    }
                }
            } else {
                match serde_json::from_slice::<Value>(&collected) {
                    Ok(v) => v,
                    Err(_) => {
                        state.runtime.set_cooldown(&selected.id, 60);
                        emit_proxy_failover(
                            &state,
                            &stored_state,
                            &selected,
                            &tried,
                            FailoverReason::NetworkError,
                        );
                        break;
                    }
                }
            };

            let mut recorder = UsageRecorder::new(
                state.store.clone(),
                Arc::clone(&state.runtime),
                selected.id.clone(),
                model.clone(),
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

    if let Some((status, resp_headers, err_body)) = last_upstream_error {
        return (status, resp_headers, err_body).into_response();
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

fn wham_candidate_slots(state: &StoredState, runtime: &ProxyRuntimeState) -> Vec<StoredCodexAccount> {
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
    if let Err(err) = verify_proxy_auth(&state.runtime, &headers) {
        return openai_error_response(err.code, err.message);
    }

    let Ok(outcome) = state.store.load_state_resilient() else {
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
        if !slot.is_default && stored_state.settings.auto_refresh_codex_oauth {
            let pre_info = read_codex_auth_info(&config_dir);
            let now_ts = Utc::now().timestamp();
            let needs_pre = pre_info
                .as_ref()
                .and_then(|i| i.jwt_exp)
                .is_some_and(|exp| exp <= now_ts + TOKEN_PRE_EXPIRY_SKEW_SECS);
            if needs_pre {
                let refresh_res = run_isolated_refresh(
                    &state.store,
                    &state.runtime,
                    &state.locks,
                    state.sink.as_ref(),
                    IsolatedRefreshJob {
                        account_id: slot.id.clone(),
                        config_dir: config_dir.clone(),
                        is_default: slot.is_default,
                        reason: RefreshReason::PreExpiry,
                        known_last_refresh: pre_info.and_then(|i| i.last_refresh),
                    },
                )
                .await;
                match refresh_res.status {
                    IsolatedRefreshStatus::NeedsLogin => {
                        if state.runtime.serving_id().as_deref() == Some(slot.id.as_str()) {
                            let latest = state
                                .store
                                .load_state_resilient()
                                .map(|o| o.state)
                                .unwrap_or_else(|_| stored_state.clone());
                            emit_proxy_failover(
                                &state,
                                &latest,
                                &slot,
                                &tried,
                                FailoverReason::Auth401,
                            );
                        }
                        continue;
                    }
                    IsolatedRefreshStatus::TransientError => {
                        // Do NOT set coolingDown or emit auto-switched on WHAM metadata!
                        continue;
                    }
                    _ => {}
                }
            }
        }

        let mut retried_refresh = false;
        loop {
            let Some(auth) = read_codex_auth_info(&config_dir) else {
                persist_account_needs_login(&state, &slot.id);
                if state.runtime.serving_id().as_deref() == Some(slot.id.as_str()) {
                    let latest = state
                        .store
                        .load_state_resilient()
                        .map(|o| o.state)
                        .unwrap_or_else(|_| stored_state.clone());
                    emit_proxy_failover(&state, &latest, &slot, &tried, FailoverReason::Auth401);
                }
                break;
            };
            let Some(access_token) = auth.access_token.clone() else {
                persist_account_needs_login(&state, &slot.id);
                if state.runtime.serving_id().as_deref() == Some(slot.id.as_str()) {
                    let latest = state
                        .store
                        .load_state_resilient()
                        .map(|o| o.state)
                        .unwrap_or_else(|_| stored_state.clone());
                    emit_proxy_failover(&state, &latest, &slot, &tried, FailoverReason::Auth401);
                }
                break;
            };

            let mut req_builder = state
                .wham_client
                .get(&target_url)
                .bearer_auth(&access_token)
                .header(reqwest::header::ACCEPT, "application/json")
                .header("originator", &originator)
                .header("OpenAI-Beta", &openai_beta)
                .header(reqwest::header::USER_AGENT, &user_agent);
            if let Some(ref acct_id) = auth.account_id {
                req_builder = req_builder.header("ChatGPT-Account-Id", acct_id);
            }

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

            if req_status == reqwest::StatusCode::TOO_MANY_REQUESTS || req_status.is_server_error() {
                // Immediately passthrough without cooldown or auto-switched!
                let body = resp.bytes().await.unwrap_or_default();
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
                            let body = resp.bytes().await.unwrap_or_default();
                            last_upstream_error = Some((axum_status, resp_headers, body));
                            break;
                        }
                        IsolatedRefreshStatus::NeedsLogin | IsolatedRefreshStatus::SkippedDefault => {
                            let body = resp.bytes().await.unwrap_or_default();
                            last_upstream_error = Some((axum_status, resp_headers, body));
                            if state.runtime.serving_id().as_deref() == Some(slot.id.as_str()) {
                                let latest = state
                                    .store
                                    .load_state_resilient()
                                    .map(|o| o.state)
                                    .unwrap_or_else(|_| stored_state.clone());
                                emit_proxy_failover(
                                    &state,
                                    &latest,
                                    &slot,
                                    &tried,
                                    FailoverReason::Auth401,
                                );
                            }
                            break;
                        }
                    }
                }

                let body = resp.bytes().await.unwrap_or_default();
                last_upstream_error = Some((axum_status, resp_headers, body));
                persist_account_needs_login(&state, &slot.id);
                if state.runtime.serving_id().as_deref() == Some(slot.id.as_str()) {
                    let latest = state
                        .store
                        .load_state_resilient()
                        .map(|o| o.state)
                        .unwrap_or_else(|_| stored_state.clone());
                    emit_proxy_failover(&state, &latest, &slot, &tried, FailoverReason::Auth401);
                }
                break;
            }

            let body = resp.bytes().await.unwrap_or_default();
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
        runtime.port.store(bound_port, Ordering::Release);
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
        );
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
        runtime.port.store(bound_port, Ordering::Release);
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
        );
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
}

