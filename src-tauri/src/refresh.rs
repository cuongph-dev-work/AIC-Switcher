use crate::models::{AppEventSink, ErrorCode, ErrorPayload};
use crate::runtime::{
    build_no_redirect_http_client, default_codex_config_path, paths_refer_to_same_dir,
    persist_codex_needs_login, read_response_bytes_bounded, AppLocks, ProxyRuntimeState,
};
use crate::store::{atomic_write_bytes, read_file_bytes_retry, Store};
use crate::win_vault::zeroize_string;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION;

pub const DEFAULT_CODEX_OAUTH_ISSUER: &str = "https://auth.openai.com";
pub const DEFAULT_CODEX_OAUTH_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
pub const TOKEN_PRE_EXPIRY_SKEW_SECS: i64 = 300;
const MAX_OAUTH_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_JWT_PAYLOAD_B64_BYTES: usize = 64 * 1024;
const MAX_CODEX_AUTH_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefreshReason {
    PreExpiry,
    Reactive401,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsolatedRefreshStatus {
    Refreshed,
    SkippedDefault,
    AlreadyFresh,
    NeedsLogin,
    TransientError,
}

#[derive(Clone, Debug)]
pub struct IsolatedRefreshJob {
    pub account_id: String,
    pub config_dir: PathBuf,
    pub is_default: bool,
    pub reason: RefreshReason,
    pub known_last_refresh: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IsolatedRefreshResult {
    pub status: IsolatedRefreshStatus,
    pub expires_at: Option<String>,
}

#[derive(Clone)]
pub struct CodexAuthInfo {
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub account_id: Option<String>,
    pub id_token: Option<String>,
    pub email: Option<String>,
    pub last_refresh: Option<String>,
    pub issuer: Option<String>,
    pub client_id: Option<String>,
    pub jwt_exp: Option<i64>,
}

impl fmt::Debug for CodexAuthInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodexAuthInfo")
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("account_id", &self.account_id)
            .field("id_token", &self.id_token.as_ref().map(|_| "[REDACTED]"))
            .field("email", &self.email.as_ref().map(|_| "[REDACTED]"))
            .field("last_refresh", &self.last_refresh)
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("jwt_exp", &self.jwt_exp)
            .finish()
    }
}

impl Drop for CodexAuthInfo {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.access_token {
            zeroize_string(s);
        }
        if let Some(ref mut s) = self.refresh_token {
            zeroize_string(s);
        }
        if let Some(ref mut s) = self.id_token {
            zeroize_string(s);
        }
        if let Some(ref mut s) = self.email {
            zeroize_string(s);
        }
    }
}

fn decode_jwt_payload(token: &str) -> Option<Value> {
    let mut parts = token.split('.');
    let header = parts.next()?;
    if header.is_empty() {
        return None;
    }
    let raw_payload = parts.next()?;
    let _sig = parts.next();
    if parts.next().is_some() {
        return None;
    }
    let payload_b64 = raw_payload.trim_end_matches('=');
    if raw_payload.len() - payload_b64.len() > 2
        || payload_b64.is_empty()
        || payload_b64.len() > MAX_JWT_PAYLOAD_B64_BYTES
    {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    serde_json::from_slice(&decoded).ok()
}

pub fn parse_jwt_exp(token: &str) -> Option<i64> {
    decode_jwt_payload(token)?
        .get("exp")
        .and_then(Value::as_i64)
}

fn extract_jwt_email(token: &str, prefer_profile_claim: bool) -> Option<String> {
    let payload = decode_jwt_payload(token)?;
    let top_email = payload.get("email").and_then(Value::as_str);
    let profile_email = payload
        .get("https://api.openai.com/profile")
        .and_then(|p| p.get("email"))
        .and_then(Value::as_str);
    if prefer_profile_claim {
        crate::models::normalize_optional_email(profile_email)
            .or_else(|| crate::models::normalize_optional_email(top_email))
    } else {
        crate::models::normalize_optional_email(top_email)
            .or_else(|| crate::models::normalize_optional_email(profile_email))
    }
}

pub fn exp_to_rfc3339(exp: Option<i64>) -> Option<String> {
    exp.and_then(|ts| DateTime::from_timestamp(ts, 0))
        .map(|dt| dt.to_rfc3339())
}

pub fn read_codex_auth_info(config_dir: &Path) -> Option<CodexAuthInfo> {
    let auth_path = config_dir.join("auth.json");
    let meta = fs::symlink_metadata(&auth_path).ok()?;
    if !meta.is_file() || meta.len() > MAX_CODEX_AUTH_FILE_BYTES {
        return None;
    }
    let bytes = read_file_bytes_retry(&auth_path).ok()??;
    let val: Value = serde_json::from_slice(&bytes).ok()?;
    let tokens = val.get("tokens")?;
    let access_token = tokens
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let refresh_token = tokens
        .get("refresh_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let account_id = tokens
        .get("account_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let id_token = tokens
        .get("id_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let last_refresh = val
        .get("last_refresh")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let provenance = tokens.get("oauth_provenance");
    let issuer = provenance
        .and_then(|p| p.get("issuer"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let client_id = provenance
        .and_then(|p| p.get("client_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let jwt_exp = access_token.as_deref().and_then(parse_jwt_exp);
    let email = id_token
        .as_deref()
        .and_then(|t| extract_jwt_email(t, false))
        .or_else(|| {
            access_token
                .as_deref()
                .and_then(|t| extract_jwt_email(t, true))
        });

    Some(CodexAuthInfo {
        access_token,
        refresh_token,
        account_id,
        id_token,
        email,
        last_refresh,
        issuer,
        client_id,
        jwt_exp,
    })
}

pub fn validate_oauth_issuer_origin(issuer: &str) -> Result<(), ErrorPayload> {
    let trimmed = issuer.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(ErrorPayload::new(
            ErrorCode::ErrValidation,
            "Invalid OAuth issuer origin",
        ));
    }
    let url = reqwest::Url::parse(trimmed).map_err(|_| {
        ErrorPayload::new(ErrorCode::ErrValidation, "Malformed OAuth issuer URL")
    })?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || !url
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case("auth.openai.com"))
        || url.port().is_some()
        || !(url.path().is_empty() || url.path() == "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ErrorPayload::new(
            ErrorCode::ErrValidation,
            "Disallowed OAuth issuer origin",
        ));
    }
    Ok(())
}

fn is_newer_last_refresh(disk: Option<&str>, known: Option<&str>) -> bool {
    match (disk, known) {
        (Some(d), Some(k)) => {
            match (
                DateTime::parse_from_rfc3339(d),
                DateTime::parse_from_rfc3339(k),
            ) {
                (Ok(dt_d), Ok(dt_k)) => dt_d > dt_k,
                _ => d != k && d > k,
            }
        }
        (Some(_), None) => true,
        (None, _) => false,
    }
}

enum AuthFileLockError {
    MissingDir,
    Io,
}

struct AuthFileLockGuard {
    file: Option<File>,
    path: PathBuf,
}

impl AuthFileLockGuard {
    fn acquire_sync(config_dir: &Path) -> Result<Self, AuthFileLockError> {
        if !config_dir.is_dir() {
            return Err(AuthFileLockError::MissingDir);
        }
        let lock_path = config_dir.join("auth.json.lock");
        for attempt in 0..40 {
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(0)
                .open(&lock_path)
            {
                Ok(file) => {
                    return Ok(Self {
                        file: Some(file),
                        path: lock_path,
                    });
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    return Err(AuthFileLockError::MissingDir);
                }
                Err(e)
                    if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) && attempt < 39 =>
                {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(_) => return Err(AuthFileLockError::Io),
            }
        }
        Err(AuthFileLockError::Io)
    }
}

impl Drop for AuthFileLockGuard {
    fn drop(&mut self) {
        drop(self.file.take());
        let _ = fs::remove_file(&self.path);
    }
}

pub async fn run_isolated_refresh(
    store: &Store,
    runtime: &ProxyRuntimeState,
    locks: &AppLocks,
    sink: &dyn AppEventSink,
    job: IsolatedRefreshJob,
) -> IsolatedRefreshResult {
    if job.is_default {
        return IsolatedRefreshResult {
            status: IsolatedRefreshStatus::SkippedDefault,
            expires_at: None,
        };
    }

    let st_check = store.clone();
    let cfg_check = job.config_dir.clone();
    let is_default_path = tokio::task::spawn_blocking(move || {
        st_check
            .load_state_resilient()
            .ok()
            .and_then(|outcome| default_codex_config_path(&outcome.state))
            .is_some_and(|default_dir| paths_refer_to_same_dir(&cfg_check, &default_dir))
    })
    .await
    .unwrap_or(false);
    if is_default_path {
        return IsolatedRefreshResult {
            status: IsolatedRefreshStatus::SkippedDefault,
            expires_at: None,
        };
    }

    let account_lock = locks.account_mutex(&job.account_id);
    let _account_guard = account_lock.lock().await;

    let dir_for_lock = job.config_dir.clone();
    let _file_lock =
        match tokio::task::spawn_blocking(move || AuthFileLockGuard::acquire_sync(&dir_for_lock))
            .await
        {
            Ok(Ok(guard)) => guard,
            Ok(Err(AuthFileLockError::MissingDir)) => {
                persist_codex_needs_login(store, runtime, sink, &job.account_id).await;
                return IsolatedRefreshResult {
                    status: IsolatedRefreshStatus::NeedsLogin,
                    expires_at: None,
                };
            }
            _ => {
                return IsolatedRefreshResult {
                    status: IsolatedRefreshStatus::TransientError,
                    expires_at: None,
                };
            }
        };

    let dir_for_read = job.config_dir.clone();
    enum AuthReadResult {
        Ok(Value, Box<CodexAuthInfo>),
        NeedsLogin,
        TransientError,
    }
    let read_res = tokio::task::spawn_blocking(move || {
        let auth_path = dir_for_read.join("auth.json");
        let raw_bytes = match read_file_bytes_retry(&auth_path) {
            Ok(Some(b)) => b,
            Ok(None) => return AuthReadResult::NeedsLogin,
            Err(_) => return AuthReadResult::TransientError,
        };
        let auth_json: Value = match serde_json::from_slice::<Value>(&raw_bytes) {
            Ok(v) if v.is_object() => v,
            _ => return AuthReadResult::NeedsLogin,
        };
        let Some(auth_info) = read_codex_auth_info(&dir_for_read) else {
            return AuthReadResult::NeedsLogin;
        };
        AuthReadResult::Ok(auth_json, Box::new(auth_info))
    })
    .await
    .unwrap_or(AuthReadResult::TransientError);

    let (mut auth_json, auth_info) = match read_res {
        AuthReadResult::Ok(j, i) => (j, *i),
        AuthReadResult::NeedsLogin => {
            persist_codex_needs_login(store, runtime, sink, &job.account_id).await;
            return IsolatedRefreshResult {
                status: IsolatedRefreshStatus::NeedsLogin,
                expires_at: None,
            };
        }
        AuthReadResult::TransientError => {
            return IsolatedRefreshResult {
                status: IsolatedRefreshStatus::TransientError,
                expires_at: None,
            };
        }
    };

    let now_ts = Utc::now().timestamp();
    if job.reason != RefreshReason::Reactive401 {
        if let Some(exp) = auth_info.jwt_exp {
            if exp > now_ts + TOKEN_PRE_EXPIRY_SKEW_SECS {
                return IsolatedRefreshResult {
                    status: IsolatedRefreshStatus::AlreadyFresh,
                    expires_at: exp_to_rfc3339(Some(exp)),
                };
            }
        }
    } else if is_newer_last_refresh(
        auth_info.last_refresh.as_deref(),
        job.known_last_refresh.as_deref(),
    ) {
        return IsolatedRefreshResult {
            status: IsolatedRefreshStatus::AlreadyFresh,
            expires_at: exp_to_rfc3339(auth_info.jwt_exp),
        };
    }

    let Some(refresh_token) = auth_info.refresh_token.clone() else {
        persist_codex_needs_login(store, runtime, sink, &job.account_id).await;
        return IsolatedRefreshResult {
            status: IsolatedRefreshStatus::NeedsLogin,
            expires_at: None,
        };
    };

    if let Some(ref issuer) = auth_info.issuer {
        if validate_oauth_issuer_origin(issuer).is_err() {
            persist_codex_needs_login(store, runtime, sink, &job.account_id).await;
            return IsolatedRefreshResult {
                status: IsolatedRefreshStatus::NeedsLogin,
                expires_at: None,
            };
        }
    }

    let client_id = auth_info
        .client_id
        .clone()
        .unwrap_or_else(|| DEFAULT_CODEX_OAUTH_CLIENT_ID.to_string());

    let token_url = runtime.endpoints.oauth_token_url.clone();
    #[cfg(not(test))]
    if validate_oauth_issuer_origin(
        token_url
            .strip_suffix("/oauth/token")
            .unwrap_or(&token_url),
    )
    .is_err()
    {
        return IsolatedRefreshResult {
            status: IsolatedRefreshStatus::TransientError,
            expires_at: None,
        };
    }
    #[cfg(test)]
    if !runtime.endpoints.allow_test_oauth_origin
        && validate_oauth_issuer_origin(
            token_url
                .strip_suffix("/oauth/token")
                .unwrap_or(&token_url),
        )
        .is_err()
    {
        return IsolatedRefreshResult {
            status: IsolatedRefreshStatus::TransientError,
            expires_at: None,
        };
    }

    let Ok(client) =
        build_no_redirect_http_client(Duration::from_secs(15), Duration::from_secs(15))
    else {
        return IsolatedRefreshResult {
            status: IsolatedRefreshStatus::TransientError,
            expires_at: None,
        };
    };

    let req_body = serde_json::json!({
        "client_id": client_id,
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "scope": "openid profile email"
    });

    let response = match client
        .post(&token_url)
        .header("Accept", "application/json")
        .json(&req_body)
        .send()
        .await
    {
        Ok(resp) => resp,
        Err(_) => {
            return IsolatedRefreshResult {
                status: IsolatedRefreshStatus::TransientError,
                expires_at: None,
            };
        }
    };

    let status = response.status();
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        persist_codex_needs_login(store, runtime, sink, &job.account_id).await;
        return IsolatedRefreshResult {
            status: IsolatedRefreshStatus::NeedsLogin,
            expires_at: None,
        };
    }

    let body_bytes = match read_response_bytes_bounded(response, MAX_OAUTH_RESPONSE_BYTES).await {
        Ok(b) => b,
        Err(_) => {
            return IsolatedRefreshResult {
                status: IsolatedRefreshStatus::TransientError,
                expires_at: None,
            };
        }
    };

    if status.is_success() {
        let Ok(resp_json) = serde_json::from_slice::<Value>(&body_bytes) else {
            return IsolatedRefreshResult {
                status: IsolatedRefreshStatus::TransientError,
                expires_at: None,
            };
        };
        let Some(new_access_token) = resp_json
            .get("access_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
        else {
            return IsolatedRefreshResult {
                status: IsolatedRefreshStatus::TransientError,
                expires_at: None,
            };
        };

        let new_refresh_token = resp_json
            .get("refresh_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let new_id_token = resp_json
            .get("id_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        if let Some(tokens_obj) = auth_json.get_mut("tokens").and_then(Value::as_object_mut) {
            tokens_obj.insert(
                "access_token".to_string(),
                Value::String(new_access_token.clone()),
            );
            if let Some(rt) = new_refresh_token {
                tokens_obj.insert("refresh_token".to_string(), Value::String(rt));
            }
            if let Some(id_tok) = new_id_token {
                tokens_obj.insert("id_token".to_string(), Value::String(id_tok));
            }
        } else {
            return IsolatedRefreshResult {
                status: IsolatedRefreshStatus::TransientError,
                expires_at: None,
            };
        }
        if let Some(root_obj) = auth_json.as_object_mut() {
            root_obj.insert(
                "last_refresh".to_string(),
                Value::String(Utc::now().to_rfc3339()),
            );
        }

        let Ok(encoded) = serde_json::to_vec_pretty(&auth_json) else {
            return IsolatedRefreshResult {
                status: IsolatedRefreshStatus::TransientError,
                expires_at: None,
            };
        };
        let auth_path_write = job.config_dir.join("auth.json");
        let write_ok = tokio::task::spawn_blocking(move || atomic_write_bytes(&auth_path_write, &encoded))
            .await
            .is_ok_and(|r| r.is_ok());
        if !write_ok {
            return IsolatedRefreshResult {
                status: IsolatedRefreshStatus::TransientError,
                expires_at: None,
            };
        }

        runtime
            .errored_until
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&job.account_id);

        let new_exp = parse_jwt_exp(&new_access_token);
        return IsolatedRefreshResult {
            status: IsolatedRefreshStatus::Refreshed,
            expires_at: exp_to_rfc3339(new_exp),
        };
    }

    let is_invalid_grant = if status == reqwest::StatusCode::BAD_REQUEST {
        let lower = String::from_utf8_lossy(&body_bytes).to_ascii_lowercase();
        lower.contains("invalid_grant")
    } else {
        false
    };

    if is_invalid_grant {
        persist_codex_needs_login(store, runtime, sink, &job.account_id).await;
        return IsolatedRefreshResult {
            status: IsolatedRefreshStatus::NeedsLogin,
            expires_at: None,
        };
    }

    IsolatedRefreshResult {
        status: IsolatedRefreshStatus::TransientError,
        expires_at: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AccountState, AppSnapshot, StoredCodexAccount, ToolSetupsSnapshot};
    use crate::store::StoredState;
    use axum::{routing::post, Json, Router};
    use std::sync::Mutex as StdMutex;
    use uuid::Uuid;

    #[derive(Default)]
    struct TestSink {
        snapshots: StdMutex<Vec<AppSnapshot>>,
        failovers: StdMutex<Vec<crate::models::FailoverEvent>>,
    }

    impl AppEventSink for TestSink {
        fn emit_snapshot_changed(&self, snapshot: &AppSnapshot) {
            self.snapshots.lock().unwrap().push(snapshot.clone());
        }
        fn emit_auto_switched(&self, event: &crate::models::FailoverEvent) {
            self.failovers.lock().unwrap().push(event.clone());
        }
        fn emit_prime_now_done(&self, _event: &crate::models::PrimeNowDoneEvent) {}
        fn emit_codex_login_done(&self, _event: &crate::models::LoginDoneEvent) {}
        fn emit_agy_login_done(&self, _event: &crate::models::LoginDoneEvent) {}
        fn emit_navigate_tab(&self, _event: &crate::models::NavigateTabEvent) {}
        fn rebuild_tray(&self) {}
    }

    fn make_jwt(exp: i64) -> String {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(format!(r#"{{"exp":{exp}}}"#).as_bytes());
        format!("{header}.{payload}.sig")
    }

    fn setup_store(tag: &str, default_dir: Option<PathBuf>) -> (PathBuf, Store, StoredState) {
        let dir = std::env::temp_dir().join(format!("aisw-refresh-{tag}-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let mut state = StoredState::default();
        if let Some(def) = default_dir {
            state.tool_setups = ToolSetupsSnapshot {
                codex: crate::models::CliSetupInfo {
                    default_config_dir: Some(def.to_string_lossy().to_string()),
                    ..crate::models::CliSetupInfo::empty(crate::models::ToolId::Codex)
                },
                ..Default::default()
            };
        }
        state.codex_accounts.push(StoredCodexAccount {
            id: "cdx_1".into(),
            name: "Slot 1".into(),
            email: None,
            plan: None,
            is_default: false,
            order: 1,
            state: AccountState::Idle,
            pool_enabled: true,
            weekly_lock: None,
            quota: None,
            last_used_at: None,
        });
        store.save_state(&state).unwrap();
        (dir, store, state)
    }

    #[tokio::test]
    async fn skipped_default_protects_machine_default_and_canonical_match() {
        let (dir, store, mut state) = setup_store("default-skip", None);
        let default_dir = dir.join("default_codex");
        fs::create_dir_all(&default_dir).unwrap();
        state.tool_setups.codex.default_config_dir =
            Some(default_dir.to_string_lossy().to_string());
        store.save_state(&state).unwrap();

        let runtime = ProxyRuntimeState::from_stored(&state, "aisw_test1234".into());
        let locks = AppLocks::default();
        let sink = TestSink::default();

        // 1. Explicit is_default = true
        let r1 = run_isolated_refresh(
            &store,
            &runtime,
            &locks,
            &sink,
            IsolatedRefreshJob {
                account_id: "default-codex".into(),
                config_dir: dir.join("other"),
                is_default: true,
                reason: RefreshReason::PreExpiry,
                known_last_refresh: None,
            },
        )
        .await;
        assert_eq!(r1.status, IsolatedRefreshStatus::SkippedDefault);

        // 2. Non-default flag, but config_dir points to default_codex
        let r2 = run_isolated_refresh(
            &store,
            &runtime,
            &locks,
            &sink,
            IsolatedRefreshJob {
                account_id: "cdx_1".into(),
                config_dir: default_dir.clone(),
                is_default: false,
                reason: RefreshReason::Reactive401,
                known_last_refresh: None,
            },
        )
        .await;
        assert_eq!(r2.status, IsolatedRefreshStatus::SkippedDefault);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ssrf_allowlist_rejects_disallowed_issuers_and_nonstandard_ports() {
        assert!(validate_oauth_issuer_origin("https://auth.openai.com").is_ok());
        assert!(validate_oauth_issuer_origin("https://auth.openai.com/").is_ok());

        for bad in [
            "http://auth.openai.com",
            "https://user:pass@auth.openai.com",
            "https://auth.openai.com:8443",
            "https://auth.openai.com/oauth/extra",
            "https://evil.com",
            "https://auth.openai.com.evil.com",
            "https://auth.openai.com?x=1",
        ] {
            assert!(
                validate_oauth_issuer_origin(bad).is_err(),
                "expected error for {bad}"
            );
        }

        let (dir, store, state) = setup_store("ssrf-issuer", None);
        let acc_dir = store.account_dir(&crate::models::ToolId::Codex, "cdx_1").unwrap();
        fs::create_dir_all(&acc_dir).unwrap();
        let expired_jwt = make_jwt(Utc::now().timestamp() - 60);
        fs::write(
            acc_dir.join("auth.json"),
            serde_json::to_vec(&serde_json::json!({
                "tokens": {
                    "access_token": expired_jwt,
                    "refresh_token": "rt_old",
                    "oauth_provenance": {
                        "issuer": "https://evil.attacker.example",
                        "client_id": "app_custom"
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let runtime = ProxyRuntimeState::from_stored(&state, "aisw_test1234".into());
        let locks = AppLocks::default();
        let sink = TestSink::default();

        let res = run_isolated_refresh(
            &store,
            &runtime,
            &locks,
            &sink,
            IsolatedRefreshJob {
                account_id: "cdx_1".into(),
                config_dir: acc_dir,
                is_default: false,
                reason: RefreshReason::PreExpiry,
                known_last_refresh: None,
            },
        )
        .await;
        assert_eq!(res.status, IsolatedRefreshStatus::NeedsLogin);
        let loaded = store.load_state_resilient().unwrap().state;
        assert_eq!(loaded.codex_accounts[0].state, AccountState::NeedsLogin);
        assert_eq!(sink.snapshots.lock().unwrap().len(), 1);
        assert!(sink.failovers.lock().unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn reactive_401_already_fresh_and_refresh_preserves_tokens() {
        let fresh_jwt = make_jwt(Utc::now().timestamp() + 3600);
        let expired_jwt = make_jwt(Utc::now().timestamp() - 60);

        let app = Router::new().route(
            "/oauth/token",
            post(move || {
                let jwt = fresh_jwt.clone();
                async move {
                    Json(serde_json::json!({
                        "access_token": jwt
                        // Intentionally omit refresh_token and id_token to verify preservation
                    }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let (dir, store, state) = setup_store("refresh-ok", None);
        let acc_dir = store.account_dir(&crate::models::ToolId::Codex, "cdx_1").unwrap();
        fs::create_dir_all(&acc_dir).unwrap();
        let old_lr = "2026-12-16T00:00:00Z";
        fs::write(
            acc_dir.join("auth.json"),
            serde_json::to_vec(&serde_json::json!({
                "tokens": {
                    "access_token": expired_jwt,
                    "refresh_token": "rt_keep_me",
                    "id_token": "id_keep_me",
                    "account_id": "acct_123"
                },
                "last_refresh": old_lr
            }))
            .unwrap(),
        )
        .unwrap();

        let mut runtime = ProxyRuntimeState::from_stored(&state, "aisw_test1234".into());
        runtime.endpoints.oauth_token_url = format!("http://127.0.0.1:{mock_port}/oauth/token");
        runtime.endpoints.allow_test_oauth_origin = true;
        runtime.set_errored("cdx_1");
        let locks = AppLocks::default();
        let sink = TestSink::default();

        // 1. Reactive401 with matching known_last_refresh triggers refresh & preserves refresh_token/id_token
        let res = run_isolated_refresh(
            &store,
            &runtime,
            &locks,
            &sink,
            IsolatedRefreshJob {
                account_id: "cdx_1".into(),
                config_dir: acc_dir.clone(),
                is_default: false,
                reason: RefreshReason::Reactive401,
                known_last_refresh: Some(old_lr.to_string()),
            },
        )
        .await;
        assert_eq!(res.status, IsolatedRefreshStatus::Refreshed);
        assert!(runtime.errored_until.lock().unwrap().get("cdx_1").is_none());

        let updated_info = read_codex_auth_info(&acc_dir).unwrap();
        assert_eq!(updated_info.refresh_token.as_deref(), Some("rt_keep_me"));
        assert_eq!(updated_info.id_token.as_deref(), Some("id_keep_me"));
        assert_eq!(updated_info.account_id.as_deref(), Some("acct_123"));
        assert_ne!(updated_info.last_refresh.as_deref(), Some(old_lr));

        // 2. Second concurrent Reactive401 still passing old_lr returns AlreadyFresh without hitting server
        let res2 = run_isolated_refresh(
            &store,
            &runtime,
            &locks,
            &sink,
            IsolatedRefreshJob {
                account_id: "cdx_1".into(),
                config_dir: acc_dir.clone(),
                is_default: false,
                reason: RefreshReason::Reactive401,
                known_last_refresh: Some(old_lr.to_string()),
            },
        )
        .await;
        assert_eq!(res2.status, IsolatedRefreshStatus::AlreadyFresh);

        srv.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn invalid_grant_sets_needs_login_without_emitting_auto_switched() {
        let app = Router::new().route(
            "/oauth/token",
            post(|| async {
                (
                    axum::http::StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": "invalid_grant" })),
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let (dir, store, state) = setup_store("invalid-grant", None);
        let acc_dir = store.account_dir(&crate::models::ToolId::Codex, "cdx_1").unwrap();
        fs::create_dir_all(&acc_dir).unwrap();
        fs::write(
            acc_dir.join("auth.json"),
            serde_json::to_vec(&serde_json::json!({
                "tokens": {
                    "access_token": make_jwt(Utc::now().timestamp() - 60),
                    "refresh_token": "rt_revoked"
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let mut runtime = ProxyRuntimeState::from_stored(&state, "aisw_test1234".into());
        runtime.endpoints.oauth_token_url = format!("http://127.0.0.1:{mock_port}/oauth/token");
        runtime.endpoints.allow_test_oauth_origin = true;
        let locks = AppLocks::default();
        let sink = TestSink::default();

        let res = run_isolated_refresh(
            &store,
            &runtime,
            &locks,
            &sink,
            IsolatedRefreshJob {
                account_id: "cdx_1".into(),
                config_dir: acc_dir,
                is_default: false,
                reason: RefreshReason::PreExpiry,
                known_last_refresh: None,
            },
        )
        .await;
        assert_eq!(res.status, IsolatedRefreshStatus::NeedsLogin);
        let saved = store.load_state_resilient().unwrap().state;
        assert_eq!(saved.codex_accounts[0].state, AccountState::NeedsLogin);
        assert_eq!(sink.snapshots.lock().unwrap().len(), 1);
        assert!(sink.failovers.lock().unwrap().is_empty());

        srv.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn deleted_config_dir_is_not_recreated_and_codex_auth_info_debug_redacts() {
        let auth_info = CodexAuthInfo {
            access_token: Some("secret_access_tok".into()),
            refresh_token: Some("secret_refresh_tok".into()),
            account_id: Some("acct_public".into()),
            id_token: Some("secret_id_tok".into()),
            email: Some("private.user@example.com".into()),
            last_refresh: Some("2026-12-16T00:00:00Z".into()),
            issuer: None,
            client_id: None,
            jwt_exp: Some(123456),
        };
        let dbg = format!("{auth_info:?}");
        assert!(!dbg.contains("secret_access_tok"));
        assert!(!dbg.contains("secret_refresh_tok"));
        assert!(!dbg.contains("secret_id_tok"));
        assert!(!dbg.contains("private.user@example.com"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(dbg.contains("acct_public"));

        let (dir, store, state) = setup_store("deleted-dir", None);
        let missing_dir = store.account_dir(&crate::models::ToolId::Codex, "cdx_1").unwrap();
        assert!(!missing_dir.exists());

        let runtime = ProxyRuntimeState::from_stored(&state, "aisw_test1234".into());
        let locks = AppLocks::default();
        let sink = TestSink::default();

        let res = run_isolated_refresh(
            &store,
            &runtime,
            &locks,
            &sink,
            IsolatedRefreshJob {
                account_id: "cdx_1".into(),
                config_dir: missing_dir.clone(),
                is_default: false,
                reason: RefreshReason::PreExpiry,
                known_last_refresh: None,
            },
        )
        .await;
        assert_eq!(res.status, IsolatedRefreshStatus::NeedsLogin);
        assert!(
            !missing_dir.exists(),
            "WRK-02 must NOT recreate deleted profile directory"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn isolated_refresh_rejects_oversized_oauth_response_body() {
        let app = Router::new().route(
            "/oauth/token",
            post(|| async {
                (
                    axum::http::StatusCode::OK,
                    format!(
                        r#"{{"access_token":"tok_new","pad":"{}"}}"#,
                        "a".repeat(MAX_OAUTH_RESPONSE_BYTES + 128)
                    ),
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let (dir, store, state) = setup_store("oversized-oauth", None);
        let acc_dir = store.account_dir(&crate::models::ToolId::Codex, "cdx_1").unwrap();
        fs::create_dir_all(&acc_dir).unwrap();
        let orig_tok = make_jwt(Utc::now().timestamp() + 3600);
        fs::write(
            acc_dir.join("auth.json"),
            serde_json::to_vec(&serde_json::json!({
                "tokens": {
                    "access_token": orig_tok,
                    "refresh_token": "rt_keep"
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let mut runtime = ProxyRuntimeState::from_stored(&state, "aisw_test1234".into());
        runtime.endpoints.oauth_token_url = format!("http://127.0.0.1:{mock_port}/oauth/token");
        runtime.endpoints.allow_test_oauth_origin = true;
        let locks = AppLocks::default();
        let sink = TestSink::default();

        let res = run_isolated_refresh(
            &store,
            &runtime,
            &locks,
            &sink,
            IsolatedRefreshJob {
                account_id: "cdx_1".into(),
                config_dir: acc_dir.clone(),
                is_default: false,
                reason: RefreshReason::Reactive401,
                known_last_refresh: None,
            },
        )
        .await;
        assert_eq!(res.status, IsolatedRefreshStatus::TransientError);
        let after_info = read_codex_auth_info(&acc_dir).unwrap();
        assert_eq!(after_info.access_token.as_deref(), Some(orig_tok.as_str()));
        assert_eq!(after_info.refresh_token.as_deref(), Some("rt_keep"));

        srv.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn isolated_refresh_401_and_403_with_oversized_body_still_mark_needs_login() {
        for status_code in [
            axum::http::StatusCode::UNAUTHORIZED,
            axum::http::StatusCode::FORBIDDEN,
        ] {
            let app = Router::new().route(
                "/oauth/token",
                post(move || async move {
                    (
                        status_code,
                        format!(
                            r#"{{"error":"revoked","pad":"{}"}}"#,
                            "x".repeat(MAX_OAUTH_RESPONSE_BYTES + 128)
                        ),
                    )
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mock_port = listener.local_addr().unwrap().port();
            let srv = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });

            let tag = format!("oversized-{}", status_code.as_u16());
            let (dir, store, state) = setup_store(&tag, None);
            let acc_dir = store.account_dir(&crate::models::ToolId::Codex, "cdx_1").unwrap();
            fs::create_dir_all(&acc_dir).unwrap();
            fs::write(
                acc_dir.join("auth.json"),
                serde_json::to_vec(&serde_json::json!({
                    "tokens": {
                        "access_token": make_jwt(Utc::now().timestamp() - 60),
                        "refresh_token": "rt_revoked"
                    }
                }))
                .unwrap(),
            )
            .unwrap();

            let mut runtime = ProxyRuntimeState::from_stored(&state, "aisw_test1234".into());
            runtime.endpoints.oauth_token_url = format!("http://127.0.0.1:{mock_port}/oauth/token");
            runtime.endpoints.allow_test_oauth_origin = true;
            let locks = AppLocks::default();
            let sink = TestSink::default();

            let res = run_isolated_refresh(
                &store,
                &runtime,
                &locks,
                &sink,
                IsolatedRefreshJob {
                    account_id: "cdx_1".into(),
                    config_dir: acc_dir,
                    is_default: false,
                    reason: RefreshReason::PreExpiry,
                    known_last_refresh: None,
                },
            )
            .await;
            assert_eq!(
                res.status,
                IsolatedRefreshStatus::NeedsLogin,
                "expected NeedsLogin for HTTP {} with oversized body",
                status_code.as_u16()
            );
            let saved = store.load_state_resilient().unwrap().state;
            assert_eq!(saved.codex_accounts[0].state, AccountState::NeedsLogin);
            assert_eq!(sink.snapshots.lock().unwrap().len(), 1);

            srv.abort();
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn jwt_email_extraction_supports_id_token_and_access_token_profile_and_rejects_malformed() {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#);
        let id_payload = URL_SAFE_NO_PAD.encode(br#"{"email":"  IdUser@Example.COM "}"#);
        let id_jwt_padded = format!("{header}.{id_payload}==.sig");
        assert_eq!(
            extract_jwt_email(&id_jwt_padded, false).as_deref(),
            Some("iduser@example.com")
        );

        let profile_payload = URL_SAFE_NO_PAD.encode(
            br#"{"https://api.openai.com/profile":{"email":"Access.Profile@Company.VN"}}"#,
        );
        let access_jwt = format!("{header}.{profile_payload}.sig");
        assert_eq!(
            extract_jwt_email(&access_jwt, true).as_deref(),
            Some("access.profile@company.vn")
        );

        // When both top-level `email` and `https://api.openai.com/profile.email` exist:
        // id_token mode (false) prefers top-level; access_token mode (true) prefers profile claim.
        let both_payload = URL_SAFE_NO_PAD.encode(
            br#"{"email":"Top.Email@Company.VN","https://api.openai.com/profile":{"email":"Profile.Email@Company.VN"}}"#,
        );
        let both_jwt = format!("{header}.{both_payload}.sig");
        assert_eq!(
            extract_jwt_email(&both_jwt, false).as_deref(),
            Some("top.email@company.vn")
        );
        assert_eq!(
            extract_jwt_email(&both_jwt, true).as_deref(),
            Some("profile.email@company.vn")
        );

        // Two-part token without signature also decodes cleanly.
        assert_eq!(
            extract_jwt_email(&format!("{header}.{profile_payload}"), false).as_deref(),
            Some("access.profile@company.vn")
        );

        // Oversized, excessive padding, 4-segment JWE, or malformed payloads return None.
        let huge = format!("{header}.{}.sig", "A".repeat(MAX_JWT_PAYLOAD_B64_BYTES + 10));
        assert_eq!(extract_jwt_email(&huge, false), None);
        assert_eq!(
            extract_jwt_email(&format!("{header}.{id_payload}===.sig"), false),
            None
        );
        assert_eq!(
            extract_jwt_email(&format!("{header}.{id_payload}.sig.extra"), false),
            None
        );
        assert_eq!(extract_jwt_email("not-a-jwt", false), None);

        let dir = std::env::temp_dir().join(format!("aisw-jwt-email-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("auth.json"),
            serde_json::to_vec(&serde_json::json!({
                "tokens": {
                    "access_token": access_jwt,
                    "id_token": id_jwt_padded
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let info = read_codex_auth_info(&dir).unwrap();
        // id_token takes priority over access_token
        assert_eq!(info.email.as_deref(), Some("iduser@example.com"));

        // Falls back from id_token["https://api.openai.com/profile"] before checking access_token["email"]
        let access_top_jwt = format!(
            "{header}.{}.sig",
            URL_SAFE_NO_PAD.encode(br#"{"email":"Access.Top@Company.VN"}"#)
        );
        fs::write(
            dir.join("auth.json"),
            serde_json::to_vec(&serde_json::json!({
                "tokens": {
                    "access_token": access_top_jwt,
                    "id_token": access_jwt
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let id_profile_info = read_codex_auth_info(&dir).unwrap();
        assert_eq!(
            id_profile_info.email.as_deref(),
            Some("access.profile@company.vn")
        );

        // Falls back to access_token top-level email when id_token has no email claims at all
        fs::write(
            dir.join("auth.json"),
            serde_json::to_vec(&serde_json::json!({
                "tokens": {
                    "access_token": access_top_jwt,
                    "id_token": format!("{header}.{}.sig", URL_SAFE_NO_PAD.encode(br#"{"sub":"123"}"#))
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let access_top_info = read_codex_auth_info(&dir).unwrap();
        assert_eq!(
            access_top_info.email.as_deref(),
            Some("access.top@company.vn")
        );

        // Falls back to access_token profile claim when id_token lacks email
        fs::write(
            dir.join("auth.json"),
            serde_json::to_vec(&serde_json::json!({
                "tokens": {
                    "access_token": format!("{header}.{profile_payload}.sig"),
                    "id_token": format!("{header}.{}.sig", URL_SAFE_NO_PAD.encode(br#"{"sub":"123"}"#))
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let fallback_info = read_codex_auth_info(&dir).unwrap();
        assert_eq!(
            fallback_info.email.as_deref(),
            Some("access.profile@company.vn")
        );

        // Boundary & mutation-resilient test for MAX_CODEX_AUTH_FILE_BYTES using VALID auth.json payloads
        let base_json = serde_json::to_vec(&serde_json::json!({
            "tokens": {
                "access_token": format!("{header}.{profile_payload}.sig"),
                "id_token": id_jwt_padded
            },
            "pad": ""
        }))
        .unwrap();
        let exact_pad_len = (MAX_CODEX_AUTH_FILE_BYTES as usize).saturating_sub(base_json.len());
        let exact_boundary_json = serde_json::to_vec(&serde_json::json!({
            "tokens": {
                "access_token": format!("{header}.{profile_payload}.sig"),
                "id_token": id_jwt_padded
            },
            "pad": "a".repeat(exact_pad_len)
        }))
        .unwrap();
        assert_eq!(exact_boundary_json.len(), MAX_CODEX_AUTH_FILE_BYTES as usize);
        fs::write(dir.join("auth.json"), &exact_boundary_json).unwrap();
        assert_eq!(
            read_codex_auth_info(&dir)
                .and_then(|i| i.email.clone())
                .as_deref(),
            Some("iduser@example.com")
        );

        let over_limit_json = serde_json::to_vec(&serde_json::json!({
            "tokens": {
                "access_token": format!("{header}.{profile_payload}.sig"),
                "id_token": id_jwt_padded
            },
            "pad": "a".repeat(exact_pad_len + 1)
        }))
        .unwrap();
        assert_eq!(over_limit_json.len(), (MAX_CODEX_AUTH_FILE_BYTES as usize) + 1);
        fs::write(dir.join("auth.json"), &over_limit_json).unwrap();
        assert!(read_codex_auth_info(&dir).is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
