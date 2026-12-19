use crate::app_state::AppController;
use crate::models::ops::*;
use crate::models::{
    extract_semver_string, validate_account_id, CliSetupInfo, CliSetupSource, ErrorCode,
    ErrorPayload,
};
use crate::ops_store::storage_error;
use crate::platform;
use crate::runtime::resolve_codex_config_dir;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub type ProbeFuture = Pin<Box<dyn Future<Output = ProbeResult> + Send>>;

fn safe_version(raw: &str) -> Option<String> {
    let parsed = extract_semver_string(raw)?;
    let core = parsed.split(['-', '+']).next()?;
    (core.len() <= 32
        && core
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.'))
    .then(|| core.to_string())
}

pub struct ProbeResult {
    status: DiagnosticStatus,
    code: Option<DiagnosticCode>,
    version: Option<String>,
}

impl ProbeResult {
    pub fn pass() -> Self {
        Self {
            status: DiagnosticStatus::Pass,
            code: None,
            version: None,
        }
    }
    pub fn fail(code: DiagnosticCode) -> Self {
        Self {
            status: DiagnosticStatus::Fail,
            code: Some(code),
            version: None,
        }
    }
}

pub struct LoopbackProbe {
    pub port: u16,
    pub allow_lan: bool,
    pub owned: bool,
    pub models: bool,
    pub secret: String,
}
impl Drop for LoopbackProbe {
    fn drop(&mut self) {
        platform::vault::zeroize_string(&mut self.secret);
    }
}

pub trait DiagnosticBackend: Send + Sync {
    fn cli(&self, setup: CliSetupInfo) -> ProbeFuture;
    fn profile(&self, path: Option<PathBuf>) -> ProbeFuture;
    fn loopback(&self, probe: LoopbackProbe) -> ProbeFuture;
}

pub struct RealDiagnosticBackend {
    handle: Arc<tokio::sync::RwLock<Option<crate::proxy::ProxyServerHandle>>>,
    runtime: Arc<crate::runtime::ProxyRuntimeState>,
}

impl RealDiagnosticBackend {
    pub fn new(
        handle: Arc<tokio::sync::RwLock<Option<crate::proxy::ProxyServerHandle>>>,
        runtime: Arc<crate::runtime::ProxyRuntimeState>,
    ) -> Self {
        Self { handle, runtime }
    }
}

impl DiagnosticBackend for RealDiagnosticBackend {
    fn cli(&self, setup: CliSetupInfo) -> ProbeFuture {
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let path = setup
                    .binary_path
                    .as_deref()
                    .and_then(|path| platform::cli::validate_manual_cli_path(path).ok())
                    .or_else(|| {
                        (setup.source != CliSetupSource::Manual)
                            .then(platform::cli::first_codex_candidate)
                            .flatten()
                    });
                let Some(path) = path else {
                    return ProbeResult::fail(DiagnosticCode::Missing);
                };
                match platform::cli::run_codex_action(
                    &path,
                    platform::CodexAction::Version,
                    None,
                    Duration::from_secs(4),
                ) {
                    Ok(output) if output.status.success() => {
                        let stdout = String::from_utf8_lossy(&output.stdout);
                        let stderr = String::from_utf8_lossy(&output.stderr);
                        match stdout.lines().chain(stderr.lines()).find_map(safe_version) {
                            Some(version) => ProbeResult {
                                status: DiagnosticStatus::Pass,
                                code: None,
                                version: Some(version),
                            },
                            None => ProbeResult::fail(DiagnosticCode::Invalid),
                        }
                    }
                    Err(error) if error.code == ErrorCode::ErrUpstream => {
                        ProbeResult::fail(DiagnosticCode::Timeout)
                    }
                    _ => ProbeResult::fail(DiagnosticCode::Invalid),
                }
            })
            .await
            .unwrap_or_else(|_| ProbeResult::fail(DiagnosticCode::Invalid))
        })
    }

    fn profile(&self, path: Option<PathBuf>) -> ProbeFuture {
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let Some(path) = path else {
                    return ProbeResult::fail(DiagnosticCode::Missing);
                };
                let auth_path = path.join("auth.json");
                let mut bytes =
                    match platform::filesystem::read_file_bytes_bounded(&auth_path, 1024 * 1024) {
                        Ok(Some(bytes)) => bytes,
                        Ok(None) => return ProbeResult::fail(DiagnosticCode::Missing),
                        Err(_) => return ProbeResult::fail(DiagnosticCode::Invalid),
                    };
                let parsed: Result<serde_json::Value, _> = serde_json::from_slice(&bytes);
                platform::vault::zeroize_vec(&mut bytes);
                let valid = parsed
                    .ok()
                    .and_then(|value| {
                        value
                            .pointer("/tokens/access_token")
                            .and_then(|v| v.as_str())
                            .map(|s| !s.trim().is_empty())
                    })
                    .unwrap_or(false);
                if valid {
                    ProbeResult::pass()
                } else {
                    ProbeResult::fail(DiagnosticCode::Invalid)
                }
            })
            .await
            .unwrap_or_else(|_| ProbeResult::fail(DiagnosticCode::Invalid))
        })
    }

    fn loopback(&self, mut probe: LoopbackProbe) -> ProbeFuture {
        let (handle, runtime) = (Arc::clone(&self.handle), Arc::clone(&self.runtime));
        Box::pin(async move {
            let mut shutdown = runtime.subscribe_shutdown();
            if *shutdown.borrow() {
                return ProbeResult::fail(DiagnosticCode::Stopped);
            }
            if !probe.owned {
                return tokio::select! {
                    biased;
                    _=shutdown.changed()=>ProbeResult::fail(DiagnosticCode::Stopped),
                    result=probe_loopback(&probe)=>result,
                };
            }
            // Hold the read lock across the loopback request when sending the internal bearer key
            // so concurrent stop/rebind cannot free the port mid-probe (TOCTOU).
            let guard = handle.read().await;
            probe.owned = guard
                .as_ref()
                .is_some_and(|handle| handle.owns_listener(probe.port, probe.allow_lan))
                && runtime.is_running();
            if !probe.owned {
                drop(guard);
                return ProbeResult::fail(DiagnosticCode::Stopped);
            }
            let result = tokio::select! {
                biased;
                _=shutdown.changed()=>return ProbeResult::fail(DiagnosticCode::Stopped),
                result=probe_loopback(&probe)=>result,
            };
            if probe.models && result.code == Some(DiagnosticCode::Unauthorized) {
                let mut latest = runtime.read_primary_secret_for_diagnostics();
                if !latest.is_empty() && latest != probe.secret {
                    crate::platform::vault::zeroize_string(&mut probe.secret);
                    probe.secret = latest;
                    return tokio::select! {
                        biased;
                        _=shutdown.changed()=>ProbeResult::fail(DiagnosticCode::Stopped),
                        retry=probe_loopback(&probe)=>retry,
                    };
                }
                crate::platform::vault::zeroize_string(&mut latest);
            }
            result
        })
    }
}

async fn probe_loopback(probe: &LoopbackProbe) -> ProbeResult {
    if !probe.owned {
        if probe.models {
            return ProbeResult::fail(DiagnosticCode::Stopped);
        }
        return match tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, probe.port))
            .await
        {
            Ok(_) => ProbeResult::fail(DiagnosticCode::Occupied),
            Err(_) => ProbeResult::fail(DiagnosticCode::Stopped),
        };
    }
    let Ok(client) = crate::runtime::build_no_proxy_loopback_client(Duration::from_secs(5)) else {
        return ProbeResult::fail(DiagnosticCode::Invalid);
    };
    let path = if probe.models {
        "/v1/models"
    } else {
        "/health"
    };
    let mut request = client.get(format!("http://127.0.0.1:{}{path}", probe.port));
    if probe.models {
        request = request.bearer_auth(&probe.secret);
    }
    let mut response = match request.send().await {
        Ok(response) => response,
        Err(error) => {
            return ProbeResult::fail(if error.is_timeout() {
                DiagnosticCode::Timeout
            } else {
                DiagnosticCode::Unreachable
            })
        }
    };
    if !response.status().is_success() {
        return ProbeResult::fail(match response.status().as_u16() {
            401 | 403 => DiagnosticCode::Unauthorized,
            500..=599 => DiagnosticCode::Unreachable,
            _ => DiagnosticCode::Invalid,
        });
    }
    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) if body.len().saturating_add(chunk.len()) <= 1024 * 1024 => {
                body.extend_from_slice(&chunk)
            }
            Ok(None) => break,
            _ => return ProbeResult::fail(DiagnosticCode::Invalid),
        }
    }
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return ProbeResult::fail(DiagnosticCode::Invalid);
    };
    let valid = if probe.models {
        value.get("object").and_then(|v| v.as_str()) == Some("list")
            && value
                .get("data")
                .and_then(|v| v.as_array())
                .is_some_and(|rows| {
                    rows.iter().all(|row| {
                        row.get("id")
                            .and_then(|v| v.as_str())
                            .is_some_and(|id| !id.is_empty())
                    })
                })
    } else {
        value.get("ok").and_then(|v| v.as_bool()) == Some(true)
            && value.get("state").and_then(|v| v.as_str()) == Some("running")
    };
    if valid {
        ProbeResult::pass()
    } else {
        ProbeResult::fail(DiagnosticCode::Invalid)
    }
}

pub struct DiagnosticContext {
    pub account_id: Option<String>,
    pub setup: CliSetupInfo,
    pub profile: Option<PathBuf>,
    pub port: u16,
    pub allow_lan: bool,
    pub owned: bool,
    pub secret: String,
    pub keychain_unauthorized: bool,
}
impl Drop for DiagnosticContext {
    fn drop(&mut self) {
        platform::vault::zeroize_string(&mut self.secret);
    }
}

struct CachedDiagnostic {
    account_id: Option<String>,
    report: DiagnosticReport,
    version: Option<String>,
}

#[derive(Default)]
pub struct Diagnostics {
    in_flight: tokio::sync::Mutex<()>,
    cache: Mutex<Option<CachedDiagnostic>>,
}

async fn probe_step(key: DiagnosticKey, future: ProbeFuture) -> (Step, Option<String>) {
    let result = tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .unwrap_or_else(|_| ProbeResult::fail(DiagnosticCode::Timeout));
    (
        Step {
            key,
            status: result.status,
            code: result.code,
            at: Utc::now(),
        },
        result.version,
    )
}

impl Diagnostics {
    fn begin(&self) -> Result<tokio::sync::MutexGuard<'_, ()>, ErrorPayload> {
        self.in_flight.try_lock().map_err(|_| {
            ErrorPayload::new(ErrorCode::ErrConflict, "Diagnostics is already running")
        })
    }

    pub async fn run(
        &self,
        context: DiagnosticContext,
        backend: Arc<dyn DiagnosticBackend>,
    ) -> Result<DiagnosticReport, ErrorPayload> {
        let _guard = self.begin()?;
        self.run_locked(context, backend).await
    }

    async fn run_locked(
        &self,
        context: DiagnosticContext,
        backend: Arc<dyn DiagnosticBackend>,
    ) -> Result<DiagnosticReport, ErrorPayload> {
        let (cli, version) =
            probe_step(DiagnosticKey::Cli, backend.cli(context.setup.clone())).await;
        let profile = if context.account_id.is_none() {
            Step {
                key: DiagnosticKey::Profile,
                status: DiagnosticStatus::Skipped,
                code: Some(DiagnosticCode::Missing),
                at: Utc::now(),
            }
        } else {
            probe_step(
                DiagnosticKey::Profile,
                backend.profile(context.profile.clone()),
            )
            .await
            .0
        };
        let proxy = probe_step(
            DiagnosticKey::Proxy,
            backend.loopback(LoopbackProbe {
                port: context.port,
                allow_lan: context.allow_lan,
                owned: context.owned,
                models: false,
                secret: String::new(),
            }),
        )
        .await
        .0;
        let models = if context.owned && proxy.status == DiagnosticStatus::Pass {
            probe_step(
                DiagnosticKey::Models,
                backend.loopback(LoopbackProbe {
                    port: context.port,
                    allow_lan: context.allow_lan,
                    owned: true,
                    models: true,
                    secret: context.secret.clone(),
                }),
            )
            .await
            .0
        } else if context.keychain_unauthorized {
            Step {
                key: DiagnosticKey::Models,
                status: DiagnosticStatus::Fail,
                code: Some(DiagnosticCode::Unauthorized),
                at: Utc::now(),
            }
        } else {
            Step {
                key: DiagnosticKey::Models,
                status: DiagnosticStatus::Skipped,
                code: proxy.code,
                at: Utc::now(),
            }
        };
        let client = Step {
            key: DiagnosticKey::Client,
            status: DiagnosticStatus::Manual,
            code: None,
            at: Utc::now(),
        };
        let report = DiagnosticReport {
            checked_at: Utc::now(),
            steps: vec![cli, profile, proxy, models, client],
        };
        *self.cache.lock().unwrap_or_else(|e| e.into_inner()) = Some(CachedDiagnostic {
            account_id: context.account_id.clone(),
            report: report.clone(),
            version: version.and_then(|v| safe_version(&v)),
        });
        Ok(report)
    }

    pub fn prepare(
        &self,
        kind: AssistanceKind,
        account: Option<&str>,
        port: u16,
        now: DateTime<Utc>,
    ) -> Result<AssistancePreview, ErrorPayload> {
        let cache = self.cache.lock().map_err(|_| storage_error())?;
        let fresh = cache.as_ref().filter(|c| {
            c.account_id.as_deref() == account
                && c.report.checked_at <= now
                && now - c.report.checked_at < ChronoDuration::minutes(5)
        });
        let report = match fresh {
            Some(c) => serde_json::to_string(&c.report).map_err(|_| storage_error())?,
            None => "No fresh matching diagnostic report from the last five minutes.".to_string(),
        };
        if kind == AssistanceKind::Report {
            return Ok(AssistancePreview {
                text: report,
                generated_at: now,
            });
        }
        let version = fresh
            .and_then(|c| c.version.as_deref())
            .and_then(safe_version)
            .unwrap_or_else(|| "not checked".into());
        let instruction = match kind {
            AssistanceKind::Install => {
                if cfg!(target_os = "macos") {
                    "Explain how to detect or install Codex CLI on macOS (npm, Homebrew, or Volta) and verify its version. Show manual steps; do not execute them."
                } else {
                    "Explain how to detect or install Codex CLI on Windows and verify its version. Show manual steps; do not execute them."
                }
            }
            AssistanceKind::Import => "Explain how to choose a Codex profile, check duplicates and import credentials into an isolated copy while keeping the source unchanged. Use placeholders for paths and credentials.",
            AssistanceKind::Provider => "Explain how to configure a Codex provider with the local endpoint below, model <MODEL> and credential <API_KEY>. Include backup, manual validation and rollback steps.",
            AssistanceKind::Synara => "Explain how to configure a Synara API Gateway profile with the local endpoint below, model <MODEL> and credential <API_KEY>. Check the authentication method without requesting real secrets. Include backup and rollback steps.",
            AssistanceKind::Troubleshoot => "Help interpret the diagnostic steps below and suggest manual fixes and validation. Client connectivity still requires a manual check. Do not execute commands.",
            AssistanceKind::Report => unreachable!(),
        };
        let os_label = if cfg!(target_os = "macos") {
            "macOS"
        } else {
            "Windows"
        };
        let text = format!("{instruction}\n\nOS: {os_label}\nChecked Codex version: {version}\nLocal endpoint: http://127.0.0.1:{port}/v1\n\nDiagnostics:\n{report}");
        Ok(AssistancePreview {
            text,
            generated_at: now,
        })
    }
}

impl AppController {
    async fn diagnostic_selection(
        &self,
        requested: Option<String>,
    ) -> Result<
        (
            crate::store::StoredState,
            Option<crate::models::StoredCodexAccount>,
        ),
        ErrorPayload,
    > {
        if let Some(id) = requested.as_deref() {
            validate_account_id(id)?;
        }
        let store = self.store.clone();
        let serving = self.runtime.serving_id();
        tokio::task::spawn_blocking(move || {
            let state = store
                .load_state_resilient()
                .map_err(|_| storage_error())?
                .state;
            let id = requested.as_ref().or(serving.as_ref());
            let account = id
                .and_then(|id| state.codex_accounts.iter().find(|a| &a.id == id))
                .cloned();
            if requested.is_some() && account.is_none() {
                return Err(ErrorPayload::new(
                    ErrorCode::ErrNotFound,
                    "Diagnostic account no longer exists",
                ));
            }
            Ok((state, account))
        })
        .await
        .map_err(|_| storage_error())?
    }

    pub async fn run_diagnostics(
        &self,
        query: DiagnosticQuery,
    ) -> Result<DiagnosticReport, ErrorPayload> {
        let guard = self.diagnostics.begin()?;
        let (state, account) = self.diagnostic_selection(query.account_id).await?;
        let profile = account
            .as_ref()
            .and_then(|a| resolve_codex_config_dir(&self.store, &state, a).ok());
        let handle = self.proxy_handle.read().await;
        let (allow_lan, port) = self.runtime.current_lan_target();
        let owned = handle
            .as_ref()
            .is_some_and(|handle| handle.owns_listener(port, allow_lan))
            && self.runtime.is_running();
        let secret = if owned {
            self.runtime.read_primary_secret_for_diagnostics()
        } else {
            String::new()
        };
        drop(handle);
        #[cfg(target_os = "macos")]
        let keychain_unauthorized = if !owned {
            let _rotate_guard = self.rotate_key_lock.lock().await;
            let store = self.store.clone();
            let vault_backend = Arc::clone(&self.vault_backend);
            tokio::task::spawn_blocking(move || match vault_backend.read(&store) {
                Ok(mut secret) => {
                    platform::vault::zeroize_string(&mut secret);
                    false
                }
                Err(e) => e.code == ErrorCode::ErrCredentialStore,
            })
            .await
            .unwrap_or(false)
        } else {
            false
        };
        #[cfg(not(target_os = "macos"))]
        let keychain_unauthorized = false;
        let context = DiagnosticContext {
            account_id: account.map(|a| a.id),
            setup: state.tool_setups.codex,
            profile,
            port,
            allow_lan,
            owned,
            secret,
            keychain_unauthorized,
        };
        let backend: Arc<dyn DiagnosticBackend> = match &self.diagnostic_backend {
            Some(backend) => Arc::clone(backend),
            None => Arc::new(RealDiagnosticBackend::new(
                Arc::clone(&self.proxy_handle),
                Arc::clone(&self.runtime),
            )),
        };
        let report = self.diagnostics.run_locked(context, backend).await?;
        drop(guard);
        self.ops.changed(
            OpsArea::Diagnostics,
            Arc::clone(&self.sink),
            Arc::clone(&self.runtime),
        );
        Ok(report)
    }

    pub async fn prepare_assistance(
        &self,
        query: AssistanceQuery,
    ) -> Result<AssistancePreview, ErrorPayload> {
        let (_, account) = self.diagnostic_selection(query.account_id).await?;
        self.diagnostics.prepare(
            query.kind,
            account.as_ref().map(|a| a.id.as_str()),
            self.runtime.current_port(),
            Utc::now(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::ToolId;
    use chrono::TimeZone;
    use std::sync::atomic::Ordering;

    #[tokio::test]
    async fn diagnostics_loopback_checks_are_bounded_and_never_send_keys_without_ownership() {
        use axum::{routing::get, Router};
        let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let models_requests = Arc::clone(&requests);
        let router = Router::new()
            .route(
                "/health",
                get(|| async {
                    axum::Json(
                        serde_json::json!({"ok":true,"state":"stopped","error":"CANARY_UPSTREAM"}),
                    )
                }),
            )
            .route(
                "/v1/models",
                get(move |headers: axum::http::HeaderMap| {
                    let requests = Arc::clone(&models_requests);
                    async move {
                        assert_eq!(
                            headers.get("authorization").unwrap(),
                            "Bearer CANARY_LOCAL_KEY"
                        );
                        requests.fetch_add(1, Ordering::AcqRel);
                        (
                            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                            "CANARY_UPSTREAM",
                        )
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let invalid = probe_loopback(&LoopbackProbe {
            port,
            allow_lan: false,
            owned: true,
            models: false,
            secret: String::new(),
        })
        .await;
        assert_eq!(invalid.code, Some(DiagnosticCode::Invalid));
        let failure = probe_loopback(&LoopbackProbe {
            port,
            allow_lan: false,
            owned: true,
            models: true,
            secret: "CANARY_LOCAL_KEY".into(),
        })
        .await;
        assert_eq!(failure.code, Some(DiagnosticCode::Unreachable));
        let blocked = probe_loopback(&LoopbackProbe {
            port,
            allow_lan: false,
            owned: false,
            models: true,
            secret: "CANARY_LOCAL_KEY".into(),
        })
        .await;
        assert_eq!(blocked.code, Some(DiagnosticCode::Stopped));
        assert_eq!(requests.load(Ordering::Acquire), 1);
        let runtime = Arc::new(crate::runtime::ProxyRuntimeState::from_stored(
            &crate::store::StoredState::default(),
            String::new(),
        ));
        *runtime.status_state.lock().unwrap() = crate::models::ProxyServerState::Running;
        let guarded = RealDiagnosticBackend::new(Arc::new(tokio::sync::RwLock::new(None)), runtime);
        let rejected = guarded
            .loopback(LoopbackProbe {
                port,
                allow_lan: false,
                owned: true,
                models: true,
                secret: "CANARY_LOCAL_KEY".into(),
            })
            .await;
        assert_eq!(rejected.code, Some(DiagnosticCode::Stopped));
        assert_eq!(requests.load(Ordering::Acquire), 1);
        server.abort();
    }

    #[tokio::test]
    async fn diagnostics_real_profile_uses_only_local_bounded_fixture_data() {
        let root = std::env::temp_dir().join(format!("aisw-diagnostics-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let runtime = Arc::new(crate::runtime::ProxyRuntimeState::from_stored(
            &crate::store::StoredState::default(),
            String::new(),
        ));
        let backend = RealDiagnosticBackend::new(Arc::new(tokio::sync::RwLock::new(None)), runtime);
        std::fs::write(root.join("auth.json"), b"CANARY_INVALID_PROFILE").unwrap();
        assert_eq!(
            backend.profile(Some(root.clone())).await.code,
            Some(DiagnosticCode::Invalid)
        );
        std::fs::write(
            root.join("auth.json"),
            b"{\"tokens\":{\"access_token\":\"CANARY_ACCESS_TOKEN\"}}",
        )
        .unwrap();
        assert_eq!(
            backend.profile(Some(root.clone())).await.status,
            DiagnosticStatus::Pass
        );
        std::fs::write(root.join("auth.json"), vec![b' '; 1024 * 1024 + 1]).unwrap();
        assert_eq!(
            backend.profile(Some(root.clone())).await.code,
            Some(DiagnosticCode::Invalid)
        );
        let mut setup = CliSetupInfo::empty(ToolId::Codex);
        setup.source = CliSetupSource::Manual;
        setup.binary_path = Some(root.join("missing-cli.exe").to_string_lossy().to_string());
        assert_eq!(backend.cli(setup).await.code, Some(DiagnosticCode::Missing));
        std::fs::remove_dir_all(root).unwrap();
        assert_eq!(safe_version("1.2.3-CANARY-SECRET"), Some("1.2.3".into()));
    }

    struct FakeBackend;
    impl DiagnosticBackend for FakeBackend {
        fn cli(&self, _: CliSetupInfo) -> ProbeFuture {
            Box::pin(async { ProbeResult::fail(DiagnosticCode::Missing) })
        }
        fn profile(&self, _: Option<PathBuf>) -> ProbeFuture {
            Box::pin(async { ProbeResult::fail(DiagnosticCode::Invalid) })
        }
        fn loopback(&self, probe: LoopbackProbe) -> ProbeFuture {
            Box::pin(async move {
                if probe.models {
                    ProbeResult::fail(DiagnosticCode::Unauthorized)
                } else {
                    ProbeResult::pass()
                }
            })
        }
    }

    #[tokio::test]
    async fn diagnostics_missing_cli_does_not_skip_independent_checks() {
        let diagnostics = Diagnostics::default();
        let context = DiagnosticContext {
            account_id: Some("cdx_test".into()),
            setup: CliSetupInfo::empty(ToolId::Codex),
            profile: None,
            port: 8783,
            allow_lan: false,
            owned: true,
            secret: "CANARY_SECRET".into(),
            keychain_unauthorized: false,
        };
        let report = diagnostics
            .run(context, Arc::new(FakeBackend))
            .await
            .unwrap();
        assert_eq!(report.steps.len(), 5);
        assert_eq!(report.steps[0].code, Some(DiagnosticCode::Missing));
        assert_eq!(report.steps[1].code, Some(DiagnosticCode::Invalid));
        assert_eq!(report.steps[2].status, DiagnosticStatus::Pass);
        assert_eq!(report.steps[3].code, Some(DiagnosticCode::Unauthorized));
        assert_eq!(report.steps[4].status, DiagnosticStatus::Manual);
        assert!(!serde_json::to_string(&report).unwrap().contains("CANARY"));
        let guard = diagnostics.in_flight.lock().await;
        let context = DiagnosticContext {
            account_id: None,
            setup: CliSetupInfo::empty(ToolId::Codex),
            profile: None,
            port: 8783,
            allow_lan: false,
            owned: false,
            secret: String::new(),
            keychain_unauthorized: false,
        };
        assert_eq!(
            diagnostics
                .run(context, Arc::new(FakeBackend))
                .await
                .unwrap_err()
                .code,
            ErrorCode::ErrConflict
        );
        drop(guard);
    }

    #[tokio::test]
    async fn diagnostics_controller_remains_available_with_broken_operations_database() {
        let root =
            std::env::temp_dir().join(format!("aisw-diag-db-failure-{}", uuid::Uuid::new_v4()));
        let store = crate::store::Store::for_test(root.clone()).unwrap();
        std::fs::write(store.ops_db_path(), b"invalid sqlite").unwrap();
        let mut controller = AppController::new(store, Arc::new(crate::models::NoopEventSink));
        controller.diagnostic_backend = Some(Arc::new(FakeBackend));
        let report = controller
            .run_diagnostics(DiagnosticQuery { account_id: None })
            .await
            .unwrap();
        assert_eq!(report.steps[4].status, DiagnosticStatus::Manual);
        let preview = controller
            .prepare_assistance(AssistanceQuery {
                kind: AssistanceKind::Report,
                account_id: None,
            })
            .await
            .unwrap();
        assert!(preview.text.contains("client"));
        assert!(!preview.text.contains(root.to_str().unwrap()));
        drop(controller);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn diagnostics_assistance_is_allowlisted_scoped_and_expires() {
        let now = Utc.with_ymd_and_hms(2026, 12, 17, 10, 0, 0).unwrap();
        let diagnostics = Diagnostics::default();
        *diagnostics.cache.lock().unwrap() = Some(CachedDiagnostic {
            account_id: Some("cdx_test".into()),
            report: DiagnosticReport {
                checked_at: now,
                steps: vec![Step {
                    key: DiagnosticKey::Cli,
                    status: DiagnosticStatus::Pass,
                    code: None,
                    at: now,
                }],
            },
            version: Some("codex 1.2.3 ; CANARY_SECRET".into()),
        });
        for kind in [
            AssistanceKind::Install,
            AssistanceKind::Import,
            AssistanceKind::Provider,
            AssistanceKind::Synara,
            AssistanceKind::Troubleshoot,
            AssistanceKind::Report,
        ] {
            let preview = diagnostics
                .prepare(kind, Some("cdx_test"), 8783, now)
                .unwrap();
            assert!(!preview.text.contains("CANARY"));
            assert!(!preview.text.contains("cdx_test"));
            assert!(preview.text.contains("cli"));
        }
        assert!(diagnostics
            .prepare(AssistanceKind::Report, Some("cdx_other"), 8783, now)
            .unwrap()
            .text
            .contains("No fresh"));
        assert!(diagnostics
            .prepare(
                AssistanceKind::Report,
                Some("cdx_test"),
                8783,
                now + chrono::Duration::minutes(5)
            )
            .unwrap()
            .text
            .contains("No fresh"));
        assert!(diagnostics
            .prepare(
                AssistanceKind::Report,
                Some("cdx_test"),
                8783,
                now - chrono::Duration::seconds(1)
            )
            .unwrap()
            .text
            .contains("No fresh"));
    }

    #[tokio::test]
    async fn diagnostics_retries_models_once_when_primary_key_rotates_in_ram() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut st = crate::store::StoredState::default();
        st.proxy_config.port = port;
        let runtime = Arc::new(crate::runtime::ProxyRuntimeState::from_stored(
            &st,
            "CANARY_NEW_KEY".into(),
        ));
        runtime.set_lan_state_force(false, port, Vec::new(), None);
        runtime.set_status(crate::models::ProxyServerState::Running, None);
        let temp_dir = std::env::temp_dir().join(format!("aisw-diag-retry-{}", uuid::Uuid::new_v4()));
        let handle = crate::proxy::ProxyServerHandle::spawn_with_listener(
            listener,
            crate::proxy::ProxyRouterState::new(
                crate::store::Store::for_test(temp_dir.clone()).unwrap(),
                Arc::clone(&runtime),
                Arc::new(crate::runtime::AppLocks::default()),
                Arc::new(crate::models::NoopEventSink),
            )
            .unwrap(),
        );
        let handle_lock = Arc::new(tokio::sync::RwLock::new(Some(handle)));
        let backend = RealDiagnosticBackend::new(Arc::clone(&handle_lock), runtime);
        let res = backend
            .loopback(LoopbackProbe {
                port,
                allow_lan: false,
                owned: true,
                models: true,
                secret: "CANARY_OLD_KEY".into(),
            })
            .await;
        assert_eq!(res.status, DiagnosticStatus::Pass);
        let stopped = handle_lock.write().await.take();
        if let Some(mut h) = stopped {
            h.stop().await;
        }
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn diagnostics_models_step_reports_unauthorized_when_keychain_locked() {
        use crate::app_state::ProxyKeyVaultBackend;
        use crate::models::{ErrorCode, ErrorPayload, ProxyApiKeyMeta};
        use crate::platform::vault::StartProxyKeysOutcome;
        use crate::store::Store;

        struct LockedVault;
        impl ProxyKeyVaultBackend for LockedVault {
            fn read(&self, _store: &Store) -> Result<String, ErrorPayload> {
                Err(ErrorPayload::new(
                    ErrorCode::ErrCredentialStore,
                    "Apple Keychain is locked",
                ))
            }
            fn load_keys_for_start(
                &self,
                _store: &Store,
                _allow_init_primary: bool,
                _configured_extra_keys: &[ProxyApiKeyMeta],
            ) -> Result<StartProxyKeysOutcome, ErrorPayload> {
                Err(ErrorPayload::new(
                    ErrorCode::ErrCredentialStore,
                    "Apple Keychain is locked",
                ))
            }
        }

        let diagnostics = Diagnostics::default();
        let unit_report = diagnostics
            .run(
                DiagnosticContext {
                    account_id: None,
                    setup: CliSetupInfo::empty(ToolId::Codex),
                    profile: None,
                    port: 8783,
                    allow_lan: false,
                    owned: false,
                    secret: String::new(),
                    keychain_unauthorized: true,
                },
                Arc::new(FakeBackend),
            )
            .await
            .unwrap();
        let unit_models = unit_report
            .steps
            .iter()
            .find(|s| s.key == DiagnosticKey::Models)
            .unwrap();
        assert_eq!(unit_models.status, DiagnosticStatus::Fail);
        assert_eq!(unit_models.code, Some(DiagnosticCode::Unauthorized));

        let root = std::env::temp_dir().join(format!(
            "aisw-diag-kc-unauth-{}",
            uuid::Uuid::new_v4()
        ));
        let store = Store::for_test(root.clone()).unwrap();
        let mut controller = AppController::new(store, Arc::new(crate::models::NoopEventSink));
        controller.vault_backend = Arc::new(LockedVault);
        controller.diagnostic_backend = Some(Arc::new(FakeBackend));
        let report = controller
            .run_diagnostics(DiagnosticQuery { account_id: None })
            .await
            .unwrap();
        let models_step = report
            .steps
            .iter()
            .find(|s| s.key == DiagnosticKey::Models)
            .unwrap();
        assert_eq!(models_step.status, DiagnosticStatus::Fail);
        assert_eq!(models_step.code, Some(DiagnosticCode::Unauthorized));
        assert!(!serde_json::to_string(&report).unwrap().contains("aisw_"));
        drop(controller);
        let _ = std::fs::remove_dir_all(root);
    }
}
