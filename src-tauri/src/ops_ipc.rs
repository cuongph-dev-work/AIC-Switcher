use crate::app_state::AppController;
use crate::models::ops::*;
use crate::models::{ErrorCode, ErrorPayload};
use serde::de::DeserializeOwned;
use std::sync::Arc;
use tauri::{State, Url, Webview};

fn unauthorized() -> ErrorPayload {
    ErrorPayload::new(
        ErrorCode::ErrUnauthorized,
        "This window cannot access operations data",
    )
}

fn allowed_source(label: &str, window: &str, url: &Url, allow_dev: bool) -> bool {
    if label != "main" || window != "main" || !url.username().is_empty() || url.password().is_some()
    {
        return false;
    }
    match (url.scheme(), url.host_str(), url.port()) {
        ("tauri", Some("localhost"), None) => true,
        ("http" | "https", Some("tauri.localhost"), None) => true,
        ("http", Some("127.0.0.1"), Some(5173 | 5183)) => allow_dev,
        _ => false,
    }
}

fn authorize(webview: &Webview) -> Result<(), ErrorPayload> {
    let url = webview.url().map_err(|_| unauthorized())?;
    if allowed_source(
        webview.label(),
        webview.window().label(),
        &url,
        cfg!(debug_assertions),
    ) {
        Ok(())
    } else {
        Err(unauthorized())
    }
}

fn parse_value<T: DeserializeOwned>(value: serde_json::Value) -> Result<T, ErrorPayload> {
    serde_json::from_value(value).map_err(|_| ops_validation("Invalid operations request"))
}

fn parse<T: DeserializeOwned>(req: tauri::ipc::Request<'_>) -> Result<T, ErrorPayload> {
    let value = match req.body() {
        tauri::ipc::InvokeBody::Json(value) => value.clone(),
        tauri::ipc::InvokeBody::Raw(bytes) => serde_json::from_slice(bytes)
            .map_err(|_| ops_validation("Invalid operations request"))?,
    };
    parse_value(value)
}

macro_rules! ops_command {
    ($name:ident,$query:ty,$result:ty) => {
        #[tauri::command]
        pub async fn $name(
            webview: Webview,
            ctrl: State<'_, Arc<AppController>>,
            req: tauri::ipc::Request<'_>,
        ) -> Result<$result, ErrorPayload> {
            authorize(&webview)?;
            let query: $query = parse(req)?;
            ctrl.$name(query).await
        }
    };
}

#[tauri::command]
pub async fn get_today(
    webview: Webview,
    ctrl: State<'_, Arc<AppController>>,
    req: tauri::ipc::Request<'_>,
) -> Result<TodayView, ErrorPayload> {
    authorize(&webview)?;
    let _: TodayQuery = parse(req)?;
    ctrl.get_today().await
}

ops_command!(save_schedule, ScheduleWrite, TodayView);
ops_command!(run_diagnostics, DiagnosticQuery, DiagnosticReport);
ops_command!(prepare_assistance, AssistanceQuery, AssistancePreview);
ops_command!(get_usage, UsageQuery, UsageView);
ops_command!(get_switch_detail, SwitchQuery, SwitchDetail);
ops_command!(clear_telemetry, ClearQuery, ClearResult);
ops_command!(export_usage, ExportQuery, ExportView);
ops_command!(retry_wakeup, RetryQuery, Run);

#[tauri::command]
pub async fn get_antigravity_login_status(
    webview: Webview,
    ctrl: State<'_, Arc<AppController>>,
) -> Result<crate::platform::AntigravityManualStatus, ErrorPayload> {
    authorize(&webview)?;
    ctrl.get_antigravity_login_status().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ops_ipc_rejects_tray_remote_and_spoofed_origins() {
        let internal = Url::parse("http://tauri.localhost/").unwrap();
        assert!(allowed_source("main", "main", &internal, false));
        assert!(!allowed_source("tray", "tray", &internal, true));
        assert!(!allowed_source("main", "tray", &internal, true));
        for raw in [
            "https://evil.example/",
            "http://tauri.localhost.evil/",
            "http://tauri.localhost:8783/",
            "http://evil@tauri.localhost/",
            "file:///C:/app.html",
        ] {
            assert!(!allowed_source(
                "main",
                "main",
                &Url::parse(raw).unwrap(),
                true
            ));
        }
        for port in [5173, 5183] {
            let dev = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
            assert!(allowed_source("main", "main", &dev, true));
            assert!(!allowed_source("main", "main", &dev, false));
        }
        assert_eq!(unauthorized().code, ErrorCode::ErrUnauthorized);
    }

    #[test]
    fn ops_ipc_capabilities_keep_operations_main_only() {
        let main: serde_json::Value =
            serde_json::from_str(include_str!("../capabilities/default.json")).unwrap();
        let tray: serde_json::Value =
            serde_json::from_str(include_str!("../capabilities/tray.json")).unwrap();
        assert_eq!(main["windows"], serde_json::json!(["main"]));
        assert_eq!(main["local"], true);
        assert!(main["permissions"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("ops-commands")));
        assert!(!tray["permissions"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("ops-commands")));
        assert!(main.get("remote").is_none() && tray.get("remote").is_none());
        for capability in [&main, &tray] {
            assert!(capability["permissions"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("legacy-commands")));
        }
    }

    #[test]
    fn ops_ipc_parse_value_enforces_flat_strict_payloads() {
        assert_eq!(parse_value::<TodayQuery>(serde_json::json!({})), Ok(TodayQuery {}));
        assert_eq!(
            parse_value::<DiagnosticQuery>(serde_json::json!({ "accountId": null })),
            Ok(DiagnosticQuery { account_id: None })
        );
        assert_eq!(
            parse_value::<ClearQuery>(serde_json::json!({ "confirm": true })),
            Ok(ClearQuery { confirm: true })
        );
        assert_eq!(
            parse_value::<RetryQuery>(serde_json::json!({ "runId": "run_1" })),
            Ok(RetryQuery {
                run_id: "run_1".into()
            })
        );

        for invalid in [
            serde_json::json!({ "input": { "confirm": true } }),
            serde_json::json!({ "request": { "confirm": true } }),
            serde_json::json!({ "req": { "confirm": true } }),
            serde_json::json!({ "confirm": true, "extra": 1 }),
        ] {
            let err = parse_value::<ClearQuery>(invalid).unwrap_err();
            assert_eq!(err.code, ErrorCode::ErrValidation);
        }

        let err = parse_value::<TodayQuery>(serde_json::json!({ "input": {} })).unwrap_err();
        assert_eq!(err.code, ErrorCode::ErrValidation);
    }
}
