use super::{validate_account_id, ErrorCode, ErrorPayload, QuotaWindow};
use chrono::{DateTime, Duration, Utc};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::collections::HashSet;
use uuid::Uuid;

const JS_MAX_INTEGER: u128 = 9_007_199_254_740_991;

/// Decimal strings preserve integer precision across the JavaScript boundary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Counter(pub u128);

impl Serialize for Counter {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.0 <= JS_MAX_INTEGER {
            serializer.serialize_u64(self.0 as u64)
        } else {
            serializer.serialize_str(&self.0.to_string())
        }
    }
}

impl<'de> Deserialize<'de> for Counter {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Wire {
            Number(u64),
            Decimal(String),
        }
        match Wire::deserialize(deserializer)? {
            Wire::Number(n) => Ok(Self(u128::from(n))),
            Wire::Decimal(s) if !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) => {
                s.parse().map(Self).map_err(de::Error::custom)
            }
            _ => Err(de::Error::custom("Expected a nonnegative integer")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedCounter(pub i128);

impl Serialize for SignedCounter {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.0.unsigned_abs() <= JS_MAX_INTEGER {
            serializer.serialize_i64(self.0 as i64)
        } else {
            serializer.serialize_str(&self.0.to_string())
        }
    }
}

impl<'de> Deserialize<'de> for SignedCounter {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Wire {
            Number(i64),
            Decimal(String),
        }
        match Wire::deserialize(deserializer)? {
            Wire::Number(n) => Ok(Self(i128::from(n))),
            Wire::Decimal(s) => s.parse().map(Self).map_err(de::Error::custom),
        }
    }
}

macro_rules! ops_enum {
    ($name:ident { $($(#[$attribute:meta])* $variant:ident),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($(#[$attribute])* $variant),+ }
    };
}

ops_enum!(StorageState {
    Ok,
    Partial,
    Unavailable
});
ops_enum!(RecoveryState {
    Idle,
    Checking,
    Restored,
    Degraded
});
ops_enum!(RunStatus {
    Queued,
    Checking,
    Sending,
    Verifying,
    Confirmed,
    Skipped,
    Failed,
    Unconfirmed
});
ops_enum!(RunReason {
    Recovery,
    Serving,
    Paused,
    Login,
    Locked,
    Cooldown,
    Removed,
    Changed,
    Exhausted,
    Active,
    Unknown,
    Busy,
    Missed,
    Expired,
    Interrupted,
    Preflight,
    Http,
});
ops_enum!(AssistanceKind {
    Install,
    Import,
    Provider,
    Synara,
    Troubleshoot,
    Report
});
ops_enum!(DiagnosticKey {
    Cli,
    Profile,
    Proxy,
    Models,
    Client
});
ops_enum!(DiagnosticStatus {
    Pass,
    Fail,
    Skipped,
    Manual
});
ops_enum!(DiagnosticCode {
    Missing,
    Invalid,
    Stopped,
    Occupied,
    Unauthorized,
    Timeout,
    Unreachable
});
ops_enum!(AlertKind {
    Login,
    Recovery,
    WakeFailed,
    WakeUnknown,
    PoolEmpty
});
ops_enum!(AlertAction {
    Relogin,
    Diagnose,
    Retry,
    Detail,
    Pool
});
ops_enum!(OpsArea {
    Today,
    Usage,
    Diagnostics
});
ops_enum!(SwitchKind { Serving, Session });
ops_enum!(SwitchReason {
    QuotaThreshold,
    #[serde(rename = "rate_limit_429")]
    RateLimit429,
    #[serde(rename = "upstream_5xx")]
    Upstream5xx,
    #[serde(rename = "auth_401")]
    Auth401,
    WeeklyLock,
    NetworkError,
    QueueReordered,
    PoolDisabled,
    AccountRemoved,
    Observed,
});
ops_enum!(MissingSampleReason {
    MissingUsage,
    MissingSample,
    ServingOnly
});

impl From<super::FailoverReason> for SwitchReason {
    fn from(reason: super::FailoverReason) -> Self {
        use super::FailoverReason as R;
        match reason {
            R::QuotaThreshold => Self::QuotaThreshold,
            R::RateLimit429 => Self::RateLimit429,
            R::Upstream5xx => Self::Upstream5xx,
            R::Auth401 => Self::Auth401,
            R::WeeklyLock => Self::WeeklyLock,
            R::NetworkError => Self::NetworkError,
            R::QueueReordered => Self::QueueReordered,
            R::PoolDisabled => Self::PoolDisabled,
            R::AccountRemoved => Self::AccountRemoved,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TodayQuery {}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub account_id: String,
    pub enabled: bool,
    pub days: Vec<u8>,
    pub time: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScheduleWrite {
    pub expected_revision: Counter,
    pub rules: Vec<Rule>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Occurrence {
    pub rule_id: String,
    pub account_id: String,
    pub due_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Run {
    pub id: String,
    pub rule_id: String,
    pub account_id: String,
    pub due_at: DateTime<Utc>,
    pub status: RunStatus,
    pub reason: Option<RunReason>,
    pub retryable: bool,
    pub sent_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SlotHealth {
    pub account_id: String,
    pub serving: bool,
    pub eligible: bool,
    pub reason: Option<RunReason>,
    pub observed_at: Option<DateTime<Utc>>,
    pub five_hour: QuotaWindow,
    pub weekly: QuotaWindow,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Alert {
    pub id: String,
    pub kind: AlertKind,
    pub account_id: Option<String>,
    pub run_id: Option<String>,
    pub action: AlertAction,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TodayView {
    pub local_date: String,
    pub zone: String,
    pub revision: Counter,
    pub rules: Vec<Rule>,
    pub runs: Vec<Run>,
    pub upcoming: Vec<Occurrence>,
    pub slots: Vec<SlotHealth>,
    pub recovery: RecoveryState,
    pub last_success_at: Option<DateTime<Utc>>,
    pub recent: Vec<Switch>,
    pub alerts: Vec<Alert>,
    pub storage: StorageState,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DiagnosticQuery {
    pub account_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Step {
    pub key: DiagnosticKey,
    pub status: DiagnosticStatus,
    pub code: Option<DiagnosticCode>,
    pub at: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DiagnosticReport {
    pub checked_at: DateTime<Utc>,
    pub steps: Vec<Step>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AssistanceQuery {
    pub kind: AssistanceKind,
    pub account_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AssistancePreview {
    pub text: String,
    pub generated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UsageQuery {
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub account_id: Option<String>,
    pub model: Option<String>,
    pub offset: Option<u32>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExportQuery {
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub account_id: Option<String>,
    pub model: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Coverage {
    pub input_n: Counter,
    pub output_n: Counter,
    pub paired_n: Counter,
    pub hit_request_denom: Counter,
    pub prompt_n: Counter,
    pub ttft_n: Counter,
    pub duration_n: Counter,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Stats {
    pub requests: Counter,
    pub successes: Counter,
    pub errors: Counter,
    pub cancelled: Counter,
    pub attempts: Counter,
    pub retries: Counter,
    pub failovers: Counter,
    pub input: Option<Counter>,
    pub output: Option<Counter>,
    pub cached: Option<Counter>,
    pub uncached: Option<Counter>,
    pub hit_pct: Option<f64>,
    pub miss_pct: Option<f64>,
    pub requests_with_hit_pct: Option<f64>,
    pub p50_input: Option<Counter>,
    pub p95_input: Option<Counter>,
    pub p50_ttft_ms: Option<Counter>,
    pub p95_duration_ms: Option<Counter>,
    pub coverage: Coverage,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Bucket {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub stats: Stats,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Group {
    pub key: String,
    pub stats: Stats,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Switch {
    pub id: String,
    pub at: DateTime<Utc>,
    pub kind: SwitchKind,
    pub from_slot: Option<String>,
    pub to_slot: Option<String>,
    pub reason: SwitchReason,
    pub model: Option<String>,
    pub before_id: Option<String>,
    pub after_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Sample {
    pub at: DateTime<Utc>,
    pub account_id: String,
    pub input: Option<Counter>,
    pub cached: Option<Counter>,
    pub uncached: Option<Counter>,
    pub hit_pct: Option<f64>,
    pub ttft_ms: Option<Counter>,
    pub duration_ms: Counter,
    pub five_hour: Option<QuotaWindow>,
    pub weekly: Option<QuotaWindow>,
    pub observed_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UsageView {
    pub summary: Stats,
    pub buckets: Vec<Bucket>,
    pub by_slot: Vec<Group>,
    pub by_model: Vec<Group>,
    pub switches: Vec<Switch>,
    pub next_offset: Option<u32>,
    pub storage: StorageState,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SwitchQuery {
    pub switch_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SwitchDetail {
    pub event: Switch,
    pub before: Option<Sample>,
    pub after: Option<Sample>,
    pub delta_uncached: Option<SignedCounter>,
    pub delta_hit_pp: Option<f64>,
    pub reason: Option<MissingSampleReason>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClearQuery {
    pub confirm: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClearResult {
    pub cleared_at: DateTime<Utc>,
    pub epoch: Counter,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExportView {
    pub version: u8,
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub summary: Stats,
    pub buckets: Vec<Bucket>,
    pub by_slot: Vec<Group>,
    pub by_model: Vec<Group>,
    pub storage: StorageState,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RetryQuery {
    pub run_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpsChanged {
    pub area: OpsArea,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AlertActivation {
    pub alert_id: String,
}

pub fn ops_validation(message: &str) -> ErrorPayload {
    ErrorPayload::new(ErrorCode::ErrValidation, message)
}

pub fn validate_ops_id(id: &str) -> Result<(), ErrorPayload> {
    if Uuid::parse_str(id)
        .is_ok_and(|parsed| parsed.get_version_num() == 4 && parsed.to_string() == id)
    {
        Ok(())
    } else {
        Err(ops_validation("Invalid identifier"))
    }
}

impl ScheduleWrite {
    pub fn validate(&self) -> Result<(), ErrorPayload> {
        if self.rules.len() > 100 || self.expected_revision.0 > i64::MAX as u128 {
            return Err(ops_validation("Invalid schedule size or revision"));
        }
        let mut ids = HashSet::new();
        let mut occurrences = HashSet::new();
        for rule in &self.rules {
            validate_ops_id(&rule.id)?;
            validate_account_id(&rule.account_id)?;
            let t = rule.time.as_bytes();
            if t.len() != 5
                || t[2] != b':'
                || ![t[0], t[1], t[3], t[4]].iter().all(u8::is_ascii_digit)
                || &t[..2] > b"23".as_slice()
                || &t[3..] > b"59".as_slice()
                || rule.days.is_empty()
                || !ids.insert(&rule.id)
            {
                return Err(ops_validation("Invalid schedule rule"));
            }
            for day in &rule.days {
                if !(1..=7).contains(day)
                    || !occurrences.insert((&rule.account_id, day, &rule.time))
                {
                    return Err(ops_validation("Duplicate or invalid schedule day"));
                }
            }
        }
        Ok(())
    }
}

impl UsageQuery {
    pub fn validate(&self) -> Result<(), ErrorPayload> {
        if self.from >= self.to || self.to - self.from > Duration::days(31) {
            return Err(ops_validation(
                "Usage range must be positive and at most 31 days",
            ));
        }
        if let Some(id) = &self.account_id {
            validate_account_id(id)?;
        }
        Ok(())
    }
}

impl ClearQuery {
    pub fn validate(&self) -> Result<(), ErrorPayload> {
        if self.confirm {
            Ok(())
        } else {
            Err(ops_validation("Telemetry deletion requires confirmation"))
        }
    }
}

impl From<ExportQuery> for UsageQuery {
    fn from(q: ExportQuery) -> Self {
        Self {
            from: q.from,
            to: q.to,
            account_id: q.account_id,
            model: q.model,
            offset: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture<
        Q: serde::de::DeserializeOwned + Serialize,
        R: serde::de::DeserializeOwned + Serialize,
    >(
        fixtures: &serde_json::Value,
        command: &str,
    ) {
        let request = fixtures[command]["request"].clone();
        let response = fixtures[command]["response"].clone();
        let query: Q = serde_json::from_value(request.clone()).unwrap();
        let result: R = serde_json::from_value(response.clone()).unwrap();
        assert_eq!(
            serde_json::to_value(query).unwrap(),
            request,
            "{command} request"
        );
        assert_eq!(
            serde_json::to_value(result).unwrap(),
            response,
            "{command} response"
        );
    }

    #[test]
    fn models_ops_shared_contract_fixtures_cover_every_command() {
        let fixtures: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/fixtures/ops-contract.json")).unwrap();
        fixture::<TodayQuery, TodayView>(&fixtures, "get_today");
        fixture::<ScheduleWrite, TodayView>(&fixtures, "save_schedule");
        fixture::<DiagnosticQuery, DiagnosticReport>(&fixtures, "run_diagnostics");
        fixture::<AssistanceQuery, AssistancePreview>(&fixtures, "prepare_assistance");
        fixture::<UsageQuery, UsageView>(&fixtures, "get_usage");
        fixture::<SwitchQuery, SwitchDetail>(&fixtures, "get_switch_detail");
        fixture::<ClearQuery, ClearResult>(&fixtures, "clear_telemetry");
        fixture::<ExportQuery, ExportView>(&fixtures, "export_usage");
        fixture::<RetryQuery, Run>(&fixtures, "retry_wakeup");
        let event: OpsChanged = serde_json::from_value(fixtures["ops_changed"].clone()).unwrap();
        assert_eq!(
            serde_json::to_value(event).unwrap(),
            fixtures["ops_changed"]
        );
        let activation: AlertActivation =
            serde_json::from_value(fixtures["ops_toast_activated"].clone()).unwrap();
        assert_eq!(
            serde_json::to_value(activation).unwrap(),
            fixtures["ops_toast_activated"]
        );
    }

    #[test]
    fn models_ops_strict_requests_and_large_counts() {
        assert!(serde_json::from_value::<TodayQuery>(json!({"accountId":"secret"})).is_err());
        assert!(serde_json::from_value::<ScheduleWrite>(json!({"rules":[]})).is_err());
        assert!(serde_json::from_value::<ClearQuery>(json!({})).is_err());
        let count = serde_json::to_value(Counter(9_007_199_254_740_992)).unwrap();
        assert_eq!(count, json!("9007199254740992"));
        assert_eq!(serde_json::to_value(Counter(0)).unwrap(), json!(0));
        assert_eq!(
            serde_json::from_value::<Counter>(count).unwrap().0,
            9_007_199_254_740_992
        );
    }

    #[test]
    fn models_ops_schedule_and_range_boundaries() {
        let mut write: ScheduleWrite = serde_json::from_value(json!({
            "expectedRevision":0,"rules":[{"id":"9f7f3e96-489c-4c9e-b12f-f7184b321a18",
            "accountId":"cdx_test","enabled":false,"days":[1,7],"time":"23:59"}]
        }))
        .unwrap();
        write.validate().unwrap();
        write.rules[0].days.push(1);
        assert!(write.validate().is_err());
        write.rules[0].days = vec![1];
        write.rules[0].time = "24:00".into();
        assert!(write.validate().is_err());
        let range: UsageQuery = serde_json::from_value(json!({
            "from":"2026-12-01T00:00:00Z","to":"2027-01-01T00:00:00Z"
        }))
        .unwrap();
        range.validate().unwrap();
        let mut too_long = range;
        too_long.to += chrono::Duration::seconds(1);
        assert!(too_long.validate().is_err());
    }
}
