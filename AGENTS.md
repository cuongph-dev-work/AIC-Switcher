# AI Account Switcher (Windows) Project Memory

## Shape

- **Windows Desktop App:** Tauri 2 + React 18 / TypeScript / Vite (Windows 10/11 target, WebView2, NSIS & MSI installers in `src-tauri/tauri.conf.json`).
- **Frontend (`src/`):** UI screens (`CodexScreen.tsx`, `AntigravityScreen.tsx`, `TodayScreen.tsx`, `UsageScreen.tsx`, `DiagnosticsScreen.tsx`, `SettingsScreen.tsx`, `TrayPopover.tsx`), components (`CodexQueueRow.tsx`, `CodexStackedQuota.tsx`, `QuotaBar.tsx`, `ScheduleDrawer.tsx`, `SwitchDetailModal.tsx`, `AskAiBox.tsx`, etc.), `src/types.ts` (mirrors Rust camelCase DTOs), `src/tauri.ts` (Tauri IPC wrapper + mock dev fallback), and `src/utils/`.
- **Backend (`src-tauri/src/`):** Commands & lifecycle in `lib.rs` / `app_state.rs`; local data layout persisted by `store.rs` under `ProjectDirs::from("dev", "hoangphan", "AI Account Switcher")` (`data_local_dir()`):
  - `state.json`: Codex & Antigravity accounts, active Antigravity ID, `proxyConfig`, `settings`, `toolSetups`, `modelRegistry` (evolves with `default-on-missing` + `ignore-unknown`).
  - `proxy-key.dpapi`: DPAPI-encrypted proxy API key (`aisw_...`).
  - `accounts/codex/{account-id}/auth.json` & `accounts/antigravity/{account-id}/cred.dpapi`.
  - `ops.db`: ACL-restricted SQLite database for Switcher Ops schedules, wakeup runs, requests/attempts, switches, quota samples, and maintenance.
  - `api_usage.json` and `auto-prime.log`: bounded background counters and rotating Prime log.

## Core Backend Modules (`src-tauri/src/`)

- `models.rs` & `models/ops.rs`: Shared DTOs/enums (`#[serde(rename_all = "camelCase")]`), validators/normalizers (including strict ASCII `normalize_optional_email`), and `AccountState` / `PoolMemberRuntimeState` derivation.
- `store.rs`: Atomic Win32 `MoveFileExW` file persistence, `STATE_IO_LOCK`, resilient JSON recovery, and state normalization.
- `proxy.rs` & `proxy/ops_trace.rs`: Loopback Axum HTTP server (`127.0.0.1:{port}`), Fill-First pool selection, sticky session affinity, prompt-cache preservation, streaming SSE & non-stream buffering, bounded gzip/zstd decompression, and WHAM passthrough routes.
- `quota.rs`, `refresh.rs`, `login_watch.rs`, `prime/` (`prime.rs`, `prime/scheduled.rs`): Quota polling (`WRK-01`), offline JWT email extraction, isolated Codex OAuth refresh (`WRK-02`, skipping `isDefault`), manual & scheduled Prime (`WRK-03`), OAuth login watchers & orphan scanner (`WRK-04`), and single-flight coordination.
- `ops.rs`, `ops_ipc.rs`, `ops_store/`, `scheduler.rs`, `recovery.rs`, `telemetry/`, `usage/`, `alerts.rs`, `diagnostics.rs`: Switcher Ops (`CMD-28..36`) main-only IPC capabilities, wakeup scheduler/recovery (`WRK-05`), telemetry batch writer & session switch pairing (`WRK-07`), diagnostics & Ask AI (`WRK-06`), and Windows Toast alerts.
- `win_cli.rs`, `win_junction.rs`, `win_registry.rs`, `win_vault.rs`, `tray.rs`, `redact.rs`, `runtime.rs`: Safe `.exe`/`.cmd` CLI spawning (`CREATE_NO_WINDOW`, `ProcessJob`), reparse-point-safe NTFS junction management & deletion, `HKCU` Run registry startup toggle, Windows Credential Manager + DPAPI vault, tray menu/popover, and secret redaction.

## Account, Privacy & Contract Rules

- **Specs (SSOT):** Detailed Design lives in `specs/dd/windows-switcher/{ui,api,worker}.md` (Vietnamese). Keep `src/types.ts` aligned 1-to-1 with `src-tauri/src/models.rs` and `models/ops.rs`.
- **Codex Machine Default Protection:** `isDefault: true` points at `{userProfile}/.codex` and must never rotate OAuth refresh tokens or delete user config files on account removal.
- **NTFS Junction Safety:** Always unlink/verify reparse points before recursive deletion (`win_junction.rs`) so `{userProfile}/.codex` subdirectories are never deleted recursively.
- **Email PII Boundary:** `codexAccounts[].email` is local UI metadata only (`state.json` / `AppSnapshot` / self-healed offline from `auth.json` in `CMD-01`). Redact `email` as `[REDACTED]` in `Debug` impls (`CodexAuthInfo`, `StoredCodexAccount`, `CodexAccount`, `CodexFetchOutcome`) and NEVER write or expose `email` in `ops.db`, `api_usage.json`, `auto-prime.log`, `prepare_assistance` (Ask AI), anonymized `export_usage`, or Windows Toast notifications.
- **Ops Main-Only Capability Boundary:** `CMD-28..36` reject `tray`, remote origins, or unpermitted callers before reading DTOs or `ops.db`.

## Build & Verification Commands (Windows)

- **Frontend scope (`.`):**
  - Typecheck: `npx tsc --noEmit`
  - Unit tests: `npx vitest run`
  - Bundle check: `npm run build`
- **Rust scope (`src-tauri`):**
  - Check: `cargo check --manifest-path src-tauri/Cargo.toml`
  - Lint: `cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings`
  - Tests: `cargo test --manifest-path src-tauri/Cargo.toml -- --skip agy --skip antigravity` (ALWAYS skip `agy`/`antigravity` integration tests locally to avoid altering real Windows Credential Manager entries).
- **Full Desktop App:** `npm run tauri dev` (dev), `npm run tauri build` (release NSIS/MSI bundle).

## Guardrails

- Keep edits scoped; preserve locking order (never hold state/DB locks across network I/O).
- Never run live `agy`/`antigravity` Credential Manager tests without mocking, and never delete user `~/.codex` or external CLI config dirs unless explicitly instructed.
- Always commit using explicit `git add <file>` (never `git add -A`) on `chore/*`, `feat/*`, or `fix/*` branches and merge cleanly into `main`.
