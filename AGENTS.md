# AI Account Switcher Project Memory

## Shape

- **Cross-Platform Desktop App (`v0.15.0`):** Tauri 2 (`~2.11.2`) + React 18 / TypeScript / Vite supporting **Windows 10/11** (`src-tauri/tauri.conf.json`, NSIS/MSI) and **macOS Apple Silicon (`aarch64-apple-darwin`)** (`src-tauri/tauri.macos.conf.json`, `.app`/`.dmg`, `minimumSystemVersion: "13.0"`, Vite dev port `5183`).
- **Frontend (`src/`):** UI screens (`CodexScreen.tsx`, `AntigravityScreen.tsx`, `TodayScreen.tsx`, `UsageScreen.tsx`, `DiagnosticsScreen.tsx`, `SettingsScreen.tsx`, `TrayPopover.tsx`), components (`AppShell.tsx`, `CodexQueueRow.tsx`, `CodexModals.tsx`, `QuotaBar.tsx`, etc.), `src/types.ts` (mirrors Rust camelCase DTOs including `PlatformCapabilities` and `AntigravityManualStatus`), `src/tauri.ts` (Tauri IPC wrapper + mock dev fallback), and `src/utils/`.
- **App Data Layout:**
  - **Windows:** `ProjectDirs::from("dev", "hoangphan", "AI Account Switcher")` in `LocalAppData` (`proxy-key.dpapi`, `accounts/antigravity/{id}/cred.dpapi`).
  - **macOS:** `BaseDirs::data_local_dir().join("dev.hoangphan.ai-account-switcher")` (`~/Library/Application Support/dev.hoangphan.ai-account-switcher/`), with `proxy-api-key` stored in **Apple Keychain** (`service: dev.hoangphan.ai-account-switcher`, `account: proxy-api-key`; no plaintext disk fallback when locked).
  - Common files: `state.json`, `ops.db` (+ `-wal`/`-shm`), `api_usage.json`, `auto-prime.log`, `accounts/codex/{id}/`.

## Core Backend Modules (`src-tauri/src/`)

- `platform/{types,mod,windows,macos}.rs`: OS abstraction selected via `#[cfg(windows)]` / `#[cfg(target_os = "macos")]` (`cli`, `vault`, `filesystem`, `startup`, `process`, `system`, `capabilities`, `app_data_dir`).
  - **Windows (`platform/windows/`):** Safe `.exe`/`.cmd` CLI spawning (`CREATE_NO_WINDOW`, `ProcessJob`), reparse-point-safe NTFS junction management, `HKCU` Run startup toggle, Credential Manager + DPAPI vault, Win32 `MoveFileExW` & DACLs.
  - **macOS (`platform/macos/`):** Finder-safe `PATH` enrichment without sourcing shell rc files, `codex app-server --listen stdio://` capability probe with fallback `--stdio`, isolated `cli_auth_credentials_store = "file"`, POSIX `0700`/`0600` perms, `O_NOFOLLOW` + dir-fd unlink cleanup, stable-inode `File::try_lock()`, Apple Keychain (`security-framework`), POSIX process groups (`SIGTERM` → 3s → `SIGKILL` + reap), `tauri-plugin-autostart` (`LaunchAgent --minimized`), `NSWorkspace` sleep/wake + `NWPathMonitor` + `CLOCK_UPTIME_RAW`.
- `models.rs` & `models/ops.rs`: Shared DTOs/enums (`#[serde(rename_all = "camelCase")]`, `ErrorCode::UnsupportedPlatform` -> `"UNSUPPORTED_PLATFORM"`, `PlatformCapabilities`, `AntigravityManualStatus`), validators/normalizers.
- `proxy.rs` & `proxy/ops_trace.rs`: Loopback Axum HTTP server (`127.0.0.1:{port}`), Fill-First pool selection, sticky session affinity, streaming SSE & non-stream buffering, bounded compression, WHAM routes.
- `quota.rs`, `refresh.rs`, `login_watch.rs`, `prime/`: Quota polling (`WRK-01`, skipping background Antigravity capture/sync on macOS), isolated ephemeral `CODEX_HOME` for `discover_codex_models_sync`, OAuth refresh (`WRK-02`), manual/scheduled Prime (`WRK-03`), login watchers & orphan scanner (`WRK-04`, manual-only Antigravity watcher on macOS).
- `ops.rs`, `ops_ipc.rs`, `ops_store/`, `scheduler.rs`, `recovery.rs`, `telemetry/`, `usage/`, `alerts.rs`, `diagnostics.rs`, `tray.rs`, `redact.rs`, `runtime.rs`, `lib.rs`, `app_state.rs`: Switcher Ops (`CMD-28..36` + main-only `get_antigravity_login_status`), sleep-aware wakeup scheduler/recovery (`WRK-05`), native macOS menu (`Cmd+W`, `Cmd+Q`, `Cmd+,`, Edit) + Dock Reopen + `ExitRequested` graceful shutdown, template menu bar icon & Retina multi-monitor popover positioning.

## Account, Privacy & Contract Rules

- **Specs (SSOT):** Detailed Design lives in `specs/dd/windows-switcher/{ui,api,worker}.md` and `specs/dd/macos-switcher/{architecture,platform,security,ui,testing}.md`. Keep `src/types.ts` aligned 1-to-1 with `src-tauri/src/models.rs` and `platform/types.rs`.
- **Codex Machine Default Protection:** `isDefault: true` points at `~/.codex` and must never overwrite `auth.json` / `config.toml`, rotate OAuth refresh tokens, or delete user config files on account removal.
- **Link & Symlink Safety:** Always check reparse points / `O_NOFOLLOW` / `is_safe_codex_junction_source` before linking and descriptor-relative unlink before recursive removal (`safe_remove_dir_tree`) so `~/.codex` subdirectories are never deleted.
- **Antigravity on macOS Policy:** Manual-mode only (`supportsAgySwitch: false`). Never read, copy, or modify Antigravity Apple Keychain entries; reject auto-swap, `Reauth`, and auto-update calls with `UNSUPPORTED_PLATFORM`.
- **Email PII Boundary:** `codexAccounts[].email` is local UI metadata only (`state.json` / `AppSnapshot`). Redact `email` as `[REDACTED]` in `Debug` impls and NEVER write or expose `email` in `ops.db`, `api_usage.json`, `auto-prime.log`, `prepare_assistance` (Ask AI), anonymized `export_usage`, or native notifications.
- **Ops Main-Only Capability Boundary:** `CMD-28..36` and `get_antigravity_login_status` require the `ops-commands` capability on the `main` window only and reject `tray` or external origins.

## Build & Verification Commands

- **Frontend scope (`.`):**
  - Build & Typecheck: `npm run build`
  - Unit tests: `npm test` (`vitest run`)
- **Rust scope (`src-tauri`):**
  - Check: `cargo check --manifest-path src-tauri/Cargo.toml`
  - Lint: `cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings`
  - Tests: `cargo test --manifest-path src-tauri/Cargo.toml -- --skip agy --skip antigravity` (always skip live `agy`/`antigravity` tests to protect system credentials)
  - Mocked Antigravity tests (macOS): `cargo test --manifest-path src-tauri/Cargo.toml --test antigravity_manual_mock`
- **Full Desktop App:**
  - macOS Dev / Build: `npm run tauri:dev:macos` / `npm run tauri:build:macos`
  - Windows Dev / Build: `npm run tauri dev` / `npm run tauri build`

## Guardrails

- Keep edits scoped; preserve locking order (never hold state/DB locks across network I/O or Keychain/UI calls).
- Never run live `agy`/`antigravity` credential tests without mocking, and never delete or overwrite user `~/.codex`.
- Always commit using explicit `git add <file>` (never `git add -A`) on `chore/*`, `feat/*`, or `fix/*` branches; never push or merge unless asked.
