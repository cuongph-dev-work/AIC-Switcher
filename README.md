# AI Switcher (Windows & macOS Apple Silicon)

A native desktop manager built with **Tauri 2**, **Rust**, and **React + TypeScript** for coordinating multiple **Codex CLI** accounts behind a local OpenAI-compatible proxy pool and integrating **Antigravity IDE (`agy`)** locally on **Windows 10/11** and **macOS Apple Silicon (`aarch64-apple-darwin`)**.

> ⚠️ Using multiple subscription accounts may violate a provider's terms of service. AI Switcher operates strictly locally on your machine — use at your own discretion.

## Key Features

### Codex Local Proxy & Fill-First Queue (`127.0.0.1:8783`)
- **OpenAI & Codex compatible endpoints** bound strictly to loopback (`127.0.0.1:{port}`): `/health`, `/v1/models`, `/v1/chat/completions`, `/v1/responses`, `/backend-api/codex/responses`, `/backend-api/wham/usage`, and `/backend-api/wham/accounts/check`.
- **Fill-First routing & sticky session affinity:** Routes requests through enabled accounts by queue order with prompt-cache session affinity, configurable failover threshold (`10%`, `5%`, `0%`), and Weekly Lock protection.
- **Isolated OAuth profiles:** Supports importing the machine default `~/.codex` profile (`isDefault: true`, never OAuth-rotated) alongside isolated OAuth profiles (`cdx_{8hex}`) with NTFS directory junctions (Windows) or POSIX symbolic links (macOS) for shared `sessions`, `skills`, `rules`, and isolated `config.toml` (`cli_auth_credentials_store = "file"` on macOS).
- **Automatic token refresh & on-demand Prime:** Isolated background pre-expiry and reactive `401` OAuth refresh (`WRK-02`) plus one-click `Prime now` (`WRK-03`) for idle 5-hour windows.
- **Compact quota view:** Per-account mono email extracted offline from local `auth.json` JWT claims (plus `/backend-api/wham/usage` fallback) and stacked `5h` / `7d` progress bars with a visual failover threshold marker on `5h`.

### Switcher Ops (`Today`, `Diagnostics` & `Ask AI`, `Usage`)
- **Today:** Live proxy status, per-slot 5h/weekly quota & reset timestamps vs user wakeup schedules (`Rule[]` / `Run[]`), sleep/wake & offline missed-wakeup recovery, and prioritized action alerts.
- **Usage Telemetry:** Local SQLite storage (`ops.db`) tracking proxy inference requests, attempts, weighted prompt-cache hit/miss rates, P50/P95 prompt sizes, TTFT/duration percentiles, slot/model breakdowns, serving vs actual session switch details, and anonymized JSON export (`CMD-35`).
- **Diagnostics & Ask AI:** Step-by-step checks for CLI detection, profiles (`O_NOFOLLOW` / `0600` on macOS), local proxy, model discovery (`--listen stdio://` in ephemeral `CODEX_HOME`), and client checks, paired with a strict allowlisted **Ask AI** prompt preview (free of tokens, keys, paths, and emails).

### Platform Integrations (Windows vs macOS)
- **Windows:** Credential Manager + DPAPI vault for proxy API keys & Antigravity saved sessions, frameless window controls, system tray popover, `HKCU` startup Run entry, WinRT Toast alerts, and automatic CLI updates.
- **macOS (`v0.15.0` Apple Silicon):**
  - **Apple Keychain** storage for `proxy-api-key` (`security-framework`, graceful degraded status when Keychain is locked/denied without plaintext disk fallback).
  - **POSIX Security:** Private dirs `0700`, private files/SQLite/WAL/SHM `0600`, `O_NOFOLLOW` symlinks, descriptor-relative cleanup, and stable-inode `File::try_lock()` coordination.
  - **Native Desktop Shell:** Native macOS titlebar & traffic lights, menu bar template icon with multi-monitor Retina popover, `Cmd+W` hide-to-menu-bar, `Cmd+Q` graceful shutdown, `Cmd+,` Settings, Dock reopen, `LaunchAgent` startup (`--minimized`), `NSWorkspace` + `NWPathMonitor` sleep/wake recovery, and `UNUserNotification` alerts.
  - **Antigravity Manual Mode:** On macOS, detects `agy`, checks `agy login --status` on demand (`get_antigravity_login_status`), and launches official `agy login`. Saved-session swapping and Keychain credential copying are intentionally disabled (`UNSUPPORTED_PLATFORM`).

## Architecture & Local Data Layout

- **Frontend (`src/`):** React 18, TypeScript, Vite (`src/screens/`, `src/components/`, `src/utils/`, `src/types.ts`, `src/tauri.ts`), driven at runtime by `snapshot.platformCapabilities`.
- **Backend (`src-tauri/src/`):** Axum HTTP proxy (`proxy.rs`), Tauri IPC (`lib.rs`, `ops_ipc.rs`), state & account workflows (`app_state.rs`, `models.rs`, `store.rs`), quota & OAuth (`quota.rs`, `refresh.rs`, `login_watch.rs`, `prime/`), Ops SQLite & telemetry (`ops.rs`, `ops_store/`, `telemetry/`, `usage/`, `scheduler.rs`, `recovery.rs`, `alerts.rs`, `diagnostics.rs`), and OS adapters under `platform/{windows,macos}/`.
- **App Data Paths:**
  - **Windows:** `%LOCALAPPDATA%\hoangphan\AI Account Switcher\` (`proxy-key.dpapi`, `accounts/antigravity/{id}/cred.dpapi`).
  - **macOS:** `~/Library/Application Support/dev.hoangphan.ai-account-switcher/` (`proxy-api-key` stored in Apple Keychain).
  - Shared files: `state.json`, `ops.db`, `api_usage.json`, `auto-prime.log`, `accounts/codex/{id}/`.

## Detailed Design Specs

- **macOS Apple Silicon (`v0.15.0`):**
  - [macOS Architecture](specs/dd/macos-switcher/architecture.md)
  - [macOS Platform Integration](specs/dd/macos-switcher/platform.md)
  - [macOS Security & Boundaries](specs/dd/macos-switcher/security.md)
  - [macOS UI & Shell Adaptation](specs/dd/macos-switcher/ui.md)
  - [macOS Testing & Verification](specs/dd/macos-switcher/testing.md)
- **Windows (`v0.14.0`):**
  - [Windows UI Specification](specs/dd/windows-switcher/ui.md)
  - [Windows API, Tauri IPC & Proxy Specification](specs/dd/windows-switcher/api.md)
  - [Windows Workers, Wakeups & Telemetry Specification](specs/dd/windows-switcher/worker.md)

## Development, Testing & Packaging

### macOS Apple Silicon (ARM64)

Prerequisites: Xcode Command Line Tools / SDK, [Node.js](https://nodejs.org) 22+, [Rust](https://rustup.rs) toolchain (`aarch64-apple-darwin`).

```zsh
# Install dependencies
npm install

# Run desktop app in development mode (Vite on 127.0.0.1:5183 + Tauri macOS override)
npm run tauri:dev:macos

# Frontend build & Vitest unit tests
npm run build
npm test

# Rust checks & tests (always skip live Antigravity tests; run mocked macOS Antigravity tests separately)
cargo check --manifest-path src-tauri/Cargo.toml
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml -- --skip agy --skip antigravity
cargo test --manifest-path src-tauri/Cargo.toml --test antigravity_manual_mock

# Build personal ARM64 .app and .dmg (prepend CI=true in headless shells to skip Finder AppleScript)
npm run tauri:build:macos
```

> **Gatekeeper & Personal Ad-Hoc Signing Note (`v0.15.0`):** Personal ARM64 builds are locally ad-hoc signed without an Apple Developer ID or notarization. Launching from Finder works on the build Mac; copying `.app` or `.dmg` to another Mac will trigger Gatekeeper quarantine until explicitly allowed/cleared, and rebuilding changes the ad-hoc CDHash so macOS Keychain access may need re-approval.

### Windows

Prerequisites: [Node.js](https://nodejs.org) 20+, [Rust](https://rustup.rs) (MSVC toolchain), Microsoft Edge WebView2.

```powershell
npm install
npm run tauri dev
npx tsc --noEmit
npx vitest run
npm run build
cargo check --manifest-path src-tauri/Cargo.toml
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml -- --skip agy --skip antigravity
npm run tauri build
```

## License

[MIT](LICENSE) © 2026 Hoang Phan.
