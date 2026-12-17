# AI Switcher (Windows)

A Windows-native desktop manager built with **Tauri 2**, **Rust**, and **React + TypeScript** for coordinating multiple **Codex CLI** accounts behind a local OpenAI-compatible proxy pool and swapping **Antigravity IDE (`agy`)** sessions locally.

> ⚠️ Using multiple subscription accounts may violate a provider's terms of service. AI Switcher operates strictly locally on your Windows machine — use at your own discretion.

## Key Features

### Codex Local Proxy & Fill-First Queue (`127.0.0.1:8783`)
- **OpenAI & Codex compatible endpoints** bound strictly to loopback (`127.0.0.1:{port}`): `/health`, `/v1/models`, `/v1/chat/completions`, `/v1/responses`, `/backend-api/codex/responses`, `/backend-api/wham/usage`, and `/backend-api/wham/accounts/check`.
- **Fill-First routing & sticky session affinity:** Routes requests through enabled accounts by queue order with prompt-cache session affinity, configurable failover threshold (`10%`, `5%`, `0%`), and Weekly Lock protection.
- **Isolated OAuth profiles:** Supports importing the machine default `~/.codex` profile (`isDefault: true`, never OAuth-rotated) alongside isolated OAuth profiles (`cdx_{8hex}`) with NTFS directory junctions for shared `sessions`, `skills`, `rules`, and copied `config.toml`.
- **Automatic token refresh & on-demand Prime:** Isolated background pre-expiry and reactive `401` OAuth refresh (`WRK-02`) plus one-click `Prime now` (`WRK-03`) for idle 5-hour windows.
- **Option `01B` compact quota view:** Per-account mono email extracted offline from local `auth.json` JWT claims (plus `/backend-api/wham/usage` fallback) and stacked `5h` / `7d` progress bars with a visual failover threshold marker on `5h`.

### Switcher Ops (`Today`, `Diagnostics` & `Ask AI`, `Usage`)
- **Today (`UI-WIN-05`):** Live proxy status, per-slot 5h/weekly quota & reset timestamps vs user wakeup schedules (`Rule[]` / `Run[]`), offline missed-wakeup recovery, and prioritized action alerts.
- **Usage Telemetry (`UI-WIN-07`):** Local SQLite storage (`ops.db`) tracking proxy inference requests, attempts, weighted prompt-cache hit/miss rates, P50/P95 prompt sizes, TTFT/duration percentiles, slot/model breakdowns, serving vs actual session switch details, and anonymized JSON export (`CMD-35`).
- **Diagnostics & Ask AI (`UI-WIN-06`):** Step-by-step checks for CLI detection, profiles, local proxy, model discovery, and client checks, paired with a strict allowlisted **Ask AI** prompt preview (free of tokens, keys, paths, and emails).

### Antigravity Saved Sessions & Windows Integration
- **Credential Manager + DPAPI Vault:** Captures, encrypts (`cred.dpapi`), and swaps **Antigravity (`agy` CLI)** OAuth credentials cleanly in Windows Credential Manager with automatic rollback on mismatch or failure.
- **Windows Desktop Shell & System Tray:** Frameless **Anodized Titanium Light** window with hide-to-tray, floating tray popover for quick status & Antigravity switching, optional launch on Windows startup (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`), background CLI version checks & updates, and orphan profile cleanup.

## Architecture & Local Data Layout

- **Frontend (`src/`):** React 18, TypeScript, Vite (`src/screens/`, `src/components/`, `src/utils/`, `src/types.ts`, `src/tauri.ts`).
- **Backend (`src-tauri/src/`):** Axum HTTP proxy (`proxy.rs`), Tauri IPC (`lib.rs`, `ops_ipc.rs`), state & account workflows (`app_state.rs`, `models.rs`, `store.rs`), quota & OAuth (`quota.rs`, `refresh.rs`, `login_watch.rs`, `prime/`), Ops SQLite & telemetry (`ops.rs`, `ops_store/`, `telemetry/`, `usage/`, `scheduler.rs`, `recovery.rs`, `alerts.rs`, `diagnostics.rs`), and Win32 adapters (`win_cli.rs`, `win_junction.rs`, `win_registry.rs`, `win_vault.rs`).
- **App Data (`ProjectDirs("dev", "hoangphan", "AI Account Switcher")` in LocalAppData):**
  - `state.json` — persisted accounts, settings, proxy config, CLI setups, and model registry (schema evolved with `default-on-missing`).
  - `proxy-key.dpapi` — DPAPI-encrypted local proxy API key (`aisw_...`).
  - `accounts/codex/{id}/auth.json` — isolated Codex OAuth tokens.
  - `accounts/antigravity/{id}/cred.dpapi` — DPAPI-encrypted Antigravity Credential Manager payload.
  - `ops.db` — ACL-restricted local SQLite telemetry, schedules, and wakeup runs (excludes prompts, tokens, raw errors, and emails).
  - `api_usage.json`, `auto-prime.log` — bounded legacy request counter cache and rotating prime log (no PII or secrets).

## Detailed Design Specs

- [UI Specification](specs/dd/windows-switcher/ui.md)
- [API, Tauri IPC & Proxy Specification](specs/dd/windows-switcher/api.md)
- [Workers, Wakeups & Telemetry Specification](specs/dd/windows-switcher/worker.md)

## Development & Verification (Windows)

Prerequisites: [Node.js](https://nodejs.org) 20+, [Rust](https://rustup.rs) (MSVC toolchain), and Microsoft Edge WebView2 (pre-installed on Windows 10/11).

```powershell
# Install frontend dependencies
npm install

# Run desktop app in development mode
npm run tauri dev

# Frontend checks (TypeScript, Vitest, Vite production bundle)
npx tsc --noEmit
npx vitest run
npm run build

# Rust checks (skip live Antigravity Credential Manager tests when testing locally)
cargo check --manifest-path src-tauri/Cargo.toml
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml -- --skip agy --skip antigravity

# Build Windows NSIS / MSI installers
npm run tauri build
```

## License

[MIT](LICENSE) © 2026 Hoang Phan.
