use super::filesystem::{atomic_write_bytes, ensure_private_dir, read_file_bytes_bounded};
use super::process::{run_command_with_timeout, ManagedProcess, ProcessHandle};
use crate::models::{
    is_version_outdated, CliSetupInfo, CliSetupSource, ErrorCode, ErrorPayload, ToolId,
    ToolSetupsSnapshot, MSG15_INVALID_CLI_PATH,
};
pub use crate::platform::types::{AgyAction, CodexAction};
use crate::platform::types::{
    extract_cli_failure_detail, has_unsafe_cli_chars, manual_update_hint, CodexInstallSource,
    CLI_FAST_TIMEOUT,
};
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

fn app_server_listen_cache() -> &'static Mutex<HashMap<PathBuf, bool>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, bool>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn home_dir() -> Option<PathBuf> {
    directories::BaseDirs::new().map(|d| d.home_dir().to_path_buf())
}

pub fn default_codex_config_dir() -> Option<String> {
    home_dir().map(|h| h.join(".codex").to_string_lossy().to_string())
}

fn is_safe_unix_abs_path(path: &str) -> bool {
    if has_unsafe_cli_chars(path) {
        return false;
    }
    let trimmed = path.trim();
    !trimmed.is_empty() && trimmed.starts_with('/') && !trimmed.starts_with("//")
}

fn is_world_writable(meta: &fs::Metadata) -> bool {
    (meta.permissions().mode() & 0o002) != 0
}

pub fn validate_manual_cli_path(path: &str) -> Result<PathBuf, ErrorPayload> {
    if !is_safe_unix_abs_path(path) {
        return Err(ErrorPayload::new(
            ErrorCode::ErrValidation,
            MSG15_INVALID_CLI_PATH,
        ));
    }
    let candidate = PathBuf::from(path.trim());
    let Ok(meta) = fs::metadata(&candidate) else {
        return Err(ErrorPayload::new(
            ErrorCode::ErrCliMissing,
            MSG15_INVALID_CLI_PATH,
        ));
    };
    if !meta.is_file() || (meta.permissions().mode() & 0o111) == 0 {
        return Err(ErrorPayload::new(
            ErrorCode::ErrCliMissing,
            MSG15_INVALID_CLI_PATH,
        ));
    }
    if is_world_writable(&meta) {
        return Err(ErrorPayload::new(
            ErrorCode::ErrValidation,
            MSG15_INVALID_CLI_PATH,
        ));
    }
    let canon_parent = fs::canonicalize(&candidate)
        .ok()
        .and_then(|canon| canon.parent().map(Path::to_path_buf));
    for parent in [candidate.parent().map(Path::to_path_buf), canon_parent]
        .into_iter()
        .flatten()
    {
        if fs::metadata(&parent).is_ok_and(|pm| is_world_writable(&pm)) {
            return Err(ErrorPayload::new(
                ErrorCode::ErrValidation,
                MSG15_INVALID_CLI_PATH,
            ));
        }
    }
    Ok(candidate)
}

fn build_enriched_child_path(binary_path: &Path) -> std::ffi::OsString {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut push_dir = |p: PathBuf| {
        if fs::metadata(&p)
            .is_ok_and(|meta| meta.is_dir() && !is_world_writable(&meta))
            && seen.insert(p.clone())
        {
            dirs.push(p);
        }
    };

    if let Some(parent) = binary_path.parent() {
        push_dir(parent.to_path_buf());
    }
    if let Ok(canon) = fs::canonicalize(binary_path) {
        if let Some(parent) = canon.parent() {
            push_dir(parent.to_path_buf());
        }
    }
    if let Some(home) = home_dir() {
        push_dir(home.join(".volta/bin"));
        push_dir(home.join(".local/bin"));
        push_dir(home.join(".npm-global/bin"));
    }
    push_dir(PathBuf::from("/opt/homebrew/bin"));
    push_dir(PathBuf::from("/usr/local/bin"));

    if let Some(existing) = env::var_os("PATH") {
        for entry in env::split_paths(&existing) {
            if entry.is_absolute() {
                push_dir(entry);
            }
        }
    }
    push_dir(PathBuf::from("/usr/bin"));
    push_dir(PathBuf::from("/bin"));

    env::join_paths(dirs).unwrap_or_default()
}

fn build_cli_command(
    binary_path: &Path,
    static_args: &[&str],
    codex_home: Option<&Path>,
) -> Result<Command, ErrorPayload> {
    let path_str = binary_path
        .to_str()
        .ok_or_else(|| ErrorPayload::new(ErrorCode::ErrValidation, MSG15_INVALID_CLI_PATH))?;
    let validated = validate_manual_cli_path(path_str)?;

    let mut cmd = Command::new(&validated);
    cmd.args(static_args);
    cmd.env("PATH", build_enriched_child_path(&validated));
    if let Some(home) = codex_home {
        cmd.env("CODEX_HOME", home);
    }
    cmd.process_group(0);
    Ok(cmd)
}

pub fn run_codex_action(
    binary_path: &Path,
    action: CodexAction,
    codex_home: Option<&Path>,
    timeout: Duration,
) -> Result<Output, ErrorPayload> {
    let cmd = build_cli_command(binary_path, action.args(), codex_home)?;
    run_command_with_timeout(cmd, timeout)
}

pub fn run_agy_action(
    binary_path: &Path,
    action: AgyAction,
    timeout: Duration,
) -> Result<Output, ErrorPayload> {
    let cmd = build_cli_command(binary_path, action.args(), None)?;
    run_command_with_timeout(cmd, timeout)
}

fn supports_app_server_listen_stdio(binary_path: &Path, codex_home: Option<&Path>) -> bool {
    let cache_key = fs::canonicalize(binary_path).unwrap_or_else(|_| binary_path.to_path_buf());
    if let Some(&cached) = app_server_listen_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&cache_key)
    {
        return cached;
    }

    let supports = build_cli_command(binary_path, &["app-server", "--help"], codex_home)
        .and_then(|cmd| run_command_with_timeout(cmd, CLI_FAST_TIMEOUT))
        .map(|out| {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            stdout.contains("--listen") || stderr.contains("--listen")
        })
        .unwrap_or(false);

    app_server_listen_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(cache_key, supports);
    supports
}

pub fn spawn_codex_app_server(
    binary_path: &Path,
    codex_home: Option<&Path>,
) -> Result<Child, ErrorPayload> {
    let args: &[&str] = if supports_app_server_listen_stdio(binary_path, codex_home) {
        &["app-server", "--listen", "stdio://"]
    } else {
        &["app-server", "--stdio"]
    };
    let mut cmd = build_cli_command(binary_path, args, codex_home)?;
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    cmd.spawn().map_err(|e| {
        ErrorPayload::new(
            ErrorCode::ErrCliMissing,
            format!("Failed to spawn codex app-server: {e}"),
        )
    })
}

pub fn spawn_codex_login(
    binary_path: &Path,
    codex_home: &Path,
) -> Result<ManagedProcess, ErrorPayload> {
    let mut cmd = build_cli_command(binary_path, CodexAction::Login.args(), Some(codex_home))?;
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let child = cmd.spawn().map_err(|e| {
        ErrorPayload::new(
            ErrorCode::ErrCliMissing,
            format!("Failed to spawn codex login: {e}"),
        )
    })?;
    let job = ProcessHandle::attach(&child);
    Ok(ManagedProcess::with_stderr_capture(child, job))
}

pub fn spawn_agy_login(binary_path: &Path) -> Result<ManagedProcess, ErrorPayload> {
    let mut cmd = build_cli_command(binary_path, AgyAction::Login.args(), None)?;
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let child = cmd.spawn().map_err(|e| {
        ErrorPayload::new(
            ErrorCode::ErrCliMissing,
            format!("Failed to spawn agy login: {e}"),
        )
    })?;
    let job = ProcessHandle::attach(&child);
    Ok(ManagedProcess::with_stderr_capture(child, job))
}

fn classify_codex_install_path(
    raw_str: &str,
    canon_str: &str,
    has_npm: bool,
) -> CodexInstallSource {
    if raw_str.contains("/.volta/") || canon_str.contains("/.volta/") {
        return CodexInstallSource::Volta;
    }
    // Check npm global layout before Homebrew prefixes so `npm -g @openai/codex` under
    // Homebrew Node (`/opt/homebrew/lib/node_modules/@openai/codex/...`) stays `Npm` (or
    // `Unknown` if `npm` is missing) instead of being mislabeled as Homebrew.
    if canon_str.contains("/node_modules/@openai/codex/") || raw_str.contains("/node_modules/") {
        return if has_npm {
            CodexInstallSource::Npm
        } else {
            CodexInstallSource::Unknown
        };
    }
    if raw_str.starts_with("/opt/homebrew/Cellar/")
        || canon_str.starts_with("/opt/homebrew/Cellar/")
        || raw_str.starts_with("/opt/homebrew/Caskroom/")
        || canon_str.starts_with("/opt/homebrew/Caskroom/")
        || raw_str.starts_with("/opt/homebrew/")
        || canon_str.starts_with("/opt/homebrew/")
        || raw_str.starts_with("/usr/local/Cellar/")
        || canon_str.starts_with("/usr/local/Cellar/")
        || raw_str.starts_with("/usr/local/Homebrew/")
        || canon_str.starts_with("/usr/local/Homebrew/")
    {
        return CodexInstallSource::Homebrew;
    }
    CodexInstallSource::Unknown
}

pub fn detect_codex_install_source(binary_path: Option<&Path>) -> CodexInstallSource {
    let Some(path) = binary_path else {
        return CodexInstallSource::Unknown;
    };
    let raw_str = path.to_string_lossy();
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let canon_str = canonical.to_string_lossy();
    let has_npm = canon_str.contains("/node_modules/@openai/codex/")
        && find_npm_cli(Some(path)).is_some();

    classify_codex_install_path(&raw_str, &canon_str, has_npm)
}

pub fn find_npm_cli(codex_binary_path: Option<&Path>) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(bin) = codex_binary_path {
        if let Some(parent) = bin.parent() {
            candidates.push(parent.join("npm"));
        }
    }
    if let Some(home) = home_dir() {
        candidates.push(home.join(".npm-global/bin/npm"));
    }
    candidates.push(PathBuf::from("/usr/local/bin/npm"));
    candidates.push(PathBuf::from("/opt/homebrew/bin/npm"));
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            candidates.push(dir.join("npm"));
        }
    }

    for cand in candidates {
        if let Some(s) = cand.to_str() {
            if validate_manual_cli_path(s).is_ok() {
                return Some(cand);
            }
        }
    }
    None
}

pub fn run_codex_npm_update(
    codex_binary_path: Option<&Path>,
    timeout: Duration,
) -> Result<(), ErrorPayload> {
    let source = detect_codex_install_source(codex_binary_path);
    if source != CodexInstallSource::Npm {
        let hint = manual_update_hint(ToolId::Codex, source)
            .unwrap_or_else(|| "Vui lòng cập nhật Codex CLI thủ công.".to_string());
        return Err(ErrorPayload::new(ErrorCode::UnsupportedPlatform, hint));
    }

    let npm_path = find_npm_cli(codex_binary_path).ok_or_else(|| {
        ErrorPayload::new(
            ErrorCode::ErrCliMissing,
            "Không tìm thấy npm hợp lệ để cập nhật Codex CLI.",
        )
    })?;
    let cmd = build_cli_command(&npm_path, &["install", "-g", "@openai/codex@latest"], None)?;
    let output = run_command_with_timeout(cmd, timeout)?;
    if !output.status.success() {
        let detail = extract_cli_failure_detail(&output, "npm install -g @openai/codex@latest failed");
        return Err(ErrorPayload::new(ErrorCode::ErrUpstream, detail));
    }
    Ok(())
}

pub fn run_agy_cli_update(_agy_binary_path: &Path, _timeout: Duration) -> Result<(), ErrorPayload> {
    let hint = manual_update_hint(ToolId::Antigravity, CodexInstallSource::Unknown)
        .unwrap_or_else(|| "Vui lòng cập nhật Antigravity CLI thủ công.".to_string());
    Err(ErrorPayload::new(ErrorCode::UnsupportedPlatform, hint))
}

pub fn probe_cli_version(tool_id: ToolId, binary_path: &Path) -> Result<String, ErrorPayload> {
    probe_cli_version_with_timeout(tool_id, binary_path, CLI_FAST_TIMEOUT)
}

fn probe_cli_version_with_timeout(
    tool_id: ToolId,
    binary_path: &Path,
    timeout: Duration,
) -> Result<String, ErrorPayload> {
    let res = match tool_id {
        ToolId::Codex => run_codex_action(binary_path, CodexAction::Version, None, timeout),
        ToolId::Antigravity => run_agy_action(binary_path, AgyAction::Version, timeout),
    };
    let output = res.map_err(|err| {
        if err.code == ErrorCode::ErrValidation {
            err
        } else {
            ErrorPayload::new(ErrorCode::ErrCliMissing, MSG15_INVALID_CLI_PATH)
        }
    })?;
    if !output.status.success() {
        return Err(ErrorPayload::new(
            ErrorCode::ErrCliMissing,
            MSG15_INVALID_CLI_PATH,
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let version = stdout
        .lines()
        .chain(stderr.lines())
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(ToString::to_string);
    version.ok_or_else(|| ErrorPayload::new(ErrorCode::ErrCliMissing, MSG15_INVALID_CLI_PATH))
}

pub fn ensure_codex_file_credentials_store(toml_content: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    let mut in_table = false;
    let mut replaced = false;

    for raw_line in toml_content.lines() {
        let trimmed = raw_line.trim();
        if !in_table && trimmed.starts_with('[') {
            if !replaced {
                lines.insert(0, "cli_auth_credentials_store = \"file\"".to_string());
                replaced = true;
            }
            in_table = true;
        }
        if !in_table {
            let without_comment = trimmed.split('#').next().unwrap_or("").trim();
            if let Some(lhs) = without_comment.split('=').next() {
                if lhs.trim() == "cli_auth_credentials_store" {
                    if !replaced {
                        lines.push("cli_auth_credentials_store = \"file\"".to_string());
                        replaced = true;
                    }
                    continue;
                }
            }
        }
        lines.push(raw_line.to_string());
    }

    if !replaced {
        lines.insert(0, "cli_auth_credentials_store = \"file\"".to_string());
    }

    let mut out = lines.join("\n");
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

pub fn prepare_isolated_codex_config(
    default_dir: Option<&Path>,
    prep_dir: &Path,
) -> std::io::Result<()> {
    ensure_private_dir(prep_dir)?;
    let existing = default_dir
        .map(|def| def.join("config.toml"))
        .and_then(|p| read_file_bytes_bounded(&p, 1024 * 1024).ok().flatten())
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_default();

    let updated = ensure_codex_file_credentials_store(&existing);
    atomic_write_bytes(&prep_dir.join("config.toml"), updated.as_bytes())
        .map_err(|e| std::io::Error::other(e.to_string()))
}

fn collect_codex_candidates() -> Vec<(PathBuf, CliSetupSource)> {
    let mut out = Vec::new();
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            out.push((dir.join("codex"), CliSetupSource::Path));
        }
    }
    if let Some(home) = home_dir() {
        out.push((home.join(".volta/bin/codex"), CliSetupSource::Default));
        out.push((home.join(".local/bin/codex"), CliSetupSource::Default));
    }
    out.push((PathBuf::from("/opt/homebrew/bin/codex"), CliSetupSource::Default));
    out.push((PathBuf::from("/usr/local/bin/codex"), CliSetupSource::Default));
    if let Some(home) = home_dir() {
        out.push((home.join(".npm-global/bin/codex"), CliSetupSource::Default));
    }
    out
}

fn collect_agy_candidates() -> Vec<(PathBuf, CliSetupSource)> {
    let mut out = Vec::new();
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            out.push((dir.join("agy"), CliSetupSource::Path));
        }
    }
    if let Some(home) = home_dir() {
        out.push((home.join(".local/bin/agy"), CliSetupSource::Default));
    }
    out.push((PathBuf::from("/opt/homebrew/bin/agy"), CliSetupSource::Default));
    out.push((PathBuf::from("/usr/local/bin/agy"), CliSetupSource::Default));
    out
}

fn detect_single_tool(
    tool_id: ToolId,
    existing: Option<&CliSetupInfo>,
    default_config_dir: Option<String>,
    candidates: Vec<(PathBuf, CliSetupSource)>,
) -> CliSetupInfo {
    let (latest_version, version_checked_at) = if tool_id == ToolId::Codex {
        (
            existing.and_then(|prev| prev.latest_version.clone()),
            existing.and_then(|prev| prev.version_checked_at.clone()),
        )
    } else {
        (None, None)
    };

    if let Some(prev) = existing {
        if prev.source == CliSetupSource::Manual {
            if let Some(ref manual_path) = prev.binary_path {
                if let Ok(validated) = validate_manual_cli_path(manual_path) {
                    if let Ok(version) = probe_cli_version(tool_id, &validated) {
                        let update_available =
                            is_version_outdated(Some(&version), latest_version.as_deref());
                        return CliSetupInfo {
                            tool_id,
                            binary_path: Some(validated.to_string_lossy().to_string()),
                            default_config_dir,
                            detected: true,
                            version: Some(version),
                            source: CliSetupSource::Manual,
                            latest_version,
                            update_available,
                            version_checked_at,
                        };
                    }
                }
            }
        }
    }

    let mut seen = HashSet::new();
    for (candidate, source) in candidates {
        if !seen.insert(candidate.clone()) {
            continue;
        }
        let Some(path_str) = candidate.to_str() else {
            continue;
        };
        let Ok(validated) = validate_manual_cli_path(path_str) else {
            continue;
        };
        if let Ok(version) = probe_cli_version(tool_id, &validated) {
            let update_available = is_version_outdated(Some(&version), latest_version.as_deref());
            return CliSetupInfo {
                tool_id,
                binary_path: Some(validated.to_string_lossy().to_string()),
                default_config_dir,
                detected: true,
                version: Some(version),
                source,
                latest_version,
                update_available,
                version_checked_at,
            };
        }
    }

    CliSetupInfo {
        tool_id,
        binary_path: None,
        default_config_dir,
        detected: false,
        version: None,
        source: CliSetupSource::Default,
        latest_version: None,
        update_available: false,
        version_checked_at: None,
    }
}

pub(crate) fn first_codex_candidate() -> Option<PathBuf> {
    collect_codex_candidates().into_iter().find_map(|(path, _)| {
        path.to_str()
            .and_then(|text| validate_manual_cli_path(text).ok())
    })
}

pub fn detect_single_tool_auto(tool_id: ToolId) -> CliSetupInfo {
    match tool_id {
        ToolId::Codex => detect_single_tool(
            ToolId::Codex,
            None,
            default_codex_config_dir(),
            collect_codex_candidates(),
        ),
        ToolId::Antigravity => detect_single_tool(
            ToolId::Antigravity,
            None,
            None,
            collect_agy_candidates(),
        ),
    }
}

pub fn detect_cli_setups(existing: Option<&ToolSetupsSnapshot>) -> ToolSetupsSnapshot {
    let codex = detect_single_tool(
        ToolId::Codex,
        existing.map(|s| &s.codex),
        default_codex_config_dir(),
        collect_codex_candidates(),
    );
    let antigravity = detect_single_tool(
        ToolId::Antigravity,
        existing.map(|s| &s.antigravity),
        None,
        collect_agy_candidates(),
    );
    ToolSetupsSnapshot { codex, antigravity }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use uuid::Uuid;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("aisw-mac-cli-{tag}-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn validate_manual_cli_path_supports_spaces_unicode_symlinks_and_exec_bit() {
        let root = temp_dir("validate");
        let spaced_dir = root.join("Công cụ Codex");
        fs::create_dir_all(&spaced_dir).unwrap();

        let non_exec = spaced_dir.join("codex-noexec");
        fs::write(&non_exec, "#!/bin/sh\necho codex-cli 0.154.0\n").unwrap();
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            validate_manual_cli_path(non_exec.to_str().unwrap())
                .unwrap_err()
                .code,
            ErrorCode::ErrCliMissing
        );

        let exec = spaced_dir.join("codex-exec");
        fs::write(&exec, "#!/bin/sh\necho codex-cli 0.154.0\n").unwrap();
        fs::set_permissions(&exec, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            validate_manual_cli_path(exec.to_str().unwrap()).unwrap(),
            exec
        );

        let link = root.join("codex-link");
        symlink(&exec, &link).unwrap();
        assert_eq!(
            validate_manual_cli_path(link.to_str().unwrap()).unwrap(),
            link
        );

        for bad in [
            "",
            "relative/codex",
            "//server/share/codex",
            "/usr/bin/codex;whoami",
            "/usr/bin/codex & calc",
            "/usr/bin/codex\nwhoami",
        ] {
            assert_eq!(
                validate_manual_cli_path(bad).unwrap_err().code,
                ErrorCode::ErrValidation
            );
        }

        let world_writable_exec = root.join("codex-ww");
        fs::write(&world_writable_exec, "#!/bin/sh\necho ok\n").unwrap();
        fs::set_permissions(&world_writable_exec, fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            validate_manual_cli_path(world_writable_exec.to_str().unwrap())
                .unwrap_err()
                .code,
            ErrorCode::ErrValidation
        );

        let enriched = build_enriched_child_path(&exec);
        let enriched_entries: Vec<PathBuf> = env::split_paths(&enriched).collect();
        assert!(enriched_entries.contains(&spaced_dir));

        let world_writable_dir = root.join("ww-dir");
        fs::create_dir_all(&world_writable_dir).unwrap();
        fs::set_permissions(&world_writable_dir, fs::Permissions::from_mode(0o777)).unwrap();
        let ww_inside_bin = world_writable_dir.join("codex");
        fs::write(&ww_inside_bin, "#!/bin/sh\necho ok\n").unwrap();
        fs::set_permissions(&ww_inside_bin, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            validate_manual_cli_path(ww_inside_bin.to_str().unwrap())
                .unwrap_err()
                .code,
            ErrorCode::ErrValidation
        );
        let symlink_to_ww = root.join("link-to-ww");
        symlink(&ww_inside_bin, &symlink_to_ww).unwrap();
        assert_eq!(
            validate_manual_cli_path(symlink_to_ww.to_str().unwrap())
                .unwrap_err()
                .code,
            ErrorCode::ErrValidation
        );
        let ww_enriched: Vec<PathBuf> =
            env::split_paths(&build_enriched_child_path(&ww_inside_bin)).collect();
        assert!(!ww_enriched.contains(&world_writable_dir));
        assert!(!ww_enriched.contains(&PathBuf::from("/tmp")));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ensure_codex_file_credentials_store_rewrites_or_inserts_before_tables() {
        let empty = ensure_codex_file_credentials_store("");
        assert_eq!(empty, "cli_auth_credentials_store = \"file\"\n");

        let with_keychain = "model = \"gpt-6\"\ncli_auth_credentials_store = \"keychain\"\n\n[projects.\"/tmp\"]\ntrust_level = \"trusted\"\n";
        let fixed = ensure_codex_file_credentials_store(with_keychain);
        assert!(fixed.contains("cli_auth_credentials_store = \"file\""));
        assert!(!fixed.contains("keychain"));
        assert!(fixed.contains("[projects.\"/tmp\"]"));

        let table_first = "[features]\nfast = true\ncli_auth_credentials_store = \"auto\"\n";
        let inserted = ensure_codex_file_credentials_store(table_first);
        assert!(inserted.starts_with("cli_auth_credentials_store = \"file\"\n[features]"));
    }

    #[test]
    fn detect_codex_install_source_recognizes_volta_and_npm() {
        let root = temp_dir("install-src");
        let volta_bin = root.join(".volta/bin/codex");
        fs::create_dir_all(volta_bin.parent().unwrap()).unwrap();
        fs::write(&volta_bin, "#!/bin/sh\necho ok\n").unwrap();
        fs::set_permissions(&volta_bin, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            detect_codex_install_source(Some(&volta_bin)),
            CodexInstallSource::Volta
        );

        let npm_bin_dir = root.join("custom-npm/bin");
        let pkg_bin = root.join("custom-npm/lib/node_modules/@openai/codex/bin/codex");
        fs::create_dir_all(&npm_bin_dir).unwrap();
        fs::create_dir_all(pkg_bin.parent().unwrap()).unwrap();
        fs::write(&pkg_bin, "#!/bin/sh\necho ok\n").unwrap();
        fs::set_permissions(&pkg_bin, fs::Permissions::from_mode(0o755)).unwrap();
        let npm_exe = npm_bin_dir.join("npm");
        fs::write(&npm_exe, "#!/bin/sh\necho 10\n").unwrap();
        fs::set_permissions(&npm_exe, fs::Permissions::from_mode(0o755)).unwrap();
        let codex_link = npm_bin_dir.join("codex");
        symlink(&pkg_bin, &codex_link).unwrap();
        assert_eq!(
            detect_codex_install_source(Some(&codex_link)),
            CodexInstallSource::Npm
        );

        assert_eq!(
            classify_codex_install_path(
                "/opt/homebrew/bin/codex",
                "/opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js",
                true,
            ),
            CodexInstallSource::Npm
        );
        assert_eq!(
            classify_codex_install_path(
                "/opt/homebrew/bin/codex",
                "/opt/homebrew/Cellar/codex/0.154.0/bin/codex",
                false,
            ),
            CodexInstallSource::Homebrew
        );
        assert_eq!(
            classify_codex_install_path(
                "/opt/homebrew/bin/codex",
                "/opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js",
                false,
            ),
            CodexInstallSource::Unknown
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn app_server_capability_detection_supports_listen_and_legacy_stdio() {
        let root = temp_dir("app-server-cap");
        let log = root.join("args.log");
        let help_home_log = root.join("help_home.log");

        let modern = root.join("codex-modern");
        fs::write(
            &modern,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"app-server\" ] && [ \"$2\" = \"--help\" ]; then\n  echo \"$CODEX_HOME\" > \"{}\"\n  echo \"--listen <URL>\"\n  exit 0\nfi\necho \"$@\" > \"{}\"\n",
                help_home_log.display(),
                log.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&modern, fs::Permissions::from_mode(0o755)).unwrap();

        let mut c1 = spawn_codex_app_server(&modern, Some(&root)).unwrap();
        let _ = c1.wait();
        assert_eq!(fs::read_to_string(&log).unwrap().trim(), "app-server --listen stdio://");
        assert_eq!(fs::read_to_string(&help_home_log).unwrap().trim(), root.to_str().unwrap());

        let legacy = root.join("codex-legacy");
        fs::write(
            &legacy,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"app-server\" ] && [ \"$2\" = \"--help\" ]; then\n  echo \"--stdio\"\n  exit 0\nfi\necho \"$@\" > \"{}\"\n",
                log.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&legacy, fs::Permissions::from_mode(0o755)).unwrap();

        let mut c2 = spawn_codex_app_server(&legacy, Some(&root)).unwrap();
        let _ = c2.wait();
        assert_eq!(fs::read_to_string(&log).unwrap().trim(), "app-server --stdio");

        let _ = fs::remove_dir_all(&root);
    }
}
