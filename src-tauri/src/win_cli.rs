use crate::models::{
    CliSetupInfo, CliSetupSource, ErrorCode, ErrorPayload, ToolId, ToolSetupsSnapshot,
    MSG15_INVALID_CLI_PATH,
};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::ptr;
use std::sync::mpsc;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

pub const CLI_FAST_TIMEOUT: Duration = Duration::from_secs(5);
pub const CLI_SLOW_TIMEOUT: Duration = Duration::from_secs(15);
pub const MAX_CLI_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

pub struct ProcessJob(HANDLE);

// SAFETY: Win32 job handles are kernel objects safe to transfer/close across threads.
unsafe impl Send for ProcessJob {}
unsafe impl Sync for ProcessJob {}

impl ProcessJob {
    pub fn attach(child: &Child) -> Option<Self> {
        let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if job.is_null() || job == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let set_ok = unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if set_ok == 0 {
            unsafe { CloseHandle(job) };
            return None;
        }
        let proc_handle = child.as_raw_handle() as HANDLE;
        let assign_ok = unsafe { AssignProcessToJobObject(job, proc_handle) };
        if assign_ok == 0 {
            unsafe { CloseHandle(job) };
            return None;
        }
        Some(Self(job))
    }

    pub fn terminate(&self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                TerminateJobObject(self.0, 1);
            }
        }
    }
}

impl Drop for ProcessJob {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

pub struct ManagedProcess {
    pub child: Child,
    pub job: Option<ProcessJob>,
}

impl ManagedProcess {
    pub fn try_wait_exited(&mut self) -> Result<Option<bool>, std::io::Error> {
        match self.child.try_wait()? {
            Some(status) => Ok(Some(status.success())),
            None => Ok(None),
        }
    }

    pub fn kill_and_wait(&mut self) {
        kill_process_tree(&mut self.child, self.job.as_ref());
        self.job.take();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodexAction {
    Version,
    Login,
    AppServerStdio,
}

impl CodexAction {
    pub fn args(self) -> &'static [&'static str] {
        match self {
            CodexAction::Version => &["--version"],
            CodexAction::Login => &["login"],
            CodexAction::AppServerStdio => &["app-server", "--stdio"],
        }
    }

    pub fn is_background(self) -> bool {
        !matches!(self, CodexAction::Login)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgyAction {
    Version,
    Login,
    LoginStatus,
    Logout,
    UsageJson,
}

impl AgyAction {
    pub fn args(self) -> &'static [&'static str] {
        match self {
            AgyAction::Version => &["--version"],
            AgyAction::Login => &["login"],
            AgyAction::LoginStatus => &["login", "--status"],
            AgyAction::Logout => &["logout"],
            AgyAction::UsageJson => &["usage", "--json"],
        }
    }

    pub fn is_background(self) -> bool {
        !matches!(self, AgyAction::Login)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedNodeShim {
    pub node_exe: PathBuf,
    pub script_js: PathBuf,
}

fn has_unsafe_cli_chars(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '&' | '|' | ';' | '>' | '<' | '^' | '%' | '!' | '"' | '\'' | '`'
            )
    })
}

fn is_supported_cli_ext(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| matches!(ext.to_ascii_lowercase().as_str(), "exe" | "cmd" | "bat"))
}

fn is_safe_local_drive_path(path: &str) -> bool {
    if has_unsafe_cli_chars(path) {
        return false;
    }
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with(r"\\")
        || trimmed.starts_with("//")
        || trimmed.starts_with('\\')
        || trimmed.starts_with('/')
    {
        return false;
    }
    let bytes = trimmed.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

pub fn validate_manual_cli_path(path: &str) -> Result<PathBuf, ErrorPayload> {
    if !is_safe_local_drive_path(path) {
        return Err(ErrorPayload::new(
            ErrorCode::ErrValidation,
            MSG15_INVALID_CLI_PATH,
        ));
    }
    let trimmed = path.trim();

    let candidate = PathBuf::from(trimmed);
    if !candidate.is_file() || !is_supported_cli_ext(&candidate) {
        return Err(ErrorPayload::new(
            ErrorCode::ErrCliMissing,
            MSG15_INVALID_CLI_PATH,
        ));
    }
    Ok(candidate)
}

fn strip_dp0_prefix(token: &str) -> Option<&str> {
    let lower = token.to_ascii_lowercase();
    for prefix in ["%~dp0\\", "%~dp0/", "%~dp0", "%dp0%\\", "%dp0%/", "%dp0%"] {
        if lower.starts_with(prefix) {
            return Some(&token[prefix.len()..]);
        }
    }
    None
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(
                    out.components().next_back(),
                    Some(Component::RootDir | Component::Prefix(_))
                ) {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub fn resolve_cmd_script_path(cmd_path: &Path) -> Option<PathBuf> {
    let cmd_dir = cmd_path.parent()?;
    let bytes = fs::read(cmd_path).ok()?;
    if bytes.len() > 65_536 {
        return None;
    }
    let content = String::from_utf8_lossy(&bytes);
    let norm_cmd_dir = normalize_lexical_path(cmd_dir);

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with("::") {
            continue;
        }
        let no_at = trimmed.strip_prefix('@').unwrap_or(trimmed).trim_start();
        let no_at_lower = no_at.to_ascii_lowercase();
        if no_at_lower == "rem"
            || no_at_lower.starts_with("rem ")
            || no_at_lower.starts_with("rem\t")
            || no_at_lower == "echo"
            || no_at_lower.starts_with("echo ")
            || no_at_lower.starts_with("echo\t")
            || no_at_lower.starts_with("echo.")
        {
            continue;
        }

        let mut tokens: Vec<&str> = Vec::new();
        let mut in_quotes = false;
        let mut quote_start = 0usize;
        for (idx, ch) in trimmed.char_indices() {
            if ch == '"' {
                if in_quotes {
                    tokens.push(&trimmed[quote_start..idx]);
                    in_quotes = false;
                } else {
                    in_quotes = true;
                    quote_start = idx + 1;
                }
            }
        }
        for word in trimmed.split_whitespace() {
            tokens.push(word.trim_matches('"'));
        }

        for token in tokens {
            let lower = token.to_ascii_lowercase();
            if !(lower.ends_with(".js") || lower.ends_with(".cjs") || lower.ends_with(".mjs")) {
                continue;
            }
            let Some(rel) = strip_dp0_prefix(token) else {
                continue;
            };
            if rel.is_empty()
                || rel.starts_with('\\')
                || rel.starts_with('/')
                || rel.contains(':')
                || has_unsafe_cli_chars(rel)
            {
                continue;
            }
            let rel_path = Path::new(rel);
            if rel_path.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::Prefix(_) | Component::RootDir
                )
            }) {
                continue;
            }
            let joined = normalize_lexical_path(&cmd_dir.join(rel_path));
            if !joined.starts_with(&norm_cmd_dir) {
                continue;
            }
            if joined.is_file() {
                return Some(joined);
            }
        }
    }
    None
}

fn find_node_exe_in_paths(cmd_dir: &Path, path_var: Option<&OsStr>) -> Option<PathBuf> {
    if cmd_dir.to_str().is_some_and(is_safe_local_drive_path) {
        let local = cmd_dir.join("node.exe");
        if local.to_str().is_some_and(is_safe_local_drive_path) && local.is_file() {
            return Some(local);
        }
    }
    let path_var = path_var?;
    for dir in env::split_paths(path_var) {
        let Some(dir_str) = dir.to_str() else {
            continue;
        };
        if !is_safe_local_drive_path(dir_str) {
            continue;
        }
        let candidate = dir.join("node.exe");
        let Some(cand_str) = candidate.to_str() else {
            continue;
        };
        if !is_safe_local_drive_path(cand_str) {
            continue;
        }
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn find_node_exe(cmd_dir: &Path) -> Option<PathBuf> {
    let path_var = env::var_os("PATH");
    find_node_exe_in_paths(cmd_dir, path_var.as_deref())
}

pub fn resolve_cmd_shim_to_node(cmd_path: &Path) -> Option<ResolvedNodeShim> {
    let script_js = resolve_cmd_script_path(cmd_path)?;
    let cmd_dir = cmd_path.parent()?;
    let node_exe = find_node_exe(cmd_dir)?;
    Some(ResolvedNodeShim {
        node_exe,
        script_js,
    })
}

fn system_tool_exe(exe_name: &str) -> Option<PathBuf> {
    let mut buf = [0u16; 260];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    let sys_dir = if len > 0 && (len as usize) < buf.len() {
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    } else if len as usize >= buf.len() {
        let mut large = vec![0u16; len as usize + 1];
        let len2 = unsafe { GetSystemDirectoryW(large.as_mut_ptr(), large.len() as u32) };
        if len2 > 0 && (len2 as usize) < large.len() {
            Some(String::from_utf16_lossy(&large[..len2 as usize]))
        } else {
            None
        }
    } else {
        None
    };

    if let Some(dir) = sys_dir {
        if is_safe_local_drive_path(&dir) {
            let candidate = PathBuf::from(&dir).join(exe_name);
            if candidate.to_str().is_some_and(is_safe_local_drive_path) && candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    if let Some(root) = env::var_os("SystemRoot") {
        if let Some(root_str) = root.to_str() {
            if is_safe_local_drive_path(root_str) {
                let candidate = PathBuf::from(root_str).join("System32").join(exe_name);
                if candidate.to_str().is_some_and(is_safe_local_drive_path) && candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }

    let fallback = PathBuf::from(r"C:\Windows\System32").join(exe_name);
    if fallback.is_file() {
        Some(fallback)
    } else {
        None
    }
}

fn system_cmd_exe() -> Option<PathBuf> {
    system_tool_exe("cmd.exe")
}

fn wait_child_briefly(child: &mut Child, max_wait: Duration) {
    let deadline = Instant::now() + max_wait;
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) => {
                if Instant::now() >= deadline {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

pub fn kill_process_tree(child: &mut Child, job: Option<&ProcessJob>) {
    if let Some(j) = job {
        j.terminate();
    } else {
        let pid = child.id();
        if let Some(taskkill) = system_tool_exe("taskkill.exe") {
            let mut tk = Command::new(taskkill);
            tk.args(["/F", "/T", "/PID", &pid.to_string()])
                .creation_flags(CREATE_NO_WINDOW)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if let Ok(mut tk_child) = tk.spawn() {
                wait_child_briefly(&mut tk_child, Duration::from_millis(800));
                let _ = tk_child.kill();
                let _ = tk_child.try_wait();
            }
        }
    }
    let _ = child.kill();
    wait_child_briefly(child, Duration::from_millis(500));
}

fn read_pipe_bounded(mut pipe: impl Read, max_bytes: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() < max_bytes {
                    let avail = max_bytes - buf.len();
                    let take = n.min(avail);
                    buf.extend_from_slice(&chunk[..take]);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    buf
}

fn build_cli_command(
    binary_path: &Path,
    static_args: &[&str],
    background: bool,
    codex_home: Option<&Path>,
) -> Result<Command, ErrorPayload> {
    let path_str = binary_path
        .to_str()
        .ok_or_else(|| ErrorPayload::new(ErrorCode::ErrValidation, MSG15_INVALID_CLI_PATH))?;
    let validated = validate_manual_cli_path(path_str)?;
    let ext = validated
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    let mut cmd = if ext == "exe" {
        let mut c = Command::new(&validated);
        c.args(static_args);
        c
    } else if let Some(shim) = resolve_cmd_shim_to_node(&validated) {
        let mut c = Command::new(&shim.node_exe);
        c.arg(&shim.script_js);
        c.args(static_args);
        c
    } else {
        let cmd_exe = system_cmd_exe().ok_or_else(|| {
            ErrorPayload::new(ErrorCode::ErrCliMissing, "Windows cmd.exe was not found")
        })?;
        let args_joined = static_args.join(" ");
        let validated_str = validated.to_string_lossy();
        let raw = if args_joined.is_empty() {
            format!("/d /s /c \"\"{validated_str}\"\"")
        } else {
            format!("/d /s /c \"\"{validated_str}\" {args_joined}\"")
        };
        let mut c = Command::new(&cmd_exe);
        c.raw_arg(raw);
        c
    };

    if background {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    if let Some(home) = codex_home {
        cmd.env("CODEX_HOME", home);
    }
    Ok(cmd)
}

fn run_command_with_timeout(mut cmd: Command, timeout: Duration) -> Result<Output, ErrorPayload> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| ErrorPayload::new(ErrorCode::ErrCliMissing, format!("Failed to spawn CLI: {e}")))?;
    let mut job = ProcessJob::attach(&child);

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let (stdout_tx, stdout_rx) = mpsc::sync_channel::<Vec<u8>>(1);
    std::thread::spawn(move || {
        let buf = stdout_pipe
            .map(|p| read_pipe_bounded(p, MAX_CLI_OUTPUT_BYTES))
            .unwrap_or_default();
        let _ = stdout_tx.send(buf);
    });

    let (stderr_tx, stderr_rx) = mpsc::sync_channel::<Vec<u8>>(1);
    std::thread::spawn(move || {
        let buf = stderr_pipe
            .map(|p| read_pipe_bounded(p, MAX_CLI_OUTPUT_BYTES))
            .unwrap_or_default();
        let _ = stderr_tx.send(buf);
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_process_tree(&mut child, job.as_ref());
                    drop(job.take());
                    let _ = stdout_rx.recv_timeout(Duration::from_millis(300));
                    let _ = stderr_rx.recv_timeout(Duration::from_millis(300));
                    return Err(ErrorPayload::new(
                        ErrorCode::ErrUpstream,
                        "CLI process timed out",
                    ));
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(e) => {
                kill_process_tree(&mut child, job.as_ref());
                drop(job.take());
                let _ = stdout_rx.recv_timeout(Duration::from_millis(300));
                let _ = stderr_rx.recv_timeout(Duration::from_millis(300));
                return Err(ErrorPayload::new(
                    ErrorCode::ErrUpstream,
                    format!("Failed waiting on CLI process: {e}"),
                ));
            }
        }
    };

    drop(job.take());
    let stdout = stdout_rx
        .recv_timeout(Duration::from_millis(500))
        .unwrap_or_default();
    let stderr = stderr_rx
        .recv_timeout(Duration::from_millis(500))
        .unwrap_or_default();
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

pub fn run_codex_action(
    binary_path: &Path,
    action: CodexAction,
    codex_home: Option<&Path>,
    timeout: Duration,
) -> Result<Output, ErrorPayload> {
    let cmd = build_cli_command(
        binary_path,
        action.args(),
        action.is_background(),
        codex_home,
    )?;
    run_command_with_timeout(cmd, timeout)
}

pub fn run_agy_action(
    binary_path: &Path,
    action: AgyAction,
    timeout: Duration,
) -> Result<Output, ErrorPayload> {
    let cmd = build_cli_command(binary_path, action.args(), action.is_background(), None)?;
    run_command_with_timeout(cmd, timeout)
}

pub fn spawn_codex_login(
    binary_path: &Path,
    codex_home: &Path,
) -> Result<ManagedProcess, ErrorPayload> {
    let mut cmd = build_cli_command(
        binary_path,
        CodexAction::Login.args(),
        CodexAction::Login.is_background(),
        Some(codex_home),
    )?;
    let child = cmd.spawn().map_err(|e| {
        ErrorPayload::new(
            ErrorCode::ErrCliMissing,
            format!("Failed to spawn codex login: {e}"),
        )
    })?;
    let job = ProcessJob::attach(&child);
    Ok(ManagedProcess { child, job })
}

pub fn spawn_codex_app_server(
    binary_path: &Path,
    codex_home: Option<&Path>,
) -> Result<Child, ErrorPayload> {
    let mut cmd = build_cli_command(
        binary_path,
        CodexAction::AppServerStdio.args(),
        CodexAction::AppServerStdio.is_background(),
        codex_home,
    )?;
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

pub fn spawn_agy_login(binary_path: &Path) -> Result<ManagedProcess, ErrorPayload> {
    let mut cmd = build_cli_command(
        binary_path,
        AgyAction::Login.args(),
        AgyAction::Login.is_background(),
        None,
    )?;
    let child = cmd.spawn().map_err(|e| {
        ErrorPayload::new(
            ErrorCode::ErrCliMissing,
            format!("Failed to spawn agy login: {e}"),
        )
    })?;
    let job = ProcessJob::attach(&child);
    Ok(ManagedProcess { child, job })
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

pub fn default_codex_config_dir() -> Option<String> {
    env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .or_else(|| directories::BaseDirs::new().map(|d| d.home_dir().to_path_buf()))
        .map(|home| home.join(".codex").to_string_lossy().to_string())
}

fn collect_codex_candidates() -> Vec<(PathBuf, CliSetupSource)> {
    let mut out = Vec::new();
    if let Some(appdata) = env::var_os("APPDATA").map(PathBuf::from) {
        let fnm_dir = appdata.join("fnm").join("aliases").join("default");
        for ext in ["exe", "cmd", "bat"] {
            out.push((fnm_dir.join(format!("codex.{ext}")), CliSetupSource::Default));
        }
        let npm_dir = appdata.join("npm");
        for ext in ["exe", "cmd", "bat"] {
            out.push((npm_dir.join(format!("codex.{ext}")), CliSetupSource::Default));
        }
    }
    if let Some(home) = env::var_os("USERPROFILE").map(PathBuf::from) {
        let local_bin = home.join(".local").join("bin");
        for ext in ["exe", "cmd", "bat"] {
            out.push((local_bin.join(format!("codex.{ext}")), CliSetupSource::Default));
        }
    }
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            for ext in ["exe", "cmd", "bat"] {
                out.push((dir.join(format!("codex.{ext}")), CliSetupSource::Path));
            }
        }
    }
    out
}

fn collect_agy_candidates() -> Vec<(PathBuf, CliSetupSource)> {
    let mut out = Vec::new();
    if let Some(local_appdata) = env::var_os("LOCALAPPDATA").map(PathBuf::from) {
        let agy_bin = local_appdata.join("agy").join("bin");
        for ext in ["exe", "cmd", "bat"] {
            out.push((agy_bin.join(format!("agy.{ext}")), CliSetupSource::Default));
        }
        let programs_agy = local_appdata.join("Programs").join("agy");
        for ext in ["exe", "cmd", "bat"] {
            out.push((programs_agy.join(format!("agy.{ext}")), CliSetupSource::Default));
        }
    }
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            for ext in ["exe", "cmd", "bat"] {
                out.push((dir.join(format!("agy.{ext}")), CliSetupSource::Path));
            }
        }
    }
    out
}

fn detect_single_tool(
    tool_id: ToolId,
    existing: Option<&CliSetupInfo>,
    default_config_dir: Option<String>,
    candidates: Vec<(PathBuf, CliSetupSource)>,
) -> CliSetupInfo {
    if let Some(prev) = existing {
        if prev.source == CliSetupSource::Manual {
            if let Some(ref manual_path) = prev.binary_path {
                if let Ok(validated) = validate_manual_cli_path(manual_path) {
                    if let Ok(version) = probe_cli_version(tool_id, &validated) {
                        return CliSetupInfo {
                            tool_id,
                            binary_path: Some(validated.to_string_lossy().to_string()),
                            default_config_dir,
                            detected: true,
                            version: Some(version),
                            source: CliSetupSource::Manual,
                        };
                    }
                }
            }
        }
    }

    let mut seen = Vec::new();
    for (candidate, source) in candidates {
        let key = candidate.to_string_lossy().to_ascii_lowercase();
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        let Some(path_str) = candidate.to_str() else {
            continue;
        };
        let Ok(validated) = validate_manual_cli_path(path_str) else {
            continue;
        };
        if let Ok(version) = probe_cli_version(tool_id, &validated) {
            return CliSetupInfo {
                tool_id,
                binary_path: Some(validated.to_string_lossy().to_string()),
                default_config_dir,
                detected: true,
                version: Some(version),
                source,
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
    }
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
    use uuid::Uuid;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("aisw-cli-{tag}-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn validate_manual_cli_path_blocks_unc_metachars_and_missing_files() {
        let root = temp_dir("validate");
        let valid_cmd = root.join("codex.CMD");
        fs::write(&valid_cmd, "@echo off\n").unwrap();
        let wrong_ext = root.join("script.ps1");
        fs::write(&wrong_ext, "Write-Host ok\n").unwrap();

        assert_eq!(
            validate_manual_cli_path(valid_cmd.to_str().unwrap()).unwrap(),
            valid_cmd
        );

        for bad_syntax in [
            "",
            "   ",
            r"\\server\share\codex.exe",
            "//server/share/codex.exe",
            r"relative\codex.exe",
            "C:codex.exe",
            r"C:\tools\codex.exe & calc",
            r"C:\tools\codex.exe | whoami",
            r"C:\tools\codex.exe;calc",
            r"C:\tools\codex.exe > out.txt",
            r"C:\tools\codex.exe < in.txt",
            r"C:\tools\codex^.exe",
            r"C:\tools\%PATH%\codex.exe",
            r"C:\tools\!bang!\codex.exe",
            "C:\\tools\\\"quoted\"\\codex.exe",
            "C:\\tools\\'single'\\codex.exe",
            "C:\\tools\\`backtick`\\codex.exe",
            "C:\\tools\\codex.exe\necho",
            "C:\\tools\\codex.exe\recho",
            "C:\\tools\\codex.exe\0",
        ] {
            let err = validate_manual_cli_path(bad_syntax).unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::ErrValidation,
                "expected ErrValidation for {bad_syntax:?}"
            );
        }

        let missing_err =
            validate_manual_cli_path(root.join("missing.exe").to_str().unwrap()).unwrap_err();
        assert_eq!(missing_err.code, ErrorCode::ErrCliMissing);

        let ext_err = validate_manual_cli_path(wrong_ext.to_str().unwrap()).unwrap_err();
        assert_eq!(ext_err.code, ErrorCode::ErrCliMissing);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolves_npm_and_fnm_cmd_shim_to_js_and_runs_fallback_batch_with_spaces() {
        let root = temp_dir("shim");
        let shim_dir = root.join("fnm alias");
        let js_dir = shim_dir.join("node_modules/@openai/codex/bin");
        fs::create_dir_all(&js_dir).unwrap();

        let js_file = js_dir.join("codex.js");
        fs::write(&js_file, "console.log('codex-cli 0.0.0-test');\n").unwrap();

        let cmd_file = shim_dir.join("codex.cmd");
        fs::write(
            &cmd_file,
            r#"@ECHO off
SET dp0=%~dp0
endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & "%_prog%"  "%dp0%\node_modules\@openai\codex\bin\codex.js" %*
"#,
        )
        .unwrap();

        let resolved_js = resolve_cmd_script_path(&cmd_file).unwrap();
        assert_eq!(
            fs::canonicalize(&resolved_js).unwrap(),
            fs::canonicalize(&js_file).unwrap()
        );

        let fake_node = shim_dir.join("node.exe");
        fs::write(&fake_node, b"").unwrap();
        let resolved = resolve_cmd_shim_to_node(&cmd_file).unwrap();
        assert_eq!(resolved.node_exe, fake_node);
        assert_eq!(
            fs::canonicalize(&resolved.script_js).unwrap(),
            fs::canonicalize(&js_file).unwrap()
        );

        // Also test custom batch fallback when no .js file is wrapped (inside a path with spaces).
        let custom_cmd = shim_dir.join("custom agy.bat");
        fs::write(&custom_cmd, "@echo off\r\necho agy-batch %1\r\n").unwrap();
        let out = run_agy_action(&custom_cmd, AgyAction::Version, CLI_FAST_TIMEOUT).unwrap();
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("agy-batch --version"), "got: {stdout}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detect_single_tool_preserves_valid_manual_and_recovers_on_invalid_manual() {
        let root = temp_dir("detect-manual");
        let manual_bat = root.join("manual_codex.bat");
        fs::write(&manual_bat, "@echo off\r\necho codex-cli 0.99.0-manual\r\n").unwrap();
        let fallback_bat = root.join("fallback_codex.bat");
        fs::write(&fallback_bat, "@echo off\r\necho codex-cli 0.175.0-auto\r\n").unwrap();

        let existing_valid = CliSetupInfo {
            tool_id: ToolId::Codex,
            binary_path: Some(manual_bat.to_string_lossy().to_string()),
            default_config_dir: None,
            detected: true,
            version: None,
            source: CliSetupSource::Manual,
        };
        let kept = detect_single_tool(
            ToolId::Codex,
            Some(&existing_valid),
            None,
            vec![(fallback_bat.clone(), CliSetupSource::Default)],
        );
        assert!(kept.detected);
        assert_eq!(kept.source, CliSetupSource::Manual);
        assert_eq!(kept.version.as_deref(), Some("codex-cli 0.99.0-manual"));

        let existing_missing = CliSetupInfo {
            tool_id: ToolId::Codex,
            binary_path: Some(root.join("missing.bat").to_string_lossy().to_string()),
            default_config_dir: None,
            detected: true,
            version: None,
            source: CliSetupSource::Manual,
        };
        let recovered = detect_single_tool(
            ToolId::Codex,
            Some(&existing_missing),
            None,
            vec![(fallback_bat, CliSetupSource::Default)],
        );
        assert!(recovered.detected);
        assert_eq!(recovered.source, CliSetupSource::Default);
        assert_eq!(
            recovered.version.as_deref(),
            Some("codex-cli 0.175.0-auto")
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_cmd_script_path_blocks_unc_drive_traversal_and_comments_while_allowing_fnm_shim() {
        let root = temp_dir("shim-sec");
        let shim_dir = root.join("shim");
        let escape_dir = root.join("escape");
        let valid_js_dir = shim_dir.join("node_modules/@openai/codex/bin");
        fs::create_dir_all(&valid_js_dir).unwrap();
        fs::create_dir_all(&escape_dir).unwrap();

        let escape_js = root.join("escape.js");
        fs::write(&escape_js, "evil\n").unwrap();
        let valid_js = valid_js_dir.join("codex.js");
        fs::write(&valid_js, "console.log('ok');\n").unwrap();

        for (idx, body) in [
            r#"@echo off
"%~dp0\\\attacker\share\evil.js" %*
"#,
            r#"@echo off
"%dp0%\\attacker\share\evil.js" %*
"#,
            r#"@echo off
"%~dp0C:\other\evil.js" %*
"#,
            r#"@echo off
"%~dp0..\escape.js" %*
"#,
            r#"@echo off
REM "%~dp0\node_modules\@openai\codex\bin\codex.js"
@rem "%~dp0\node_modules\@openai\codex\bin\codex.js"
:: "%~dp0\node_modules\@openai\codex\bin\codex.js"
echo "%~dp0\node_modules\@openai\codex\bin\codex.js"
@ECHO "%~dp0\node_modules\@openai\codex\bin\codex.js"
"#,
        ]
        .iter()
        .enumerate()
        {
            let cmd = shim_dir.join(format!("bad_{idx}.cmd"));
            fs::write(&cmd, body).unwrap();
            assert_eq!(
                resolve_cmd_script_path(&cmd),
                None,
                "expected None for case {idx}"
            );
        }

        // Valid fnm/npm style shim must still resolve cleanly.
        let fnm_cmd = shim_dir.join("codex.cmd");
        fs::write(
            &fnm_cmd,
            r#"@echo off
REM ignore "%~dp0..\escape.js"
"%dp0%\node_modules\@openai\codex\bin\codex.js" %*
"#,
        )
        .unwrap();
        let resolved = resolve_cmd_script_path(&fnm_cmd).unwrap();
        assert_eq!(
            fs::canonicalize(&resolved).unwrap(),
            fs::canonicalize(&valid_js).unwrap()
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn find_node_exe_ignores_relative_dot_and_unc_entries_and_system_cmd_exe_validates() {
        let root = temp_dir("find-node");
        let cmd_dir = root.join("cmd_dir");
        let safe_node_dir = root.join("node_bin");
        fs::create_dir_all(&cmd_dir).unwrap();
        fs::create_dir_all(&safe_node_dir).unwrap();
        let safe_node = safe_node_dir.join("node.exe");
        fs::write(&safe_node, b"").unwrap();

        let path_list = env::join_paths([
            PathBuf::from("."),
            PathBuf::from(r"\\attacker\share"),
            PathBuf::from(r"\\?\UNC\attacker\share"),
            safe_node_dir.clone(),
        ])
        .unwrap();

        let found = find_node_exe_in_paths(&cmd_dir, Some(path_list.as_os_str())).unwrap();
        assert_eq!(found, safe_node);

        // When PATH only contains relative or UNC entries, nothing is returned.
        let unsafe_only = env::join_paths([
            PathBuf::from("."),
            PathBuf::from("relative\\dir"),
            PathBuf::from(r"\\attacker\share"),
            PathBuf::from(r"\\?\UNC\attacker\share"),
        ])
        .unwrap();
        assert_eq!(
            find_node_exe_in_paths(&cmd_dir, Some(unsafe_only.as_os_str())),
            None
        );

        let sys_cmd = system_cmd_exe().unwrap();
        assert!(is_safe_local_drive_path(sys_cmd.to_str().unwrap()));
        assert!(sys_cmd.is_file());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn probe_cli_version_maps_timeout_to_err_cli_missing_and_caps_pipe_output() {
        let root = temp_dir("timeout-cap");
        let slow_bat = root.join("slow_codex.bat");
        fs::write(
            &slow_bat,
            "@echo off\r\nping -n 10 127.0.0.1 >NUL\r\n",
        )
        .unwrap();

        let started = Instant::now();
        let err = probe_cli_version_with_timeout(
            ToolId::Codex,
            &slow_bat,
            Duration::from_millis(150),
        )
        .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "timeout + Job Object cleanup should finish promptly"
        );
        assert_eq!(err.code, ErrorCode::ErrCliMissing);
        assert_eq!(err.message, MSG15_INVALID_CLI_PATH);

        // Verify read_pipe_bounded enforces MAX_CLI_OUTPUT_BYTES cap without truncating smaller payloads.
        let large = vec![b'A'; MAX_CLI_OUTPUT_BYTES + 1024];
        let bounded = read_pipe_bounded(std::io::Cursor::new(large), MAX_CLI_OUTPUT_BYTES);
        assert_eq!(bounded.len(), MAX_CLI_OUTPUT_BYTES);

        let _ = fs::remove_dir_all(&root);
    }
}
