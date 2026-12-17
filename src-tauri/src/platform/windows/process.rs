use crate::models::{ErrorCode, ErrorPayload};
use crate::platform::types::{
    read_pipe_bounded, CLI_FAST_TIMEOUT, CLI_SLOW_TIMEOUT, CLI_UPDATE_TIMEOUT, MAX_CLI_OUTPUT_BYTES,
};
use std::env;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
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

pub type ProcessHandle = ProcessJob;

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

    pub fn take_stderr_tail(&self) -> Option<String> {
        None
    }
}

pub fn system_tool_exe(exe_name: &str) -> Option<PathBuf> {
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
        if super::cli::is_safe_local_drive_path(&dir) {
            let candidate = PathBuf::from(&dir).join(exe_name);
            if candidate
                .to_str()
                .is_some_and(super::cli::is_safe_local_drive_path)
                && candidate.is_file()
            {
                return Some(candidate);
            }
        }
    }

    if let Some(root) = env::var_os("SystemRoot") {
        if let Some(root_str) = root.to_str() {
            if super::cli::is_safe_local_drive_path(root_str) {
                let candidate = PathBuf::from(root_str).join("System32").join(exe_name);
                if candidate
                    .to_str()
                    .is_some_and(super::cli::is_safe_local_drive_path)
                    && candidate.is_file()
                {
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

pub fn system_cmd_exe() -> Option<PathBuf> {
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

pub fn run_command_with_timeout(mut cmd: Command, timeout: Duration) -> Result<Output, ErrorPayload> {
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

pub fn constants_check() -> (Duration, Duration, Duration) {
    (CLI_FAST_TIMEOUT, CLI_SLOW_TIMEOUT, CLI_UPDATE_TIMEOUT)
}
