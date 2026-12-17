use crate::models::{ErrorCode, ErrorPayload};
use crate::platform::types::{read_pipe_bounded, MAX_CLI_OUTPUT_BYTES};
use crate::redact::redact_and_truncate;
use std::process::{Child, Command, Output, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct ProcessHandle {
    pub pgid: libc::pid_t,
}

impl ProcessHandle {
    pub fn attach(child: &Child) -> Option<Self> {
        let pid = i32::try_from(child.id()).ok()?;
        let pgid = unsafe { libc::getpgid(pid) };
        let own_pgid = unsafe { libc::getpgrp() };
        let effective = if pgid > 0 && pgid != own_pgid {
            pgid
        } else if pid > 0 && pid != own_pgid {
            pid
        } else {
            return None;
        };
        Some(Self { pgid: effective })
    }

    pub fn terminate_gracefully(&self) {
        let own_pgid = unsafe { libc::getpgrp() };
        if self.pgid > 0 && self.pgid != own_pgid {
            unsafe {
                libc::kill(-self.pgid, libc::SIGTERM);
            }
        }
    }

    pub fn force_kill(&self) {
        let own_pgid = unsafe { libc::getpgrp() };
        if self.pgid > 0 && self.pgid != own_pgid {
            unsafe {
                libc::kill(-self.pgid, libc::SIGKILL);
            }
        }
    }
}

pub struct ManagedProcess {
    pub child: Child,
    pub job: Option<ProcessHandle>,
    stderr_tail: Option<Arc<Mutex<String>>>,
}

impl ManagedProcess {
    pub fn new(child: Child, job: Option<ProcessHandle>) -> Self {
        Self {
            child,
            job,
            stderr_tail: None,
        }
    }

    pub fn with_stderr_capture(mut child: Child, job: Option<ProcessHandle>) -> Self {
        let tail = Arc::new(Mutex::new(String::new()));
        if let Some(stderr) = child.stderr.take() {
            let sink = Arc::clone(&tail);
            std::thread::spawn(move || {
                let bytes = read_pipe_bounded(stderr, 8 * 1024);
                if !bytes.is_empty() {
                    let raw = String::from_utf8_lossy(&bytes);
                    let safe = redact_and_truncate(raw.trim(), 240);
                    *sink.lock().unwrap_or_else(|e| e.into_inner()) = safe;
                }
            });
        }
        Self {
            child,
            job,
            stderr_tail: Some(tail),
        }
    }

    pub fn try_wait_exited(&mut self) -> Result<Option<bool>, std::io::Error> {
        match self.child.try_wait()? {
            Some(status) => Ok(Some(status.success())),
            None => Ok(None),
        }
    }

    pub fn take_stderr_tail(&self) -> Option<String> {
        self.stderr_tail
            .as_ref()
            .map(|m| m.lock().unwrap_or_else(|e| e.into_inner()).clone())
            .filter(|s| !s.is_empty())
    }

    pub fn kill_and_wait(&mut self) {
        kill_process_tree(&mut self.child, self.job.as_ref());
        self.job.take();
    }
}

fn wait_child_briefly(child: &mut Child, max_wait: Duration) -> bool {
    let deadline = Instant::now() + max_wait;
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return true,
            Ok(None) => {
                if Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

pub fn kill_process_tree(child: &mut Child, handle: Option<&ProcessHandle>) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }

    let own_pgid = unsafe { libc::getpgrp() };
    let pid = i32::try_from(child.id()).ok().filter(|&p| p > 0);
    let pgid = handle
        .map(|h| h.pgid)
        .filter(|&p| p > 0 && p != own_pgid)
        .or_else(|| {
            pid.and_then(|p| {
                let g = unsafe { libc::getpgid(p) };
                (g > 0 && g == p && g != own_pgid).then_some(g)
            })
        });

    if let Some(g) = pgid {
        unsafe {
            libc::kill(-g, libc::SIGTERM);
        }
    } else if let Some(p) = pid {
        unsafe {
            libc::kill(p, libc::SIGTERM);
        }
    }

    if wait_child_briefly(child, Duration::from_secs(3)) {
        return;
    }

    if let Some(g) = pgid {
        unsafe {
            libc::kill(-g, libc::SIGKILL);
        }
    }
    let _ = child.kill();
    let _ = wait_child_briefly(child, Duration::from_millis(500));
}

pub fn run_command_with_timeout(mut cmd: Command, timeout: Duration) -> Result<Output, ErrorPayload> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| ErrorPayload::new(ErrorCode::ErrCliMissing, format!("Failed to spawn CLI: {e}")))?;
    let mut handle = ProcessHandle::attach(&child);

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
                    kill_process_tree(&mut child, handle.as_ref());
                    handle.take();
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
                kill_process_tree(&mut child, handle.as_ref());
                handle.take();
                let _ = stdout_rx.recv_timeout(Duration::from_millis(300));
                let _ = stderr_rx.recv_timeout(Duration::from_millis(300));
                return Err(ErrorPayload::new(
                    ErrorCode::ErrUpstream,
                    format!("Failed waiting on CLI process: {e}"),
                ));
            }
        }
    };

    handle.take();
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;
    use uuid::Uuid;

    #[test]
    fn process_group_termination_escalates_from_sigterm_to_sigkill_and_reaps() {
        let dir = std::env::temp_dir().join(format!("aisw-mac-proc-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let script = dir.join("ignore_term.sh");
        fs::write(
            &script,
            "#!/bin/sh\ntrap '' TERM\nsleep 30 &\nwait\n",
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let mut cmd = Command::new(&script);
        cmd.process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let started = Instant::now();
        let mut child = cmd.spawn().unwrap();
        let handle = ProcessHandle::attach(&child);
        assert!(handle.is_some());

        std::thread::sleep(Duration::from_millis(50));
        kill_process_tree(&mut child, handle.as_ref());
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_secs(2) && elapsed < Duration::from_secs(6));
        assert!(matches!(child.try_wait(), Ok(Some(_))));

        let _ = fs::remove_dir_all(&dir);
    }
}
