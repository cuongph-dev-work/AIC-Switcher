use crate::models::{ErrorCode, ErrorPayload};
use crate::platform::types::{read_pipe_bounded, MAX_CLI_OUTPUT_BYTES};
use crate::redact::redact_and_truncate;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Output, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct ProcessHandle {
    pgid: libc::pid_t,
}

fn resolve_live_child_pgid(pid: libc::pid_t, own_pgid: libc::pid_t) -> Option<libc::pid_t> {
    if pid <= 1 || pid == own_pgid {
        return None;
    }
    let pgid = unsafe { libc::getpgid(pid) };
    if pgid > 1 && pgid == pid && pgid != own_pgid {
        Some(pgid)
    } else if pgid < 0
        && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        && process_group_alive(pid)
    {
        // On macOS XNU, `getpgid(zombie_pid)` fails with ESRCH even while its `-pid` group
        // still contains surviving grandchildren.
        Some(pid)
    } else {
        None
    }
}

impl ProcessHandle {
    pub fn attach(child: &Child) -> Option<Self> {
        let pid = i32::try_from(child.id()).ok()?;
        let own_pgid = unsafe { libc::getpgrp() };
        resolve_live_child_pgid(pid, own_pgid).map(|pgid| Self { pgid })
    }

    pub fn terminate_gracefully(&self) {
        let own_pgid = unsafe { libc::getpgrp() };
        if self.pgid > 1 && self.pgid != own_pgid {
            unsafe {
                libc::kill(-self.pgid, libc::SIGTERM);
            }
        }
    }

    pub fn force_kill(&self) {
        let own_pgid = unsafe { libc::getpgrp() };
        if self.pgid > 1 && self.pgid != own_pgid {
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

fn process_group_alive(pgid: libc::pid_t) -> bool {
    let own_pgid = unsafe { libc::getpgrp() };
    if pgid <= 1 || pgid == own_pgid {
        return false;
    }
    let rc = unsafe { libc::kill(-pgid, 0) };
    rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

fn wait_child_and_group_briefly(
    child: &mut Child,
    max_wait: Duration,
    pgid: Option<libc::pid_t>,
) -> bool {
    let deadline = Instant::now() + max_wait;
    let mut child_reaped = false;
    loop {
        if !child_reaped && matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
            child_reaped = true;
        }
        let group_alive = pgid.is_some_and(process_group_alive);
        if child_reaped && !group_alive {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

pub fn kill_process_tree(child: &mut Child, handle: Option<&ProcessHandle>) {
    let child_done = matches!(child.try_wait(), Ok(Some(_)));
    let own_pgid = unsafe { libc::getpgrp() };
    let pid = i32::try_from(child.id()).ok().filter(|&p| p > 1);
    let pgid = handle
        .map(|h| h.pgid)
        .filter(|&p| p > 1 && p != own_pgid)
        .or_else(|| (!child_done).then_some(pid).flatten().and_then(|p| resolve_live_child_pgid(p, own_pgid)));

    if child_done && !pgid.is_some_and(process_group_alive) {
        return;
    }

    let handle_opt = pgid.map(|pgid| ProcessHandle { pgid });
    if let Some(ref handle) = handle_opt {
        handle.terminate_gracefully();
    } else if !child_done {
        if let Some(p) = pid {
            unsafe {
                libc::kill(p, libc::SIGTERM);
            }
        }
    }

    if wait_child_and_group_briefly(child, Duration::from_secs(3), pgid) {
        return;
    }

    if let Some(ref handle) = handle_opt {
        handle.force_kill();
    }
    if !matches!(child.try_wait(), Ok(Some(_))) {
        let _ = child.kill();
    }
    let _ = wait_child_and_group_briefly(child, Duration::from_millis(500), pgid);
}

pub fn run_command_with_timeout(mut cmd: Command, timeout: Duration) -> Result<Output, ErrorPayload> {
    cmd.process_group(0)
        .stdin(Stdio::null())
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

    if handle.as_ref().is_some_and(|h| process_group_alive(h.pgid)) {
        kill_process_tree(&mut child, handle.as_ref());
    }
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

    #[test]
    fn process_group_kills_escaping_grandchild_even_when_direct_child_exits_early() {
        let dir = std::env::temp_dir().join(format!("aisw-mac-grandchild-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("grandchild.pid");
        let script = dir.join("spawn_and_exit.sh");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\nsh -c 'trap \"\" TERM; exec sleep 30' &\necho $! > \"{}\"\nexit 0\n",
                pid_file.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let mut cmd = Command::new(&script);
        cmd.process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = cmd.spawn().unwrap();
        let handle = ProcessHandle::attach(&child);
        assert!(handle.is_some());

        let deadline = Instant::now() + Duration::from_secs(2);
        while !pid_file.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let grandchild_pid: libc::pid_t = fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let _ = child.wait();
        assert_eq!(unsafe { libc::kill(grandchild_pid, 0) }, 0);

        kill_process_tree(&mut child, handle.as_ref());
        assert!(!process_group_alive(handle.as_ref().unwrap().pgid));
        assert_ne!(unsafe { libc::kill(grandchild_pid, 0) }, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn process_group_attaches_zombie_leader_with_surviving_grandchild_and_reaped_child_is_safe() {
        let dir = std::env::temp_dir().join(format!("aisw-mac-zombie-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("grandchild.pid");
        let script = dir.join("fast_exit.sh");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\nsh -c 'trap \"\" TERM; exec sleep 30' &\necho $! > \"{}\"\nexit 0\n",
                pid_file.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let mut cmd = Command::new(&script);
        cmd.process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = cmd.spawn().unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        while !pid_file.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        // Give direct leader time to become a zombie before attaching.
        std::thread::sleep(Duration::from_millis(80));
        let grandchild_pid: libc::pid_t = fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(unsafe { libc::kill(grandchild_pid, 0) }, 0);

        let handle = ProcessHandle::attach(&child);
        assert!(handle.is_some());

        kill_process_tree(&mut child, handle.as_ref());
        assert_ne!(unsafe { libc::kill(grandchild_pid, 0) }, 0);
        // Re-invoking on an already-reaped child with handle = None must be a safe no-op.
        kill_process_tree(&mut child, None);

        let _ = fs::remove_dir_all(&dir);
    }
}
