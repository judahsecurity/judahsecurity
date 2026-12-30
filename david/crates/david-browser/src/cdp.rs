//! Chromium DevTools protocol over a pair of pipes.
//!
//! `--remote-debugging-pipe` makes Chromium read commands on descriptor 3 and
//! write replies on 4, each message ended by a NUL. No port is opened, so
//! nothing else in the sandbox can reach the browser.

use std::io::{BufRead, BufReader, PipeWriter, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

pub struct Cdp {
    child: Child,
    to: PipeWriter,
    from: Receiver<Value>,
    tx: Sender<Value>,
    next_id: u64,
}

impl Cdp {
    /// Starts Chromium with its temporary files in `dir`.
    pub fn launch(program: &str, args: &[String], dir: &Path) -> Result<Self, String> {
        let io = |e: std::io::Error| format!("could not start {program}: {e}");
        let (child_reads, to) = std::io::pipe().map_err(io)?;
        let (from, child_writes) = std::io::pipe().map_err(io)?;
        let (r, w) = (child_reads.as_raw_fd(), child_writes.as_raw_fd());
        let mut cmd = Command::new(program);
        cmd.args(args)
            .env("TMPDIR", dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: only fcntl and dup2, which are async-signal-safe, run
        // between fork and exec. The copies go above 9 first because the
        // pipes' own numbers may be 3 or 4.
        unsafe {
            cmd.pre_exec(move || {
                let r = libc::fcntl(r, libc::F_DUPFD_CLOEXEC, 10);
                let w = libc::fcntl(w, libc::F_DUPFD_CLOEXEC, 10);
                if r < 0 || w < 0 || libc::dup2(r, 3) < 0 || libc::dup2(w, 4) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        // Chromium's helpers outlive it for a moment. Adopting them lets Drop
        // collect them; the container's first process would leave them as zombies.
        // SAFETY: sets a flag on this process and takes no pointers.
        unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
        let child = cmd.spawn().map_err(io)?;
        // The child holds its own ends; ours must close so that its exit is seen.
        drop((child_reads, child_writes));
        let (tx, rx) = channel();
        let others = tx.clone();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(from);
            let mut buf = Vec::new();
            loop {
                buf.clear();
                match reader.read_until(0, &mut buf) {
                    Ok(n) if n > 0 => {}
                    // Stands for the end: other senders keep the channel open.
                    _ => {
                        let _ = tx.send(Value::Null);
                        return;
                    }
                }
                if buf.last() == Some(&0) {
                    buf.pop();
                }
                if let Ok(v) = serde_json::from_slice(&buf)
                    && tx.send(v).is_err()
                {
                    return;
                }
            }
        });
        Ok(Self {
            child,
            to,
            from: rx,
            tx: others,
            next_id: 0,
        })
    }

    /// Sends a command and returns its id. An empty session is the browser itself.
    pub fn send(&mut self, session: &str, method: &str, params: Value) -> Result<u64, String> {
        self.next_id += 1;
        let mut msg = json!({ "id": self.next_id, "method": method, "params": params });
        if !session.is_empty() {
            msg["sessionId"] = json!(session);
        }
        let mut bytes = msg.to_string().into_bytes();
        bytes.push(0);
        self.to
            .write_all(&bytes)
            .map_err(|_| "Chromium closed".to_string())?;
        Ok(self.next_id)
    }

    /// Puts messages of another source among Chromium's.
    pub fn sender(&self) -> Sender<Value> {
        self.tx.clone()
    }

    /// The next message, or `None` once `until` has passed.
    pub fn next(&mut self, until: Instant) -> Result<Option<Value>, String> {
        let left = until.saturating_duration_since(Instant::now());
        match self.from.recv_timeout(left) {
            Ok(v) if !v.is_null() => Ok(Some(v)),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Ok(_) | Err(RecvTimeoutError::Disconnected) => {
                let status = self.child.try_wait().ok().flatten();
                Err(match status {
                    Some(s) => format!("Chromium exited ({s})"),
                    None => "Chromium closed".into(),
                })
            }
        }
    }
}

impl Drop for Cdp {
    fn drop(&mut self) {
        // Asked first, so that Chromium stops its helpers and removes its files.
        let asked = self.send("", "Browser.close", json!({})).is_ok();
        let until = Instant::now() + Duration::from_millis(if asked { 1_500 } else { 0 });
        while matches!(self.child.try_wait(), Ok(None)) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        // Then the helpers this process adopted, which may start none anew.
        let until = Instant::now() + Duration::from_secs(1);
        while Instant::now() < until {
            for pid in children() {
                // SAFETY: signals a child of this process, which cannot have
                // been replaced by another while it is not yet waited for.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
            // SAFETY: a null status is allowed.
            let r = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
            match r {
                0 => std::thread::sleep(Duration::from_millis(10)),
                -1 => return,
                _ => {}
            }
        }
    }
}

/// Processes whose parent is this one.
fn children() -> Vec<i32> {
    let me = std::process::id().to_string();
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    dir.flatten()
        .filter_map(|e| {
            let pid: i32 = e.file_name().to_str()?.parse().ok()?;
            // "pid (name) state ppid ...", and the name may hold anything.
            let stat = std::fs::read_to_string(e.path().join("stat")).ok()?;
            let ppid = stat.rsplit_once(')')?.1.split_whitespace().nth(1)?;
            (ppid == me).then_some(pid)
        })
        .collect()
}
