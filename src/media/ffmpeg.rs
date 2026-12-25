//! Minimal supervisor for ffmpeg subprocesses (stdin piped, stderr to tracing).
use std::collections::HashMap;
use std::process::Stdio;
use std::time::Duration;

use tokio::time::Instant;

use anyhow::{Context, Result};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};

use crate::redact::redact;

/// Interval between notices for a repeated warning.
const DEDUP_EVERY: Duration = Duration::from_secs(10);
const DEDUP_MAX_KEYS: usize = 64;

/// Rate-limits identical ffmpeg warnings: the first is logged, then a summary with the
/// count every 10 s. "Identical" ignores numbers ("Could not find ref with POC 12").
#[derive(Default)]
struct LogDedup(HashMap<String, (u32, Instant, String)>);

impl LogDedup {
    fn offer(&mut self, line: &str, now: Instant) -> Option<String> {
        let key: String = line.chars().fold(String::new(), |mut k, c| {
            if !(c.is_ascii_digit() && k.ends_with('#')) {
                k.push(if c.is_ascii_digit() { '#' } else { c });
            }
            k
        });
        if self.0.len() >= DEDUP_MAX_KEYS && !self.0.contains_key(&key) {
            self.0.clear();
        }
        let Some((n, last, _)) = self.0.get_mut(&key) else {
            self.0.insert(key, (0, now, line.to_string()));
            return Some(line.to_string());
        };
        *n += 1;
        if now.duration_since(*last) < DEDUP_EVERY {
            return None;
        }
        let msg = format!(
            "{line} (repeated {n} times in the last {} s)",
            now.duration_since(*last).as_secs()
        );
        (*n, *last) = (0, now);
        Some(msg)
    }

    /// Summaries pending when the process ends.
    fn flush(&mut self) -> Vec<String> {
        self.0
            .drain()
            .filter(|(_, (n, ..))| *n > 0)
            .map(|(_, (n, _, l))| format!("{l} (repeated {n} more times)"))
            .collect()
    }
}

pub struct Ffmpeg {
    child: Child,
    stdin: Option<ChildStdin>,
}

impl Ffmpeg {
    /// `ffmpeg` binary from PATH (override with `FRIGATE_CLIP_FFMPEG`). Kills the process on drop.
    pub fn spawn(args: Vec<String>) -> Result<Ffmpeg> {
        let bin = std::env::var("FRIGATE_CLIP_FFMPEG").unwrap_or_else(|_| "ffmpeg".into());
        Self::spawn_bin(&bin, args)
    }

    pub fn spawn_bin(bin: &str, args: Vec<String>) -> Result<Ffmpeg> {
        let mut attempts = 0;
        let mut child = loop {
            let spawned = Command::new(bin)
                .args(["-hide_banner", "-loglevel", "warning"])
                .args(&args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn();
            match spawned {
                Ok(child) => break child,
                // ETXTBSY: a concurrently forked child still holds the temp script's write fd.
                Err(e) if e.raw_os_error() == Some(26) && attempts < 20 => {
                    attempts += 1;
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => {
                    return Err(anyhow::Error::new(e).context(format!("could not launch {bin}")));
                }
            }
        };
        let stdin = child.stdin.take();
        let stderr = child.stderr.take().context("no stderr")?;
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            let mut dedup = LogDedup::default();
            while let Ok(Some(l)) = lines.next_line().await {
                if let Some(m) = dedup.offer(&redact(&l), Instant::now()) {
                    tracing::warn!("ffmpeg: {m}");
                }
            }
            for m in dedup.flush() {
                tracing::warn!("ffmpeg: {m}");
            }
        });
        Ok(Ffmpeg { child, stdin })
    }

    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.stdin.take()
    }

    pub fn take_stdout(&mut self) -> Option<tokio::process::ChildStdout> {
        self.child.stdout.take()
    }

    #[cfg(test)]
    pub fn pid(&self) -> Option<u32> {
        self.child.id()
    }

    /// Waits for the process to exit.
    pub async fn wait(&mut self) {
        let _ = self.child.wait().await;
    }

    /// Waits for the process to exit and returns its status.
    pub async fn wait_status(&mut self) -> std::io::Result<std::process::ExitStatus> {
        self.child.wait().await
    }

    pub async fn write(&mut self, b: &[u8]) -> Result<()> {
        self.stdin
            .as_mut()
            .context("stdin closed")?
            .write_all(b)
            .await
            .context("writing to ffmpeg")
    }

    /// Closes stdin and returns all of stdout; error if ffmpeg exits with code != 0.
    pub async fn wait_output(mut self) -> Result<Vec<u8>> {
        drop(self.stdin.take());
        let mut out = self.child.stdout.take().context("no stdout")?;
        let mut buf = vec![];
        // reading stdout and waiting in parallel avoids a deadlock if ffmpeg fills the pipe
        let (r, st) = tokio::join!(out.read_to_end(&mut buf), self.child.wait());
        r?;
        anyhow::ensure!(st?.success(), "ffmpeg exited with error");
        Ok(buf)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
        type Writer = Capture;

        fn make_writer(&'a self) -> Capture {
            self.clone()
        }
    }

    fn fake_bin(body: &str) -> (tempfile::TempDir, String) {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("fake-ffmpeg");
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        let s = p.to_string_lossy().into_owned();
        (dir, s)
    }

    #[test]
    fn dedup_clears_table_when_full() {
        let t0 = Instant::now();
        let mut d = LogDedup::default();
        for i in 0..DEDUP_MAX_KEYS {
            let k = format!(
                "warn {}{}",
                (b'a' + (i / 26) as u8) as char,
                (b'a' + (i % 26) as u8) as char
            );
            assert_eq!(d.offer(&k, t0).unwrap(), k);
        }
        assert_eq!(d.0.len(), DEDUP_MAX_KEYS);
        assert_eq!(d.offer("fresh warning", t0).unwrap(), "fresh warning");
        assert_eq!(d.0.len(), 1);
        assert!(d.flush().is_empty());
        let mut d = LogDedup::default();
        assert_eq!(d.offer("once", t0).unwrap(), "once");
        assert!(d.flush().is_empty());
    }

    #[tokio::test]
    async fn spawn_bin_reports_missing_binary() {
        let err = Ffmpeg::spawn_bin("/nonexistent/ffmpeg", vec![])
            .err()
            .unwrap();
        assert!(err.to_string().contains("could not launch"), "{err:#}");
    }

    #[tokio::test]
    async fn spawn_default_uses_env_or_path_binary() {
        match Ffmpeg::spawn(vec![]) {
            Ok(f) => drop(f),
            Err(e) => assert!(e.to_string().contains("could not launch"), "{e:#}"),
        }
    }

    #[tokio::test]
    async fn spawn_bin_logs_stderr_with_dedup_and_flush() {
        use std::io::Write;
        let cap = Capture::default();
        cap.clone().flush().unwrap();
        let sub = tracing_subscriber::fmt()
            .with_writer(cap.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let _log = tracing::subscriber::set_default(sub);
        let (_dir, bin) = fake_bin(
            "printf 'Could not find ref with POC 12\\n' >&2\n\
             printf 'Could not find ref with POC 13\\n' >&2\n\
             printf 'other warning\\n' >&2\n\
             exit 0",
        );
        let mut f = Ffmpeg::spawn_bin(&bin, vec![]).unwrap();
        assert!(f.wait_status().await.unwrap().success());
        for _ in 0..100 {
            let logs = String::from_utf8_lossy(&cap.0.lock().unwrap()).to_string();
            if logs.contains("other warning") && logs.contains("repeated 1 more times") {
                assert!(
                    logs.contains("ffmpeg: Could not find ref with POC 12"),
                    "{logs}"
                );
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!(
            "missing stderr logs: {}",
            String::from_utf8_lossy(&cap.0.lock().unwrap())
        );
    }

    #[tokio::test]
    async fn spawn_bin_pipes_stdin_and_reports_exit_and_wait() {
        let (_dir, bin) = fake_bin("cat >/dev/null\nexit 3");
        let mut f = Ffmpeg::spawn_bin(&bin, vec![]).unwrap();
        assert!(f.pid().is_some());
        f.write(b"hello").await.unwrap();
        assert!(f.take_stdin().is_some());
        let err = f.write(b"again").await.unwrap_err();
        assert!(err.to_string().contains("stdin closed"), "{err:#}");
        let st = f.wait_status().await.unwrap();
        assert_eq!(st.code(), Some(3));
        f.wait().await;
    }

    #[tokio::test]
    async fn wait_output_returns_stdout_and_reports_failures() {
        let (_dir, bin) = fake_bin("cat >/dev/null\nprintf abc");
        let mut f = Ffmpeg::spawn_bin(&bin, vec![]).unwrap();
        f.write(b"x").await.unwrap();
        assert_eq!(f.wait_output().await.unwrap(), b"abc");

        let (_dir2, bin2) = fake_bin("printf abc\nexit 2");
        let f2 = Ffmpeg::spawn_bin(&bin2, vec![]).unwrap();
        let err = f2.wait_output().await.unwrap_err();
        assert!(err.to_string().contains("exited with error"), "{err:#}");

        let (_dir3, bin3) = fake_bin("exit 0");
        let mut f3 = Ffmpeg::spawn_bin(&bin3, vec![]).unwrap();
        assert!(f3.take_stdout().is_some());
        let err = f3.wait_output().await.unwrap_err();
        assert!(err.to_string().contains("no stdout"), "{err:#}");

        let (_dir4, bin4) = fake_bin("cat >/dev/null");
        let mut f4 = Ffmpeg::spawn_bin(&bin4, vec![]).unwrap();
        f4.write(b"y").await.unwrap();
    }

    #[tokio::test]
    async fn fake_ffmpeg_killed_on_drop() {
        let (_dir, bin) = fake_bin("exec sleep 5");
        let f = Ffmpeg::spawn_bin(&bin, vec![]).unwrap();
        let pid = f.pid().unwrap() as i32;
        drop(f);
        let mut alive = true;
        for _ in 0..100 {
            alive = std::process::Command::new("kill")
                .args(["-0", &pid.to_string()])
                .status()
                .unwrap()
                .success();
            if !alive {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!alive);
    }

    #[test]
    fn dedup_logs_first_then_summary_every_10s() {
        let t0 = Instant::now();
        let mut d = LogDedup::default();
        let line = |n: u32| format!("Could not find ref with POC {n}");
        assert_eq!(d.offer(&line(1), t0).unwrap(), line(1));
        for n in 2..=130 {
            assert!(d.offer(&line(n), t0 + Duration::from_secs(1)).is_none());
        }
        // A different warning is still shown.
        assert!(d.offer("something else", t0).is_some());
        let m = d.offer(&line(131), t0 + Duration::from_secs(11)).unwrap();
        assert!(m.contains("repeated 130 times"), "{m}");
        assert!(d.offer(&line(132), t0 + Duration::from_secs(12)).is_none());
        assert_eq!(d.flush().len(), 1);
    }

    #[tokio::test]
    #[ignore = "requiere ffmpeg"]
    async fn ffmpeg_killed_on_drop() {
        let f = Ffmpeg::spawn(
            ["-f", "lavfi", "-i", "nullsrc", "-f", "null", "-"]
                .map(String::from)
                .to_vec(),
        )
        .unwrap();
        let pid = f.pid().unwrap() as i32;
        drop(f);
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        // kill(pid, 0) fails with ESRCH if the process no longer exists
        let alive = std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .status()
            .unwrap()
            .success();
        assert!(!alive);
    }
}
