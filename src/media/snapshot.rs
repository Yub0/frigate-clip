//! JPEG snapshots: the camera's HTTP URL if it exists; otherwise the last keyframe via ffmpeg.
//! Note: the keyframe comes from the 360p substream; requesting 1080p upscales it.
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use tokio::sync::watch;

use super::Codec;
use super::ffmpeg::Ffmpeg;
use super::ingest::Stream;
use crate::metrics::CameraMetrics;
use crate::redact::redact;

const CACHE_TTL: Duration = Duration::from_secs(1);
const HTTP_TIMEOUT: Duration = Duration::from_secs(2);
const FFMPEG_TIMEOUT: Duration = Duration::from_secs(5);
const WARN_WINDOW: Duration = Duration::from_secs(60);
const MAX_BODY_LOG: usize = 256;
const MAX_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, PartialEq, Eq)]
pub struct SnapshotAuth {
    authorization: Option<String>,
    headers: BTreeMap<String, String>,
}

impl SnapshotAuth {
    pub fn bearer(token: impl Into<String>) -> Self {
        Self {
            authorization: Some(format!("Bearer {}", token.into())),
            headers: BTreeMap::new(),
        }
    }

    pub fn basic(username: &str, password: &str) -> Self {
        let encoded = B64.encode(format!("{username}:{password}"));
        Self {
            authorization: Some(format!("Basic {encoded}")),
            headers: BTreeMap::new(),
        }
    }

    #[cfg(test)]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(name.into(), value.into());
        self
    }

    pub fn apply(&self, mut req: reqwest::RequestBuilder) -> Result<reqwest::RequestBuilder> {
        for (name, value) in self.header_pairs() {
            let name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| anyhow!("invalid auth header name"))?;
            let value = reqwest::header::HeaderValue::from_str(value)
                .map_err(|_| anyhow!("invalid auth header value"))?;
            req = req.header(name, value);
        }
        Ok(req)
    }

    #[cfg(test)]
    pub(crate) fn authorization(&self) -> Option<&str> {
        self.authorization.as_deref()
    }

    fn header_pairs(&self) -> impl Iterator<Item = (&str, &str)> {
        self.authorization
            .as_deref()
            .map(|v| ("authorization", v))
            .into_iter()
            .chain(self.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())))
    }

    pub(crate) fn redact(&self, text: &str) -> String {
        let mut secrets: Vec<&str> = Vec::new();
        if let Some(auth) = &self.authorization {
            secrets.push(auth.as_str());
            if let Some((_, value)) = auth.split_once(' ') {
                secrets.push(value);
            }
        }
        secrets.extend(self.headers.values().map(String::as_str));
        secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
        let mut out = text.to_string();
        for secret in secrets {
            if !secret.is_empty() {
                out = out.replace(secret, "***");
            }
        }
        out
    }
}

impl fmt::Debug for SnapshotAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keys: Vec<&str> = self.headers.keys().map(String::as_str).collect();
        f.debug_struct("SnapshotAuth")
            .field("authorization", &self.authorization.as_ref().map(|_| "***"))
            .field("headers", &keys)
            .finish()
    }
}

/// `w`/`h` = 0: original size (unscaled), as go2rtc does when the request has no dimensions.
pub fn snapshot_args(codec: Codec, w: u32, h: u32) -> Vec<String> {
    let mut a: Vec<String> = ["-f", codec.ffmpeg_fmt(), "-i", "-", "-frames:v", "1"]
        .map(String::from)
        .to_vec();
    if w > 0 && h > 0 {
        a.extend(["-vf".into(), format!("scale={w}:{h}")]);
    }
    a.extend(
        [
            "-f", "image2", "-update", "1", "-c:v", "mjpeg", "-q:v", "5", "pipe:1",
        ]
        .map(String::from),
    );
    a
}

async fn encode_with(
    codec: Codec,
    annexb: &[u8],
    w: u32,
    h: u32,
    spawn: impl FnOnce(Vec<String>) -> Result<Ffmpeg>,
) -> Result<Vec<u8>> {
    let run = async {
        let mut f = spawn(snapshot_args(codec, w, h))?;
        f.write(annexb).await?;
        f.wait_output().await
    };
    // kill_on_drop kills ffmpeg if the timeout expires
    tokio::time::timeout(FFMPEG_TIMEOUT, run)
        .await
        .context("ffmpeg took more than 5 s")?
}

async fn encode_keyframe(codec: Codec, annexb: &[u8], w: u32, h: u32) -> Result<Vec<u8>> {
    encode_with(codec, annexb, w, h, Ffmpeg::spawn).await
}

fn redact_error(auth: Option<&SnapshotAuth>, msg: &str) -> String {
    let masked = redact(msg);
    match auth {
        Some(auth) => auth.redact(&masked),
        None => masked,
    }
}

fn truncate_body(body: &[u8], auth: Option<&SnapshotAuth>) -> String {
    let text = String::from_utf8_lossy(body);
    let masked = redact_error(auth, &text);
    let mut end = masked.len().min(MAX_BODY_LOG);
    while !masked.is_char_boundary(end) {
        end -= 1;
    }
    masked[..end].to_string()
}

async fn read_body_prefix(resp: &mut reqwest::Response) -> Vec<u8> {
    let mut out = Vec::new();
    while out.len() < MAX_BODY_LOG {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let take = (MAX_BODY_LOG - out.len()).min(chunk.len());
                out.extend_from_slice(&chunk[..take]);
            }
            Ok(None) | Err(_) => break,
        }
    }
    out
}

async fn fetch_url(
    client: &reqwest::Client,
    url: &str,
    auth: Option<&SnapshotAuth>,
) -> Result<Vec<u8>> {
    let mut req = client.get(url);
    if let Some(auth) = auth {
        req = auth.apply(req)?;
    }
    let mut resp = req.send().await.map_err(|e| {
        anyhow!(
            "snapshot HTTP request failed: {}",
            redact_error(auth, &format!("{e:#}"))
        )
    })?;
    let status = resp.status();
    if !status.is_success() {
        let body = read_body_prefix(&mut resp).await;
        bail!(
            "snapshot HTTP status {status}: {}",
            truncate_body(&body, auth)
        );
    }
    let ct_ok = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("image/jpeg"));
    let body = read_body_limited(&mut resp, MAX_SNAPSHOT_BYTES, auth).await?;
    ensure_jpeg(ct_ok, &body)?;
    Ok(body)
}

async fn read_body_limited(
    resp: &mut reqwest::Response,
    max: usize,
    auth: Option<&SnapshotAuth>,
) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length()
        && len > max as u64
    {
        bail!("snapshot body too large: {len} bytes exceeds {max}");
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        anyhow!(
            "reading snapshot body failed: {}",
            redact_error(auth, &format!("{e:#}"))
        )
    })? {
        if body.len().saturating_add(chunk.len()) > max {
            bail!("snapshot body too large: exceeds {max} bytes");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn ensure_jpeg(ct_ok: bool, body: &[u8]) -> Result<()> {
    anyhow::ensure!(
        ct_ok || body.starts_with(&[0xFF, 0xD8]),
        "response is not JPEG"
    );
    Ok(())
}

type SharedResult = Result<Arc<[u8]>, String>;
type Cache = HashMap<(u32, u32), (Instant, Arc<[u8]>)>;
type EncodeFuture = Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send>>;
type Encoder = Arc<dyn Fn(Codec, Vec<u8>, u32, u32) -> EncodeFuture + Send + Sync>;
type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;
type WarnSink = Arc<dyn Fn(&str) + Send + Sync>;

struct Flight {
    tx: watch::Sender<Option<SharedResult>>,
}

type Inflight = Arc<Mutex<HashMap<(u32, u32), Flight>>>;

struct LeadGuard {
    inflight: Inflight,
    key: (u32, u32),
    tx: watch::Sender<Option<SharedResult>>,
    metrics: CameraMetrics,
    done: bool,
}

impl LeadGuard {
    fn complete(mut self, value: SharedResult) {
        self.tx.send_replace(Some(value));
        self.inflight.lock().unwrap().remove(&self.key);
        self.metrics.snapshot_inflight_dec();
        self.done = true;
    }
}

impl Drop for LeadGuard {
    fn drop(&mut self) {
        if !self.done {
            self.tx
                .send_replace(Some(Err("snapshot request cancelled".into())));
            self.inflight.lock().unwrap().remove(&self.key);
            self.metrics.snapshot_inflight_dec();
            self.metrics.snapshot_cancelled();
        }
    }
}

async fn wait_flight(mut rx: watch::Receiver<Option<SharedResult>>) -> SharedResult {
    loop {
        if let Some(value) = rx.borrow_and_update().clone() {
            return value;
        }
        if rx.changed().await.is_err() {
            return Err("snapshot request cancelled".into());
        }
    }
}

fn default_encoder() -> Encoder {
    Arc::new(|codec, annexb, w, h| {
        Box::pin(async move { encode_keyframe(codec, &annexb, w, h).await })
    })
}

/// Snapshots with a 1 s cache per (w, h).
pub struct Snapshotter {
    sub: Stream,
    url: Option<String>,
    auth: Option<SnapshotAuth>,
    http: reqwest::Client,
    cache: Mutex<Cache>,
    inflight: Inflight,
    last_warn: Mutex<Option<Instant>>,
    clock: Clock,
    encoder: Encoder,
    warn: WarnSink,
    metrics: CameraMetrics,
}

impl Snapshotter {
    pub fn new(sub: Stream, url: Option<String>, auth: Option<SnapshotAuth>) -> Snapshotter {
        Self::with_parts(
            sub,
            url,
            auth,
            Arc::new(Instant::now),
            default_encoder(),
            Arc::new(|msg| tracing::warn!("{msg}")),
        )
    }

    pub fn with_metrics(mut self, metrics: CameraMetrics) -> Self {
        self.metrics = metrics;
        self
    }

    #[cfg(test)]
    pub(crate) fn url_and_auth(&self) -> (Option<&str>, Option<&SnapshotAuth>) {
        (self.url.as_deref(), self.auth.as_ref())
    }

    #[cfg(test)]
    pub(crate) fn metrics(&self) -> &CameraMetrics {
        &self.metrics
    }

    fn with_parts(
        sub: Stream,
        url: Option<String>,
        auth: Option<SnapshotAuth>,
        clock: Clock,
        encoder: Encoder,
        warn: WarnSink,
    ) -> Snapshotter {
        let http = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .build()
            .unwrap_or_default();
        Snapshotter {
            sub,
            url,
            auth,
            http,
            cache: Mutex::new(HashMap::new()),
            inflight: Arc::new(Mutex::new(HashMap::new())),
            last_warn: Mutex::new(None),
            clock,
            encoder,
            warn,
            metrics: CameraMetrics::detached(),
        }
    }

    pub async fn get(&self, w: u32, h: u32) -> Result<Vec<u8>> {
        self.metrics.snapshot_request();
        let key = (w, h);
        let now = (self.clock)();
        let cached = {
            let cache = self.cache.lock().unwrap();
            match cache.get(&key) {
                Some((t, b)) if now.saturating_duration_since(*t) < CACHE_TTL => Some(b.clone()),
                _ => None,
            }
        };
        if let Some(b) = cached {
            self.metrics.snapshot_cache_hit();
            return Ok(b.to_vec());
        }
        enum Role {
            Follower(watch::Receiver<Option<SharedResult>>),
            Leader(LeadGuard),
        }
        let role = {
            let mut inflight = self.inflight.lock().unwrap();
            if let Some(flight) = inflight.get(&key) {
                Role::Follower(flight.tx.subscribe())
            } else {
                let (tx, _rx) = watch::channel(None);
                inflight.insert(key, Flight { tx: tx.clone() });
                self.metrics.snapshot_inflight_inc();
                Role::Leader(LeadGuard {
                    inflight: self.inflight.clone(),
                    key,
                    tx,
                    metrics: self.metrics.clone(),
                    done: false,
                })
            }
        };
        match role {
            Role::Follower(rx) => {
                self.metrics.snapshot_coalesced();
                tracing::debug!("joining in-flight snapshot encode for {w}x{h}");
                match wait_flight(rx).await {
                    Ok(jpg) => Ok(jpg.to_vec()),
                    Err(msg) => Err(anyhow!(msg)),
                }
            }
            Role::Leader(guard) => match self.fresh(w, h).await {
                Ok(jpg) => {
                    let shared: Arc<[u8]> = Arc::from(jpg);
                    self.cache
                        .lock()
                        .unwrap()
                        .insert(key, ((self.clock)(), shared.clone()));
                    guard.complete(Ok(shared.clone()));
                    Ok(shared.to_vec())
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    guard.complete(Err(msg.clone()));
                    Err(anyhow!(msg))
                }
            },
        }
    }

    async fn fresh(&self, w: u32, h: u32) -> Result<Vec<u8>> {
        let api_err = if let Some(url) = &self.url {
            match fetch_url(&self.http, url, self.auth.as_ref()).await {
                Ok(b) => {
                    self.last_warn.lock().unwrap().take();
                    self.metrics.snapshot_url_success();
                    return Ok(b);
                }
                Err(e) => Some(redact_error(self.auth.as_ref(), &format!("{e:#}"))),
            }
        } else {
            None
        };
        let encoded = match self.sub.latest_keyframe() {
            Some(kf) => (self.encoder)(self.sub.codec(), kf.annexb.to_vec(), w, h).await,
            None => Err(anyhow!("no keyframe available")),
        };
        match encoded {
            Ok(jpg) => {
                if let Some(e) = api_err {
                    self.metrics.snapshot_url_fallback();
                    self.warn_limited(&format!("URL snapshot failed, using keyframe: {e}"));
                } else {
                    self.last_warn.lock().unwrap().take();
                }
                self.metrics.snapshot_keyframe_success();
                Ok(jpg)
            }
            Err(kf_err) => {
                let kf_msg = redact_error(self.auth.as_ref(), &format!("{kf_err:#}"));
                let msg = match api_err {
                    Some(api) => format!("snapshot failed (API: {api}; keyframe: {kf_msg})"),
                    None => format!("snapshot failed (keyframe: {kf_msg})"),
                };
                self.metrics.snapshot_failure();
                self.warn_limited(&msg);
                Err(anyhow!(msg))
            }
        }
    }

    fn warn_limited(&self, msg: &str) {
        let now = (self.clock)();
        let mut last = self.last_warn.lock().unwrap();
        let due = match *last {
            Some(t) => now.saturating_duration_since(t) >= WARN_WINDOW,
            None => true,
        };
        if due {
            *last = Some(now);
            drop(last);
            (self.warn)(msg);
        }
    }
}

/// Shortcut without cache (original contract); use `Snapshotter` to cache.
#[cfg(test)]
pub async fn snapshot(sub: &Stream, url: Option<&str>, w: u32, h: u32) -> Result<Vec<u8>> {
    Snapshotter::new(sub.clone(), url.map(String::from), None)
        .fresh(w, h)
        .await
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::Bytes;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Notify;

    use super::*;
    use crate::media::Frame;

    #[test]
    fn snapshot_args_has_scale_and_mjpeg() {
        let a = snapshot_args(Codec::H265, 640, 360).join(" ");
        assert!(a.contains("-f hevc"), "{a}");
        assert!(a.contains("scale=640:360"), "{a}");
        assert!(a.contains("mjpeg"), "{a}");
    }

    #[test]
    fn snapshot_args_without_dimensions_keep_original_size() {
        let a = snapshot_args(Codec::H265, 0, 0).join(" ");
        assert!(!a.contains("scale") && a.contains("mjpeg"), "{a}");
    }

    #[tokio::test]
    async fn encode_with_fake_ffmpeg() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("fake-ffmpeg");
        std::fs::write(
            &script,
            "#!/bin/sh\ncat >/dev/null\nprintf '\\377\\330\\377\\340'\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = script.to_string_lossy().to_string();
        let jpg = encode_with(Codec::H264, &[0, 0, 1, 0x65], 0, 0, |args| {
            Ffmpeg::spawn_bin(&path, args)
        })
        .await
        .unwrap();
        assert_eq!(jpg, vec![0xFF, 0xD8, 0xFF, 0xE0]);

        let err = encode_with(Codec::H264, &[], 0, 0, |args| {
            Ffmpeg::spawn_bin("/nonexistent/ffmpeg", args)
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("could not launch"), "{err}");

        let _ = encode_keyframe(Codec::H265, &[], 0, 0).await;
        let enc = default_encoder();
        let _ = (enc)(Codec::H265, Vec::new(), 0, 0).await;
    }

    const JPEG: &[u8] = &[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];

    #[derive(Clone)]
    struct Reply {
        status: &'static str,
        content_type: &'static str,
        body: Vec<u8>,
        delay: Duration,
        length: Option<usize>,
    }

    impl Reply {
        fn new(status: &'static str, content_type: &'static str, body: &[u8]) -> Self {
            Self {
                status,
                content_type,
                body: body.to_vec(),
                delay: Duration::ZERO,
                length: None,
            }
        }
    }

    fn test_client() -> reqwest::Client {
        reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .build()
            .unwrap()
    }

    struct Mock {
        url: String,
        hits: Arc<AtomicUsize>,
        last_request: Arc<Mutex<String>>,
        reply: Arc<Mutex<Reply>>,
        stop: Arc<std::sync::atomic::AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for Mock {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            let _ = self.handle.take().map(|handle| handle.join());
        }
    }

    impl Mock {
        async fn spawn(reply: Reply) -> Mock {
            use std::io::{Read, Write};

            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            listener.set_nonblocking(true).unwrap();
            let hits = Arc::new(AtomicUsize::new(0));
            let last_request = Arc::new(Mutex::new(String::new()));
            let reply = Arc::new(Mutex::new(reply));
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let hits2 = hits.clone();
            let last2 = last_request.clone();
            let reply2 = reply.clone();
            let stop2 = stop.clone();
            let handle = std::thread::spawn(move || {
                while !stop2.load(Ordering::SeqCst) {
                    let Ok((mut sock, _)) = listener.accept() else {
                        std::thread::sleep(Duration::from_millis(2));
                        continue;
                    };
                    sock.set_nonblocking(false).unwrap();
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).unwrap();
                    *last2.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).to_string();
                    hits2.fetch_add(1, Ordering::SeqCst);
                    let reply = reply2.lock().unwrap().clone();
                    if !reply.delay.is_zero() {
                        std::thread::sleep(reply.delay);
                    }
                    let head = format!(
                        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        reply.status,
                        reply.content_type,
                        reply.length.unwrap_or(reply.body.len())
                    );
                    let _ = sock.write_all(head.as_bytes());
                    let _ = sock.write_all(&reply.body);
                    let _ = sock.flush();
                }
            });
            Mock {
                url: format!("http://{addr}/snap.jpg"),
                hits,
                last_request,
                reply,
                stop,
                handle: Some(handle),
            }
        }

        fn set(&self, reply: Reply) {
            *self.reply.lock().unwrap() = reply;
        }
    }

    fn fake_encoder() -> Encoder {
        Arc::new(|_, _, _, _| Box::pin(async move { Ok(JPEG.to_vec()) }))
    }

    fn failing_sub() -> Stream {
        Stream::detached()
    }

    fn sub_with_keyframe() -> Stream {
        let sub = Stream::detached();
        sub.push_frame(Frame {
            pts90k: 0,
            keyframe: true,
            annexb: Bytes::from_static(&[0, 0, 1, 0x26, 0x01]),
        });
        sub
    }

    type FakeClock = Arc<Mutex<Instant>>;

    fn fake_now() -> FakeClock {
        Arc::new(Mutex::new(Instant::now()))
    }

    fn fixed_clock(now: &FakeClock) -> Clock {
        let now = now.clone();
        Arc::new(move || *now.lock().unwrap())
    }

    fn set_elapsed(now: &FakeClock, base: Instant, secs: u64) {
        *now.lock().unwrap() = base + Duration::from_secs(secs);
    }

    fn test_snapshotter(
        sub: Stream,
        url: Option<String>,
        auth: Option<SnapshotAuth>,
        now: &FakeClock,
        warnings: &Arc<Mutex<Vec<String>>>,
    ) -> Snapshotter {
        let warnings2 = warnings.clone();
        Snapshotter::with_parts(
            sub,
            url,
            auth,
            fixed_clock(now),
            fake_encoder(),
            Arc::new(move |msg| warnings2.lock().unwrap().push(msg.to_string())),
        )
    }

    #[tokio::test]
    async fn fetch_url_sends_injected_auth_header() {
        let mock = Mock::spawn(Reply::new("200 OK", "image/jpeg", JPEG)).await;
        let auth = SnapshotAuth::bearer("test-token").with_header("X-Api-Key", "extra-secret");
        let snap = Snapshotter::new(failing_sub(), Some(mock.url.clone()), Some(auth));
        assert_eq!(snap.get(640, 360).await.unwrap(), JPEG);
        let req = mock.last_request.lock().unwrap().clone();
        assert!(req.starts_with("GET /snap.jpg HTTP/1.1\r\n"), "{req}");
        let lower = req.to_ascii_lowercase();
        assert!(lower.contains("authorization: bearer test-token"), "{req}");
        assert!(lower.contains("x-api-key: extra-secret"), "{req}");
        assert!(!req.lines().next().unwrap().contains("test-token"), "{req}");

        let mock = Mock::spawn(Reply::new("200 OK", "image/jpeg", JPEG)).await;
        let snap = Snapshotter::new(
            failing_sub(),
            Some(mock.url.clone()),
            Some(SnapshotAuth::basic("user", "pass")),
        );
        assert_eq!(snap.get(0, 0).await.unwrap(), JPEG);
        let req = mock.last_request.lock().unwrap().to_ascii_lowercase();
        assert!(req.contains("authorization: basic dxnlcjpwyxnz"), "{req}");
        assert!(
            !req.lines().next().unwrap().contains("dxnlcjpwyxnz"),
            "{req}"
        );

        let mock = Mock::spawn(Reply::new("200 OK", "image/jpeg", JPEG)).await;
        let snap = Snapshotter::new(failing_sub(), Some(mock.url.clone()), None);
        assert_eq!(snap.get(0, 0).await.unwrap(), JPEG);
        let req = mock.last_request.lock().unwrap().to_ascii_lowercase();
        assert!(!req.contains("authorization:"), "{req}");
    }

    #[test]
    fn auth_debug_redacts_secrets_and_eq_compares() {
        let auth = SnapshotAuth::bearer("tok-secret").with_header("X-Key", "hdr-secret");
        let debug = format!("{auth:?}");
        assert!(!debug.contains("tok-secret"), "{debug}");
        assert!(!debug.contains("hdr-secret"), "{debug}");
        assert!(debug.contains("***"), "{debug}");
        assert_eq!(
            auth,
            SnapshotAuth::bearer("tok-secret").with_header("X-Key", "hdr-secret")
        );
        assert_ne!(auth, SnapshotAuth::bearer("other"));
        assert!(auth.redact("nothing").contains("nothing"));
        assert!(
            auth.redact("tok-secret hdr-secret Bearer tok-secret")
                .contains("***")
        );
        let headers_only = SnapshotAuth {
            authorization: None,
            headers: BTreeMap::from([
                ("X-Key".into(), "hdr-secret".into()),
                ("X-Empty".into(), String::new()),
            ]),
        };
        assert_eq!(headers_only.redact("hdr-secret ok"), "*** ok");
        assert_eq!(headers_only.redact("plain"), "plain");
        assert_eq!(headers_only.header_pairs().count(), 2);

        let bare = SnapshotAuth {
            authorization: Some("raw-secret".into()),
            headers: BTreeMap::new(),
        };
        assert_eq!(bare.redact("raw-secret"), "***");
    }

    #[test]
    fn invalid_header_rejected_without_leaking_value() {
        let auth = SnapshotAuth::bearer("tok").with_header("bad header", "value");
        let req = reqwest::Client::new().get("http://127.0.0.1:1/");
        let err = auth.apply(req).unwrap_err().to_string();
        assert!(err.contains("invalid auth header name"), "{err}");

        let auth = SnapshotAuth::bearer("tok").with_header("X-Key", "bad\nvalue");
        let req = reqwest::Client::new().get("http://127.0.0.1:1/");
        let err = auth.apply(req).unwrap_err().to_string();
        assert!(err.contains("invalid auth header value"), "{err}");
        assert!(!err.contains("bad"));
    }

    #[test]
    fn truncate_respects_char_boundary_and_scrubs_auth() {
        let body = "x".repeat(1000).into_bytes();
        assert_eq!(truncate_body(&body, None).len(), MAX_BODY_LOG);
        let mut utf8 = "a".repeat(255).into_bytes();
        utf8.extend_from_slice("ééé".as_bytes());
        let out = truncate_body(&utf8, None);
        assert_eq!(out, "a".repeat(255));

        let auth = SnapshotAuth::bearer("tok-secret");
        let body = format!("token=tok-secret {}", "y".repeat(500)).into_bytes();
        let out = truncate_body(&body, Some(&auth));
        assert!(out.contains("***"), "{out}");
        assert!(!out.contains("tok-secret"), "{out}");
        assert!(out.len() <= MAX_BODY_LOG);
    }

    #[tokio::test]
    async fn http_failure_and_timeout_are_redacted() {
        let long_body = format!("upstream error token=test-token\n{}", "x".repeat(1000));
        let mock = Mock::spawn(Reply::new(
            "500 Internal Server Error",
            "text/plain",
            long_body.as_bytes(),
        ))
        .await;
        let auth = SnapshotAuth::bearer("test-token").with_header("X-Key", "hdr-secret");
        let now = fake_now();
        let warnings = Arc::new(Mutex::new(Vec::new()));
        let snap = test_snapshotter(
            failing_sub(),
            Some(mock.url.clone()),
            Some(auth),
            &now,
            &warnings,
        );
        let err = snap.get(0, 0).await.unwrap_err().to_string();
        assert!(err.contains("500"), "{err}");
        assert!(!err.contains("test-token"), "{err}");
        let body_start = err.find("upstream").unwrap();
        let body_part = &err[body_start..];
        let logged = body_part.split("; keyframe").next().unwrap();
        assert!(logged.len() <= MAX_BODY_LOG, "{}", logged.len());
        assert!(logged.contains("***"), "{err}");

        let mock = Mock::spawn(Reply::new(
            "400 Bad Request",
            "text/plain",
            &"x".repeat(1000).into_bytes(),
        ))
        .await;
        let err = fetch_url(&test_client(), &mock.url, None)
            .await
            .unwrap_err()
            .to_string();
        let (_, body_part) = err.split_once(": ").unwrap();
        assert_eq!(body_part.len(), 256);
        assert!(body_part.bytes().all(|b| b == b'x'));

        let mock = Mock::spawn(Reply::new("200 OK", "text/plain", b"not an image")).await;
        let snap = Snapshotter::new(failing_sub(), Some(mock.url.clone()), None);
        let err = snap.get(0, 0).await.unwrap_err().to_string();
        assert!(err.contains("not JPEG"), "{err}");

        let mock = Mock::spawn(Reply::new("200 OK", "text/plain", JPEG)).await;
        let snap = Snapshotter::new(failing_sub(), Some(mock.url.clone()), None);
        assert_eq!(snap.get(0, 0).await.unwrap(), JPEG);

        let reply = Reply {
            delay: Duration::from_millis(2200),
            ..Reply::new("200 OK", "image/jpeg", JPEG)
        };
        let mock = Mock::spawn(reply).await;
        let auth = SnapshotAuth::bearer("test-token");
        let snap = test_snapshotter(
            failing_sub(),
            Some(mock.url.clone()),
            Some(auth),
            &now,
            &warnings,
        );
        let started = Instant::now();
        let err = snap.get(0, 0).await.unwrap_err().to_string();
        assert!(started.elapsed() >= Duration::from_secs(1));
        assert!(started.elapsed() < Duration::from_millis(2900));
        assert!(!err.contains("test-token"), "{err}");
    }

    #[tokio::test]
    async fn body_read_error_and_connection_error_are_redacted() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: 100\r\nConnection: close\r\n\r\nshort")
                .await;
            let _ = sock.shutdown().await;
        });
        let err = fetch_url(&test_client(), &format!("http://{addr}/snap.jpg"), None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("reading snapshot body failed"), "{err}");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 100\r\nConnection: close\r\n\r\nshort")
                .await;
            let _ = sock.shutdown().await;
        });
        let err = fetch_url(&test_client(), &format!("http://{addr}/snap.jpg"), None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("400") && err.contains("short"), "{err}");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let err = fetch_url(
            &test_client(),
            &format!("http://user:pwsecret@127.0.0.1:{port}/snap.jpg"),
            None,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("snapshot HTTP request failed"), "{err}");
        assert!(!err.contains("pwsecret"), "{err}");
        assert!(!err.contains("user:"), "{err}");
    }

    #[tokio::test]
    async fn oversized_snapshot_body_is_rejected_and_warned() {
        let now = fake_now();
        let warnings = Arc::new(Mutex::new(Vec::new()));
        let reply = Reply {
            length: Some(MAX_SNAPSHOT_BYTES + 1),
            ..Reply::new("200 OK", "image/jpeg", JPEG)
        };
        let mock = Mock::spawn(reply).await;
        let err = fetch_url(&test_client(), &mock.url, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("too large"), "{err}");
        let snap = test_snapshotter(
            sub_with_keyframe(),
            Some(mock.url.clone()),
            None,
            &now,
            &warnings,
        );
        assert_eq!(snap.get(0, 0).await.unwrap(), JPEG);
        let warnings = warnings.lock().unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("too large"), "{warnings:?}");
    }

    #[tokio::test]
    async fn streaming_oversized_body_is_rejected_at_cap() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n9\r\n",
                )
                .await;
            let _ = sock.write_all(JPEG).await;
            let _ = sock.write_all(b"abc\r\n0\r\n\r\n").await;
        });
        let mut resp = reqwest::Client::new()
            .get(format!("http://{addr}/snap.jpg"))
            .send()
            .await
            .unwrap();
        let err = read_body_limited(&mut resp, JPEG.len(), None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("too large"), "{err}");
    }

    #[tokio::test]
    async fn fallback_on_http_error_and_timeout() {
        let mock = Mock::spawn(Reply::new(
            "500 Internal Server Error",
            "text/plain",
            b"boom",
        ))
        .await;
        let now = fake_now();
        let warnings = Arc::new(Mutex::new(Vec::new()));
        let snap = test_snapshotter(
            sub_with_keyframe(),
            Some(mock.url.clone()),
            None,
            &now,
            &warnings,
        );
        assert_eq!(snap.get(640, 360).await.unwrap(), JPEG);
        {
            let w = warnings.lock().unwrap();
            assert_eq!(w.len(), 1);
            assert!(
                w[0].contains("URL snapshot failed, using keyframe"),
                "{}",
                w[0]
            );
        }

        let reply = Reply {
            delay: Duration::from_millis(2200),
            ..Reply::new("200 OK", "image/jpeg", JPEG)
        };
        let mock = Mock::spawn(reply).await;
        let snap = test_snapshotter(
            sub_with_keyframe(),
            Some(mock.url.clone()),
            None,
            &now,
            &warnings,
        );
        assert_eq!(snap.get(0, 0).await.unwrap(), JPEG);

        let snap = test_snapshotter(sub_with_keyframe(), None, None, &now, &warnings);
        assert_eq!(snap.get(0, 0).await.unwrap(), JPEG);

        let snap = test_snapshotter(Stream::detached(), None, None, &now, &warnings);
        let err = snap.get(0, 0).await.unwrap_err().to_string();
        assert!(err.contains("no keyframe available"), "{err}");

        let snap = test_snapshotter(
            Stream::detached(),
            Some(mock.url.clone()),
            None,
            &now,
            &warnings,
        );
        let err = snap.get(0, 0).await.unwrap_err().to_string();
        assert!(err.contains("snapshot failed (API:"), "{err}");
        assert!(err.contains("no keyframe available"), "{err}");

        let ok = Mock::spawn(Reply::new("200 OK", "image/jpeg", JPEG)).await;
        assert_eq!(
            snapshot(&failing_sub(), Some(&ok.url), 0, 0).await.unwrap(),
            JPEG
        );
        let err = snapshot(&failing_sub(), None, 0, 0).await.unwrap_err();
        assert!(err.to_string().contains("no keyframe available"), "{err}");
    }

    #[tokio::test]
    async fn coalesces_within_one_second() {
        let mock = Mock::spawn(Reply::new("200 OK", "image/jpeg", JPEG)).await;
        let now = fake_now();
        let warnings = Arc::new(Mutex::new(Vec::new()));
        let snap = test_snapshotter(failing_sub(), Some(mock.url.clone()), None, &now, &warnings);
        assert_eq!(snap.get(640, 360).await.unwrap(), JPEG);
        advance_for(&now, Duration::from_millis(999));
        assert_eq!(snap.get(640, 360).await.unwrap(), JPEG);
        assert_eq!(mock.hits.load(Ordering::SeqCst), 1);
        assert_eq!(snap.get(0, 0).await.unwrap(), JPEG);
        assert_eq!(mock.hits.load(Ordering::SeqCst), 2);
        advance_for(&now, Duration::from_millis(2));
        assert_eq!(snap.get(640, 360).await.unwrap(), JPEG);
        assert_eq!(mock.hits.load(Ordering::SeqCst), 3);
    }

    fn advance_for(now: &FakeClock, d: Duration) {
        let mut t = now.lock().unwrap();
        *t += d;
    }

    #[tokio::test]
    async fn logs_one_warning_per_camera_per_minute() {
        let mock = Mock::spawn(Reply::new(
            "500 Internal Server Error",
            "text/plain",
            b"down",
        ))
        .await;
        let now = fake_now();
        let base = *now.lock().unwrap();
        let warnings = Arc::new(Mutex::new(Vec::new()));
        let snap = test_snapshotter(
            failing_sub(),
            Some(mock.url.clone()),
            Some(SnapshotAuth::bearer("test-token")),
            &now,
            &warnings,
        );
        for (secs, expected) in [(0, 1), (1, 1), (30, 1), (59, 1), (61, 2)] {
            set_elapsed(&now, base, secs);
            let err = snap.get(0, 0).await.unwrap_err().to_string();
            assert!(!err.contains("test-token"), "{err}");
            assert_eq!(warnings.lock().unwrap().len(), expected, "at {secs}s");
        }
        let w = warnings.lock().unwrap();
        assert!(w.iter().all(|m| !m.contains("test-token")), "{w:?}");
        drop(w);
    }

    #[tokio::test]
    async fn recovery_resets_warning_window() {
        let mock = Mock::spawn(Reply::new(
            "500 Internal Server Error",
            "text/plain",
            b"down",
        ))
        .await;
        let now = fake_now();
        let base = *now.lock().unwrap();
        let warnings = Arc::new(Mutex::new(Vec::new()));
        let snap = test_snapshotter(failing_sub(), Some(mock.url.clone()), None, &now, &warnings);
        set_elapsed(&now, base, 0);
        assert!(snap.get(0, 0).await.is_err());
        assert_eq!(warnings.lock().unwrap().len(), 1);

        set_elapsed(&now, base, 2);
        mock.set(Reply::new("200 OK", "image/jpeg", JPEG));
        assert_eq!(snap.get(0, 0).await.unwrap(), JPEG);

        set_elapsed(&now, base, 4);
        mock.set(Reply::new(
            "500 Internal Server Error",
            "text/plain",
            b"down",
        ));
        assert!(snap.get(0, 0).await.is_err());
        assert_eq!(
            warnings.lock().unwrap().len(),
            2,
            "success reset the window"
        );
    }

    fn counting_encoder(calls: Arc<AtomicUsize>) -> Encoder {
        Arc::new(move |_, _, _, _| {
            let calls = calls.clone();
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(JPEG.to_vec())
            })
        })
    }

    fn gated_encoder(
        calls: Arc<AtomicUsize>,
        started: Arc<Notify>,
        release: Arc<Notify>,
        outcomes: Vec<Option<&'static str>>,
    ) -> Encoder {
        let outcomes = Arc::new(outcomes);
        Arc::new(move |_, _, _, _| {
            let calls = calls.clone();
            let started = started.clone();
            let release = release.clone();
            let outcomes = outcomes.clone();
            Box::pin(async move {
                let i = calls.fetch_add(1, Ordering::SeqCst);
                if i == 0 {
                    started.notify_one();
                    release.notified().await;
                }
                match outcomes.get(i).copied().flatten() {
                    Some(msg) => Err(anyhow::anyhow!(msg)),
                    None => Ok(JPEG.to_vec()),
                }
            })
        })
    }

    fn custom_snapshotter(
        sub: Stream,
        url: Option<String>,
        now: &FakeClock,
        warnings: &Arc<Mutex<Vec<String>>>,
        encoder: Encoder,
        metrics: CameraMetrics,
    ) -> Snapshotter {
        let warnings2 = warnings.clone();
        Snapshotter::with_parts(
            sub,
            url,
            None,
            fixed_clock(now),
            encoder,
            Arc::new(move |msg| warnings2.lock().unwrap().push(msg.to_string())),
        )
        .with_metrics(metrics)
    }

    fn has_metric(metrics: &crate::metrics::Metrics, line: &str) {
        let text = metrics.render();
        assert!(
            text.lines().any(|l| l == line),
            "missing `{line}` in:\n{text}"
        );
    }

    async fn wait_coalesced(metrics: &crate::metrics::Metrics, expected: u64) {
        let want = format!(r#"frigate_clip_snapshot_coalesced_total{{camera="front"}} {expected}"#);
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if metrics.render().lines().any(|l| l == want) {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("follower coalesced onto in-flight encode");
    }

    #[tokio::test]
    async fn same_key_concurrent_requests_share_one_encode() {
        let calls = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let now = fake_now();
        let warnings = Arc::new(Mutex::new(Vec::new()));
        let metrics = crate::metrics::Metrics::new();
        let snap = Arc::new(custom_snapshotter(
            sub_with_keyframe(),
            None,
            &now,
            &warnings,
            gated_encoder(calls.clone(), started.clone(), release.clone(), vec![]),
            metrics.camera("front"),
        ));
        let leader = {
            let snap = snap.clone();
            tokio::spawn(async move { snap.get(640, 360).await })
        };
        tokio::time::timeout(Duration::from_secs(1), started.notified())
            .await
            .unwrap();
        let follower = {
            let snap = snap.clone();
            tokio::spawn(async move { snap.get(640, 360).await })
        };
        wait_coalesced(&metrics, 1).await;
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_inflight{camera="front"} 1"#,
        );
        release.notify_one();
        assert_eq!(leader.await.unwrap().unwrap(), JPEG);
        assert_eq!(follower.await.unwrap().unwrap(), JPEG);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(snap.inflight.lock().unwrap().is_empty());
        assert_eq!(snap.cache.lock().unwrap().len(), 1);
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_requests_total{camera="front"} 2"#,
        );
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_coalesced_total{camera="front"} 1"#,
        );
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_inflight{camera="front"} 0"#,
        );
    }

    #[tokio::test]
    async fn different_keys_encode_in_parallel() {
        let calls = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let encoder: Encoder = {
            let calls = calls.clone();
            let barrier = barrier.clone();
            Arc::new(move |_, _, _, _| {
                let calls = calls.clone();
                let barrier = barrier.clone();
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    barrier.wait().await;
                    Ok(JPEG.to_vec())
                })
            })
        };
        let now = fake_now();
        let warnings = Arc::new(Mutex::new(Vec::new()));
        let metrics = crate::metrics::Metrics::new();
        let snap = Arc::new(custom_snapshotter(
            sub_with_keyframe(),
            None,
            &now,
            &warnings,
            encoder,
            metrics.camera("front"),
        ));
        let first = {
            let snap = snap.clone();
            tokio::spawn(async move { snap.get(640, 360).await })
        };
        let second = {
            let snap = snap.clone();
            tokio::spawn(async move { snap.get(1280, 720).await })
        };
        let (first, second) = tokio::time::timeout(Duration::from_secs(1), async {
            (first.await.unwrap(), second.await.unwrap())
        })
        .await
        .expect("both resolutions encode concurrently");
        assert_eq!(first.unwrap(), JPEG);
        assert_eq!(second.unwrap(), JPEG);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(snap.inflight.lock().unwrap().is_empty());
        assert_eq!(snap.cache.lock().unwrap().len(), 2);
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_coalesced_total{camera="front"} 0"#,
        );
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_inflight{camera="front"} 0"#,
        );
    }

    #[tokio::test]
    async fn cache_hit_skips_flight() {
        let calls = Arc::new(AtomicUsize::new(0));
        let now = fake_now();
        let warnings = Arc::new(Mutex::new(Vec::new()));
        let metrics = crate::metrics::Metrics::new();
        let snap = custom_snapshotter(
            sub_with_keyframe(),
            None,
            &now,
            &warnings,
            counting_encoder(calls.clone()),
            metrics.camera("front"),
        );
        assert_eq!(snap.get(640, 360).await.unwrap(), JPEG);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(snap.get(640, 360).await.unwrap(), JPEG);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(snap.inflight.lock().unwrap().is_empty());
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_requests_total{camera="front"} 2"#,
        );
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_cache_hits_total{camera="front"} 1"#,
        );
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_coalesced_total{camera="front"} 0"#,
        );
        advance_for(&now, CACHE_TTL + Duration::from_millis(1));
        assert_eq!(snap.get(640, 360).await.unwrap(), JPEG);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_cache_hits_total{camera="front"} 1"#,
        );
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_keyframe_success_total{camera="front"} 2"#,
        );
    }

    #[tokio::test]
    async fn leader_error_is_shared_and_not_cached() {
        let calls = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let now = fake_now();
        let warnings = Arc::new(Mutex::new(Vec::new()));
        let metrics = crate::metrics::Metrics::new();
        let snap = Arc::new(custom_snapshotter(
            sub_with_keyframe(),
            None,
            &now,
            &warnings,
            gated_encoder(
                calls.clone(),
                started.clone(),
                release.clone(),
                vec![Some("encode failed")],
            ),
            metrics.camera("front"),
        ));
        let leader = {
            let snap = snap.clone();
            tokio::spawn(async move { snap.get(640, 360).await })
        };
        tokio::time::timeout(Duration::from_secs(1), started.notified())
            .await
            .unwrap();
        let follower = {
            let snap = snap.clone();
            tokio::spawn(async move { snap.get(640, 360).await })
        };
        wait_coalesced(&metrics, 1).await;
        release.notify_one();
        let leader_err = leader.await.unwrap().unwrap_err().to_string();
        let follower_err = follower.await.unwrap().unwrap_err().to_string();
        assert_eq!(leader_err, follower_err);
        assert!(
            leader_err.contains("snapshot failed (keyframe: encode failed)"),
            "{leader_err}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(snap.inflight.lock().unwrap().is_empty());
        assert!(snap.cache.lock().unwrap().is_empty());
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_failures_total{camera="front"} 1"#,
        );
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_inflight{camera="front"} 0"#,
        );
        assert_eq!(snap.get(640, 360).await.unwrap(), JPEG);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(snap.cache.lock().unwrap().len(), 1);
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_failures_total{camera="front"} 1"#,
        );
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_keyframe_success_total{camera="front"} 1"#,
        );
    }

    #[tokio::test]
    async fn leader_cancellation_wakes_followers_and_cleans_map() {
        let calls = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let now = fake_now();
        let warnings = Arc::new(Mutex::new(Vec::new()));
        let metrics = crate::metrics::Metrics::new();
        let snap = Arc::new(custom_snapshotter(
            sub_with_keyframe(),
            None,
            &now,
            &warnings,
            gated_encoder(calls.clone(), started.clone(), release.clone(), vec![]),
            metrics.camera("front"),
        ));
        let leader = {
            let snap = snap.clone();
            tokio::spawn(async move { snap.get(640, 360).await })
        };
        tokio::time::timeout(Duration::from_secs(1), started.notified())
            .await
            .unwrap();
        let follower = {
            let snap = snap.clone();
            tokio::spawn(async move { snap.get(640, 360).await })
        };
        wait_coalesced(&metrics, 1).await;
        leader.abort();
        assert!(leader.await.unwrap_err().is_cancelled());
        let err = follower.await.unwrap().unwrap_err().to_string();
        assert!(err.contains("snapshot request cancelled"), "{err}");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(snap.inflight.lock().unwrap().is_empty());
        assert!(snap.cache.lock().unwrap().is_empty());
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_inflight{camera="front"} 0"#,
        );
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_cancelled_total{camera="front"} 1"#,
        );
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_failures_total{camera="front"} 0"#,
        );
        assert_eq!(snap.get(640, 360).await.unwrap(), JPEG);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_cancelled_total{camera="front"} 1"#,
        );
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_inflight{camera="front"} 0"#,
        );
    }

    #[tokio::test]
    async fn followers_receive_redacted_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let url = format!("http://user:pwsecret@127.0.0.1:{port}/snap.jpg");
        let calls = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let now = fake_now();
        let warnings = Arc::new(Mutex::new(Vec::new()));
        let metrics = crate::metrics::Metrics::new();
        let snap = Arc::new(custom_snapshotter(
            sub_with_keyframe(),
            Some(url),
            &now,
            &warnings,
            gated_encoder(
                calls.clone(),
                started.clone(),
                release.clone(),
                vec![Some("encode failed")],
            ),
            metrics.camera("front"),
        ));
        let leader = {
            let snap = snap.clone();
            tokio::spawn(async move { snap.get(640, 360).await })
        };
        tokio::time::timeout(Duration::from_secs(1), started.notified())
            .await
            .unwrap();
        let follower = {
            let snap = snap.clone();
            tokio::spawn(async move { snap.get(640, 360).await })
        };
        wait_coalesced(&metrics, 1).await;
        release.notify_one();
        let leader_err = leader.await.unwrap().unwrap_err().to_string();
        let follower_err = follower.await.unwrap().unwrap_err().to_string();
        assert_eq!(leader_err, follower_err);
        assert!(leader_err.contains("snapshot failed (API:"), "{leader_err}");
        assert!(!leader_err.contains("pwsecret"), "{leader_err}");
        assert!(!leader_err.contains("user:"), "{leader_err}");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_failures_total{camera="front"} 1"#,
        );
    }

    #[tokio::test]
    async fn url_success_records_metric_and_uses_cache() {
        let mock = Mock::spawn(Reply::new("200 OK", "image/jpeg", JPEG)).await;
        let now = fake_now();
        let warnings = Arc::new(Mutex::new(Vec::new()));
        let metrics = crate::metrics::Metrics::new();
        let snap = test_snapshotter(failing_sub(), Some(mock.url.clone()), None, &now, &warnings)
            .with_metrics(metrics.camera("front"));
        assert_eq!(snap.get(640, 360).await.unwrap(), JPEG);
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_requests_total{camera="front"} 1"#,
        );
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_url_success_total{camera="front"} 1"#,
        );
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_cache_hits_total{camera="front"} 0"#,
        );
        assert_eq!(snap.get(640, 360).await.unwrap(), JPEG);
        assert_eq!(mock.hits.load(Ordering::SeqCst), 1);
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_requests_total{camera="front"} 2"#,
        );
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_cache_hits_total{camera="front"} 1"#,
        );
        advance_for(&now, CACHE_TTL + Duration::from_millis(1));
        assert_eq!(snap.get(640, 360).await.unwrap(), JPEG);
        assert_eq!(mock.hits.load(Ordering::SeqCst), 2);
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_url_success_total{camera="front"} 2"#,
        );
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_keyframe_success_total{camera="front"} 0"#,
        );
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_url_fallback_total{camera="front"} 0"#,
        );
    }

    #[tokio::test]
    async fn url_failure_falls_back_to_keyframe_and_records_metrics() {
        let mock = Mock::spawn(Reply::new(
            "500 Internal Server Error",
            "text/plain",
            b"down",
        ))
        .await;
        let now = fake_now();
        let warnings = Arc::new(Mutex::new(Vec::new()));
        let metrics = crate::metrics::Metrics::new();
        let snap = test_snapshotter(
            sub_with_keyframe(),
            Some(mock.url.clone()),
            None,
            &now,
            &warnings,
        )
        .with_metrics(metrics.camera("front"));
        assert_eq!(snap.get(640, 360).await.unwrap(), JPEG);
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_requests_total{camera="front"} 1"#,
        );
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_url_success_total{camera="front"} 0"#,
        );
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_url_fallback_total{camera="front"} 1"#,
        );
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_keyframe_success_total{camera="front"} 1"#,
        );
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_failures_total{camera="front"} 0"#,
        );
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_inflight{camera="front"} 0"#,
        );
        assert_eq!(warnings.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn missing_keyframe_is_counted_as_failure() {
        let now = fake_now();
        let warnings = Arc::new(Mutex::new(Vec::new()));
        let metrics = crate::metrics::Metrics::new();
        let snap = test_snapshotter(Stream::detached(), None, None, &now, &warnings)
            .with_metrics(metrics.camera("front"));
        let err = snap.get(0, 0).await.unwrap_err().to_string();
        assert!(err.contains("no keyframe available"), "{err}");
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_failures_total{camera="front"} 1"#,
        );
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_keyframe_success_total{camera="front"} 0"#,
        );
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_url_fallback_total{camera="front"} 0"#,
        );
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_inflight{camera="front"} 0"#,
        );
        assert!(snap.inflight.lock().unwrap().is_empty());
        assert!(snap.cache.lock().unwrap().is_empty());

        let mock = Mock::spawn(Reply::new(
            "500 Internal Server Error",
            "text/plain",
            b"down",
        ))
        .await;
        let snap = test_snapshotter(
            Stream::detached(),
            Some(mock.url.clone()),
            None,
            &now,
            &warnings,
        )
        .with_metrics(metrics.camera("front"));
        let err = snap.get(0, 0).await.unwrap_err().to_string();
        assert!(err.contains("snapshot failed (API:"), "{err}");
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_failures_total{camera="front"} 2"#,
        );
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_url_fallback_total{camera="front"} 0"#,
        );
    }

    #[tokio::test]
    async fn wait_flight_reports_cancelled_when_sender_dropped() {
        let (tx, rx) = tokio::sync::watch::channel::<Option<SharedResult>>(None);
        drop(tx);
        let err = wait_flight(rx).await.unwrap_err();
        assert_eq!(err, "snapshot request cancelled");
    }

    #[test]
    fn snapshot_inflight_dec_saturates_at_zero() {
        let metrics = crate::metrics::Metrics::new();
        let cam = metrics.camera("front");
        cam.snapshot_inflight_dec();
        has_metric(
            &metrics,
            r#"frigate_clip_snapshot_inflight{camera="front"} 0"#,
        );
    }
}
