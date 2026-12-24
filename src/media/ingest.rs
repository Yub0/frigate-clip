//! Always-open RTSP connection. Publishes video (Annex B) and PCMA audio via `broadcast`
//! and keeps a `Ring` with the prebuffer.
//!
//! - A slow receiver gets `RecvError::Lagged` and must re-subscribe (`subscribe`).
//! - When the connection is lost, the `Sender` is replaced: receivers get
//!   `RecvError::Closed` and sessions must end and re-subscribe.
//! - The pts resets on each RTSP session; the ring is emptied on reconnect.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use anyhow::{Context, Result};
use bytes::{BufMut, Bytes, BytesMut};
use futures::StreamExt;
use retina::client::{
    InitialTimestampPolicy, PlayOptions, Session, SessionIdPolicy, SessionOptions, SetupOptions,
    TcpTransportOptions, Transport,
};
use retina::codec::{CodecItem, FrameFormat, ParametersRef};
use tokio::sync::{broadcast, watch};

use super::ring::Ring;
use super::{AudioPacket, Codec, Frame, StreamInfo};
use crate::metrics::CameraMetrics;
use crate::redact::redact;

const CHANNEL_CAP: usize = 256;
const FRAME_TIMEOUT: Duration = Duration::from_secs(10);

struct Inner {
    info: Mutex<Option<StreamInfo>>,
    connected: AtomicBool,
    connected_tx: watch::Sender<bool>,
    codec: Mutex<Codec>,
    ring: Arc<RwLock<Ring>>,
    video: Mutex<broadcast::Sender<Frame>>,
    audio: Mutex<broadcast::Sender<AudioPacket>>,
    audio_alaw_hint: AtomicBool,
    metrics: CameraMetrics,
    #[cfg(test)]
    audio_subscriptions: std::sync::atomic::AtomicUsize,
}

fn fps_from_duration((num, den): (u32, u32)) -> Option<f32> {
    (num > 0 && den > 0).then_some(den as f32 / num as f32)
}

fn store_connected(inner: &Inner, connected: bool) {
    inner.connected.store(connected, Ordering::Relaxed);
    let _ = inner.connected_tx.send_replace(connected);
}

#[derive(Clone)]
pub struct Stream(Arc<Inner>);

impl Stream {
    /// Spawns the ingest task (requires a tokio runtime).
    // Kept for tests and callers of the previous API; delegates with detached metrics.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn spawn(url: String, secs: u32) -> Stream {
        Self::spawn_with_metrics(url, secs, CameraMetrics::detached())
    }

    pub fn spawn_with_metrics(url: String, secs: u32, metrics: CameraMetrics) -> Stream {
        let inner = Arc::new(Inner {
            info: Mutex::new(None),
            connected: AtomicBool::new(false),
            connected_tx: watch::channel(false).0,
            codec: Mutex::new(Codec::default()),
            ring: Arc::new(RwLock::new(Ring::new(secs))),
            video: Mutex::new(broadcast::channel(CHANNEL_CAP).0),
            audio: Mutex::new(broadcast::channel(CHANNEL_CAP).0),
            audio_alaw_hint: AtomicBool::new(false),
            metrics,
            #[cfg(test)]
            audio_subscriptions: std::sync::atomic::AtomicUsize::new(0),
        });
        tokio::spawn(run(inner.clone(), url));
        Stream(inner)
    }

    /// Stream without an ingest task, for session tests.
    #[cfg(test)]
    pub fn detached() -> Stream {
        Self::detached_secs(5)
    }

    #[cfg(test)]
    pub fn detached_secs(secs: u32) -> Stream {
        Stream(Arc::new(Inner {
            info: Mutex::new(None),
            connected: AtomicBool::new(true),
            connected_tx: watch::channel(true).0,
            codec: Mutex::new(Codec::default()),
            ring: Arc::new(RwLock::new(Ring::new(secs))),
            video: Mutex::new(broadcast::channel(CHANNEL_CAP).0),
            audio: Mutex::new(broadcast::channel(CHANNEL_CAP).0),
            audio_alaw_hint: AtomicBool::new(false),
            metrics: CameraMetrics::detached(),
            #[cfg(test)]
            audio_subscriptions: std::sync::atomic::AtomicUsize::new(0),
        }))
    }

    #[cfg(test)]
    pub fn detached_audio_cap(info: StreamInfo, codec: Codec, audio_cap: usize) -> Stream {
        let hint = info.has_audio_alaw;
        Stream(Arc::new(Inner {
            info: Mutex::new(Some(info)),
            connected: AtomicBool::new(true),
            connected_tx: watch::channel(true).0,
            codec: Mutex::new(codec),
            ring: Arc::new(RwLock::new(Ring::new(5))),
            video: Mutex::new(broadcast::channel(CHANNEL_CAP).0),
            audio: Mutex::new(broadcast::channel(audio_cap).0),
            audio_alaw_hint: AtomicBool::new(hint),
            metrics: CameraMetrics::detached(),
            #[cfg(test)]
            audio_subscriptions: std::sync::atomic::AtomicUsize::new(0),
        }))
    }

    #[cfg(test)]
    pub fn detached_with(info: StreamInfo, codec: Codec, delay: Option<Duration>) -> Stream {
        Self::detached_with_metrics(info, codec, delay, CameraMetrics::detached())
    }

    #[cfg(test)]
    pub fn detached_with_metrics(
        info: StreamInfo,
        codec: Codec,
        delay: Option<Duration>,
        metrics: CameraMetrics,
    ) -> Stream {
        let hint = info.has_audio_alaw;
        let inner = Arc::new(Inner {
            info: Mutex::new(delay.is_none().then(|| info.clone())),
            connected: AtomicBool::new(true),
            connected_tx: watch::channel(true).0,
            codec: Mutex::new(codec),
            ring: Arc::new(RwLock::new(Ring::new(5))),
            video: Mutex::new(broadcast::channel(CHANNEL_CAP).0),
            audio: Mutex::new(broadcast::channel(CHANNEL_CAP).0),
            audio_alaw_hint: AtomicBool::new(hint),
            metrics,
            #[cfg(test)]
            audio_subscriptions: std::sync::atomic::AtomicUsize::new(0),
        });
        if let Some(delay) = delay {
            let inner = inner.clone();
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                *inner.info.lock().unwrap() = Some(info);
            });
        }
        Stream(inner)
    }

    #[cfg(test)]
    pub fn ptr_eq(&self, other: &Stream) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Publishes a frame as ingest would (ring + broadcast).
    #[cfg(test)]
    pub fn push_frame(&self, frame: Frame) {
        let mut ring = self.0.ring.write().unwrap();
        ring.push(frame.clone());
        let _ = self.0.video.lock().unwrap().send(frame);
    }

    #[cfg(test)]
    pub fn push_audio(&self, packet: AudioPacket) {
        let _ = self.0.audio.lock().unwrap().send(packet);
    }

    #[cfg(test)]
    pub fn close_audio(&self) {
        *self.0.audio.lock().unwrap() = broadcast::channel(CHANNEL_CAP).0;
    }

    #[cfg(test)]
    pub fn audio_subscriptions(&self) -> usize {
        self.0.audio_subscriptions.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub fn audio_receivers(&self) -> usize {
        self.0.audio.lock().unwrap().receiver_count()
    }

    /// Simulates a camera drop: closes the current receivers.
    #[cfg(test)]
    pub fn disconnect(&self) {
        *self.0.video.lock().unwrap() = broadcast::channel(CHANNEL_CAP).0;
        *self.0.audio.lock().unwrap() = broadcast::channel(CHANNEL_CAP).0;
        store_connected(&self.0, false);
    }

    #[cfg(test)]
    pub fn set_connected(&self, connected: bool) {
        store_connected(&self.0, connected);
    }

    /// Last known info (kept while disconnected).
    pub fn info(&self) -> Option<StreamInfo> {
        self.0.info.lock().unwrap().clone()
    }

    pub fn audio_alaw_hint(&self) -> bool {
        self.0.audio_alaw_hint.load(Ordering::Relaxed)
    }

    pub fn note_info_fallback(&self) {
        self.0.metrics.note_info_fallback();
    }

    /// Codec of the last connection (H.265 until the first one).
    pub fn codec(&self) -> Codec {
        *self.0.codec.lock().unwrap()
    }

    pub fn is_connected(&self) -> bool {
        self.0.connected.load(Ordering::Relaxed)
    }

    pub fn connected_watch(&self) -> watch::Receiver<bool> {
        self.0.connected_tx.subscribe()
    }

    /// Backlog from the last keyframe + receiver with no gaps or duplicates.
    pub fn subscribe(&self) -> (Vec<Frame>, broadcast::Receiver<Frame>) {
        let ring = self.0.ring.read().unwrap(); // ingest sends while holding the write lock
        let rx = self.subscribe_live();
        (ring.from_last_keyframe(), rx)
    }

    pub fn subscribe_live(&self) -> broadcast::Receiver<Frame> {
        self.0.video.lock().unwrap().subscribe()
    }

    /// Like `subscribe`, but the backlog starts at the keyframe covering the last
    /// `back_ticks` (90 kHz) of the ring.
    pub fn subscribe_back(&self, back_ticks: i64) -> (Vec<Frame>, broadcast::Receiver<Frame>) {
        let ring = self.0.ring.read().unwrap();
        let rx = self.0.video.lock().unwrap().subscribe();
        let backlog = ring
            .last_pts()
            .map_or(vec![], |last| ring.since(last - back_ticks));
        (backlog, rx)
    }

    pub fn subscribe_audio(&self) -> broadcast::Receiver<AudioPacket> {
        #[cfg(test)]
        self.0.audio_subscriptions.fetch_add(1, Ordering::Relaxed);
        self.0.audio.lock().unwrap().subscribe()
    }

    #[cfg(test)]
    pub fn ring(&self) -> Arc<RwLock<Ring>> {
        self.0.ring.clone()
    }

    pub fn latest_keyframe(&self) -> Option<Frame> {
        self.0.ring.read().unwrap().latest_keyframe()
    }

    pub fn metrics(&self) -> &CameraMetrics {
        &self.0.metrics
    }
}

async fn run(inner: Arc<Inner>, url: String) {
    let mut backoff = Duration::from_secs(1);
    let mut first_attempt = true;
    loop {
        if !first_attempt {
            inner.metrics.ingest_reconnect();
        }
        first_attempt = false;
        let res = session(&inner, &url, &mut backoff).await;
        store_connected(&inner, false);
        // Closes the current receivers and empties the ring (pts resets).
        // All under a single write guard: a concurrent subscribe never sees old backlog with a new receiver.
        {
            let mut ring = inner.ring.write().unwrap();
            *inner.video.lock().unwrap() = broadcast::channel(CHANNEL_CAP).0;
            *inner.audio.lock().unwrap() = broadcast::channel(CHANNEL_CAP).0;
            ring.clear();
        }
        match res {
            Err(e) => {
                tracing::warn!(url = %redact(&url), "RTSP ingest down: {}", redact(&format!("{e:#}")))
            }
            Ok(()) => tracing::warn!(url = %redact(&url), "RTSP ingest ended (EOF)"),
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

/// Positions of the parameter-set NAL units as (slot, NAL range without start code):
/// H.265 VPS/SPS/PPS (types 32..=34 -> slots 0..=2), H.264 SPS/PPS (types 7, 8 -> slots 1, 2).
fn param_sets(codec: Codec, data: &[u8]) -> Vec<(u8, std::ops::Range<usize>)> {
    let mut starts = vec![];
    let mut i = 0;
    while i + 3 < data.len() {
        if data[i..i + 3] == [0, 0, 1] {
            starts.push(i + 3);
            i += 3;
        } else {
            i += 1;
        }
    }
    let mut out = vec![];
    for (k, &s) in starts.iter().enumerate() {
        let mut e = starts.get(k + 1).map_or(data.len(), |n| n - 3);
        while e > s && data[e - 1] == 0 {
            e -= 1; // the extra 0 of a 4-byte start code
        }
        let slot = match codec {
            Codec::H265 => Some(((data[s] >> 1) & 0x3f).wrapping_sub(32)).filter(|t| *t <= 2),
            Codec::H264 => match data[s] & 0x1f {
                7 => Some(1),
                8 => Some(2),
                _ => None,
            },
        };
        if let Some(slot) = slot {
            out.push((slot, s..e));
        }
    }
    out
}

/// Keeps the latest VPS/SPS/PPS and prepends them to keyframes that lack them.
struct ParamCache {
    codec: Codec,
    sets: [Option<Bytes>; 3],
}

impl ParamCache {
    fn new(codec: Codec) -> Self {
        ParamCache {
            codec,
            sets: Default::default(),
        }
    }

    fn process(&mut self, data: &[u8], keyframe: bool) -> Bytes {
        let found = param_sets(self.codec, data);
        for (slot, r) in &found {
            self.sets[*slot as usize] = Some(Bytes::copy_from_slice(&data[r.clone()]));
        }
        // H.264 has no VPS: slot 0 stays empty and only SPS+PPS are needed.
        let need = if self.codec == Codec::H264 { 2 } else { 3 };
        if !keyframe || found.len() >= need || self.sets.iter().flatten().count() < need {
            return Bytes::copy_from_slice(data);
        }
        let mut b = BytesMut::new();
        for p in self.sets.iter().flatten() {
            b.put_slice(&[0, 0, 0, 1]);
            b.put_slice(p);
        }
        b.put_slice(data);
        b.freeze()
    }
}

async fn session(inner: &Inner, url: &str, backoff: &mut Duration) -> Result<()> {
    let parsed = url::Url::parse(url).context("invalid RTSP URL")?;
    // Some cameras (H.264 firmware) answer each SETUP with a different Session id: keep the first.
    let opts = SessionOptions::default().session_id(SessionIdPolicy::UseFirst);
    let mut s = Session::describe(parsed, opts).await?;
    let vi = s
        .streams()
        .iter()
        .position(|s| s.media() == "video")
        .context("no video stream")?;
    let codec = match s.streams()[vi].encoding_name() {
        "h264" => Codec::H264,
        "h265" => Codec::H265,
        other => anyhow::bail!("unsupported video codec {other:?}"),
    };
    *inner.codec.lock().unwrap() = codec;
    let ai = s
        .streams()
        .iter()
        .position(|s| s.media() == "audio" && s.encoding_name().eq_ignore_ascii_case("pcma"));
    let opts = || SetupOptions::default().transport(Transport::Tcp(TcpTransportOptions::default()));
    s.setup(vi, opts().frame_format(FrameFormat::SIMPLE))
        .await?;
    if let Some(ai) = ai {
        s.setup(ai, opts()).await?;
    }
    let has_audio = ai.is_some();
    inner.audio_alaw_hint.store(has_audio, Ordering::Relaxed);
    let sdp_fps = s.streams()[vi]
        .framerate()
        .or_else(|| match s.streams()[vi].parameters() {
            Some(ParametersRef::Video(v)) => v.frame_rate().and_then(fps_from_duration),
            _ => None,
        });
    // Permissive: the camera does not send rtptime in the audio stream's PLAY.
    let play = PlayOptions::default().initial_timestamp(InitialTimestampPolicy::Permissive);
    let mut d = s.play(play).await?.demuxed()?;
    tracing::info!(url = %redact(url), has_audio, "RTSP ingest connected");
    store_connected(inner, true);

    let mut params = ParamCache::new(codec);
    let (mut n, mut first_ts, mut dims) = (0u64, 0i64, None);
    let mut provisional = false;
    loop {
        let item = tokio::time::timeout(FRAME_TIMEOUT, d.next())
            .await
            .context("no RTSP data for 10 s")?;
        match item {
            None => return Ok(()),
            Some(Err(e)) => return Err(e.into()),
            Some(Ok(CodecItem::VideoFrame(f))) => {
                *backoff = Duration::from_secs(1); // frames are arriving: the connection is healthy
                let key = f.is_random_access_point();
                let pts = f.timestamp().timestamp();
                if n == 0 {
                    first_ts = pts;
                }
                n += 1;
                if key && let Some(ParametersRef::Video(v)) = d.streams()[vi].parameters() {
                    let (w, h) = v.pixel_dimensions();
                    dims = Some((w as u16, h as u16));
                }
                let frame = Frame {
                    pts90k: pts,
                    keyframe: key,
                    annexb: params.process(f.data(), key),
                };
                if let Some((width, height)) = dims {
                    let measured = (n >= 2 && pts > first_ts)
                        .then(|| (n - 1) as f32 * 90_000.0 / (pts - first_ts) as f32);
                    let mut info = inner.info.lock().unwrap();
                    if let Some(fps) = measured
                        && (key || info.is_none() || provisional)
                    {
                        *info = Some(StreamInfo {
                            width,
                            height,
                            fps,
                            has_audio_alaw: has_audio,
                        });
                        provisional = false;
                    } else if info.is_none()
                        && key
                        && let Some(fps) = sdp_fps
                    {
                        *info = Some(StreamInfo {
                            width,
                            height,
                            fps,
                            has_audio_alaw: has_audio,
                        });
                        provisional = true;
                    }
                }
                let mut ring = inner.ring.write().unwrap();
                ring.push(frame.clone());
                let _ = inner.video.lock().unwrap().send(frame); // no receivers = Err, normal
            }
            Some(Ok(CodecItem::AudioFrame(a))) => {
                let _ = inner.audio.lock().unwrap().send(AudioPacket {
                    #[cfg(test)]
                    pts: a.timestamp().timestamp(),
                    alaw: Bytes::copy_from_slice(a.data()),
                });
            }
            Some(Ok(_)) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn param_cache_prepends_missing() {
        let mut c = ParamCache::new(Codec::H265);
        let kf1 = [
            &[0, 0, 0, 1, 0x40, 1, 9][..],
            &[0, 0, 0, 1, 0x42, 1, 8],
            &[0, 0, 0, 1, 0x44, 1, 7],
            &[0, 0, 1, 0x26, 1, 6],
        ]
        .concat();
        assert_eq!(c.process(&kf1, true), kf1);
        let kf2 = [0, 0, 1, 0x26, 1, 5];
        let out = c.process(&kf2, true);
        assert_eq!(param_sets(Codec::H265, &out).len(), 3);
        assert!(out.ends_with(&kf2));
        assert_eq!(c.process(&kf2, false), kf2.to_vec()); // P-frames left intact
    }

    #[test]
    fn param_cache_h264_prepends_sps_pps() {
        let mut c = ParamCache::new(Codec::H264);
        let kf1 = [
            &[0, 0, 0, 1, 0x67, 1][..], // SPS
            &[0, 0, 0, 1, 0x68, 2],     // PPS
            &[0, 0, 1, 0x65, 3],        // IDR
        ]
        .concat();
        assert_eq!(c.process(&kf1, true), kf1);
        let kf2 = [0, 0, 1, 0x65, 4];
        let out = c.process(&kf2, true);
        assert_eq!(param_sets(Codec::H264, &out).len(), 2);
        assert!(out.ends_with(&kf2));
        assert!(Codec::H264.has_idr(&kf2) && !Codec::H264.has_idr(&[0, 0, 1, 0x41, 1]));
    }

    const KEYFRAME: &[u8] = include_bytes!("../../tests/fixtures/keyframe_360p.hevc");

    fn annexb_nals() -> Vec<&'static [u8]> {
        let mut starts = Vec::new();
        let mut i = 0;
        while i + 3 < KEYFRAME.len() {
            if KEYFRAME[i..i + 4] == [0, 0, 0, 1] {
                starts.push((i, 4));
                i += 4;
            } else if KEYFRAME[i..i + 3] == [0, 0, 1] {
                starts.push((i, 3));
                i += 3;
            } else {
                i += 1;
            }
        }
        starts
            .iter()
            .enumerate()
            .map(|(k, &(start, prefix))| {
                let end = starts.get(k + 1).map_or(KEYFRAME.len(), |&(next, _)| next);
                &KEYFRAME[start + prefix..end]
            })
            .collect()
    }

    fn sprop_sdp() -> String {
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD as B64;
        let nals = annexb_nals();
        let find = |ty: u8| {
            let nal = nals
                .iter()
                .find(|nal| ((nal[0] >> 1) & 0x3f) == ty)
                .expect("fixture has parameter set");
            B64.encode(nal)
        };
        format!(
            "profile-id=1;sprop-vps={};sprop-sps={};sprop-pps={}",
            find(32),
            find(33),
            find(34)
        )
    }

    #[derive(Clone, Copy, Debug)]
    enum Mode {
        Full {
            audio: bool,
        },
        Frames {
            audio: bool,
            framerate: Option<u32>,
            frames: &'static [(u32, bool)],
        },
        FramesSprop {
            frames: &'static [(u32, bool)],
        },
        H264Close,
        H265NoParams,
        NoVideo,
        UnsupportedCodec,
        SetupFailVideo,
        SetupFailAudio,
        PlayFail,
        Silent,
        InvalidRtp,
    }

    fn video_sdp(framerate: Option<u32>, sprop: bool) -> String {
        let params = if sprop {
            format!("a=fmtp:96 {}\r\n", sprop_sdp())
        } else {
            String::new()
        };
        let fps = framerate.map_or(String::new(), |f| format!("a=framerate:{f}\r\n"));
        format!(
            "m=video 0 RTP/AVP 96\r\n\
             a=control:trackID=0\r\n\
             a=rtpmap:96 H265/90000\r\n\
             {params}{fps}a=recvonly\r\n"
        )
    }

    fn h264_sdp(framerate: Option<u32>) -> String {
        let fps = framerate.map_or(String::new(), |f| format!("a=framerate:{f}\r\n"));
        format!(
            "m=video 0 RTP/AVP 96\r\n\
             a=control:trackID=0\r\n\
             a=rtpmap:96 H264/90000\r\n\
             a=fmtp:96 packetization-mode=1;profile-level-id=4d002a;\
             sprop-parameter-sets=Z00AKp2oHgCJ+WbgICAoAAADAAgAAAMAfCA=,aO48gA==\r\n\
             {fps}a=recvonly\r\n"
        )
    }

    fn sdp_for(mode: Mode) -> String {
        const HEAD: &str = "v=0\r\n\
             o=- 1 1 IN IP4 127.0.0.1\r\n\
             s=Mock Camera\r\n\
             c=IN IP4 127.0.0.1\r\n\
             t=0 0\r\n\
             a=control:*\r\n";
        let audio_sdp = "m=audio 0 RTP/AVP 8\r\n\
             a=control:trackID=1\r\n\
             a=rtpmap:8 PCMA/8000\r\n\
             a=recvonly\r\n";
        match mode {
            Mode::NoVideo => format!(
                "{HEAD}m=audio 0 RTP/AVP 8\r\n\
                 a=control:trackID=0\r\n\
                 a=rtpmap:8 PCMA/8000\r\n\
                 a=recvonly\r\n"
            ),
            Mode::UnsupportedCodec => format!(
                "{HEAD}m=video 0 RTP/AVP 96\r\n\
                 a=control:trackID=0\r\n\
                 a=rtpmap:96 VP8/90000\r\n\
                 a=recvonly\r\n"
            ),
            Mode::H264Close => format!("{HEAD}{}", h264_sdp(Some(30))),
            Mode::H265NoParams => format!(
                "{HEAD}m=video 0 RTP/AVP 96\r\n\
                 a=control:trackID=0\r\n\
                 a=rtpmap:96 H265/90000\r\n\
                 a=framerate:30\r\n\
                 a=recvonly\r\n"
            ),
            Mode::Full { audio: true } | Mode::SetupFailAudio => {
                format!("{HEAD}{}{audio_sdp}", video_sdp(Some(30), true))
            }
            Mode::Frames {
                audio, framerate, ..
            } => {
                let video = video_sdp(framerate, framerate.is_some());
                if audio {
                    format!("{HEAD}{video}{audio_sdp}")
                } else {
                    format!("{HEAD}{video}")
                }
            }
            Mode::FramesSprop { .. } => format!("{HEAD}{}", video_sdp(None, true)),
            _ => format!("{HEAD}{}", video_sdp(Some(30), true)),
        }
    }

    fn push_packet(out: &mut Vec<u8>, channel: u8, packet: &[u8]) {
        out.push(b'$');
        out.push(channel);
        out.extend_from_slice(&(packet.len() as u16).to_be_bytes());
        out.extend_from_slice(packet);
    }

    fn push_video_au(out: &mut Vec<u8>, seq: &mut u16, ts: u32, key: bool) {
        let nals: Vec<&[u8]> = if key {
            annexb_nals()
        } else {
            vec![&[0x02, 0x01, 0x00]]
        };
        for (i, nal) in nals.iter().enumerate() {
            let marker = i + 1 == nals.len();
            let mut packet = vec![0x80, if marker { 0x80 } else { 0x00 } | 96];
            packet.extend_from_slice(&seq.to_be_bytes());
            packet.extend_from_slice(&ts.to_be_bytes());
            packet.extend_from_slice(&0x0102_0304u32.to_be_bytes());
            packet.extend_from_slice(nal);
            push_packet(out, 0, &packet);
            *seq = seq.wrapping_add(1);
        }
    }

    fn rtp_payload(audio: bool) -> Vec<u8> {
        let mut out = Vec::new();
        let mut seq: u16 = 1;
        for ts in [90_000u32, 93_000] {
            push_video_au(&mut out, &mut seq, ts, true);
            if ts == 90_000 {
                let mut rtcp = vec![0x80, 0xc9, 0x00, 0x01];
                rtcp.extend_from_slice(&0x0102_0304u32.to_be_bytes());
                push_packet(&mut out, 1, &rtcp);
                if audio {
                    let mut a = vec![0x80, 0x80 | 8];
                    a.extend_from_slice(&1u16.to_be_bytes());
                    a.extend_from_slice(&0u32.to_be_bytes());
                    a.extend_from_slice(&0x0506_0708u32.to_be_bytes());
                    a.extend_from_slice(&[0xd5; 160]);
                    push_packet(&mut out, 2, &a);
                }
            }
        }
        out
    }

    fn idr_rtp() -> Vec<u8> {
        let nals = annexb_nals();
        let idr = nals
            .iter()
            .find(|nal| matches!((nal[0] >> 1) & 0x3f, 19 | 20))
            .expect("fixture has an IDR slice");
        let mut packet = vec![0x80, 0x80 | 96];
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&90_000u32.to_be_bytes());
        packet.extend_from_slice(&0x0102_0304u32.to_be_bytes());
        packet.extend_from_slice(idr);
        let mut out = vec![b'$', 0];
        out.extend_from_slice(&(packet.len() as u16).to_be_bytes());
        out.extend_from_slice(&packet);
        out
    }

    async fn handle_rtsp(
        stream: tokio::net::TcpStream,
        mode: Mode,
        mut gates: std::collections::VecDeque<tokio::sync::oneshot::Receiver<()>>,
    ) {
        let (mut rd, mut wr) = stream.into_split();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 2048];
        loop {
            let n = match rd.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            buf.extend_from_slice(&chunk[..n]);
            while let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..pos]).to_string();
                buf.drain(..pos + 4);
                let req_line = head.lines().next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let url = parts.next().unwrap_or("");
                let cseq = head
                    .lines()
                    .find_map(|line| {
                        line.split_once(':').and_then(|(key, value)| {
                            key.trim()
                                .eq_ignore_ascii_case("cseq")
                                .then(|| value.trim())
                        })
                    })
                    .unwrap_or("1");
                if method == "DESCRIBE" {
                    let sdp = sdp_for(mode);
                    let resp = format!(
                        "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
                        sdp.len()
                    );
                    let _ = wr.write_all(resp.as_bytes()).await;
                } else if method == "SETUP" {
                    let is_audio = url.contains("trackID=1");
                    let fail = matches!(
                        (mode, is_audio),
                        (Mode::SetupFailVideo, false) | (Mode::SetupFailAudio, true)
                    );
                    let resp = if fail {
                        format!("RTSP/1.0 404 Not Found\r\nCSeq: {cseq}\r\n\r\n")
                    } else {
                        let channels = if is_audio { "2-3" } else { "0-1" };
                        format!(
                            "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: 12345678;timeout=60\r\nTransport: RTP/AVP/TCP;unicast;interleaved={channels}\r\n\r\n"
                        )
                    };
                    let _ = wr.write_all(resp.as_bytes()).await;
                } else if method == "PLAY" {
                    if matches!(mode, Mode::PlayFail) {
                        let resp = format!("RTSP/1.0 404 Not Found\r\nCSeq: {cseq}\r\n\r\n");
                        let _ = wr.write_all(resp.as_bytes()).await;
                        return;
                    }
                    let resp = format!(
                        "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: 12345678;timeout=60\r\nRange: npt=0.000-\r\nRTP-Info: url=trackID=0;seq=1;rtptime=0\r\n\r\n"
                    );
                    let _ = wr.write_all(resp.as_bytes()).await;
                    let _ = wr.flush().await;
                    match mode {
                        Mode::Full { audio } => {
                            let _ = wr.write_all(&rtp_payload(audio)).await;
                            let _ = wr.flush().await;
                            if let Some(rx) = gates.pop_front() {
                                let _ = rx.await;
                            }
                            return;
                        }
                        Mode::Frames { frames, .. } | Mode::FramesSprop { frames } => {
                            let mut seq = 1u16;
                            for &(ts, key) in frames {
                                let mut out = Vec::new();
                                push_video_au(&mut out, &mut seq, ts, key);
                                let _ = wr.write_all(&out).await;
                                let _ = wr.flush().await;
                                if let Some(rx) = gates.pop_front() {
                                    let _ = rx.await;
                                }
                            }
                            if frames.is_empty()
                                && let Some(rx) = gates.pop_front()
                            {
                                let _ = rx.await;
                            }
                            return;
                        }
                        Mode::H265NoParams => {
                            let _ = wr.write_all(&idr_rtp()).await;
                            let _ = wr.flush().await;
                            return;
                        }
                        Mode::Silent => std::future::pending::<()>().await,
                        Mode::InvalidRtp => {
                            let _ = wr.write_all(&[b'$', 0, 0, 2, 0, 0]).await;
                            return;
                        }
                        _ => return,
                    }
                }
            }
        }
    }

    async fn spawn_server_gated(
        mode: Mode,
        gates: Vec<tokio::sync::oneshot::Receiver<()>>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            drop(listener);
            handle_rtsp(stream, mode, gates.into()).await;
        });
        (format!("rtsp://127.0.0.1:{port}/stream"), task)
    }

    async fn spawn_server(mode: Mode) -> (String, tokio::task::JoinHandle<()>) {
        spawn_server_gated(mode, vec![]).await
    }

    async fn session_with(mode: Mode) -> (Result<()>, Stream, Duration) {
        let (url, mut task) = spawn_server(mode).await;
        let stream = Stream::detached();
        let mut backoff = Duration::from_secs(9);
        let res = session(&stream.0, &url, &mut backoff).await;
        if !matches!(mode, Mode::Silent) {
            let _ = tokio::time::timeout(Duration::from_millis(200), &mut task).await;
        }
        task.abort();
        (res, stream, backoff)
    }

    #[tokio::test]
    async fn subscribe_live_returns_only_future_frames() {
        let s = Stream::detached();
        let f1 = Frame {
            pts90k: 90_000,
            keyframe: true,
            annexb: Bytes::from_static(b"one"),
        };
        let f2 = Frame {
            pts90k: 93_000,
            keyframe: false,
            annexb: Bytes::from_static(b"two"),
        };
        s.push_frame(f1);
        let mut rx = s.subscribe_live();
        s.push_frame(f2);
        let got = rx.recv().await.unwrap();
        assert_eq!(got.pts90k, 93_000);
        assert_eq!(&got.annexb[..], b"two");
        assert!(rx.try_recv().is_err());
        let ring = s.ring().read().unwrap().from_last_keyframe();
        assert_eq!(ring.len(), 2);
        assert_eq!(ring[0].pts90k, 90_000);
        assert_eq!(ring[1].pts90k, 93_000);
    }

    #[tokio::test]
    async fn disconnect_closes_streams_and_updates_connected_watch() {
        let s = Stream::detached();
        let (_, mut vrx) = s.subscribe();
        let mut arx = s.subscribe_audio();
        let mut cw = s.connected_watch();
        assert!(s.is_connected());
        s.disconnect();
        assert!(!s.is_connected());
        assert!(matches!(
            vrx.recv().await,
            Err(broadcast::error::RecvError::Closed)
        ));
        assert!(matches!(
            arx.recv().await,
            Err(broadcast::error::RecvError::Closed)
        ));
        cw.wait_for(|v| !*v).await.unwrap();
        s.set_connected(true);
        assert!(s.is_connected());
        cw.wait_for(|v| *v).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn detached_with_delay_exposes_info_later() {
        let info = StreamInfo {
            width: 640,
            height: 360,
            fps: 15.0,
            has_audio_alaw: true,
        };
        let ready = Stream::detached_with(info.clone(), Codec::H264, None);
        assert_eq!(ready.info(), Some(info.clone()));
        let delayed =
            Stream::detached_with(info.clone(), Codec::H264, Some(Duration::from_millis(50)));
        assert!(delayed.info().is_none());
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(delayed.info(), Some(info));
        assert_eq!(delayed.codec(), Codec::H264);
    }

    #[tokio::test(start_paused = true)]
    async fn session_errors_on_invalid_url_and_connection_refused() {
        let stream = Stream::detached();
        let mut backoff = Duration::from_secs(3);
        let err = session(&stream.0, "not a url", &mut backoff)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("invalid RTSP URL"));
        assert_eq!(backoff, Duration::from_secs(3));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let err = session(
            &stream.0,
            &format!("rtsp://127.0.0.1:{port}/stream"),
            &mut backoff,
        )
        .await
        .unwrap_err();
        assert!(!err.to_string().is_empty());
        assert_eq!(backoff, Duration::from_secs(3));
    }

    #[tokio::test(start_paused = true)]
    async fn session_rejects_sdp_without_video_or_with_unknown_codec() {
        let (res, _, backoff) = session_with(Mode::NoVideo).await;
        let err = res.unwrap_err();
        assert!(format!("{err:#}").contains("no video stream"));
        assert_eq!(backoff, Duration::from_secs(9));

        let (res, _, backoff) = session_with(Mode::UnsupportedCodec).await;
        let err = res.unwrap_err();
        assert!(format!("{err:#}").contains("unsupported video codec"));
        assert_eq!(backoff, Duration::from_secs(9));
    }

    #[tokio::test(start_paused = true)]
    async fn session_reports_setup_and_play_errors() {
        for mode in [Mode::SetupFailVideo, Mode::SetupFailAudio, Mode::PlayFail] {
            let (res, _, backoff) = session_with(mode).await;
            assert!(res.is_err(), "{mode:?}");
            assert_eq!(backoff, Duration::from_secs(9), "{mode:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn session_times_out_when_no_rtp_data_arrives() {
        let (res, _, backoff) = session_with(Mode::Silent).await;
        let err = res.unwrap_err();
        assert!(format!("{err:#}").contains("no RTSP data for 10 s"));
        assert_eq!(backoff, Duration::from_secs(9));
    }

    #[tokio::test(start_paused = true)]
    async fn session_surfaces_rtp_errors() {
        let (res, _, backoff) = session_with(Mode::InvalidRtp).await;
        assert!(res.is_err());
        assert_eq!(backoff, Duration::from_secs(9));
    }

    #[tokio::test(start_paused = true)]
    async fn session_accepts_h264_video_only_until_eof() {
        let (res, stream, backoff) = session_with(Mode::H264Close).await;
        res.unwrap();
        assert_eq!(backoff, Duration::from_secs(9));
        assert_eq!(stream.codec(), Codec::H264);
        assert!(stream.is_connected());
        assert!(stream.info().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn session_accepts_keyframe_without_parameters() {
        let (res, stream, backoff) = session_with(Mode::H265NoParams).await;
        res.unwrap();
        assert_eq!(backoff, Duration::from_secs(1));
        assert_eq!(stream.codec(), Codec::H265);
        assert!(stream.info().is_none());
        let keyframe = stream.latest_keyframe().unwrap();
        assert!(keyframe.keyframe);
        assert_eq!(keyframe.pts90k, 90_000);
        assert!(param_sets(Codec::H265, &keyframe.annexb).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn session_streams_video_audio_and_rtcp_to_ring_and_broadcasts() {
        let (url, task) = spawn_server(Mode::Full { audio: true }).await;
        let stream = Stream::detached();
        let (backlog, mut vrx) = stream.subscribe();
        assert!(backlog.is_empty());
        let mut arx = stream.subscribe_audio();
        let mut backoff = Duration::from_secs(9);
        let res = session(&stream.0, &url, &mut backoff).await;
        task.abort();
        res.unwrap();
        assert_eq!(backoff, Duration::from_secs(1));
        assert_eq!(stream.codec(), Codec::H265);

        let info = stream.info().expect("stream info");
        assert_eq!((info.width, info.height), (640, 360));
        assert!(info.has_audio_alaw);
        assert!((info.fps - 30.0).abs() < 0.01, "fps {}", info.fps);

        let frames: Vec<Frame> = std::iter::from_fn(|| vrx.try_recv().ok()).collect();
        assert_eq!(frames.len(), 2);
        assert!(frames[0].keyframe && frames[1].keyframe);
        assert_eq!(frames[0].pts90k, 90_000);
        assert_eq!(frames[1].pts90k, 93_000);
        assert_eq!(param_sets(Codec::H265, &frames[0].annexb).len(), 3);

        let audio: Vec<AudioPacket> = std::iter::from_fn(|| arx.try_recv().ok()).collect();
        assert_eq!(audio.len(), 1);
        assert_eq!(audio[0].alaw.len(), 160);
        assert_eq!(&audio[0].alaw[..], &[0xd5; 160][..]);

        assert_eq!(stream.ring().read().unwrap().last_pts(), Some(93_000));
        let (back, _rx2) = stream.subscribe();
        assert_eq!(back.len(), 1);
        assert!(back[0].keyframe);
        assert_eq!(back[0].pts90k, 93_000);
        assert_eq!(stream.latest_keyframe().unwrap().pts90k, 93_000);
        let (back_frames, _rx3) = stream.subscribe_back(90_000);
        assert_eq!(back_frames.len(), 2);
    }

    #[test]
    fn fps_from_duration_uses_den_over_num_for_both_codecs() {
        assert!((fps_from_duration((2002, 60000)).unwrap() - 29.97).abs() < 0.01);
        assert!((fps_from_duration((1001, 30000)).unwrap() - 29.97).abs() < 0.01);
        assert_eq!(fps_from_duration((0, 30000)), None);
        assert_eq!(fps_from_duration((1, 0)), None);
    }

    #[tokio::test(start_paused = true)]
    async fn first_keyframe_publishes_provisional_info_with_sdp_fps() {
        let frames: &[(u32, bool)] = &[(90_000, true)];
        let (res, stream, _) = session_with(Mode::Frames {
            audio: true,
            framerate: Some(30),
            frames,
        })
        .await;
        res.unwrap();
        assert!(stream.audio_alaw_hint());
        let info = stream.info().expect("provisional info");
        assert_eq!((info.width, info.height), (640, 360));
        assert!((info.fps - 30.0).abs() < 0.01, "fps {}", info.fps);
        assert!(info.has_audio_alaw);
    }

    #[tokio::test]
    async fn second_frame_refines_measured_fps() {
        let (gate0_tx, gate0_rx) = tokio::sync::oneshot::channel();
        let (gate1_tx, gate1_rx) = tokio::sync::oneshot::channel();
        let frames: &[(u32, bool)] = &[(90_000, true), (93_000, false), (102_000, false)];
        let (url, server) = spawn_server_gated(
            Mode::Frames {
                audio: true,
                framerate: Some(25),
                frames,
            },
            vec![gate0_rx, gate1_rx],
        )
        .await;
        let stream = Stream::detached();
        let mut vrx = stream.subscribe_live();
        let s2 = stream.clone();
        let run = tokio::spawn(async move {
            let mut backoff = Duration::from_secs(9);
            session(&s2.0, &url, &mut backoff).await
        });
        tokio::time::timeout(Duration::from_secs(5), vrx.recv())
            .await
            .unwrap()
            .unwrap();
        let info = stream.info().expect("provisional info");
        assert_eq!((info.width, info.height), (640, 360));
        assert!((info.fps - 25.0).abs() < 0.01, "fps {}", info.fps);
        assert!(info.has_audio_alaw);

        gate0_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), vrx.recv())
            .await
            .unwrap()
            .unwrap();
        let info = stream.info().expect("measured info");
        assert!((info.fps - 30.0).abs() < 0.01, "fps {}", info.fps);

        gate1_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), vrx.recv())
            .await
            .unwrap()
            .unwrap();
        let info = stream.info().expect("info after non-key");
        assert!(
            (info.fps - 30.0).abs() < 0.01,
            "provisional must be cleared, fps {}",
            info.fps
        );
        run.await.unwrap().unwrap();
        server.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn no_sdp_framerate_keeps_old_publication_delay() {
        let frames: &[(u32, bool)] = &[(90_000, true)];
        let (res, stream, _) = session_with(Mode::Frames {
            audio: false,
            framerate: None,
            frames,
        })
        .await;
        res.unwrap();
        assert!(stream.info().is_none());

        let frames: &[(u32, bool)] = &[(90_000, true), (93_000, false)];
        let (res, stream, _) = session_with(Mode::Frames {
            audio: false,
            framerate: None,
            frames,
        })
        .await;
        res.unwrap();
        let info = stream.info().expect("measured info");
        assert_eq!((info.width, info.height), (640, 360));
        assert!((info.fps - 30.0).abs() < 0.01, "fps {}", info.fps);
    }

    #[tokio::test(start_paused = true)]
    async fn sps_frame_rate_publishes_provisional_info_without_sdp_framerate() {
        let frames: &[(u32, bool)] = &[(90_000, true)];
        let (res, stream, _) = session_with(Mode::FramesSprop { frames }).await;
        res.unwrap();
        let info = stream.info().expect("provisional from SPS");
        assert_eq!((info.width, info.height), (640, 360));
        assert!((info.fps - 12.0).abs() < 0.01, "fps {}", info.fps);
        assert!(!info.has_audio_alaw);
    }

    #[tokio::test]
    async fn sdp_audio_hint_is_available_before_video() {
        let (gate_tx, gate_rx) = tokio::sync::oneshot::channel();
        let (url, server) = spawn_server_gated(
            Mode::Frames {
                audio: true,
                framerate: Some(30),
                frames: &[],
            },
            vec![gate_rx],
        )
        .await;
        let stream = Stream::detached();
        let s2 = stream.clone();
        let run = tokio::spawn(async move {
            let mut backoff = Duration::from_secs(9);
            session(&s2.0, &url, &mut backoff).await
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            while !stream.audio_alaw_hint() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        assert!(stream.audio_alaw_hint());
        assert!(stream.info().is_none());
        gate_tx.send(()).unwrap();
        run.await.unwrap().unwrap();
        server.abort();

        let (url, server) = spawn_server(Mode::Frames {
            audio: false,
            framerate: Some(30),
            frames: &[],
        })
        .await;
        let mut backoff = Duration::from_secs(9);
        session(&stream.0, &url, &mut backoff).await.unwrap();
        server.abort();
        assert!(!stream.audio_alaw_hint());
        assert!(stream.info().is_none());
    }

    #[tokio::test]
    async fn run_closes_receivers_clears_ring_and_retries() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (close_tx, close_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            drop(listener);
            handle_rtsp(stream, Mode::Full { audio: false }, vec![close_rx].into()).await;
        });
        let s = Stream::spawn(format!("rtsp://127.0.0.1:{port}/stream"), 5);
        tokio::time::timeout(Duration::from_secs(5), async {
            while s.info().is_none() || !s.is_connected() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("info populated while connected");
        let info = s.info().expect("info populated while connected");
        assert_eq!((info.width, info.height), (640, 360));
        assert!(!info.has_audio_alaw);
        assert!(s.is_connected());
        let (backlog, _rx) = s.subscribe();
        assert!(!backlog.is_empty());
        assert!(s.latest_keyframe().is_some());

        let mut cw = s.connected_watch();
        close_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while s.is_connected() || s.latest_keyframe().is_some() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("disconnected and ring cleared");
        assert!(!s.is_connected());
        tokio::time::timeout(Duration::from_secs(5), cw.wait_for(|v| !*v))
            .await
            .expect("connected watch flipped")
            .unwrap();
        assert!(s.latest_keyframe().is_none());
        assert_eq!(s.info(), Some(info));

        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!s.is_connected());
        server.abort();
    }

    #[tokio::test]
    async fn ingest_metrics_track_connection_and_reconnect() {
        let metrics = crate::metrics::Metrics::new();
        let handle = metrics.camera("front");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (close_tx, close_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            drop(listener);
            handle_rtsp(stream, Mode::Full { audio: false }, vec![close_rx].into()).await;
        });
        let s = Stream::spawn_with_metrics(
            format!("rtsp://127.0.0.1:{port}/stream"),
            5,
            handle.clone(),
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            while !s.is_connected() || s.info().is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("connected");
        let body = metrics.render();
        assert!(
            body.lines()
                .any(|l| l == r#"frigate_clip_ingest_reconnects_total{camera="front"} 0"#),
            "{body}"
        );
        assert!(!body.contains("frigate_clip_ingest_connected"), "{body}");
        close_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if metrics
                    .render()
                    .lines()
                    .any(|l| l == r#"frigate_clip_ingest_reconnects_total{camera="front"} 1"#)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("reconnect counted");
        server.abort();
    }

    #[tokio::test]
    async fn spawn_with_metrics_keeps_handle_and_spawn_uses_detached() {
        let spawned = Stream::spawn("not a url".into(), 5);
        assert_eq!(spawned.metrics().name(), "");
        let metrics = crate::metrics::Metrics::new();
        let handle = metrics.camera("front");
        let stream = Stream::spawn_with_metrics("not a url".into(), 5, handle.clone());
        assert_eq!(stream.metrics().name(), "front");
        stream.metrics().snapshot_request();
        assert!(
            metrics
                .render()
                .contains("frigate_clip_snapshot_requests_total{camera=\"front\"} 1")
        );
    }
}
