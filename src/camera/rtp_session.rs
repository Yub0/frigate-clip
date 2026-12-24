//! Live-view RTP sessions: one video ffmpeg per session (Annex B via stdin) and, if there is
//! audio, a second audio-only ffmpeg (A-law via stdin -> Opus), both over SRTP toward the
//! controller. Separate processes: with just one, the transcode of each keyframe (every ~3 s)
//! blocked the ffmpeg loop and the audio cut out for ~1 s.
//!
//! SSRC: the ones the accessory announced in Setup Endpoints are used, not the ones from the Start command
//! (iOS filters by the announced ones; see camera-multitier-rtp.ts in Scrypted and hksv3.py).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr, UdpSocket as StdUdp};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use tokio::net::UdpSocket;
use tokio::sync::broadcast::error::RecvError;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::legacy::{DEFAULT_SOURCE_FPS, SelectedConfig, gop_frames, legacy_ffmpeg_args};
use super::setup_endpoints::{EndpointRequest, build_response};
use super::tiers::{Tier, TierSource};
use crate::config::HwAccel;
use crate::hap::server::ConnAddrs;
use crate::hap::tlv8::Tlv8;
use crate::media::ffmpeg::Ffmpeg;
use crate::media::ingest::Stream;
use crate::media::{AudioPacket, Codec, Frame, StreamInfo};
use crate::metrics::CameraMetrics;

const RTCP_TIMEOUT: Duration = Duration::from_secs(30);
/// Setup Endpoints without Start is discarded after this time.
const PENDING_TTL: Duration = Duration::from_secs(60);
const DEFAULT_MAX_SESSIONS: usize = 2;
const VIDEO_PT: u8 = 99;
const AUDIO_PT: u8 = 110;
/// ffmpeg's RTP muxer takes the SSRC as int32 (`-ssrc` out of range aborts the process).
const SSRC_MAX: u32 = i32::MAX as u32;

fn ssrc_from_random(raw: u32) -> u32 {
    (raw & SSRC_MAX) | 1
}

fn ssrc_pair_from(video_raw: u32, audio_raw: u32) -> (u32, u32) {
    let video = ssrc_from_random(video_raw);
    let mut audio = ssrc_from_random(audio_raw);
    if audio == video {
        audio = if audio == SSRC_MAX { 1 } else { audio + 1 };
    }
    (video, audio)
}

fn new_ssrc_pair() -> (u32, u32) {
    ssrc_pair_from(rand::random::<u32>(), rand::random::<u32>())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    Success = 0,
    UnknownSession = 1,
    NoSuchStream = 2,
    Busy = 3,
    Error = 4,
}

/// Write to RTP Streaming Control (8045).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartCommand {
    pub session_id: [u8; 16],
    /// 1 = End, 2 = Start.
    pub command: u8,
    pub video_tier: u32,
    pub video_ssrc: u32,
    pub audio_tier: Option<u32>,
    pub audio_ssrc: u32,
}

impl StartCommand {
    pub fn parse(tlv: &[u8]) -> Result<StartCommand> {
        let t = Tlv8::parse(tlv)?;
        Ok(StartCommand {
            session_id: t
                .get(1)
                .and_then(|s| s.try_into().ok())
                .context("missing session id")?,
            command: t.get_u8(2)?.context("missing command")?,
            video_tier: t.get_u32(3)?.unwrap_or(0),
            video_ssrc: t.get_u32(4)?.unwrap_or(0),
            audio_tier: t.get_u32(5)?,
            audio_ssrc: t.get_u32(6)?.unwrap_or(0),
        })
    }
}

/// Response (read afterwards) of RTP Streaming Control.
pub fn status_tlv(session_id: Option<&[u8; 16]>, s: Status) -> Vec<u8> {
    let t = match session_id {
        Some(id) => Tlv8::new().push(1, id),
        None => Tlv8::new(),
    };
    t.push_u8(2, s as u8).encode()
}

/// Output timestamps = arrival time of each frame, at 90 kHz resolution. The camera emits
/// ~12.5 fps even though its pts says 12: with CFR output at 12 fps the video RTP clock ran ~4.4 %
/// slow (52 ms/s) relative to the audio one, and the receiver, which aligns A/V with the RTCP SRs, lost the
/// audio when resyncing every ~3 s. Only applies to the transcode (`copy` already keeps the pts).
pub(super) const VFR: [&str; 4] = ["-fps_mode", "vfr", "-enc_time_base", "1:90000"];

/// Live video input: Annex B (H.264 or HEVC) via stdin.
pub(super) fn input_args(codec: Codec) -> Vec<String> {
    // Live input: wall clocks and short analysis. DO NOT use `-fflags nobuffer`: with an
    // Annex B input over a pipe it discards the first GOP (IDR included) and ffmpeg starts at the P
    // that follow ("Could not find ref with POC N", first image at the next IDR, ~3 s later).
    [
        "-flags",
        "low_delay",
        "-probesize",
        "16384",
        "-analyzeduration",
        "0",
        "-use_wallclock_as_timestamps",
        "1",
        "-f",
        codec.ffmpeg_fmt(),
        "-i",
        "pipe:0",
    ]
    .map(String::from)
    .to_vec()
}

/// Video SRTP output (`-payload_type` ... URL).
pub(super) fn video_out_args(ep: &EndpointRequest, pt: u8, ssrc: u32, pkt: u16) -> Vec<String> {
    srtp_out(&ep.video_srtp, ep, ep.video_port, pt, ssrc, pkt)
}

fn srtp_out(
    p: &super::setup_endpoints::SrtpParams,
    ep: &EndpointRequest,
    port: u16,
    pt: u8,
    ssrc: u32,
    pkt: u16,
) -> Vec<String> {
    debug_assert!((1..=SSRC_MAX).contains(&ssrc));
    let key = B64.encode([&p.key[..], &p.salt[..]].concat());
    let url = format!(
        "srtp://{}:{port}?rtcpport={port}&pkt_size={pkt}",
        host(ep.addr)
    );
    let mut a: Vec<String> = Vec::new();
    let mut add = |xs: &[&str]| a.extend(xs.iter().map(|s| s.to_string()));
    add(&["-payload_type", &pt.to_string(), "-ssrc", &ssrc.to_string()]);
    add(&["-f", "rtp", "-srtp_out_suite", "AES_CM_128_HMAC_SHA1_80"]);
    add(&["-srtp_out_params", &key, &url]);
    a
}

/// Session audio: A-law (8 kHz mono) -> Opus -> SRTP.
#[derive(Clone, Copy, Debug)]
pub(super) struct AudioOut {
    pub pt: u8,
    /// Opus capture rate; the Opus RTP muxer reports 48 kHz.
    pub ar: u32,
    pub kbps: u32,
    pub frame_ms: u32,
}

/// Audio-only ffmpeg: A-law via stdin. The alaw demuxer counts samples (the feed is continuous),
/// with no wall clock: bursty reads would give backwards timestamps and libopus would discard them.
pub(super) fn audio_ffmpeg_args(ep: &EndpointRequest, a: &AudioOut, ssrc: u32) -> Vec<String> {
    let mut v: Vec<String> = [
        "-fflags",
        "nobuffer",
        "-flags",
        "low_delay",
        "-probesize",
        "32",
        "-analyzeduration",
        "0",
        "-f",
        "alaw",
        "-ar",
        "8000",
        "-ac",
        "1",
        "-i",
        "pipe:0",
        "-map",
        "0:a:0",
        "-c:a",
        "libopus",
        "-application",
        "lowdelay",
        "-ar",
        &a.ar.to_string(),
        "-ac",
        "1",
        "-b:a",
        &format!("{}k", a.kbps),
        "-frame_duration",
        &a.frame_ms.to_string(),
    ]
    .map(String::from)
    .to_vec();
    v.extend(srtp_out(&ep.audio_srtp, ep, ep.audio_port, a.pt, ssrc, 400));
    v
}

/// HEVC video ffmpeg (copy or transcode) for Multi-Tier RTP.
pub fn ffmpeg_args(
    tier: &Tier,
    codec: Codec,
    ep: &EndpointRequest,
    video_ssrc: u32,
    hw: HwAccel,
) -> Vec<String> {
    let mut a = input_args(codec);
    let mut add = |xs: &[&str]| a.extend(xs.iter().map(|s| s.to_string()));
    add(&["-map", "0:v:0"]);
    match (tier.source, hw) {
        (TierSource::MainTranscode, HwAccel::None) => {
            add(&VFR);
            add(&[
                "-c:v",
                "libx265",
                "-preset",
                "ultrafast",
                "-tune",
                "zerolatency",
            ]);
            add(&["-vf", "scale=1280:720", "-pix_fmt", "yuv420p"]);
            add(&["-x265-params", "repeat-headers=1:log-level=error"]);
            add(&[
                "-b:v", "768k", "-maxrate", "800k", "-bufsize", "1600k", "-g", "24",
            ]);
        }
        (TierSource::MainTranscode, HwAccel::Vaapi) => {
            add(&VFR);
            add(&["-vaapi_device", "/dev/dri/renderD128"]);
            add(&["-vf", "format=nv12,hwupload,scale_vaapi=w=1280:h=720"]);
            add(&[
                "-c:v",
                "hevc_vaapi",
                "-b:v",
                "768k",
                "-maxrate",
                "800k",
                "-g",
                "24",
            ]);
        }
        _ => add(&["-c:v", "copy", "-bsf:v", "dump_extra"]),
    }
    a.extend(video_out_args(ep, VIDEO_PT, video_ssrc, 1316));
    a
}

fn host(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v) => v.to_string(),
        IpAddr::V6(v) => format!("[{v}]"),
    }
}

/// Local IP of the interface that reaches the controller (a UDP `connect` sends nothing).
fn local_ip_for(peer: IpAddr) -> Result<IpAddr> {
    let bind: SocketAddr = if peer.is_ipv6() {
        "[::]:0".parse()?
    } else {
        "0.0.0.0:0".parse()?
    };
    let s = StdUdp::bind(bind)?;
    s.connect((peer, 9))?;
    Ok(s.local_addr()?.ip())
}

/// "ip video_port audio_port" from the Setup Endpoints response (without keys).
fn log_response(resp: &[u8]) -> Option<String> {
    let t = crate::hap::tlv8::Tlv8::parse(resp).ok()?;
    let a = crate::hap::tlv8::Tlv8::parse(t.get(3)?).ok()?;
    Some(format!(
        "{} video:{} audio:{}",
        std::str::from_utf8(a.get(2)?).ok()?,
        a.get_u16(3).ok()??,
        a.get_u16(4).ok()??
    ))
}

struct Prepared {
    req: EndpointRequest,
    vsock: UdpSocket,
    asock: UdpSocket,
    video_ssrc: u32,
    audio_ssrc: u32,
}

struct Running {
    generation: u64,
    medium: bool,
    task: JoinHandle<()>,
}

struct Entry {
    prep: Arc<Prepared>,
    at: Instant,
    run: Option<Running>,
}

#[derive(Default)]
struct State {
    entries: HashMap<[u8; 16], Entry>,
    next_gen: u64,
}

pub(super) struct SessionCounters {
    pub video_sent: AtomicU64,
    pub video_dropped: AtomicU64,
    pub resyncs: AtomicU64,
    pub max_queue: AtomicU64,
    pub audio_sent: AtomicU64,
    pub audio_silence_bytes: AtomicU64,
    pub relay_dropped: AtomicU64,
    pub first_rtp_ms: AtomicU64,
}

impl Default for SessionCounters {
    fn default() -> SessionCounters {
        SessionCounters {
            video_sent: AtomicU64::new(0),
            video_dropped: AtomicU64::new(0),
            resyncs: AtomicU64::new(0),
            max_queue: AtomicU64::new(0),
            audio_sent: AtomicU64::new(0),
            audio_silence_bytes: AtomicU64::new(0),
            relay_dropped: AtomicU64::new(0),
            first_rtp_ms: AtomicU64::new(u64::MAX),
        }
    }
}

impl SessionCounters {
    fn first_rtp_ms(&self) -> Option<u64> {
        match self.first_rtp_ms.load(Ordering::Relaxed) {
            u64::MAX => None,
            ms => Some(ms),
        }
    }

    fn record_first_rtp(&self, started_at: tokio::time::Instant) {
        let ms = started_at.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        let _ =
            self.first_rtp_ms
                .compare_exchange(u64::MAX, ms, Ordering::Relaxed, Ordering::Relaxed);
    }
}

/// Removes the session from the state when its task finishes (also if it is aborted).
struct Release {
    state: Arc<Mutex<State>>,
    id: [u8; 16],
    generation: u64,
    /// ffmpeg -> controller forwarders (see `relay`).
    relays: Vec<JoinHandle<()>>,
    counters: Arc<SessionCounters>,
    metrics: CameraMetrics,
}

impl Drop for Release {
    fn drop(&mut self) {
        for r in &self.relays {
            r.abort();
        }
        let mut st = self.state.lock().unwrap();
        if st
            .entries
            .get(&self.id)
            .and_then(|e| e.run.as_ref())
            .is_some_and(|r| r.generation == self.generation)
        {
            st.entries.remove(&self.id);
        }
        drop(st);
        let c = &self.counters;
        let load = |a: &AtomicU64| a.load(Ordering::Relaxed);
        tracing::info!(
            camera = %self.metrics.name(),
            session = %hex::encode(&self.id[..4]),
            video_sent = load(&c.video_sent),
            video_dropped = load(&c.video_dropped),
            resyncs = load(&c.resyncs),
            max_queue = load(&c.max_queue),
            audio_sent = load(&c.audio_sent),
            audio_silence_bytes = load(&c.audio_silence_bytes),
            relay_dropped = load(&c.relay_dropped),
            first_rtp_ms = c.first_rtp_ms().unwrap_or(0),
            "session end"
        );
        self.metrics.live_session_ended();
    }
}

pub struct Sessions {
    main: Stream,
    sub: Stream,
    tiers: Vec<Tier>,
    hw: HwAccel,
    max_sessions: usize,
    bin: Option<String>,
    state: Arc<Mutex<State>>,
    metrics: CameraMetrics,
}

impl Sessions {
    pub fn new(main: Stream, sub: Stream, tiers: Vec<Tier>, hw: HwAccel) -> Sessions {
        Sessions {
            main,
            sub,
            tiers,
            hw,
            max_sessions: DEFAULT_MAX_SESSIONS,
            bin: None,
            state: Arc::default(),
            metrics: CameraMetrics::detached(),
        }
    }

    pub fn with_max_sessions(mut self, max_sessions: usize) -> Sessions {
        self.max_sessions = max_sessions;
        self
    }

    pub fn with_metrics(mut self, metrics: CameraMetrics) -> Sessions {
        self.metrics = metrics;
        self
    }

    #[cfg(test)]
    pub(crate) fn metrics(&self) -> &CameraMetrics {
        &self.metrics
    }

    #[cfg(test)]
    fn with_bin(mut self, bin: String) -> Sessions {
        self.bin = Some(bin);
        self
    }

    #[cfg(test)]
    pub(crate) fn streams(&self) -> (&Stream, &Stream) {
        (&self.main, &self.sub)
    }

    #[cfg(test)]
    pub(crate) fn max_sessions(&self) -> usize {
        self.max_sessions
    }

    #[cfg(test)]
    pub fn active(&self) -> usize {
        let st = self.state.lock().unwrap();
        st.entries.values().filter(|e| e.run.is_some()).count()
    }

    /// Setup Endpoints: reserves our own RTCP ports and returns the TLV response.
    ///
    /// `conn`: the HAP connection that wrote the Setup Endpoints. Like HAP-NodeJS/Scrypted
    /// (`sourceAddress`), the announced address is the local one of that connection if it is the same
    /// IP version as the controller's; otherwise, that of the interface that reaches the controller.
    pub fn prepare(&self, req: EndpointRequest, conn: Option<ConnAddrs>) -> Result<Vec<u8>> {
        let local = match conn {
            Some(c) if c.local.is_ipv6() == req.addr.is_ipv6() => c.local.ip(),
            _ => local_ip_for(req.addr)?,
        };
        let peer = conn
            .as_ref()
            .map_or_else(|| "?".into(), |c| c.peer.to_string());
        let conn_local = conn
            .as_ref()
            .map_or_else(|| "?".into(), |c| c.local.to_string());
        let line = format!(
            "Setup Endpoints: peer={peer} conn_local={conn_local} controller={} controller_video_port={} controller_audio_port={}",
            req.addr, req.video_port, req.audio_port
        );
        tracing::info!("{line}");
        let resp = self.prepare_with(req, local)?;
        log_response(&resp).inspect(|r| tracing::info!("Setup Endpoints: response {r}"));
        Ok(resp)
    }

    fn prepare_with(&self, mut req: EndpointRequest, local: IpAddr) -> Result<Vec<u8>> {
        let bind = if local.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let sock = || -> Result<UdpSocket> {
            let s = StdUdp::bind(bind)?;
            s.set_nonblocking(true)?;
            Ok(UdpSocket::from_std(s)?)
        };
        let (vsock, asock) = (sock()?, sock()?);
        let (video_ssrc, audio_ssrc) = new_ssrc_pair();
        // The announced ports are ours: that is where the RTCP comes back.
        let ctrl = req.clone();
        req.video_port = vsock.local_addr()?.port();
        req.audio_port = asock.local_addr()?.port();
        let resp = build_response(&req, local, video_ssrc, audio_ssrc);
        let mut st = self.state.lock().unwrap();
        st.entries
            .retain(|_, e| e.run.is_some() || e.at.elapsed() < PENDING_TTL);
        // A previous session with the same id is replaced.
        if let Some(Entry { run: Some(r), .. }) = st.entries.remove(&ctrl.session_id) {
            r.task.abort();
        }
        st.entries.insert(
            ctrl.session_id,
            Entry {
                prep: Arc::new(Prepared {
                    req: ctrl,
                    vsock,
                    asock,
                    video_ssrc,
                    audio_ssrc,
                }),
                at: Instant::now(),
                run: None,
            },
        );
        Ok(resp)
    }

    pub async fn start(&self, c: StartCommand) -> Status {
        let Some(tier) = self.tiers.iter().find(|t| t.id == c.video_tier).cloned() else {
            self.metrics.live_start("error");
            return Status::Error;
        };
        let from_sub = tier.source == TierSource::SubCopy;
        let medium = tier.source == TierSource::MainTranscode;
        let desc = format!("tier {} ({}x{})", tier.id, tier.width, tier.height);
        self.launch(
            c.session_id,
            from_sub,
            medium,
            c.audio_tier.is_some().then_some(AudioOut {
                pt: AUDIO_PT,
                ar: 16000,
                kbps: 24,
                frame_ms: 20,
            }),
            desc,
            |codec, req, ssrc, hw, _| ffmpeg_args(&tier, codec, req, ssrc, hw),
        )
        .await
    }

    /// Start of the classic service (117): H.264 transcoded from sub (<= 360p) or main.
    pub async fn start_legacy(&self, sel: SelectedConfig) -> Status {
        let v = &sel.video;
        let desc = format!("H.264 {}x{} {}k", v.width, v.height, v.max_kbps);
        // Only the one decoding the main (1440p) counts as "medium". With CPU (`hwaccel = none`)
        // 1280x720 is scaled from the sub: see `VideoSel::uses_sub`.
        let main = !v.uses_sub() && self.hw == HwAccel::Vaapi;
        let (from_sub, medium) = (!main, main);
        let audio = sel.audio.as_ref().map(|a| AudioOut {
            pt: a.pt,
            ar: a.sample_khz * 1000,
            kbps: u32::from(a.max_kbps).max(8),
            frame_ms: a.frame_ms,
        });
        self.launch(
            sel.session_id,
            from_sub,
            medium,
            audio,
            desc,
            |codec, req, ssrc, hw, info| {
                legacy_ffmpeg_args(
                    &sel,
                    codec,
                    req,
                    ssrc,
                    hw,
                    info.map_or(DEFAULT_SOURCE_FPS, |i| i.fps),
                )
            },
        )
        .await
    }

    async fn launch(
        &self,
        session_id: [u8; 16],
        from_sub: bool,
        medium: bool,
        audio: Option<AudioOut>,
        desc: String,
        build_args: impl FnOnce(
            Codec,
            &EndpointRequest,
            u32,
            HwAccel,
            Option<&StreamInfo>,
        ) -> Vec<String>,
    ) -> Status {
        let stream = if from_sub { &self.sub } else { &self.main };
        let audio = audio.filter(|_| {
            stream.info().is_some_and(|i| i.has_audio_alaw) || stream.audio_alaw_hint()
        });
        let max_sessions = self.max_sessions;
        let mut st = self.state.lock().unwrap();
        if st
            .entries
            .iter()
            .filter(|(id, e)| **id != session_id && e.run.is_some())
            .count()
            >= max_sessions
        {
            self.metrics.live_start("busy");
            return Status::Busy;
        }
        if medium
            && st
                .entries
                .iter()
                .any(|(id, e)| *id != session_id && e.run.as_ref().is_some_and(|r| r.medium))
        {
            self.metrics.live_start("busy");
            return Status::Busy;
        }
        st.next_gen += 1;
        let generation = st.next_gen;
        let Some(entry) = st.entries.get_mut(&session_id) else {
            self.metrics.live_start("error");
            return Status::UnknownSession;
        };
        // Start on an active session = tier change: it is restarted.
        if let Some(r) = entry.run.take() {
            r.task.abort();
        }
        let prep = entry.prep.clone();
        // ffmpeg sends to local sockets and `relay` forwards to the controller FROM the ports
        // announced in Setup Endpoints (see `relay`).
        let (Ok(vl), Ok(al)) = (loopback_sock(), loopback_sock()) else {
            st.entries.remove(&session_id);
            self.metrics.live_start("error");
            return Status::Error;
        };
        let mut lreq = prep.req.clone();
        lreq.addr = IpAddr::from([127, 0, 0, 1]);
        lreq.video_port = vl.local_addr().map_or(0, |a| a.port());
        lreq.audio_port = al.local_addr().map_or(0, |a| a.port());
        let spawn = |args| match self.bin.as_deref() {
            Some(b) => Ffmpeg::spawn_bin(b, args),
            None => Ffmpeg::spawn(args),
        };
        let spawned = spawn(build_args(
            stream.codec(),
            &lreq,
            prep.video_ssrc,
            self.hw,
            stream.info().as_ref(),
        ));
        match &spawned {
            Ok(_) => self.metrics.ffmpeg_spawn("live_video"),
            Err(_) => self.metrics.ffmpeg_spawn_error("live_video"),
        }
        let ff = match spawned {
            Ok(f) => f,
            Err(e) => {
                tracing::warn!(camera = %self.metrics.name(), "could not launch ffmpeg: {e:#}");
                st.entries.remove(&session_id);
                self.metrics.live_start("error");
                return Status::Error;
            }
        };
        // A separate ffmpeg for the audio: see the module header.
        let aud = audio.and_then(|a| {
            let spawned = spawn(audio_ffmpeg_args(&lreq, &a, prep.audio_ssrc));
            match &spawned {
                Ok(_) => self.metrics.ffmpeg_spawn("live_audio"),
                Err(_) => self.metrics.ffmpeg_spawn_error("live_audio"),
            }
            audio_feed(spawned)
        });
        let started_at = Instant::now();
        let counters = Arc::new(SessionCounters::default());
        let (video_rtp_sent_tx, video_rtp_sent_rx) = tokio::sync::watch::channel(false);
        let release = Release {
            state: self.state.clone(),
            id: session_id,
            generation,
            relays: vec![
                tokio::spawn(relay(
                    vl,
                    prep.clone(),
                    false,
                    started_at,
                    counters.clone(),
                    FirstVideoRtp::Signal(video_rtp_sent_tx),
                )),
                tokio::spawn(relay(
                    al,
                    prep.clone(),
                    true,
                    started_at,
                    counters.clone(),
                    FirstVideoRtp::Wait(video_rtp_sent_rx),
                )),
            ],
            counters: counters.clone(),
            metrics: self.metrics.clone(),
        };
        let source_fps = stream.info().map_or(DEFAULT_SOURCE_FPS, |i| i.fps);
        tracing::info!(
            camera = %self.metrics.name(),
            session = %hex::encode(&session_id[..4]),
            video_ssrc = prep.video_ssrc,
            audio_ssrc = prep.audio_ssrc,
            audio = aud.is_some(),
            source_fps,
            gop_frames = gop_frames(source_fps),
            "session start: {desc}"
        );
        self.metrics.live_start("ok");
        self.metrics.live_session_started();
        let task = tokio::spawn(run(ff, stream.clone(), aud, prep, release, counters));
        entry.run = Some(Running {
            generation,
            medium,
            task,
        });
        Status::Success
    }

    /// Is there a session running with that id?
    pub fn is_running(&self, id: &[u8; 16]) -> bool {
        let st = self.state.lock().unwrap();
        st.entries.get(id).is_some_and(|e| e.run.is_some())
    }

    pub async fn end(&self, id: [u8; 16]) -> Status {
        let mut st = self.state.lock().unwrap();
        match st.entries.remove(&id) {
            None => Status::UnknownSession,
            Some(Entry { run: None, .. }) => Status::NoSuchStream,
            Some(Entry { run: Some(r), .. }) => {
                r.task.abort(); // kills ffmpeg (kill_on_drop), sockets and FIFO
                Status::Success
            }
        }
    }
}

fn loopback_sock() -> Result<UdpSocket> {
    let s = StdUdp::bind("127.0.0.1:0")?;
    s.set_nonblocking(true)?;
    Ok(UdpSocket::from_std(s)?)
}

fn audio_feed(spawned: Result<Ffmpeg>) -> Option<Ffmpeg> {
    match spawned {
        Ok(f) => Some(f),
        Err(e) => {
            tracing::warn!("no audio, could not launch audio ffmpeg: {e:#}");
            None
        }
    }
}

/// Separation of audio packets when forwarding them (Opus ptime).
const AUDIO_PACE: Duration = Duration::from_millis(20);
/// A 720p keyframe is ~28 datagrams of 1.4 KB; sending them all at once over Wi-Fi overflows the AP or
/// the iPhone's receive buffer and the IDR is lost (without an IDR there is no image for the whole GOP).
/// Video goes out at most 1 datagram every 2 ms (~5.5 Mbit/s): the IDR takes ~60 ms.
const VIDEO_PACE: Duration = Duration::from_millis(2);
/// Period of our own Sender Reports.
const SR_EVERY: Duration = Duration::from_secs(1);
const AUDIO_STDIN_CAP: usize = 16;
const MAX_AUDIO_SILENCE_BYTES: usize = 8000;
const AUDIO_PRIME: usize = 6;
const AUDIO_RELAY_MAX: usize = 12;
const VIDEO_RELAY_MAX: usize = 64;
const AUDIO_DRAIN_HIGH: usize = 10;
const VIDEO_DRAIN_HIGH: usize = 60;

pub(super) fn push_bounded<T>(q: &mut VecDeque<T>, cap: usize, item: T) -> bool {
    let dropped = if q.len() >= cap {
        q.pop_front();
        true
    } else {
        false
    };
    q.push_back(item);
    dropped
}

enum FirstVideoRtp {
    Signal(tokio::sync::watch::Sender<bool>),
    Wait(tokio::sync::watch::Receiver<bool>),
}

/// Forwards what ffmpeg writes to the local socket to the controller, sending FROM the
/// socket whose port was announced in Setup Endpoints. An iPhone connected directly over Wi-Fi only
/// accepts RTP/RTCP coming from that address:port (connected UDP sockets; that is why
/// HAP-NodeJS passes `localrtpport` to ffmpeg and go2rtc sends from its own socket); the relay from
/// the HomePod (cellular) does not require it. ffmpeg uses an ephemeral source port, so the video
/// never arrived. Audio is also paced at 20 ms: ffmpeg's alaw demuxer emits it in
/// bursts of 128 ms (6 packets) and iOS's jitter buffer cut it.
async fn relay(
    local: UdpSocket,
    prep: Arc<Prepared>,
    audio: bool,
    started_at: tokio::time::Instant,
    counters: Arc<SessionCounters>,
    first_video: FirstVideoRtp,
) {
    let (sock, port) = if audio {
        (&prep.asock, prep.req.audio_port)
    } else {
        (&prep.vsock, prep.req.video_port)
    };
    let dst = SocketAddr::new(prep.req.addr, port);
    let cap = if audio {
        AUDIO_RELAY_MAX
    } else {
        VIDEO_RELAY_MAX
    };
    let high = if audio {
        AUDIO_DRAIN_HIGH
    } else {
        VIDEO_DRAIN_HIGH
    };
    let mut q = VecDeque::<Vec<u8>>::new();
    let pace = if audio { AUDIO_PACE } else { VIDEO_PACE };
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + pace, pace);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut primed = false;
    let mut video_signaled = false;
    let mut b = [0u8; 2048];
    // Our own SRs with the real send clock (see `srtcp`); ffmpeg's RTCP is discarded.
    let (srtp, hz) = if audio {
        (&prep.req.audio_srtp, 48_000)
    } else {
        (&prep.req.video_srtp, 90_000)
    };
    let (mut sc, mut sender) = (srtcp::Srtcp::new(srtp, hz), srtcp::Sender::default());
    let mut sr_due: Option<tokio::time::Instant> = None;
    loop {
        tokio::select! {
            r = local.recv(&mut b) => {
                let Ok(n) = r else { break };
                // ffmpeg's RTCP is discarded; the RTP (audio 20 ms, video 2 ms) is paced.
                if !matches!(b.get(1), Some(200..=204)) {
                    if push_bounded(&mut q, cap, b[..n].to_vec()) {
                        counters.relay_dropped.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            session = %hex::encode(&prep.req.session_id[..4]),
                            audio,
                            "session relay queue overflow"
                        );
                    }
                    counters.max_queue.fetch_max(q.len() as u64, Ordering::Relaxed);
                }
            }
            _ = tokio::time::sleep_until(sr_due.unwrap_or_else(tokio::time::Instant::now)), if sr_due.is_some() => {
                if let Some(sr) = sc.sender_report(&sender) {
                    let _ = sock.send_to(&sr, dst).await;
                }
                sr_due = Some(tokio::time::Instant::now() + SR_EVERY);
            }
            // Starts with ~100 ms of buffer (the demuxer delivers 6 packets every 128 ms). Audio is
            // gated on the first successfully sent video datagram so it never leads video.
            _ = tick.tick(), if !q.is_empty() && (primed || !audio || q.len() >= AUDIO_PRIME) => {
                if audio && matches!(&first_video, FirstVideoRtp::Wait(rx) if !*rx.borrow()) {
                    continue;
                }
                primed = true;
                // If it builds up (>10 audio / >60 video packets) it is drained faster instead of growing.
                let k = if q.len() > high { 2 } else { 1 };
                for p in q.drain(..k.min(q.len())) {
                    sender.sent(&p);
                    if audio {
                        counters.audio_sent.fetch_add(1, Ordering::Relaxed);
                    } else {
                        counters.video_sent.fetch_add(1, Ordering::Relaxed);
                    }
                    counters.record_first_rtp(started_at);
                    if sr_due.is_none() {
                        sr_due = Some(tokio::time::Instant::now());
                    }
                    if sock.send_to(&p, dst).await.is_ok()
                        && !audio
                        && !video_signaled
                        && let FirstVideoRtp::Signal(tx) = &first_video
                    {
                        tx.send_replace(true);
                        video_signaled = true;
                    }
                }
            }
        }
    }
}

/// Feeds ffmpeg's stdin through a bounded queue and a separate writer (a slow ffmpeg must not
/// stall the RTCP timeout or `ff.wait()`).
fn spawn_writer(
    mut stdin: tokio::process::ChildStdin,
    cap: usize,
) -> tokio::sync::mpsc::Sender<bytes::Bytes> {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<bytes::Bytes>(cap);
    tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        while let Some(b) = rx.recv().await {
            if stdin.write_all(&b).await.is_err() {
                break;
            }
        }
    });
    tx
}

/// Maximum delay the video pacer can add to a frame.
const VIDEO_MAX_DELAY: Duration = Duration::from_millis(250);
const VIDEO_MIN_STEP: Duration = Duration::from_millis(1);
const DEFAULT_FRAME_INTERVAL: Duration = Duration::from_millis(60);
const VIDEO_QUEUE_CAP: usize = 8;
const STARTUP_WARMUP_MAX_AGE: Duration = Duration::from_millis(250);

#[derive(Debug)]
enum Startup {
    Warmup { frames: Vec<Frame>, age: Duration },
    WaitForIdr,
}

fn startup_plan(codec: Codec, backlog: Vec<Frame>) -> Startup {
    let (Some(first), Some(last)) = (backlog.first(), backlog.last()) else {
        return Startup::WaitForIdr;
    };
    if !first.keyframe
        || !codec.has_idr(&first.annexb)
        || backlog.windows(2).any(|w| w[1].pts90k < w[0].pts90k)
    {
        return Startup::WaitForIdr;
    }
    let age = Duration::from_secs_f64((last.pts90k - first.pts90k) as f64 / 90_000.0);
    if age <= STARTUP_WARMUP_MAX_AGE {
        Startup::Warmup {
            frames: backlog,
            age,
        }
    } else {
        Startup::WaitForIdr
    }
}

fn frame_interval(fps: Option<f32>) -> Duration {
    match fps {
        Some(f) if f.is_finite() && f > 0.0 => Duration::from_secs_f32(1.0 / f.clamp(1.0, 60.0)),
        _ => DEFAULT_FRAME_INTERVAL,
    }
}

struct PacingSchedule {
    last_due: Option<Instant>,
    last_pts: Option<i64>,
    nominal: Duration,
}

impl PacingSchedule {
    fn new(nominal: Duration) -> PacingSchedule {
        PacingSchedule {
            last_due: None,
            last_pts: None,
            nominal,
        }
    }

    fn reset(&mut self) {
        self.last_due = None;
        self.last_pts = None;
    }

    fn schedule(&mut self, now: Instant, pts90k: i64) -> Instant {
        let step = match self.last_pts {
            Some(p) if pts90k > p => {
                let d = Duration::from_secs_f64((pts90k - p) as f64 / 90_000.0);
                if d >= self.nominal / 2 && d <= self.nominal * 2 {
                    d.clamp(VIDEO_MIN_STEP, VIDEO_MAX_DELAY)
                } else {
                    self.nominal
                }
            }
            _ => self.nominal,
        };
        self.last_pts = Some(pts90k);
        let due = self
            .last_due
            .map_or(now, |l| (l + step).max(now).min(now + VIDEO_MAX_DELAY));
        self.last_due = Some(due);
        due
    }
}

#[derive(Debug)]
struct PacedFrame {
    generation: u64,
    catchup: bool,
    pts90k: i64,
    annexb: bytes::Bytes,
}

struct PacerHandle {
    tx: tokio::sync::mpsc::Sender<PacedFrame>,
    reset: tokio::sync::watch::Sender<u64>,
}

fn spawn_paced_writer(
    stdin: tokio::process::ChildStdin,
    cap: usize,
    nominal: Duration,
) -> PacerHandle {
    spawn_paced_writer_with(stdin, cap, nominal)
}

fn spawn_paced_writer_with<W: tokio::io::AsyncWrite + Unpin + Send + 'static>(
    mut stdin: W,
    cap: usize,
    nominal: Duration,
) -> PacerHandle {
    use tokio::io::AsyncWriteExt;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<PacedFrame>(cap);
    let (reset, mut reset_rx) = tokio::sync::watch::channel(0u64);
    tokio::spawn(async move {
        let mut current_generation = 0u64;
        let mut sched = PacingSchedule::new(nominal);
        let mut q = std::collections::VecDeque::<(Instant, bytes::Bytes)>::new();
        loop {
            let due = q.front().map(|x| x.0);
            tokio::select! {
                biased;
                changed = reset_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    current_generation = *reset_rx.borrow_and_update();
                    q.clear();
                    sched.reset();
                }
                _ = async { tokio::time::sleep_until(due.unwrap()).await }, if due.is_some() => {
                    let (_, b) = q.pop_front().unwrap();
                    if stdin.write_all(&b).await.is_err() {
                        break;
                    }
                }
                frame = rx.recv() => {
                    let Some(frame) = frame else { break };
                    if frame.generation < current_generation {
                        continue;
                    }
                    if frame.catchup {
                        if stdin.write_all(&frame.annexb).await.is_err() {
                            break;
                        }
                        continue;
                    }
                    let now = Instant::now();
                    let due = sched.schedule(now, frame.pts90k);
                    q.push_back((due, frame.annexb));
                }
            }
        }
    });
    PacerHandle { tx, reset }
}

/// After an overload an IDR is awaited; if the stream carries none, a keyframe is accepted.
const IDR_WAIT: Duration = Duration::from_secs(6);

#[derive(Debug, PartialEq, Eq)]
enum FeedStatus {
    Sent { first: bool },
    Skipped,
}

/// Feeds video to ffmpeg always starting at an IDR (keyframes carry VPS/SPS/PPS, see
/// `ParamCache`). If the queue fills up, it discards frames until the next IDR instead of loose
/// frames: a gap in the reference chain gives "Could not find ref with POC".
struct VideoFeed {
    codec: Codec,
    pacer: PacerHandle,
    generation: u64,
    synced: bool,
    since: Instant,
    counters: Arc<SessionCounters>,
    metrics: CameraMetrics,
}

impl VideoFeed {
    fn new(
        codec: Codec,
        pacer: PacerHandle,
        counters: Arc<SessionCounters>,
        metrics: CameraMetrics,
    ) -> VideoFeed {
        VideoFeed {
            codec,
            pacer,
            generation: 0,
            synced: false,
            since: Instant::now(),
            counters,
            metrics,
        }
    }

    /// Discards until the next IDR (new backlog after `Lagged`).
    fn resync(&mut self) {
        self.generation += 1;
        self.pacer.reset.send_modify(|g| *g += 1);
        self.synced = false;
        self.since = Instant::now();
        self.counters.resyncs.fetch_add(1, Ordering::Relaxed);
    }

    fn gated(&mut self, f: &Frame) -> bool {
        if !self.synced
            && !(self.codec.has_idr(&f.annexb) || (f.keyframe && self.since.elapsed() > IDR_WAIT))
        {
            self.counters.video_dropped.fetch_add(1, Ordering::Relaxed);
            self.metrics.live_video_drop();
            return false;
        }
        true
    }

    /// `Err` if ffmpeg no longer accepts data.
    fn send(&mut self, f: &Frame, catchup: bool) -> Result<FeedStatus, ()> {
        use tokio::sync::mpsc::error::TrySendError;
        if !self.gated(f) {
            return Ok(FeedStatus::Skipped);
        }
        let was_synced = self.synced;
        match self.pacer.tx.try_send(PacedFrame {
            generation: self.generation,
            catchup,
            pts90k: f.pts90k,
            annexb: f.annexb.clone(),
        }) {
            Ok(()) => {
                self.synced = true;
                Ok(FeedStatus::Sent { first: !was_synced })
            }
            Err(TrySendError::Full(_)) => {
                if was_synced {
                    tracing::warn!("session: ffmpeg cannot keep up, dropping until next IDR");
                }
                self.counters.video_dropped.fetch_add(1, Ordering::Relaxed);
                self.metrics.live_video_drop();
                self.resync();
                Ok(FeedStatus::Skipped)
            }
            Err(TrySendError::Closed(_)) => Err(()),
        }
    }

    /// Warm-up catch-up yields to the writer instead of overflowing the live queue.
    async fn send_catchup(&mut self, f: &Frame) -> Result<FeedStatus, ()> {
        if !self.gated(f) {
            return Ok(FeedStatus::Skipped);
        }
        let was_synced = self.synced;
        let sent = self
            .pacer
            .tx
            .send(PacedFrame {
                generation: self.generation,
                catchup: true,
                pts90k: f.pts90k,
                annexb: f.annexb.clone(),
            })
            .await;
        if sent.is_err() {
            return Err(());
        }
        self.synced = true;
        Ok(FeedStatus::Sent { first: !was_synced })
    }
}

struct AudioSilencer {
    last_alaw_len: usize,
    pending_silence: bytes::Bytes,
}

enum AudioSend {
    Sent,
    Full,
    Closed,
}

impl AudioSilencer {
    fn new() -> AudioSilencer {
        AudioSilencer {
            last_alaw_len: 160,
            pending_silence: bytes::Bytes::new(),
        }
    }

    fn add_silence(&mut self, n: usize, counters: &SessionCounters) {
        let room = MAX_AUDIO_SILENCE_BYTES.saturating_sub(self.pending_silence.len());
        let n = n.min(room);
        if n == 0 {
            return;
        }
        let mut b = bytes::BytesMut::with_capacity(self.pending_silence.len() + n);
        b.extend_from_slice(&self.pending_silence);
        b.extend(std::iter::repeat_n(0xD5u8, n));
        self.pending_silence = b.freeze();
        counters
            .audio_silence_bytes
            .fetch_add(n as u64, Ordering::Relaxed);
    }

    fn lagged(&mut self, n: u64, counters: &SessionCounters) {
        let n = usize::try_from(n).unwrap_or(usize::MAX);
        self.add_silence(n.saturating_mul(self.last_alaw_len), counters);
    }

    fn send(
        &mut self,
        p: bytes::Bytes,
        tx: &tokio::sync::mpsc::Sender<bytes::Bytes>,
        counters: &SessionCounters,
    ) -> AudioSend {
        use tokio::sync::mpsc::error::TrySendError;
        if !p.is_empty() {
            self.last_alaw_len = p.len();
        }
        let out = if self.pending_silence.is_empty() {
            p
        } else {
            let mut b = bytes::BytesMut::with_capacity(self.pending_silence.len() + p.len());
            b.extend_from_slice(&self.pending_silence);
            b.extend_from_slice(&p);
            b.freeze()
        };
        match tx.try_send(out) {
            Ok(()) => {
                self.pending_silence = bytes::Bytes::new();
                AudioSend::Sent
            }
            Err(TrySendError::Full(_)) => {
                self.add_silence(self.last_alaw_len, counters);
                AudioSend::Full
            }
            Err(TrySendError::Closed(_)) => AudioSend::Closed,
        }
    }
}

fn start_audio(
    stream: &Stream,
    audio: &mut Option<Ffmpeg>,
    audio_started: &mut bool,
    arx: &mut Option<tokio::sync::broadcast::Receiver<AudioPacket>>,
    aff: &mut Option<Ffmpeg>,
    atx: &mut Option<tokio::sync::mpsc::Sender<bytes::Bytes>>,
) -> bool {
    if *audio_started {
        return false;
    }
    let Some(mut ff_audio) = audio.take() else {
        return false;
    };
    *arx = Some(stream.subscribe_audio());
    *atx = ff_audio
        .take_stdin()
        .map(|s| spawn_writer(s, AUDIO_STDIN_CAP));
    *aff = Some(ff_audio);
    *audio_started = true;
    true
}

async fn run(
    mut ff: Ffmpeg,
    stream: Stream,
    audio: Option<Ffmpeg>,
    prep: Arc<Prepared>,
    _release: Release,
    counters: Arc<SessionCounters>,
) {
    let session = hex::encode(&prep.req.session_id[..4]);
    let run_started = Instant::now();
    let (backlog, mut rx) = stream.subscribe();
    let mut audio = audio;
    let mut audio_started = false;
    let mut arx = None;
    let mut aff = None;
    let mut atx = None;
    let mut silencer = AudioSilencer::new();
    let Some(stdin) = ff.take_stdin() else {
        return;
    };
    let nominal = frame_interval(stream.info().map(|i| i.fps));
    let metrics = stream.metrics().clone();
    let mut feed = VideoFeed::new(
        stream.codec(),
        spawn_paced_writer(stdin, VIDEO_QUEUE_CAP, nominal),
        counters.clone(),
        metrics.clone(),
    );
    let mut startup_logged = false;
    let mut warmup_age_ms: Option<u64> = None;
    match startup_plan(stream.codec(), backlog) {
        Startup::Warmup { frames, age } => {
            warmup_age_ms = Some(age.as_millis() as u64);
            tracing::debug!(
                session = %session,
                "session: warm-up {} frames, age {age:?}",
                frames.len()
            );
            for f in &frames {
                match feed.send_catchup(f).await {
                    Ok(FeedStatus::Sent { first: true }) => {
                        if !startup_logged {
                            startup_logged = true;
                            tracing::info!(
                                session = %session,
                                startup_path = "warmup",
                                startup_wait_ms = run_started.elapsed().as_millis() as u64,
                                warmup_age_ms = warmup_age_ms.unwrap_or(0),
                                "session video started"
                            );
                        }
                        if start_audio(
                            &stream,
                            &mut audio,
                            &mut audio_started,
                            &mut arx,
                            &mut aff,
                            &mut atx,
                        ) {
                            tracing::info!(
                                session = %session,
                                audio_start_ms = run_started.elapsed().as_millis() as u64,
                                "session audio started"
                            );
                        }
                    }
                    Ok(_) => {}
                    Err(()) => return,
                }
            }
        }
        Startup::WaitForIdr => {}
    }
    let mut deadline = Instant::now() + RTCP_TIMEOUT;
    let (mut vb, mut ab) = ([0u8; 1500], [0u8; 1500]);
    loop {
        tokio::select! {
            r = rx.recv() => match r {
                Ok(f) => match feed.send(&f, false) {
                    Ok(FeedStatus::Sent { first: true }) => {
                        if !startup_logged {
                            startup_logged = true;
                            tracing::info!(
                                session = %session,
                                startup_path = if warmup_age_ms.is_some() { "warmup" } else { "idr" },
                                startup_wait_ms = run_started.elapsed().as_millis() as u64,
                                warmup_age_ms = warmup_age_ms.unwrap_or(0),
                                "session video started"
                            );
                        }
                        if start_audio(
                            &stream,
                            &mut audio,
                            &mut audio_started,
                            &mut arx,
                            &mut aff,
                            &mut atx,
                        ) {
                            tracing::info!(
                                session = %session,
                                audio_start_ms = run_started.elapsed().as_millis() as u64,
                                "session audio started"
                            );
                        }
                    }
                    Ok(_) => {}
                    Err(()) => {
                        tracing::info!(session = %session, "session: ffmpeg not accepting video");
                        break;
                    }
                },
                Err(RecvError::Lagged(n)) => {
                    tracing::warn!(
                        session = %session,
                        reason = "lagged",
                        n,
                        "session video lagging, resubscribing"
                    );
                    metrics.live_video_lag();
                    rx = stream.subscribe_live();
                    feed.resync();
                }
                Err(RecvError::Closed) => {
                    tracing::info!(session = %session, "session: camera disconnected, ending");
                    break;
                }
            },
            a = async {
                match arx.as_mut() {
                    Some(r) => r.recv().await,
                    None => std::future::pending().await,
                }
            } => match a {
                Ok(p) => {
                    if let Some(tx) = &atx {
                        match silencer.send(p.alaw, tx, &counters) {
                            AudioSend::Sent | AudioSend::Full => {}
                            AudioSend::Closed => arx = None,
                        }
                    }
                }
                Err(RecvError::Lagged(n)) => silencer.lagged(n, &counters),
                Err(RecvError::Closed) => arx = None,
            },
            // If the audio ffmpeg dies, the session continues with video only.
            _ = async {
                match aff.as_mut() {
                    Some(f) => f.wait().await,
                    None => std::future::pending().await,
                }
            } => {
                tracing::warn!(
                    camera = %metrics.name(),
                    session = %session,
                    "session: audio ffmpeg exited, continuing without audio"
                );
                metrics.live_audio_ffmpeg_exit();
                (arx, aff, atx) = (None, None, None);
            }
            _ = ff.wait() => {
                tracing::warn!(camera = %metrics.name(), session = %session, "session: ffmpeg exited");
                metrics.live_ffmpeg_exit();
                break;
            }
            _ = prep.vsock.recv_from(&mut vb) => deadline = Instant::now() + RTCP_TIMEOUT,
            _ = prep.asock.recv_from(&mut ab) => deadline = Instant::now() + RTCP_TIMEOUT,
            _ = tokio::time::sleep_until(deadline) => {
                tracing::info!(
                    camera = %metrics.name(),
                    session = %session,
                    "session: no receiver RTCP for 30 s, ending"
                );
                metrics.live_rtcp_timeout();
                break;
            }
        }
    }
}

mod srtcp;

#[cfg(test)]
mod live_repro;

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::camera::setup_endpoints::parse_request;
    use crate::camera::tiers::tiers_for;
    use crate::media::StreamInfo;

    const FIXTURE: &[u8] = include_bytes!("../../tests/fixtures/setup_endpoints.tlv");

    fn info(w: u16, h: u16) -> StreamInfo {
        StreamInfo {
            width: w,
            height: h,
            fps: 12.0,
            has_audio_alaw: true,
        }
    }

    fn tier(id: u32) -> Tier {
        tiers_for(&info(2560, 1440), &info(640, 360))
            .into_iter()
            .find(|t| t.id == id)
            .unwrap()
    }

    fn joined(t: u32) -> String {
        let ep = parse_request(FIXTURE).unwrap();
        ffmpeg_args(&tier(t), Codec::H265, &ep, 1, HwAccel::None).join(" ")
    }

    fn ssrc_arg(a: &str) -> u32 {
        let mut it = a.split_whitespace();
        let mut found = None;
        while let Some(x) = it.next() {
            if x == "-ssrc" {
                let n: u32 = it.next().expect("missing -ssrc value").parse().unwrap();
                assert!(found.is_none(), "multiple -ssrc in {a}");
                found = Some(n);
            }
        }
        let n = found.expect("missing -ssrc");
        assert!((1..=2147483647).contains(&n), "ssrc {n} out of range");
        n
    }

    #[test]
    fn ssrc_from_random_stays_in_ffmpeg_rtp_range() {
        assert_eq!(ssrc_from_random(0), 1);
        assert_eq!(ssrc_from_random(2), 3);
        assert_eq!(ssrc_from_random(0x8000_0000), 1);
        assert_eq!(ssrc_from_random(0x7fff_ffff), 0x7fff_ffff);
        assert_eq!(ssrc_from_random(0xffff_ffff), 0x7fff_ffff);
        assert_eq!(ssrc_from_random(0x1234_5678), 0x1234_5679);
        for _ in 0..10_000 {
            let (v, a) = new_ssrc_pair();
            assert!((1..=SSRC_MAX).contains(&v), "video ssrc {v}");
            assert!((1..=SSRC_MAX).contains(&a), "audio ssrc {a}");
            assert_ne!(v, a);
        }
    }

    #[test]
    fn ssrc_pair_from_is_distinct_at_min_max() {
        assert_eq!(ssrc_pair_from(0, 0), (1, 2));
        assert_eq!(ssrc_pair_from(0xffff_ffff, 0xffff_ffff), (SSRC_MAX, 1));
        assert_eq!(ssrc_pair_from(10, 12), (11, 13));
    }

    #[tokio::test]
    async fn prepare_with_advertises_bounded_distinct_ssrcs() {
        let (s, _m, _d) = setup();
        for n in 0..64u8 {
            let mut req = parse_request(FIXTURE).unwrap();
            req.session_id = [n; 16];
            req.addr = "127.0.0.1".parse().unwrap();
            let resp = s.prepare_with(req, "127.0.0.1".parse().unwrap()).unwrap();
            let t = Tlv8::parse(&resp).unwrap();
            let v = t.get_u32(6).unwrap().unwrap();
            let a = t.get_u32(7).unwrap().unwrap();
            assert!((1..=SSRC_MAX).contains(&v), "video ssrc {v}");
            assert!((1..=SSRC_MAX).contains(&a), "audio ssrc {a}");
            assert_ne!(v, a);
        }
    }

    #[test]
    fn ffmpeg_args_copy_high() {
        let a = joined(1);
        assert!(a.contains("-c:v copy"));
        assert!(a.contains("-payload_type 99"));
        assert!(a.contains("AES_CM_128_HMAC_SHA1_80"));
        assert!(a.contains("srtp://192.168.50.18:56941?rtcpport=56941&pkt_size=1316"));
        assert!(!a.contains("libx265"));
        ssrc_arg(&a);
    }

    #[test]
    fn ffmpeg_args_medium_transcode() {
        let a = joined(2);
        assert!(a.contains("libx265") && a.contains("scale=1280:720") && a.contains("800k"));
        assert!(a.contains("-fps_mode vfr -enc_time_base 1:90000") && !a.contains("nobuffer"));
        assert!(!a.contains("-c:v copy"));
        ssrc_arg(&a);
    }

    #[test]
    fn ffmpeg_args_audio_input_and_opus() {
        let ep = parse_request(FIXTURE).unwrap();
        let a = joined(1);
        assert!(!a.contains("alaw") && !a.contains("libopus"));
        ssrc_arg(&a);
        let a = audio_ffmpeg_args(&ep, &hsv3_audio(), 2).join(" ");
        assert!(a.contains("-f alaw -ar 8000 -ac 1 -i pipe:0"));
        assert!(a.contains("libopus") && a.contains("-payload_type 110"));
        ssrc_arg(&a);
        let a = audio_ffmpeg_args(&ep, &hsv3_audio(), i32::MAX as u32).join(" ");
        assert_eq!(ssrc_arg(&a), i32::MAX as u32);
    }

    fn hsv3_audio() -> AudioOut {
        AudioOut {
            pt: AUDIO_PT,
            ar: 16000,
            kbps: 24,
            frame_ms: 20,
        }
    }

    fn rtp_frame(idr: bool, key: bool) -> Frame {
        // NAL IDR_W_RADL (19) o TRAIL_R (1)
        let nal = if idr { 0x26 } else { 0x02 };
        Frame {
            pts90k: 0,
            keyframe: key,
            annexb: bytes::Bytes::from(vec![0, 0, 0, 1, nal, 1, 0xAA]),
        }
    }

    fn tagged_frame(idr: bool, keyframe: bool, pts90k: i64, tag: &[u8]) -> Frame {
        let nal = if idr { 0x26 } else { 0x02 };
        let mut annexb = vec![0, 0, 0, 1, nal, 1];
        annexb.extend_from_slice(tag);
        Frame {
            pts90k,
            keyframe,
            annexb: bytes::Bytes::from(annexb),
        }
    }

    type Records = Arc<Mutex<Vec<(Instant, Vec<u8>)>>>;

    fn recorded(records: &Records) -> Vec<(Instant, Vec<u8>)> {
        records.lock().unwrap().clone()
    }

    async fn yield_until(mut cond: impl FnMut() -> bool) {
        for _ in 0..1000 {
            if cond() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("condition not reached");
    }

    async fn wait_until(mut cond: impl FnMut() -> bool) {
        for _ in 0..1000 {
            if cond() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("condition not reached");
    }

    struct RecordWriter {
        records: Records,
    }

    impl tokio::io::AsyncWrite for RecordWriter {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.records
                .lock()
                .unwrap()
                .push((Instant::now(), buf.to_vec()));
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[derive(Clone, Default)]
    struct Gate {
        open: Arc<std::sync::atomic::AtomicBool>,
        blocked: Arc<std::sync::atomic::AtomicBool>,
        waker: Arc<Mutex<Option<std::task::Waker>>>,
    }

    impl Gate {
        fn open(&self) {
            self.open.store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(w) = self.waker.lock().unwrap().take() {
                w.wake();
            }
        }

        fn is_open(&self) -> bool {
            self.open.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn is_blocked(&self) -> bool {
            self.blocked.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    struct GatedWriter {
        records: Records,
        gate: Gate,
    }

    impl tokio::io::AsyncWrite for GatedWriter {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let this = self.get_mut();
            if !this.gate.is_open() {
                *this.gate.waker.lock().unwrap() = Some(cx.waker().clone());
                this.gate
                    .blocked
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                if !this.gate.is_open() {
                    return std::task::Poll::Pending;
                }
            }
            this.records
                .lock()
                .unwrap()
                .push((Instant::now(), buf.to_vec()));
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    struct FailWriter;

    impl tokio::io::AsyncWrite for FailWriter {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "boom",
            )))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn startup_plan_selects_warmup_or_wait() {
        let idr = |pts90k: i64| tagged_frame(true, true, pts90k, b"IDR");
        let backlog = vec![idr(1_000)];
        match startup_plan(Codec::H265, backlog) {
            Startup::Warmup { frames, age } => {
                assert_eq!(frames.len(), 1);
                assert_eq!(age, Duration::ZERO);
            }
            Startup::WaitForIdr => panic!("expected warmup"),
        }
        let backlog = vec![idr(0), idr(22_500)];
        match startup_plan(Codec::H265, backlog) {
            Startup::Warmup { age, .. } => assert_eq!(age, Duration::from_millis(250)),
            Startup::WaitForIdr => panic!("expected warmup at 250 ms"),
        }
        let backlog = vec![idr(0), idr(22_590)];
        assert!(matches!(
            startup_plan(Codec::H265, backlog),
            Startup::WaitForIdr
        ));
        assert!(matches!(
            startup_plan(Codec::H265, vec![]),
            Startup::WaitForIdr
        ));
    }

    #[test]
    fn startup_plan_rejects_non_idr_and_negative_age() {
        let non_idr_h264 = [0, 0, 0, 1, 0x41, 1];
        let cra_h265 = [0, 0, 0, 1, 0x2a, 1];
        let idr_h265 = [0, 0, 0, 1, 0x26, 1];
        let frame = |keyframe: bool, annexb: &[u8], pts90k: i64| Frame {
            pts90k,
            keyframe,
            annexb: bytes::Bytes::from(annexb.to_vec()),
        };
        assert!(matches!(
            startup_plan(
                Codec::H264,
                vec![
                    frame(true, &non_idr_h264, 0),
                    frame(true, &non_idr_h264, 9_000)
                ]
            ),
            Startup::WaitForIdr
        ));
        assert!(matches!(
            startup_plan(
                Codec::H265,
                vec![frame(true, &cra_h265, 0), frame(true, &cra_h265, 9_000)]
            ),
            Startup::WaitForIdr
        ));
        assert!(matches!(
            startup_plan(Codec::H265, vec![frame(false, &idr_h265, 0)]),
            Startup::WaitForIdr
        ));
        assert!(matches!(
            startup_plan(
                Codec::H265,
                vec![frame(true, &idr_h265, 9_000), frame(true, &idr_h265, 0)]
            ),
            Startup::WaitForIdr
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn pacing_schedule_is_monotonic_bounded_and_catches_up() {
        let now = Instant::now();
        let mut sched = PacingSchedule::new(Duration::from_millis(60));
        let dues: Vec<Instant> = (0..8).map(|i| sched.schedule(now, i * 5_400)).collect();
        assert_eq!(dues[0], now);
        for w in dues.windows(2) {
            assert!(w[1] >= w[0], "not monotonic: {dues:?}");
        }
        for due in &dues {
            assert!(*due <= now + VIDEO_MAX_DELAY, "{dues:?}");
        }
        assert_eq!(*dues.last().unwrap(), now + VIDEO_MAX_DELAY);
        let later = now + Duration::from_secs(1);
        assert_eq!(sched.schedule(later, 8 * 5_400), later);
    }

    #[tokio::test(start_paused = true)]
    async fn pacing_schedule_resets_and_falls_back_on_bad_pts() {
        let t0 = Instant::now();
        let mut sched = PacingSchedule::new(Duration::from_millis(40));
        assert_eq!(sched.schedule(t0, 0), t0);
        // Zero delta falls back to nominal.
        assert_eq!(sched.schedule(t0, 0), t0 + Duration::from_millis(40));
        assert_eq!(sched.schedule(t0, -9_000), t0 + Duration::from_millis(80));
        // Tiny positive delta is outside the window around nominal -> nominal.
        assert_eq!(sched.schedule(t0, -8_999), t0 + Duration::from_millis(120));
        // Huge delta is outside the window around nominal -> nominal (horizon not reached).
        assert_eq!(
            sched.schedule(t0, 90_000 * 5),
            t0 + Duration::from_millis(160)
        );
        sched.reset();
        let t1 = t0 + Duration::from_secs(1);
        assert_eq!(sched.schedule(t1, 100), t1);
        assert_eq!(sched.schedule(t1, 100), t1 + Duration::from_millis(40));
        let t2 = Instant::now();
        let mut sched = PacingSchedule::new(Duration::from_millis(40));
        assert_eq!(sched.schedule(t2, 0), t2);
        assert_eq!(sched.schedule(t2, 1), t2 + Duration::from_millis(40));
    }

    #[tokio::test(start_paused = true)]
    async fn pacing_schedule_handles_reordered_pts_without_collapse() {
        let t0 = Instant::now();
        let nominal = Duration::from_millis(40);
        let mut sched = PacingSchedule::new(nominal);
        let deltas = [
            0i64, 7_200, 14_400, -7_200, -3_600, 7_200, 18_000, -7_200, 7_200, -3_600, 7_200,
        ];
        let mut pts = 0i64;
        let mut dues = Vec::new();
        for (i, d) in deltas.into_iter().enumerate() {
            pts += d;
            let now = t0 + nominal * (i as u32);
            dues.push((now, sched.schedule(now, pts)));
        }
        for w in dues.windows(2) {
            assert!(w[1].1 >= w[0].1, "not monotonic: {dues:?}");
            let gap = w[1].1 - w[0].1;
            assert!(gap >= nominal / 2, "burst gap {gap:?}: {dues:?}");
            assert!(gap <= nominal * 2, "collapse gap {gap:?}: {dues:?}");
            assert!(gap >= VIDEO_MIN_STEP, "tiny gap {gap:?}: {dues:?}");
        }
        for (now, due) in &dues {
            assert!(*due >= *now && *due <= *now + VIDEO_MAX_DELAY, "{dues:?}");
        }
    }

    #[test]
    fn frame_interval_uses_stream_fps_and_falls_back() {
        let approx = |d: Duration, ms: f64| {
            assert!(
                (d.as_secs_f64() * 1000.0 - ms).abs() < 0.1,
                "{d:?} vs {ms} ms"
            );
        };
        approx(frame_interval(Some(16.7)), 1000.0 / 16.7);
        approx(frame_interval(Some(25.0)), 40.0);
        assert_eq!(frame_interval(None), DEFAULT_FRAME_INTERVAL);
        assert_eq!(frame_interval(Some(0.0)), DEFAULT_FRAME_INTERVAL);
        assert_eq!(frame_interval(Some(f32::NAN)), DEFAULT_FRAME_INTERVAL);
        assert_eq!(frame_interval(Some(-10.0)), DEFAULT_FRAME_INTERVAL);
        approx(frame_interval(Some(1000.0)), 1000.0 / 60.0);
    }

    #[tokio::test(start_paused = true)]
    async fn warmup_catchup_does_not_delay_live_frames() {
        let records: Records = Arc::default();
        let pacer = spawn_paced_writer_with(
            RecordWriter {
                records: records.clone(),
            },
            VIDEO_QUEUE_CAP,
            DEFAULT_FRAME_INTERVAL,
        );
        let warm_pts = [0i64, 7_200, 14_400, 21_600];
        for (i, pts) in warm_pts.into_iter().enumerate() {
            pacer
                .tx
                .send(PacedFrame {
                    generation: 0,
                    catchup: true,
                    pts90k: pts,
                    annexb: bytes::Bytes::from(format!("W{i}")),
                })
                .await
                .unwrap();
        }
        yield_until(|| records.lock().unwrap().len() == 4).await;
        let warm = recorded(&records);
        let warm_bytes: Vec<&[u8]> = warm.iter().map(|(_, b)| b.as_slice()).collect();
        assert_eq!(warm_bytes, vec![b"W0".as_slice(), b"W1", b"W2", b"W3"]);
        assert!(
            warm[3].0 - warm[0].0 < Duration::from_millis(10),
            "warm-up was paced: {:?}",
            warm.iter().map(|(t, _)| *t - warm[0].0).collect::<Vec<_>>()
        );
        let first_live_at = Instant::now();
        for i in 1..=4i64 {
            let arrival = Instant::now();
            pacer
                .tx
                .send(PacedFrame {
                    generation: 0,
                    catchup: false,
                    pts90k: 21_600 + i * 5_400,
                    annexb: bytes::Bytes::from(format!("L{i}")),
                })
                .await
                .unwrap();
            wait_until(|| records.lock().unwrap().len() == 4 + i as usize).await;
            let rec = recorded(&records);
            let (written_at, bytes) = rec.last().unwrap();
            assert_eq!(bytes.as_slice(), format!("L{i}").as_bytes());
            assert!(*written_at >= arrival);
            assert!(
                *written_at <= arrival + Duration::from_millis(60),
                "live frame {i} delayed by {:?}",
                *written_at - arrival
            );
            if i < 4 {
                tokio::time::sleep(Duration::from_millis(60)).await;
            }
        }
        let last = recorded(&records).last().unwrap().0;
        assert!(
            last - first_live_at <= Duration::from_millis(240),
            "cumulative offset: {:?}",
            last - first_live_at
        );
    }

    #[tokio::test(start_paused = true)]
    async fn spawn_paced_writer_purges_old_generation_after_reset() {
        let records: Records = Arc::default();
        let pacer = spawn_paced_writer_with(
            RecordWriter {
                records: records.clone(),
            },
            VIDEO_QUEUE_CAP,
            DEFAULT_FRAME_INTERVAL,
        );
        pacer
            .tx
            .send(PacedFrame {
                generation: 0,
                catchup: false,
                pts90k: 0,
                annexb: bytes::Bytes::from_static(b"A"),
            })
            .await
            .unwrap();
        wait_until(|| records.lock().unwrap().len() == 1).await;
        pacer
            .tx
            .send(PacedFrame {
                generation: 0,
                catchup: false,
                pts90k: 5_400,
                annexb: bytes::Bytes::from_static(b"B"),
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert_eq!(recorded(&records).len(), 1);
        let reset_at = Instant::now();
        pacer.reset.send_modify(|g| *g += 1);
        pacer
            .tx
            .send(PacedFrame {
                generation: 1,
                catchup: false,
                pts90k: 10_800,
                annexb: bytes::Bytes::from_static(b"C"),
            })
            .await
            .unwrap();
        wait_until(|| records.lock().unwrap().len() == 2).await;
        let rec = recorded(&records);
        assert_eq!(rec[1].1.as_slice(), b"C");
        assert!(rec[1].0 >= reset_at);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let rec = recorded(&records);
        assert_eq!(rec.len(), 2, "{rec:?}");
        assert!(!rec.iter().any(|(_, b)| b.as_slice() == b"B"), "{rec:?}");
        assert!(
            rec.iter()
                .all(|(t, b)| *t < reset_at || b.as_slice() == b"C"),
            "old generation written after reset: {rec:?}"
        );
        pacer
            .tx
            .send(PacedFrame {
                generation: 0,
                catchup: true,
                pts90k: 16_200,
                annexb: bytes::Bytes::from_static(b"D"),
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(!recorded(&records).iter().any(|(_, b)| b.as_slice() == b"D"));
    }

    #[tokio::test]
    async fn spawn_paced_writer_burst_ten_frames_with_slow_write_triggers_resync_bound() {
        let records: Records = Arc::default();
        let gate = Gate::default();
        let pacer = spawn_paced_writer_with(
            GatedWriter {
                records: records.clone(),
                gate: gate.clone(),
            },
            VIDEO_QUEUE_CAP,
            DEFAULT_FRAME_INTERVAL,
        );
        let mut gen_rx = pacer.reset.subscribe();
        let mut feed = VideoFeed::new(Codec::H265, pacer, counters(), CameraMetrics::detached());
        let idr = tagged_frame(true, true, 0, b"IDR");
        let p = tagged_frame(false, false, 5_400, b"P");
        assert_eq!(feed.send(&idr, false), Ok(FeedStatus::Sent { first: true }));
        wait_until(|| gate.is_blocked()).await;
        for _ in 0..8 {
            assert_eq!(feed.send(&p, false), Ok(FeedStatus::Sent { first: false }));
        }
        // 10th frame overflows the channel capacity of 8.
        assert_eq!(feed.send(&p, false), Ok(FeedStatus::Skipped));
        assert!(!feed.synced);
        assert!(gen_rx.has_changed().unwrap());
        assert_eq!(*gen_rx.borrow_and_update(), 1);
        assert_eq!(feed.send(&p, false), Ok(FeedStatus::Skipped));
        gate.open();
        wait_until(|| feed.pacer.tx.capacity() == VIDEO_QUEUE_CAP).await;
        let fresh = tagged_frame(true, true, 90_000, b"NEW");
        assert_eq!(
            feed.send(&fresh, false),
            Ok(FeedStatus::Sent { first: true })
        );
        wait_until(|| {
            records
                .lock()
                .unwrap()
                .iter()
                .any(|(_, b)| b.as_slice() == fresh.annexb.as_ref())
        })
        .await;
        let rec = recorded(&records);
        assert!(rec.iter().any(|(_, b)| b.ends_with(b"IDR")));
        assert!(!rec.iter().any(|(_, b)| b.ends_with(b"P")));
        assert_eq!(feed.pacer.tx.capacity(), VIDEO_QUEUE_CAP);
    }

    #[tokio::test(start_paused = true)]
    async fn spawn_paced_writer_writes_in_order_and_stops_on_write_error() {
        let records: Records = Arc::default();
        let pacer = spawn_paced_writer_with(
            RecordWriter {
                records: records.clone(),
            },
            VIDEO_QUEUE_CAP,
            DEFAULT_FRAME_INTERVAL,
        );
        for (i, b) in [b"AAAA".as_slice(), b"BBBB", b"CCCC"]
            .into_iter()
            .enumerate()
        {
            pacer
                .tx
                .send(PacedFrame {
                    generation: 0,
                    catchup: true,
                    pts90k: i as i64 * 5_400,
                    annexb: bytes::Bytes::copy_from_slice(b),
                })
                .await
                .unwrap();
        }
        yield_until(|| records.lock().unwrap().len() == 3).await;
        let got: Vec<Vec<u8>> = recorded(&records).into_iter().map(|(_, b)| b).collect();
        assert_eq!(
            got,
            vec![b"AAAA".to_vec(), b"BBBB".to_vec(), b"CCCC".to_vec()]
        );
        drop(pacer);

        let pacer = spawn_paced_writer_with(FailWriter, VIDEO_QUEUE_CAP, DEFAULT_FRAME_INTERVAL);
        pacer
            .tx
            .send(PacedFrame {
                generation: 0,
                catchup: true,
                pts90k: 0,
                annexb: bytes::Bytes::from_static(b"Z"),
            })
            .await
            .unwrap();
        yield_until(|| pacer.tx.is_closed()).await;
    }

    #[tokio::test]
    async fn video_feed_overflow_resyncs_with_new_generation() {
        let records: Records = Arc::default();
        let pacer = spawn_paced_writer_with(
            RecordWriter {
                records: records.clone(),
            },
            2,
            DEFAULT_FRAME_INTERVAL,
        );
        let mut gen_rx = pacer.reset.subscribe();
        let mut feed = VideoFeed::new(Codec::H265, pacer, counters(), CameraMetrics::detached());
        let idr = tagged_frame(true, true, 0, b"IDR");
        let p = tagged_frame(false, false, 5_400, b"P");
        assert_eq!(feed.send(&p, false), Ok(FeedStatus::Skipped));
        assert!(!feed.synced);
        assert_eq!(feed.send(&idr, false), Ok(FeedStatus::Sent { first: true }));
        assert_eq!(feed.send(&p, false), Ok(FeedStatus::Sent { first: false }));
        assert_eq!(feed.send(&p, false), Ok(FeedStatus::Skipped));
        assert!(!feed.synced);
        assert!(gen_rx.has_changed().unwrap());
        assert_eq!(*gen_rx.borrow_and_update(), 1);
        assert_eq!(feed.send(&p, false), Ok(FeedStatus::Skipped));
        wait_until(|| feed.pacer.tx.capacity() == 2).await;
        let fresh = tagged_frame(true, true, 10_800, b"NEXT");
        assert_eq!(
            feed.send(&fresh, false),
            Ok(FeedStatus::Sent { first: true })
        );
        wait_until(|| records.lock().unwrap().len() == 1).await;
        let rec = recorded(&records);
        assert_eq!(rec[0].1, fresh.annexb.to_vec());
    }

    #[tokio::test(start_paused = true)]
    async fn video_feed_starts_at_idr_and_accepts_keyframe_after_idr_wait() {
        let records: Records = Arc::default();
        let pacer = spawn_paced_writer_with(
            RecordWriter {
                records: records.clone(),
            },
            VIDEO_QUEUE_CAP,
            DEFAULT_FRAME_INTERVAL,
        );
        let mut feed = VideoFeed::new(Codec::H265, pacer, counters(), CameraMetrics::detached());
        let idr = tagged_frame(true, true, 0, b"IDR");
        let p = tagged_frame(false, false, 5_400, b"P");
        assert_eq!(feed.send(&p, false), Ok(FeedStatus::Skipped));
        tokio::task::yield_now().await;
        assert!(records.lock().unwrap().is_empty());
        assert_eq!(feed.send(&idr, true), Ok(FeedStatus::Sent { first: true }));
        yield_until(|| records.lock().unwrap().len() == 1).await;
        assert_eq!(records.lock().unwrap()[0].1.as_slice(), idr.annexb.as_ref());
        assert_eq!(feed.send(&p, true), Ok(FeedStatus::Sent { first: false }));
        yield_until(|| records.lock().unwrap().len() == 2).await;
        assert_eq!(records.lock().unwrap()[1].1.as_slice(), p.annexb.as_ref());
        feed.resync();
        let cra = Frame {
            pts90k: 10_800,
            keyframe: true,
            annexb: bytes::Bytes::from(vec![0, 0, 0, 1, 0x2a, 1]),
        };
        assert_eq!(feed.send(&cra, false), Ok(FeedStatus::Skipped));
        tokio::time::sleep(IDR_WAIT + Duration::from_millis(1)).await;
        assert_eq!(feed.send(&cra, false), Ok(FeedStatus::Sent { first: true }));
        wait_until(|| records.lock().unwrap().len() == 3).await;
        assert_eq!(records.lock().unwrap()[2].1.as_slice(), cra.annexb.as_ref());
    }

    #[test]
    fn has_idr_detects_nal_types() {
        assert!(Codec::H265.has_idr(&rtp_frame(true, true).annexb));
        assert!(!Codec::H265.has_idr(&rtp_frame(false, false).annexb));
        assert!(Codec::H265.has_idr(&[0, 0, 0, 1, 0x40, 1, 0, 0, 1, 0x28, 1])); // VPS + IDR_N_LP
    }

    /// Fake ffmpeg: consumes stdin and does nothing else.
    fn fake_ffmpeg() -> (tempfile::TempDir, String) {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("ffmpeg");
        std::fs::write(&p, "#!/bin/sh\nexec cat >/dev/null\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        let s = p.to_string_lossy().into_owned();
        (d, s)
    }

    fn setup() -> (Sessions, Stream, tempfile::TempDir) {
        let (d, bin) = fake_ffmpeg();
        let main = Stream::detached();
        let s = Sessions::new(
            main.clone(),
            Stream::detached(),
            tiers_for(&info(2560, 1440), &info(640, 360)),
            HwAccel::None,
        )
        .with_bin(bin);
        (s, main, d)
    }

    #[tokio::test]
    async fn prepare_advertises_connection_local_address() {
        let (s, _m, _d) = setup();
        let conn = ConnAddrs {
            peer: "192.168.50.200:50000".parse().unwrap(),
            local: "192.168.50.109:51830".parse().unwrap(),
        };
        let resp = s
            .prepare(parse_request(FIXTURE).unwrap(), Some(conn))
            .unwrap();
        assert!(
            log_response(&resp)
                .unwrap()
                .starts_with("192.168.50.109 video:")
        );
    }

    fn prep(s: &Sessions, n: u8) -> [u8; 16] {
        let mut r = parse_request(FIXTURE).unwrap();
        r.session_id = [n; 16];
        r.addr = "127.0.0.1".parse().unwrap();
        s.prepare_with(r, "127.0.0.1".parse().unwrap()).unwrap();
        [n; 16]
    }

    fn cmd(id: [u8; 16], tier: u32) -> StartCommand {
        StartCommand {
            session_id: id,
            command: 2,
            video_tier: tier,
            video_ssrc: 1,
            audio_tier: None,
            audio_ssrc: 2,
        }
    }

    #[tokio::test]
    async fn second_medium_is_busy() {
        let (s, _m, _d) = setup();
        let (a, b, c) = (prep(&s, 1), prep(&s, 2), prep(&s, 3));
        assert_eq!(s.start(cmd(a, 2)).await, Status::Success);
        assert_eq!(s.start(cmd(b, 2)).await, Status::Busy);
        // High and Low do not count toward the quota
        assert_eq!(s.start(cmd(c, 1)).await, Status::Success);
        assert_eq!(s.active(), 2);
        assert_eq!(s.end(a).await, Status::Success);
        assert_eq!(s.start(cmd(b, 2)).await, Status::Success);
    }

    fn counters() -> Arc<SessionCounters> {
        Arc::new(SessionCounters::default())
    }

    fn relay_gate(audio: bool) -> FirstVideoRtp {
        let (tx, rx) = tokio::sync::watch::channel(audio);
        if audio {
            FirstVideoRtp::Wait(rx)
        } else {
            FirstVideoRtp::Signal(tx)
        }
    }

    fn relay_prep(vport: u16, aport: u16) -> Arc<Prepared> {
        let mut req = parse_request(FIXTURE).unwrap();
        req.addr = "127.0.0.1".parse().unwrap();
        req.video_port = vport;
        req.audio_port = aport;
        Arc::new(Prepared {
            req,
            vsock: loopback_sock().unwrap(),
            asock: loopback_sock().unwrap(),
            video_ssrc: 1,
            audio_ssrc: 2,
        })
    }

    fn decrypt_sr(sr: &[u8], p: &crate::camera::setup_endpoints::SrtpParams) -> (u64, u32) {
        use aes::Aes128;
        use ctr::Ctr128BE;
        use ctr::cipher::{BlockCipherEncrypt, KeyInit, KeyIvInit, StreamCipher};

        fn kdf(key: &[u8; 16], salt: &[u8; 14], label: u8, out: &mut [u8]) {
            let c = Aes128::new(key.into());
            for (i, chunk) in out.chunks_mut(16).enumerate() {
                let mut iv = [0u8; 16];
                iv[..14].copy_from_slice(salt);
                iv[7] ^= label;
                iv[14..].copy_from_slice(&(i as u16).to_be_bytes());
                let mut b = iv.into();
                c.encrypt_block(&mut b);
                chunk.copy_from_slice(&b[..chunk.len()]);
            }
        }
        let (mut key, mut salt) = ([0u8; 16], [0u8; 14]);
        kdf(&p.key, &p.salt, 3, &mut key);
        kdf(&p.key, &p.salt, 5, &mut salt);
        let ssrc = u32::from_be_bytes(sr[4..8].try_into().unwrap());
        let index = u32::from_be_bytes(sr[44..48].try_into().unwrap()) & 0x7fff_ffff;
        let mut iv = [0u8; 16];
        iv[..14].copy_from_slice(&salt);
        for (i, b) in ssrc.to_be_bytes().iter().enumerate() {
            iv[4 + i] ^= b;
        }
        for (i, b) in index.to_be_bytes().iter().enumerate() {
            iv[10 + i] ^= b;
        }
        let mut plain = sr[8..44].to_vec();
        Ctr128BE::<Aes128>::new((&key).into(), (&iv).into()).apply_keystream(&mut plain);
        let ntp = (u64::from(u32::from_be_bytes(plain[0..4].try_into().unwrap())) << 32)
            | u64::from(u32::from_be_bytes(plain[4..8].try_into().unwrap()));
        let ts = u32::from_be_bytes(plain[8..12].try_into().unwrap());
        (ntp, ts)
    }

    /// The relay sends from the announced port and paces audio at ~20 ms (burst of 8 -> 8
    /// packets spaced out); the first SR goes out immediately after the first RTP packet.
    #[tokio::test]
    async fn relay_sends_from_advertised_port_and_paces_audio() {
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sink.local_addr().unwrap().port();
        let prep = relay_prep(port, port);
        let (local, feed) = (loopback_sock().unwrap(), loopback_sock().unwrap());
        feed.connect(local.local_addr().unwrap()).await.unwrap();
        let task = tokio::spawn(relay(
            local,
            prep.clone(),
            true,
            Instant::now(),
            counters(),
            relay_gate(true),
        ));
        feed.send(&[0x80, 200, 0, 0]).await.unwrap(); // ffmpeg's RTCP: discarded
        for i in 0..8u8 {
            let mut pk = [0u8; 24];
            pk[..4].copy_from_slice(&[0x80, 0xee, 0, i]);
            feed.send(&pk).await.unwrap();
        }
        let (mut buf, mut t, mut sr) = ([0u8; 64], vec![], vec![]);
        for _ in 0..9 {
            let (n, src) = tokio::time::timeout(Duration::from_secs(2), sink.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(src.port(), prep.asock.local_addr().unwrap().port());
            if buf[1] == 200 {
                assert_eq!(n, 58);
                sr.push(Instant::now());
            } else {
                t.push(Instant::now());
            }
        }
        assert_eq!(sr.len(), 1);
        assert!(sr[0] - t[0] < Duration::from_millis(100));
        // 8 RTP packets: from the 6th to the 8th they already go one per 20 ms.
        assert!(
            t[7] - t[2] >= Duration::from_millis(60),
            "{:?}",
            t[7] - t[2]
        );
        task.abort();
    }

    #[tokio::test]
    async fn relay_audio_waits_for_first_video_rtp() {
        let vsink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let asink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let prep = relay_prep(
            vsink.local_addr().unwrap().port(),
            asink.local_addr().unwrap().port(),
        );
        let (vlocal, vfeed) = (loopback_sock().unwrap(), loopback_sock().unwrap());
        vfeed.connect(vlocal.local_addr().unwrap()).await.unwrap();
        let (alocal, afeed) = (loopback_sock().unwrap(), loopback_sock().unwrap());
        afeed.connect(alocal.local_addr().unwrap()).await.unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let c = counters();
        let vt = tokio::spawn(relay(
            vlocal,
            prep.clone(),
            false,
            Instant::now(),
            c.clone(),
            FirstVideoRtp::Signal(tx),
        ));
        let at = tokio::spawn(relay(
            alocal,
            prep.clone(),
            true,
            Instant::now(),
            c.clone(),
            FirstVideoRtp::Wait(rx),
        ));
        for i in 0..6u8 {
            let mut pk = [0u8; 24];
            pk[..4].copy_from_slice(&[0x80, AUDIO_PT, 0, i]);
            afeed.send(&pk).await.unwrap();
        }
        let mut vbuf = [0u8; 64];
        let mut abuf = [0u8; 64];
        assert!(
            tokio::time::timeout(Duration::from_millis(50), asink.recv_from(&mut abuf))
                .await
                .is_err(),
            "audio RTP arrived before video RTP"
        );
        let mut vpk = vec![0u8; 32];
        vpk[..2].copy_from_slice(&[0x80, VIDEO_PT]);
        vfeed.send(&vpk).await.unwrap();
        let first = tokio::time::timeout(Duration::from_millis(200), async {
            tokio::select! {
                r = vsink.recv_from(&mut vbuf) => ("video", r),
                r = asink.recv_from(&mut abuf) => ("audio", r),
            }
        })
        .await
        .unwrap()
        .0;
        assert_eq!(first, "video", "first audio datagram arrived before video");
        assert!(vbuf[1] & 0x7f == VIDEO_PT);
        let (n, src) = tokio::time::timeout(Duration::from_millis(200), asink.recv_from(&mut abuf))
            .await
            .unwrap()
            .unwrap();
        assert!(n >= 12);
        assert_eq!(src.port(), prep.asock.local_addr().unwrap().port());
        assert_eq!(abuf[1] & 0x7f, AUDIO_PT);
        vt.abort();
        at.abort();
    }

    #[tokio::test]
    async fn relay_sends_sr_immediately_after_first_packet_then_periodically() {
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sink.local_addr().unwrap().port();
        let prep = relay_prep(port, port);
        let (local, feed) = (loopback_sock().unwrap(), loopback_sock().unwrap());
        feed.connect(local.local_addr().unwrap()).await.unwrap();
        let c = counters();
        let started = Instant::now();
        let task = tokio::spawn(relay(
            local,
            prep.clone(),
            false,
            started,
            c.clone(),
            relay_gate(false),
        ));
        let pkt = |seq: u16, ts: u32| {
            let mut p = vec![0u8; 32];
            p[..2].copy_from_slice(&[0x80, VIDEO_PT]);
            p[2..4].copy_from_slice(&seq.to_be_bytes());
            p[4..8].copy_from_slice(&ts.to_be_bytes());
            p[8..12].copy_from_slice(&prep.video_ssrc.to_be_bytes());
            p
        };
        feed.send(&pkt(1, 9000)).await.unwrap();
        let mut buf = [0u8; 128];
        let (rtp, sr1) = tokio::time::timeout(Duration::from_millis(100), async {
            let (n1, src1) = sink.recv_from(&mut buf).await.unwrap();
            assert_eq!(src1.port(), prep.vsock.local_addr().unwrap().port());
            assert_eq!(buf[1] & 0x7f, VIDEO_PT);
            assert!(n1 >= 12);
            let (n2, src2) = sink.recv_from(&mut buf).await.unwrap();
            assert_eq!(src2.port(), prep.vsock.local_addr().unwrap().port());
            assert_eq!(n2, 58);
            assert_eq!(buf[1], 200);
            (Instant::now(), (buf[..n2].to_vec(), Instant::now()))
        })
        .await
        .unwrap();
        assert!(sr1.1 - started < Duration::from_millis(100));
        let (ntp1, ts1) = decrypt_sr(&sr1.0, &prep.req.video_srtp);
        assert!((9000..=9000 + 9000).contains(&ts1), "sr ts {ts1}");
        assert!(c.first_rtp_ms().is_some());
        assert_eq!(c.video_sent.load(Ordering::Relaxed), 1);

        tokio::time::sleep(Duration::from_millis(300)).await;
        feed.send(&pkt(2, 18000)).await.unwrap();
        let end = Instant::now() + Duration::from_millis(1200);
        let sr2 = loop {
            let (n, _) = tokio::time::timeout_at(end, sink.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            if buf[1] == 200 {
                assert_eq!(n, 58);
                break (buf[..n].to_vec(), Instant::now());
            }
            assert_eq!(buf[1] & 0x7f, VIDEO_PT);
        };
        let gap = sr2.1 - sr1.1;
        assert!(
            Duration::from_millis(700) <= gap && gap <= Duration::from_millis(1400),
            "second SR gap {gap:?}"
        );
        let (ntp2, ts2) = decrypt_sr(&sr2.0, &prep.req.video_srtp);
        assert!(ntp2 > ntp1, "{ntp1:x} {ntp2:x}");
        assert!(ts2 > 18000, "sr ts {ts2}");
        assert!(rtp <= sr1.1);
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn relay_bounds_audio_queue_and_keeps_latest() {
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sink.local_addr().unwrap().port();
        let prep = relay_prep(port, port);
        let local = loopback_sock().unwrap();
        let feed = StdUdp::bind("127.0.0.1:0").unwrap();
        feed.connect(local.local_addr().unwrap()).unwrap();
        let c = counters();
        let task = tokio::spawn(relay(
            local,
            prep.clone(),
            true,
            Instant::now(),
            c.clone(),
            relay_gate(true),
        ));
        for i in 0..20u16 {
            let mut pk = vec![0u8; 24];
            pk[..4].copy_from_slice(&[0x80, AUDIO_PT, (i >> 8) as u8, i as u8]);
            feed.send(&pk).unwrap();
        }
        yield_until(|| c.relay_dropped.load(Ordering::Relaxed) == 8).await;
        assert_eq!(c.max_queue.load(Ordering::Relaxed), 12);
        let mut seqs = vec![];
        let mut buf = [0u8; 64];
        while seqs.len() < 12 {
            let (_, src) =
                tokio::time::timeout(Duration::from_millis(1000), sink.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(src.port(), prep.asock.local_addr().unwrap().port());
            if buf[1] == 200 {
                continue;
            }
            seqs.push(u16::from_be_bytes([buf[2], buf[3]]));
        }
        assert_eq!(seqs, (8..20u16).collect::<Vec<_>>());
        assert_eq!(c.audio_sent.load(Ordering::Relaxed), 12);
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn relay_bounds_video_queue_and_drops_oldest() {
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sink.local_addr().unwrap().port();
        let prep = relay_prep(port, port);
        let local = loopback_sock().unwrap();
        let feed = StdUdp::bind("127.0.0.1:0").unwrap();
        feed.connect(local.local_addr().unwrap()).unwrap();
        let c = counters();
        let task = tokio::spawn(relay(
            local,
            prep.clone(),
            false,
            Instant::now(),
            c.clone(),
            relay_gate(false),
        ));
        for i in 0..70u16 {
            let mut pk = vec![0u8; 24];
            pk[..4].copy_from_slice(&[0x80, VIDEO_PT, (i >> 8) as u8, i as u8]);
            feed.send(&pk).unwrap();
        }
        yield_until(|| c.relay_dropped.load(Ordering::Relaxed) == 6).await;
        assert_eq!(c.max_queue.load(Ordering::Relaxed), 64);
        let mut seqs = vec![];
        let mut buf = [0u8; 64];
        while seqs.len() < 64 {
            let (_, src) =
                tokio::time::timeout(Duration::from_millis(1000), sink.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(src.port(), prep.vsock.local_addr().unwrap().port());
            if buf[1] == 200 {
                continue;
            }
            seqs.push(u16::from_be_bytes([buf[2], buf[3]]));
        }
        assert_eq!(seqs, (6..70u16).collect::<Vec<_>>());
        assert_eq!(c.video_sent.load(Ordering::Relaxed), 64);
        task.abort();
    }

    #[tokio::test]
    async fn relay_exits_when_local_socket_reports_an_error() {
        let dead = loopback_sock().unwrap();
        let addr = dead.local_addr().unwrap();
        drop(dead);
        let local = loopback_sock().unwrap();
        local.connect(addr).await.unwrap();
        local.send(b"x").await.unwrap();
        let task = tokio::spawn(relay(
            local,
            direct_prep(),
            false,
            Instant::now(),
            counters(),
            relay_gate(false),
        ));
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn push_bounded_drops_oldest_and_keeps_bound() {
        let mut q = std::collections::VecDeque::new();
        assert!(!push_bounded(&mut q, 3, 1));
        assert!(!push_bounded(&mut q, 3, 2));
        assert!(!push_bounded(&mut q, 3, 3));
        assert!(push_bounded(&mut q, 3, 4));
        assert!(push_bounded(&mut q, 3, 5));
        assert_eq!(q.into_iter().collect::<Vec<_>>(), vec![3, 4, 5]);
    }

    #[tokio::test]
    async fn rtp_arrivals_keeps_only_matching_payload_type() {
        let sock = loopback_sock().unwrap();
        let addr = sock.local_addr().unwrap();
        let t0 = Instant::now();
        let task = rtp_arrivals(sock, VIDEO_PT, t0, 1);
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut pkt = vec![0u8; 16];
        pkt[0] = 0x80;
        pkt[1] = VIDEO_PT;
        tx.send_to(&pkt, addr).await.unwrap();
        pkt[1] = AUDIO_PT;
        tx.send_to(&pkt, addr).await.unwrap();
        let got = task.await.unwrap();
        assert_eq!(got.len(), 1);
    }

    #[tokio::test]
    async fn feed_audio_writes_packets_at_paced_interval() {
        let (_d, bin) = fake_ffmpeg();
        let mut ff = Ffmpeg::spawn_bin(&bin, vec![]).unwrap();
        feed_audio(&mut ff, 1).await;
    }

    #[tokio::test]
    async fn end_statuses() {
        let (s, _m, _d) = setup();
        assert_eq!(s.end([9; 16]).await, Status::UnknownSession);
        let a = prep(&s, 1);
        assert_eq!(s.start(cmd([7; 16], 1)).await, Status::UnknownSession);
        assert_eq!(s.start(cmd(a, 99)).await, Status::Error);
        assert_eq!(s.end(a).await, Status::NoSuchStream);
    }

    #[tokio::test(start_paused = true)]
    async fn session_expires_without_rtcp() {
        let (s, _m, _d) = setup();
        let a = prep(&s, 1);
        let b = prep(&s, 2);
        assert_eq!(s.start(cmd(a, 2)).await, Status::Success);
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert_eq!(s.active(), 1);
        tokio::time::sleep(Duration::from_secs(11)).await;
        assert_eq!(s.active(), 0);
        // quota released
        assert_eq!(s.start(cmd(b, 2)).await, Status::Success);
    }

    #[tokio::test(start_paused = true)]
    async fn rtcp_keeps_session_alive() {
        let (s, _m, _d) = setup();
        let a = prep(&s, 1);
        let port = s.state.lock().unwrap().entries[&a]
            .prep
            .vsock
            .local_addr()
            .unwrap()
            .port();
        assert_eq!(s.start(cmd(a, 1)).await, Status::Success);
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_secs(20)).await;
            tx.send_to(b"\x80\xc9\0\x01", ("127.0.0.1", port))
                .await
                .unwrap();
            // Give the session task an epoll round to read the datagram before time jumps again.
            for _ in 0..5 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        assert_eq!(s.active(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn camera_disconnect_ends_sessions() {
        let (s, m, _d) = setup();
        let a = prep(&s, 1);
        assert_eq!(s.start(cmd(a, 1)).await, Status::Success);
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(s.active(), 1);
        m.disconnect();
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(s.active(), 0);
    }

    fn loopback_ep(vport: u16, aport: u16) -> EndpointRequest {
        let mut ep = parse_request(FIXTURE).unwrap();
        ep.addr = "127.0.0.1".parse().unwrap();
        ep.video_port = vport;
        ep.audio_port = aport;
        ep.video_srtp = crate::camera::setup_endpoints::SrtpParams {
            key: [7; 16],
            salt: [9; 14],
        };
        ep.audio_srtp = ep.video_srtp.clone();
        ep
    }

    /// Arrival instants (ms since `t0`) of RTP packets with that payload type.
    fn rtp_arrivals(sock: UdpSocket, pt: u8, t0: Instant, secs: u64) -> JoinHandle<Vec<u128>> {
        tokio::spawn(async move {
            let (mut v, mut buf) = (vec![], [0u8; 2000]);
            let end = t0 + Duration::from_secs(secs);
            while let Ok(Ok(len)) = tokio::time::timeout_at(end, sock.recv(&mut buf)).await {
                if len > 12 && buf[0] >> 6 == 2 && buf[1] & 0x7f == pt {
                    v.push(t0.elapsed().as_millis());
                }
            }
            v
        })
    }

    /// Feeds `secs` s of A-law (20 ms per packet) to the audio ffmpeg, in real time.
    async fn feed_audio(aff: &mut Ffmpeg, secs: u64) {
        let mut tick = tokio::time::interval(Duration::from_millis(20));
        for i in 0..secs * 50 {
            tick.tick().await;
            let pkt: Vec<u8> = (0..160).map(|j| ((i * 7 + j * 13) % 251) as u8).collect();
            aff.write(&pkt).await.unwrap();
        }
    }

    /// Real ffmpeg: HEVC copy video and Opus audio (separate processes) arrive over UDP.
    #[tokio::test]
    #[ignore = "requires ffmpeg"]
    async fn ffmpeg_sends_srtp_over_udp() {
        let _ = tracing_subscriber::fmt().with_test_writer().try_init();
        let vsock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let asock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ep = loopback_ep(
            vsock.local_addr().unwrap().port(),
            asock.local_addr().unwrap().port(),
        );
        let mut ff = Ffmpeg::spawn(ffmpeg_args(
            &tier(1),
            Codec::H265,
            &ep,
            0x1111,
            HwAccel::None,
        ))
        .unwrap();
        let mut aff = Ffmpeg::spawn(audio_ffmpeg_args(&ep, &hsv3_audio(), 0x2222)).unwrap();
        let kf = std::fs::read("tests/fixtures/keyframe_360p.hevc").unwrap();
        let t0 = Instant::now();
        let (v, a) = (
            rtp_arrivals(vsock, VIDEO_PT, t0, 6),
            rtp_arrivals(asock, AUDIO_PT, t0, 6),
        );
        for _ in 0..30 {
            ff.write(&kf).await.unwrap();
            tokio::time::sleep(Duration::from_millis(83)).await;
        }
        feed_audio(&mut aff, 2).await;
        let (v, a) = (v.await.unwrap().len(), a.await.unwrap().len());
        eprintln!("RTP packets received: video(PT99)={v} audio(PT110)={a}");
        assert!(v > 0, "no video packets");
        assert!(a > 0, "no audio packets");
    }

    /// Regression test for the audio cut every 3-4 s: with the video transcoding keyframes in another
    /// process, the Opus audio must not have gaps > 200 ms in 15 s.
    #[tokio::test]
    #[ignore = "requires ffmpeg (15 s)"]
    async fn audio_rtp_has_no_gaps_while_video_transcodes() {
        let vsock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let asock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ep = loopback_ep(
            vsock.local_addr().unwrap().port(),
            asock.local_addr().unwrap().port(),
        );
        let sel = legacy_sel([1; 16], 1280, 720); // scales 360p -> 720p: real x264 load
        let mut ff = Ffmpeg::spawn(legacy_ffmpeg_args(
            &sel,
            Codec::H265,
            &ep,
            0x1111,
            HwAccel::None,
            25.0,
        ))
        .unwrap();
        let mut aff = Ffmpeg::spawn(audio_ffmpeg_args(&ep, &hsv3_audio(), 0x2222)).unwrap();
        let kf = std::fs::read("tests/fixtures/keyframe_360p.hevc").unwrap();
        let t0 = Instant::now();
        let a = rtp_arrivals(asock, AUDIO_PT, t0, 16);
        let _v = rtp_arrivals(vsock, VIDEO_PT, t0, 16);
        let video = tokio::spawn(async move {
            // One keyframe (IDR) every ~83 ms: worst case for decode+encode load.
            for _ in 0..180 {
                if ff.write(&kf).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(83)).await;
            }
            ff
        });
        feed_audio(&mut aff, 15).await;
        let arrivals = a.await.unwrap();
        let _ = video.await;
        // The startup is ignored (first 1.5 s: ffmpeg opens the codec).
        let steady: Vec<_> = arrivals.into_iter().filter(|t| *t > 1500).collect();
        let max_gap = steady
            .windows(2)
            .map(|w| w[1] - w[0])
            .max()
            .unwrap_or(u128::MAX);
        eprintln!("audio packets: {} ; max gap: {max_gap} ms", steady.len());
        assert!(steady.len() > 400, "too little audio: {}", steady.len());
        assert!(max_gap <= 200, "audio gap of {max_gap} ms");
    }

    fn legacy_sel(id: [u8; 16], w: u16, h: u16) -> SelectedConfig {
        use crate::camera::legacy::{AudioSel, VideoSel};
        SelectedConfig {
            session_id: id,
            video: VideoSel {
                width: w,
                height: h,
                fps: 25,
                profile: 1,
                level: 0,
                pt: 99,
                max_kbps: 299,
                mtu: 1378,
            },
            audio: Some(AudioSel {
                pt: 110,
                max_kbps: 24,
                sample_khz: 16,
                frame_ms: 20,
            }),
        }
    }

    #[tokio::test]
    async fn start_legacy_passes_bounded_ssrc_to_ffmpeg() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("args");
        let (_d, bin) = script_bin(&format!(
            "printf '%s\\n' \"$*\" >> '{}'\nexec sleep 5",
            out.display()
        ));
        let sub = Stream::detached_with(info(640, 360), Codec::H265, None);
        let s = Sessions::new(
            Stream::detached(),
            sub,
            tiers_for(&info(2560, 1440), &info(640, 360)),
            HwAccel::None,
        )
        .with_bin(bin);
        let mut req = parse_request(FIXTURE).unwrap();
        req.addr = "127.0.0.1".parse().unwrap();
        let resp = s.prepare_with(req, "127.0.0.1".parse().unwrap()).unwrap();
        let t = Tlv8::parse(&resp).unwrap();
        let id: [u8; 16] = t.get(1).unwrap().try_into().unwrap();
        let announced = [
            t.get_u32(6).unwrap().unwrap(),
            t.get_u32(7).unwrap().unwrap(),
        ];
        assert_eq!(
            s.start_legacy(legacy_sel(id, 640, 360)).await,
            Status::Success
        );
        let end = tokio::time::Instant::now() + Duration::from_secs(2);
        let text = loop {
            let txt = std::fs::read_to_string(&out).unwrap_or_default();
            if txt.lines().count() >= 2 {
                break txt;
            }
            assert!(
                tokio::time::Instant::now() < end,
                "ffmpeg not invoked twice"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        let mut passed = vec![];
        for line in text.lines() {
            passed.push(ssrc_arg(line));
        }
        passed.sort_unstable();
        let mut announced = announced.to_vec();
        announced.sort_unstable();
        assert_eq!(passed, announced);
        assert_ne!(passed[0], passed[1]);
        assert_eq!(s.end(id).await, Status::Success);
    }

    #[tokio::test]
    async fn start_legacy_passes_stream_info_fps_to_args() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("args");
        let (_d, bin) = script_bin(&format!(
            "printf '%s\\n' \"$*\" >> '{}'\nexec sleep 5",
            out.display()
        ));
        let mut si = info(640, 360);
        si.fps = 16.7;
        let sub = Stream::detached_with(si, Codec::H265, None);
        let s = Sessions::new(
            Stream::detached(),
            sub,
            tiers_for(&info(2560, 1440), &info(640, 360)),
            HwAccel::None,
        )
        .with_bin(bin);
        let mut req = parse_request(FIXTURE).unwrap();
        req.addr = "127.0.0.1".parse().unwrap();
        let resp = s.prepare_with(req, "127.0.0.1".parse().unwrap()).unwrap();
        let t = Tlv8::parse(&resp).unwrap();
        let id: [u8; 16] = t.get(1).unwrap().try_into().unwrap();
        assert_eq!(
            s.start_legacy(legacy_sel(id, 640, 360)).await,
            Status::Success
        );
        let end = tokio::time::Instant::now() + Duration::from_secs(2);
        let text = loop {
            let txt = std::fs::read_to_string(&out).unwrap_or_default();
            if txt.lines().any(|l| l.contains("-g 17")) {
                break txt;
            }
            assert!(
                tokio::time::Instant::now() < end,
                "ffmpeg args without -g 17: {txt}"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        let video = text
            .lines()
            .find(|l| l.contains("libx264"))
            .expect("no legacy video args");
        assert!(video.contains("-g 17"), "{video}");
        assert!(!video.contains("-g 50"), "{video}");
        assert!(video.contains("-threads:v 1"), "{video}");
        assert_eq!(s.end(id).await, Status::Success);
    }

    #[tokio::test]
    async fn legacy_start_end_and_shared_medium_quota() {
        let (mut s, _m, _d) = setup();
        s.hw = HwAccel::Vaapi; // 1280x720 only decodes the main with the GPU
        let (a, b, c) = (prep(&s, 1), prep(&s, 2), prep(&s, 3));
        assert_eq!(
            s.start_legacy(legacy_sel([9; 16], 640, 360)).await,
            Status::UnknownSession
        );
        assert_eq!(
            s.start_legacy(legacy_sel(a, 1280, 720)).await,
            Status::Success
        );
        // 1280x720 legacy shares the "medium" quota with the Medium HEVC tier.
        assert_eq!(s.start(cmd(b, 2)).await, Status::Busy);
        assert_eq!(s.start_legacy(legacy_sel(b, 1280, 720)).await, Status::Busy);
        // 640x360 (sub) does not count.
        assert_eq!(
            s.start_legacy(legacy_sel(c, 640, 360)).await,
            Status::Success
        );
        assert_eq!(s.active(), 2);
        assert!(s.is_running(&a) && !s.is_running(&[9; 16]));
        assert_eq!(s.end(a).await, Status::Success);
        assert_eq!(s.active(), 1);
    }

    /// With CPU, 1280x720 comes from the sub (upscale) and does not use the "medium" quota.
    #[tokio::test]
    async fn legacy_720p_without_gpu_uses_sub_and_no_quota() {
        let (s, _m, _d) = setup();
        let (a, b) = (prep(&s, 1), prep(&s, 2));
        assert_eq!(
            s.start_legacy(legacy_sel(a, 1280, 720)).await,
            Status::Success
        );
        assert_eq!(s.start(cmd(b, 2)).await, Status::Success);
    }

    /// H.264 video (libx264) real: the HEVC 360p keyframe comes out as SRTP PT 99 over UDP.
    #[tokio::test]
    #[ignore = "requires ffmpeg"]
    async fn legacy_ffmpeg_sends_h264_srtp_over_udp() {
        let vsock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut ep = parse_request(FIXTURE).unwrap();
        ep.addr = "127.0.0.1".parse().unwrap();
        ep.video_port = vsock.local_addr().unwrap().port();
        ep.video_srtp = crate::camera::setup_endpoints::SrtpParams {
            key: [7; 16],
            salt: [9; 14],
        };
        let sel = legacy_sel([1; 16], 640, 360);
        let args = legacy_ffmpeg_args(&sel, Codec::H265, &ep, 0x1111, HwAccel::None, 25.0);
        let mut ff = Ffmpeg::spawn(args).unwrap();
        let kf = std::fs::read("tests/fixtures/keyframe_360p.hevc").unwrap();
        let rx = tokio::spawn(async move {
            let (mut n, mut buf) = (0, [0u8; 2000]);
            let end = Instant::now() + Duration::from_secs(8);
            while let Ok(Ok(len)) = tokio::time::timeout_at(end, vsock.recv(&mut buf)).await {
                if len > 12 && buf[0] >> 6 == 2 && buf[1] & 0x7f == 99 {
                    n += 1;
                }
            }
            n
        });
        for _ in 0..40 {
            ff.write(&kf).await.unwrap();
            tokio::time::sleep(Duration::from_millis(83)).await;
        }
        let n = rx.await.unwrap();
        eprintln!("H.264 RTP packets (PT99) received: {n}");
        assert!(n > 0, "no H.264 video packets");
    }

    #[test]
    fn audio_url_keeps_port_containing_1316() {
        let mut ep = parse_request(FIXTURE).unwrap();
        ep.audio_port = 51316;
        let a = audio_ffmpeg_args(&ep, &hsv3_audio(), 2);
        assert!(a.contains(&"srtp://192.168.50.18:51316?rtcpport=51316&pkt_size=400".to_string()));
    }

    #[tokio::test]
    async fn caps_total_sessions_at_eight() {
        let (s, _m, _d) = setup();
        let s = s.with_max_sessions(8);
        for n in 1..=8 {
            let id = prep(&s, n);
            assert_eq!(s.start(cmd(id, 1)).await, Status::Success);
        }
        let id = prep(&s, 9);
        assert_eq!(s.start(cmd(id, 1)).await, Status::Busy);
        assert_eq!(s.active(), 8);
    }

    #[tokio::test]
    async fn per_camera_session_cap_rejects_overflow() {
        let (s, _m, _d) = setup();
        let (a, b, c) = (prep(&s, 1), prep(&s, 2), prep(&s, 3));
        assert_eq!(s.start(cmd(a, 1)).await, Status::Success);
        assert_eq!(s.start(cmd(b, 1)).await, Status::Success);
        assert_eq!(s.start(cmd(c, 1)).await, Status::Busy);
        assert_eq!(s.active(), 2);
        assert!(s.is_running(&a) && s.is_running(&b));
    }

    #[tokio::test]
    async fn session_cap_honors_configured_limit() {
        let (s, _m, _d) = setup();
        let s = s.with_max_sessions(1);
        let (a, b) = (prep(&s, 1), prep(&s, 2));
        assert_eq!(s.start(cmd(a, 1)).await, Status::Success);
        assert_eq!(s.start(cmd(b, 1)).await, Status::Busy);
        assert_eq!(s.active(), 1);
        assert!(s.is_running(&a));
    }

    #[test]
    fn start_command_parses() {
        let id = [3u8; 16];
        let t = Tlv8::new()
            .push(1, &id)
            .push_u8(2, 2)
            .push_u32(3, 1)
            .push_u32(4, 0xAABBCCDD)
            .push_u32(5, 1)
            .push_u32(6, 7)
            .encode();
        let c = StartCommand::parse(&t).unwrap();
        assert_eq!((c.command, c.video_tier, c.video_ssrc), (2, 1, 0xAABBCCDD));
        assert_eq!((c.audio_tier, c.audio_ssrc), (Some(1), 7));
    }

    fn init_tracing() {
        use std::sync::OnceLock;
        static ONCE: OnceLock<()> = OnceLock::new();
        ONCE.get_or_init(|| {
            let _ = tracing_subscriber::fmt()
                .with_writer(std::io::sink)
                .with_max_level(tracing::level_filters::LevelFilter::TRACE)
                .try_init();
        });
    }

    fn script_bin(body: &str) -> (tempfile::TempDir, String) {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("ffmpeg");
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        (d, p.to_string_lossy().into_owned())
    }

    fn direct_prep() -> Arc<Prepared> {
        Arc::new(Prepared {
            req: loopback_ep(0, 0),
            vsock: loopback_sock().unwrap(),
            asock: loopback_sock().unwrap(),
            video_ssrc: 1,
            audio_ssrc: 2,
        })
    }

    fn direct_release() -> Release {
        Release {
            state: Arc::new(Mutex::new(State::default())),
            id: [0; 16],
            generation: 0,
            relays: vec![],
            counters: counters(),
            metrics: CameraMetrics::detached(),
        }
    }

    fn audio_packet() -> AudioPacket {
        AudioPacket {
            pts: 0,
            alaw: bytes::Bytes::from_static(b"alaw"),
        }
    }

    async fn wait_file(path: &std::path::Path, min: usize) -> Vec<u8> {
        let end = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if let Ok(b) = std::fs::read(path)
                && b.len() >= min
            {
                return b;
            }
            if tokio::time::Instant::now() >= end {
                panic!("timeout waiting for {}", path.display());
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[test]
    fn status_tlv_without_session_and_ipv6_host() {
        let t = Tlv8::parse(&status_tlv(None, Status::Busy)).unwrap();
        assert!(t.get(1).is_none());
        assert_eq!(t.get_u8(2).unwrap(), Some(Status::Busy as u8));
        let t = Tlv8::parse(&status_tlv(Some(&[1; 16]), Status::Success)).unwrap();
        assert_eq!(t.get(1).unwrap(), [1; 16]);
        assert_eq!(host("::1".parse().unwrap()), "[::1]");
        assert_eq!(host("127.0.0.1".parse().unwrap()), "127.0.0.1");
    }

    #[test]
    fn ffmpeg_args_medium_vaapi() {
        let ep = parse_request(FIXTURE).unwrap();
        let a = ffmpeg_args(&tier(2), Codec::H265, &ep, 1, HwAccel::Vaapi).join(" ");
        assert!(a.contains("hevc_vaapi") && a.contains("/dev/dri/renderD128"));
        assert!(a.contains("format=nv12,hwupload,scale_vaapi=w=1280:h=720"));
        assert!(a.contains("-fps_mode vfr -enc_time_base 1:90000"));
        assert!(!a.contains("libx265") && !a.contains("-c:v copy"));
    }

    #[tokio::test]
    async fn prepare_without_connection_ipv6_and_local_ip() {
        init_tracing();
        let (s, _m, _d) = setup();
        let mut req = parse_request(FIXTURE).unwrap();
        req.addr = "127.0.0.1".parse().unwrap();
        let resp = s.prepare(req, None).unwrap();
        assert!(log_response(&resp).unwrap().starts_with("127.0.0.1 video:"));
        assert!(local_ip_for("::1".parse().unwrap()).unwrap().is_ipv6());

        let mut req = parse_request(FIXTURE).unwrap();
        req.session_id = [8; 16];
        req.addr = "::1".parse().unwrap();
        let resp = s.prepare_with(req, "::1".parse().unwrap()).unwrap();
        let t = Tlv8::parse(&resp).unwrap();
        let a = Tlv8::parse(t.get(3).unwrap()).unwrap();
        assert_eq!(a.get(2).unwrap(), b"::1");
    }

    #[tokio::test]
    async fn prepare_replaces_session_and_restart_aborts_previous_run() {
        init_tracing();
        let (s, _m, _d) = setup();
        let a = prep(&s, 1);
        assert_eq!(s.start(cmd(a, 1)).await, Status::Success);
        assert!(s.is_running(&a));
        // Starting an already-running session restarts it.
        assert_eq!(s.start(cmd(a, 1)).await, Status::Success);
        assert_eq!(s.active(), 1);
        // Setup Endpoints with the same id drops the running session.
        let _ = prep(&s, 1);
        assert_eq!(s.active(), 0);
        assert!(!s.is_running(&a));
        assert_eq!(s.end(a).await, Status::NoSuchStream);
    }

    #[tokio::test]
    async fn launch_fails_when_binary_is_missing() {
        let main = Stream::detached();
        let s = Sessions::new(
            main,
            Stream::detached(),
            tiers_for(&info(2560, 1440), &info(640, 360)),
            HwAccel::None,
        )
        .with_bin("/nonexistent/ffmpeg".into());
        let a = prep(&s, 1);
        assert_eq!(s.start(cmd(a, 1)).await, Status::Error);
        assert_eq!(s.end(a).await, Status::UnknownSession);
        assert_eq!(s.active(), 0);
    }

    #[tokio::test]
    async fn launch_uses_process_ffmpeg_when_no_bin_is_configured() {
        let s = Sessions::new(
            Stream::detached(),
            Stream::detached(),
            tiers_for(&info(2560, 1440), &info(640, 360)),
            HwAccel::None,
        );
        let a = prep(&s, 1);
        let st = s.start(cmd(a, 1)).await;
        assert!(matches!(st, Status::Success | Status::Error));
        let _ = s.end(a).await;
    }

    #[tokio::test]
    async fn launch_with_audio_starts_audio_feed_and_error_is_video_only() {
        init_tracing();
        let (_d, bin) = fake_ffmpeg();
        let main = Stream::detached_with(info(2560, 1440), Codec::H265, None);
        let s = Sessions::new(
            main.clone(),
            Stream::detached(),
            tiers_for(&info(2560, 1440), &info(640, 360)),
            HwAccel::None,
        )
        .with_bin(bin);
        let a = prep(&s, 1);
        let mut c = cmd(a, 1);
        c.audio_tier = Some(1);
        assert_eq!(s.start(c).await, Status::Success);
        assert_eq!(s.active(), 1);
        assert_eq!(s.end(a).await, Status::Success);

        assert!(audio_feed(Err(anyhow::anyhow!("boom"))).is_none());
    }

    #[tokio::test]
    async fn audio_decision_uses_hint_when_info_missing() {
        init_tracing();
        let dir = tempfile::tempdir().unwrap();
        let args_path = dir.path().join("args");
        let (_d, bin) = script_bin(&format!(
            "echo \"$@\" >> '{}'\nexec cat >/dev/null",
            args_path.display()
        ));
        let main =
            Stream::detached_with(info(2560, 1440), Codec::H265, Some(Duration::from_secs(60)));
        assert!(main.info().is_none());
        let s = Sessions::new(
            main.clone(),
            Stream::detached(),
            tiers_for(&info(2560, 1440), &info(640, 360)),
            HwAccel::None,
        )
        .with_bin(bin);
        let a = prep(&s, 1);
        let mut c = cmd(a, 1);
        c.audio_tier = Some(1);
        assert_eq!(s.start(c).await, Status::Success);
        let end = tokio::time::Instant::now() + Duration::from_secs(2);
        let text = loop {
            let text = std::fs::read_to_string(&args_path).unwrap_or_default();
            if text.contains("libopus") {
                break text;
            }
            assert!(
                tokio::time::Instant::now() < end,
                "audio not started: {text}"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        assert!(text.contains("-c:a libopus"), "{text}");
        assert_eq!(s.end(a).await, Status::Success);
    }

    #[tokio::test]
    async fn spawn_writer_forwards_bytes_and_breaks_on_closed_pipe() {
        init_tracing();
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        let (_d, bin) = script_bin(&format!("exec cat > '{}'", out.display()));
        let mut f = Ffmpeg::spawn_bin(&bin, vec![]).unwrap();
        let stdin = f.take_stdin().unwrap();
        let tx = spawn_writer(stdin, 4);
        tx.send(bytes::Bytes::from_static(b"hello")).await.unwrap();
        assert_eq!(wait_file(&out, 5).await, b"hello");
        drop(tx);

        let (_d, bin) = script_bin("exit 0");
        let mut f = Ffmpeg::spawn_bin(&bin, vec![]).unwrap();
        let stdin = f.take_stdin().unwrap();
        f.wait().await;
        let tx = spawn_writer(stdin, 2);
        let _ = tx.send(bytes::Bytes::from_static(b"x")).await;
        let end = tokio::time::Instant::now() + Duration::from_secs(2);
        while !tx.is_closed() {
            assert!(tokio::time::Instant::now() < end, "writer did not stop");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn video_feed_overflow_warns_and_closed_channel_errors() {
        init_tracing();
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let pacer = PacerHandle {
            tx,
            reset: tokio::sync::watch::channel(0).0,
        };
        let mut f = VideoFeed::new(Codec::H265, pacer, counters(), CameraMetrics::detached());
        let idr = rtp_frame(true, true);
        assert_eq!(f.send(&idr, false), Ok(FeedStatus::Sent { first: true }));
        assert!(f.synced);
        assert_eq!(
            f.send(&rtp_frame(false, false), false),
            Ok(FeedStatus::Skipped)
        );
        assert!(!f.synced);
        // Still full while unsynced: resync without warning.
        assert_eq!(f.send(&idr, false), Ok(FeedStatus::Skipped));
        assert!(!f.synced);
        drop(rx);
        assert!(f.send(&idr, false).is_err());
    }

    #[tokio::test]
    async fn run_without_stdin_returns_immediately() {
        let stream = Stream::detached_with(info(640, 360), Codec::H265, None);
        let (_d, bin) = script_bin("exec cat >/dev/null");
        let mut ff = Ffmpeg::spawn_bin(&bin, vec![]).unwrap();
        let _ = ff.take_stdin();
        run(
            ff,
            stream,
            None,
            direct_prep(),
            direct_release(),
            counters(),
        )
        .await;
    }

    #[tokio::test]
    async fn run_audio_starts_only_after_first_video_idr() {
        init_tracing();
        let stream = Stream::detached_with(info(640, 360), Codec::H265, None);
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("audio");
        let (_d1, main_bin) = script_bin("exec cat >/dev/null");
        let (_d2, aud_bin) = script_bin(&format!("exec cat > '{}'", out.display()));
        let main = Ffmpeg::spawn_bin(&main_bin, vec![]).unwrap();
        let audio = Ffmpeg::spawn_bin(&aud_bin, vec![]).unwrap();
        let task = tokio::spawn(run(
            main,
            stream.clone(),
            Some(audio),
            direct_prep(),
            direct_release(),
            counters(),
        ));
        tokio::time::sleep(Duration::from_millis(20)).await;
        for _ in 0..3 {
            stream.push_audio(audio_packet());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(std::fs::read(&out).map_or(true, |b| b.is_empty()));
        assert_eq!(stream.audio_subscriptions(), 0);
        stream.push_frame(rtp_frame(true, true));
        wait_until(|| stream.audio_subscriptions() == 1).await;
        let pkt = bytes::Bytes::from(vec![0x55u8; 32]);
        stream.push_audio(AudioPacket {
            pts: 0,
            alaw: pkt.clone(),
        });
        assert_eq!(wait_file(&out, pkt.len()).await, pkt);
        stream.disconnect();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn run_resync_does_not_restart_audio() {
        init_tracing();
        let stream = Stream::detached_with(info(640, 360), Codec::H265, None);
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("audio");
        let (_d1, main_bin) = script_bin("exec cat >/dev/null");
        let (_d2, aud_bin) = script_bin(&format!("exec cat > '{}'", out.display()));
        let main = Ffmpeg::spawn_bin(&main_bin, vec![]).unwrap();
        let audio = Ffmpeg::spawn_bin(&aud_bin, vec![]).unwrap();
        let c = counters();
        let task = tokio::spawn(run(
            main,
            stream.clone(),
            Some(audio),
            direct_prep(),
            direct_release(),
            c.clone(),
        ));
        stream.push_frame(tagged_frame(true, true, 0, b"IDR1"));
        wait_until(|| stream.audio_subscriptions() == 1).await;
        let a1 = bytes::Bytes::from(vec![0x11u8; 40]);
        stream.push_audio(AudioPacket {
            pts: 0,
            alaw: a1.clone(),
        });
        assert_eq!(wait_file(&out, 40).await, a1);
        for i in 1..=300i64 {
            stream.push_frame(tagged_frame(true, true, i * 3000, b"P"));
        }
        wait_until(|| c.resyncs.load(Ordering::Relaxed) > 0).await;
        stream.push_frame(tagged_frame(true, true, 2_000_000, b"IDR2"));
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(stream.audio_subscriptions(), 1);
        let a2 = bytes::Bytes::from(vec![0x22u8; 50]);
        stream.push_audio(AudioPacket {
            pts: 0,
            alaw: a2.clone(),
        });
        let got = wait_file(&out, 90).await;
        assert_eq!(got, [a1.as_ref(), a2.as_ref()].concat());
        stream.disconnect();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn run_lagged_video_resubscribes_live_without_backlog() {
        init_tracing();
        let stream = Stream::detached_with(info(640, 360), Codec::H265, None);
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        let (_d, bin) = script_bin(&format!("exec cat > '{}'", out.display()));
        let old = tagged_frame(true, true, 0, b"OLD");
        stream.push_frame(old.clone());
        let c = counters();
        let main = Ffmpeg::spawn_bin(&bin, vec![]).unwrap();
        let task = tokio::spawn(run(
            main,
            stream.clone(),
            None,
            direct_prep(),
            direct_release(),
            c.clone(),
        ));
        assert_eq!(wait_file(&out, old.annexb.len()).await, old.annexb);
        for i in 1..=300i64 {
            stream.push_frame(tagged_frame(false, false, i * 3000, b"P"));
        }
        wait_until(|| c.resyncs.load(Ordering::Relaxed) > 0).await;
        let new = tagged_frame(true, true, 2_000_000, b"NEW2");
        stream.push_frame(new.clone());
        let expected = [old.annexb.as_ref(), new.annexb.as_ref()].concat();
        let got = wait_file(&out, expected.len()).await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(std::fs::read(&out).unwrap_or(got), expected);
        assert_eq!(
            expected
                .windows(b"OLD".len())
                .filter(|w| *w == b"OLD")
                .count(),
            1
        );
        stream.disconnect();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn run_audio_lag_inserts_silence_with_exact_length() {
        init_tracing();
        let stream = Stream::detached_audio_cap(info(640, 360), Codec::H265, 4);
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("audio");
        let (_d1, main_bin) = script_bin("exec cat >/dev/null");
        let (_d2, aud_bin) = script_bin(&format!("exec cat > '{}'", out.display()));
        let main = Ffmpeg::spawn_bin(&main_bin, vec![]).unwrap();
        let audio = Ffmpeg::spawn_bin(&aud_bin, vec![]).unwrap();
        let c = counters();
        let task = tokio::spawn(run(
            main,
            stream.clone(),
            Some(audio),
            direct_prep(),
            direct_release(),
            c.clone(),
        ));
        stream.push_frame(rtp_frame(true, true));
        wait_until(|| stream.audio_subscriptions() == 1).await;
        let first = bytes::Bytes::from(vec![0x11u8; 100]);
        stream.push_audio(AudioPacket {
            pts: 0,
            alaw: first.clone(),
        });
        assert_eq!(wait_file(&out, 100).await, first);
        for _ in 0..20 {
            stream.push_audio(AudioPacket {
                pts: 0,
                alaw: bytes::Bytes::from(vec![0x22u8; 100]),
            });
        }
        let expected = [
            first.as_ref(),
            vec![0xD5u8; 16 * 100].as_slice(),
            vec![0x22u8; 4 * 100].as_slice(),
        ]
        .concat();
        assert_eq!(wait_file(&out, expected.len()).await, expected);
        assert_eq!(c.audio_silence_bytes.load(Ordering::Relaxed), 1600);
        stream.disconnect();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();

        let c = SessionCounters::default();
        let mut s = AudioSilencer::new();
        s.lagged(2, &c);
        assert_eq!(s.pending_silence.len(), 320);
        assert!(s.pending_silence.iter().all(|&b| b == 0xD5));
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        assert!(matches!(
            s.send(bytes::Bytes::from(vec![0x33u8; 160]), &tx, &c),
            AudioSend::Sent
        ));
        let out = rx.try_recv().unwrap();
        assert_eq!(out.len(), 480);
        assert!(out[..320].iter().all(|&b| b == 0xD5));
        assert!(out[320..].iter().all(|&b| b == 0x33));
        let c_acc = SessionCounters::default();
        let mut acc = AudioSilencer::new();
        acc.lagged(2, &c_acc);
        acc.lagged(100, &c_acc);
        assert_eq!(acc.pending_silence.len(), MAX_AUDIO_SILENCE_BYTES);
        assert_eq!(
            c_acc.audio_silence_bytes.load(Ordering::Relaxed),
            MAX_AUDIO_SILENCE_BYTES as u64
        );
        acc.lagged(10, &c_acc);
        assert_eq!(acc.pending_silence.len(), MAX_AUDIO_SILENCE_BYTES);
        assert_eq!(
            c_acc.audio_silence_bytes.load(Ordering::Relaxed),
            MAX_AUDIO_SILENCE_BYTES as u64
        );
        s.lagged(100, &c);
        assert_eq!(s.pending_silence.len(), MAX_AUDIO_SILENCE_BYTES);
        assert_eq!(c.audio_silence_bytes.load(Ordering::Relaxed), 8320);

        let (full_tx, _full_rx) = tokio::sync::mpsc::channel(1);
        full_tx.try_send(bytes::Bytes::from_static(b"x")).unwrap();
        let c2 = SessionCounters::default();
        let mut s2 = AudioSilencer::new();
        assert!(matches!(
            s2.send(bytes::Bytes::from(vec![0x44u8; 240]), &full_tx, &c2),
            AudioSend::Full
        ));
        assert_eq!(s2.pending_silence.len(), 240);
        assert_eq!(c2.audio_silence_bytes.load(Ordering::Relaxed), 240);
        let (closed_tx, closed_rx) = tokio::sync::mpsc::channel(1);
        drop(closed_rx);
        let mut s3 = AudioSilencer::new();
        assert!(matches!(
            s3.send(bytes::Bytes::from_static(b"z"), &closed_tx, &c2),
            AudioSend::Closed
        ));
    }

    #[tokio::test]
    async fn run_audio_bridges_packets_and_ends_on_disconnect_or_channel_close() {
        init_tracing();
        let stream = Stream::detached_with(info(640, 360), Codec::H265, None);
        let (_d1, main_bin) = script_bin("exec cat >/dev/null");
        let (_d2, aud_bin) = script_bin("exec cat >/dev/null");
        let main = Ffmpeg::spawn_bin(&main_bin, vec![]).unwrap();
        let audio = Ffmpeg::spawn_bin(&aud_bin, vec![]).unwrap();
        let task = tokio::spawn(run(
            main,
            stream.clone(),
            Some(audio),
            direct_prep(),
            direct_release(),
            counters(),
        ));
        stream.push_frame(rtp_frame(true, true));
        wait_until(|| stream.audio_subscriptions() == 1).await;
        stream.push_audio(audio_packet());
        tokio::time::sleep(Duration::from_millis(30)).await;
        stream.disconnect();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();

        // Closing the audio channel is ignored without ending the video session.
        let stream = Stream::detached_with(info(640, 360), Codec::H265, None);
        let (_d1, main_bin) = script_bin("exec cat >/dev/null");
        let (_d2, aud_bin) = script_bin("exec cat >/dev/null");
        let main = Ffmpeg::spawn_bin(&main_bin, vec![]).unwrap();
        let audio = Ffmpeg::spawn_bin(&aud_bin, vec![]).unwrap();
        let task = tokio::spawn(run(
            main,
            stream.clone(),
            Some(audio),
            direct_prep(),
            direct_release(),
            counters(),
        ));
        stream.push_frame(rtp_frame(true, true));
        wait_until(|| stream.audio_subscriptions() == 1).await;
        stream.push_audio(audio_packet());
        tokio::time::sleep(Duration::from_millis(20)).await;
        stream.close_audio();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!task.is_finished());
        stream.disconnect();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn run_audio_stops_when_ffmpeg_stdin_is_closed_or_process_exits() {
        init_tracing();
        let stream = Stream::detached_with(info(640, 360), Codec::H265, None);
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("closed");
        let (_d1, main_bin) = script_bin("exec cat >/dev/null");
        let (_d2, aud_bin) = script_bin(&format!(
            "exec 0<&-\ntouch '{}'\nexec sleep 5",
            marker.display()
        ));
        let main = Ffmpeg::spawn_bin(&main_bin, vec![]).unwrap();
        let audio = Ffmpeg::spawn_bin(&aud_bin, vec![]).unwrap();
        let task = tokio::spawn(run(
            main,
            stream.clone(),
            Some(audio),
            direct_prep(),
            direct_release(),
            counters(),
        ));
        stream.push_frame(rtp_frame(true, true));
        wait_until(|| stream.audio_subscriptions() == 1).await;
        wait_file(&marker, 0).await;
        stream.push_audio(audio_packet());
        tokio::time::sleep(Duration::from_millis(100)).await;
        stream.push_audio(audio_packet());
        tokio::time::sleep(Duration::from_millis(30)).await;
        stream.disconnect();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();

        // Audio process exit clears the feed and keeps video alive.
        let stream = Stream::detached_with(info(640, 360), Codec::H265, None);
        let (_d1, main_bin) = script_bin("exec cat >/dev/null");
        let (_d2, aud_bin) = script_bin("sleep 0.3");
        let main = Ffmpeg::spawn_bin(&main_bin, vec![]).unwrap();
        let audio = Ffmpeg::spawn_bin(&aud_bin, vec![]).unwrap();
        let task = tokio::spawn(run(
            main,
            stream.clone(),
            Some(audio),
            direct_prep(),
            direct_release(),
            counters(),
        ));
        stream.push_frame(rtp_frame(true, true));
        wait_until(|| stream.audio_subscriptions() == 1).await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(!task.is_finished());
        wait_until(|| stream.audio_receivers() == 0).await;
        stream.push_audio(audio_packet());
        stream.disconnect();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn run_initial_backlog_is_written_to_ffmpeg() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        let (_d, bin) = script_bin(&format!("exec cat > '{}'", out.display()));
        let stream = Stream::detached_with(info(640, 360), Codec::H265, None);
        let f = rtp_frame(true, true);
        stream.push_frame(f.clone());
        let main = Ffmpeg::spawn_bin(&bin, vec![]).unwrap();
        let task = tokio::spawn(run(
            main,
            stream.clone(),
            None,
            direct_prep(),
            direct_release(),
            counters(),
        ));
        let got = wait_file(&out, f.annexb.len()).await;
        assert_eq!(got, f.annexb);
        stream.disconnect();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn run_stale_backlog_waits_for_next_idr() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        let (_d, bin) = script_bin(&format!("exec cat > '{}'", out.display()));
        let stream = Stream::detached_with(info(640, 360), Codec::H265, None);
        stream.push_frame(tagged_frame(true, true, 0, b"OLD"));
        stream.push_frame(tagged_frame(false, false, 29_700, b"P"));
        let main = Ffmpeg::spawn_bin(&bin, vec![]).unwrap();
        let task = tokio::spawn(run(
            main,
            stream.clone(),
            None,
            direct_prep(),
            direct_release(),
            counters(),
        ));
        tokio::time::sleep(Duration::from_millis(20)).await;
        let fresh = tagged_frame(true, true, 90_000, b"NEW");
        stream.push_frame(fresh.clone());
        let got = wait_file(&out, fresh.annexb.len()).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let got = std::fs::read(&out).unwrap_or(got);
        assert_eq!(got, fresh.annexb);
        stream.disconnect();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn run_warmup_backlog_is_sent_from_keyframe() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        let (_d, bin) = script_bin(&format!("exec cat > '{}'", out.display()));
        let stream = Stream::detached_with(info(640, 360), Codec::H265, None);
        let frames = [
            tagged_frame(true, true, 0, b"IDR"),
            tagged_frame(false, false, 5_400, b"P1"),
            tagged_frame(false, false, 10_800, b"P2"),
        ];
        for f in &frames {
            stream.push_frame(f.clone());
        }
        let expected: Vec<u8> = frames.iter().flat_map(|f| f.annexb.to_vec()).collect();
        let main = Ffmpeg::spawn_bin(&bin, vec![]).unwrap();
        let task = tokio::spawn(run(
            main,
            stream.clone(),
            None,
            direct_prep(),
            direct_release(),
            counters(),
        ));
        let got = wait_file(&out, expected.len()).await;
        assert_eq!(got, expected);
        stream.disconnect();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn run_warmup_60fps_backlog_not_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        let (_d, bin) = script_bin(&format!("exec cat > '{}'", out.display()));
        let metrics = crate::metrics::Metrics::new();
        let handle = metrics.camera("front");
        let mut si = info(1280, 720);
        si.fps = 60.0;
        let stream = Stream::detached_with_metrics(si, Codec::H265, None, handle);
        let frames: Vec<Frame> = (0..15)
            .map(|i| {
                let tag = format!("F{i}");
                tagged_frame(i == 0, i == 0, i * 1_500, tag.as_bytes())
            })
            .collect();
        for f in &frames {
            stream.push_frame(f.clone());
        }
        let expected: Vec<u8> = frames.iter().flat_map(|f| f.annexb.to_vec()).collect();
        let c = counters();
        let main = Ffmpeg::spawn_bin(&bin, vec![]).unwrap();
        let task = tokio::spawn(run(
            main,
            stream.clone(),
            None,
            direct_prep(),
            direct_release(),
            c.clone(),
        ));
        let got = wait_file(&out, expected.len()).await;
        assert_eq!(got, expected);
        assert_eq!(c.video_dropped.load(Ordering::Relaxed), 0);
        assert_eq!(c.resyncs.load(Ordering::Relaxed), 0);
        assert_eq!(
            metric_value(
                &metrics,
                r#"frigate_clip_live_video_drops_total{camera="front"}"#
            ),
            Some(0),
            "{}",
            metrics.render()
        );
        stream.disconnect();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn run_video_lag_resubscribes_and_closed_ffmpeg_ends_both_paths() {
        init_tracing();
        // Lagged broadcast resubscribes and keeps streaming.
        let stream = Stream::detached_with(info(640, 360), Codec::H265, None);
        let (_d, bin) = script_bin("exec cat >/dev/null");
        let main = Ffmpeg::spawn_bin(&bin, vec![]).unwrap();
        let task = tokio::spawn(run(
            main,
            stream.clone(),
            None,
            direct_prep(),
            direct_release(),
            counters(),
        ));
        tokio::time::sleep(Duration::from_millis(20)).await;
        for i in 0..300 {
            let mut f = rtp_frame(true, true);
            f.pts90k = i * 3000;
            stream.push_frame(f);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        stream.disconnect();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();

        // A closed ffmpeg pipe drops frames and ends the session.
        let stream = Stream::detached_with(info(640, 360), Codec::H265, None);
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("closed");
        let (_d, bin) = script_bin(&format!(
            "exec 0<&-\ntouch '{}'\nexec sleep 5",
            marker.display()
        ));
        let main = Ffmpeg::spawn_bin(&bin, vec![]).unwrap();
        let task = tokio::spawn(run(
            main,
            stream.clone(),
            None,
            direct_prep(),
            direct_release(),
            counters(),
        ));
        wait_file(&marker, 0).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        stream.push_frame(rtp_frame(true, true));
        tokio::time::sleep(Duration::from_millis(100)).await;
        stream.push_frame(rtp_frame(true, true));
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();

        // A lagged backlog with a dead ffmpeg also returns.
        let stream = Stream::detached_with(info(640, 360), Codec::H265, None);
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("closed");
        let (_d, bin) = script_bin(&format!(
            "exec 0<&-\ntouch '{}'\nexec sleep 5",
            marker.display()
        ));
        let main = Ffmpeg::spawn_bin(&bin, vec![]).unwrap();
        let task = tokio::spawn(run(
            main,
            stream.clone(),
            None,
            direct_prep(),
            direct_release(),
            counters(),
        ));
        wait_file(&marker, 0).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        stream.push_frame(rtp_frame(true, true));
        tokio::time::sleep(Duration::from_millis(100)).await;
        for i in 1..300 {
            let mut f = rtp_frame(true, true);
            f.pts90k = i * 3000;
            stream.push_frame(f);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        stream.push_frame(rtp_frame(true, true));
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    #[should_panic(expected = "timeout waiting for")]
    async fn wait_file_panics_on_timeout() {
        let d = tempfile::tempdir().unwrap();
        let _ = wait_file(&d.path().join("missing"), 1).await;
    }

    #[tokio::test]
    async fn run_ends_when_main_ffmpeg_exits() {
        init_tracing();
        let stream = Stream::detached_with(info(640, 360), Codec::H265, None);
        let (_d, bin) = script_bin("exit 0");
        let main = Ffmpeg::spawn_bin(&bin, vec![]).unwrap();
        let task = tokio::spawn(run(
            main,
            stream,
            None,
            direct_prep(),
            direct_release(),
            counters(),
        ));
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }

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

    #[tokio::test]
    async fn session_counters_logged_on_abort() {
        let cap = Capture::default();
        let sub = tracing_subscriber::fmt()
            .with_writer(cap.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        let _log = tracing::subscriber::set_default(sub);
        let (s, _m, _d) = setup();
        let a = prep(&s, 1);
        assert_eq!(s.start(cmd(a, 1)).await, Status::Success);
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(s.end(a).await, Status::Success);
        wait_until(|| String::from_utf8_lossy(&cap.0.lock().unwrap()).contains("session end"))
            .await;
        let text = String::from_utf8_lossy(&cap.0.lock().unwrap()).into_owned();
        assert_eq!(text.matches("session end").count(), 1, "{text}");
        for field in [
            "video_sent=",
            "video_dropped=",
            "resyncs=",
            "max_queue=",
            "audio_sent=",
            "audio_silence_bytes=",
            "relay_dropped=",
            "first_rtp_ms=",
        ] {
            assert!(text.contains(field), "missing {field} in {text}");
        }
    }

    fn metric_value(metrics: &crate::metrics::Metrics, series: &str) -> Option<u64> {
        let prefix = format!("{series} ");
        metrics
            .render()
            .lines()
            .find_map(|l| l.strip_prefix(&prefix).and_then(|v| v.trim().parse().ok()))
    }

    #[tokio::test]
    async fn busy_start_increments_metric() {
        let (_d, bin) = fake_ffmpeg();
        let metrics = crate::metrics::Metrics::new();
        let handle = metrics.camera("front");
        let s = Sessions::new(
            Stream::detached(),
            Stream::detached(),
            tiers_for(&info(2560, 1440), &info(640, 360)),
            HwAccel::None,
        )
        .with_max_sessions(1)
        .with_bin(bin)
        .with_metrics(handle);
        let a = prep(&s, 1);
        let b = prep(&s, 2);
        assert_eq!(s.start(cmd(a, 1)).await, Status::Success);
        assert_eq!(s.start(cmd(b, 1)).await, Status::Busy);
        assert_eq!(s.end(a).await, Status::Success);
        assert_eq!(s.start(cmd([9; 16], 1)).await, Status::UnknownSession);
        assert_eq!(s.start(cmd(a, 99)).await, Status::Error);
        let text = metrics.render();
        for (result, value) in [("ok", 1), ("busy", 1), ("error", 2)] {
            assert!(
                text.lines().any(|l| l
                    == format!(
                        "frigate_clip_live_starts_total{{camera=\"front\",result=\"{result}\"}} {value}"
                    )),
                "{text}"
            );
        }
        assert!(
            text.lines()
                .any(|l| l
                    == r#"frigate_clip_ffmpeg_spawns_total{camera="front",kind="live_video"} 1"#),
            "{text}"
        );
    }

    #[tokio::test]
    async fn live_session_gauge_tracks_start_end_and_abort() {
        let (_d, bin) = fake_ffmpeg();
        let metrics = crate::metrics::Metrics::new();
        let handle = metrics.camera("front");
        let s = Sessions::new(
            Stream::detached(),
            Stream::detached(),
            tiers_for(&info(2560, 1440), &info(640, 360)),
            HwAccel::None,
        )
        .with_bin(bin)
        .with_metrics(handle);
        let gauge = || metric_value(&metrics, r#"frigate_clip_live_sessions{camera="front"}"#);
        let a = prep(&s, 1);
        assert_eq!(s.start(cmd(a, 1)).await, Status::Success);
        wait_until(|| gauge() == Some(1)).await;
        // Explicit abort through end().
        assert_eq!(s.end(a).await, Status::Success);
        wait_until(|| gauge() == Some(0)).await;
        let b = prep(&s, 2);
        assert_eq!(s.start(cmd(b, 1)).await, Status::Success);
        wait_until(|| gauge() == Some(1)).await;
        // Restarting the same session aborts the previous run then starts a new one.
        assert_eq!(s.start(cmd(b, 1)).await, Status::Success);
        wait_until(|| gauge() == Some(1)).await;
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(gauge(), Some(1));
        // Setup Endpoints with the same id replaces and aborts the running session.
        let _ = prep(&s, 2);
        wait_until(|| gauge() == Some(0)).await;
        let c = prep(&s, 3);
        assert_eq!(s.start(cmd(c, 1)).await, Status::Success);
        wait_until(|| gauge() == Some(1)).await;
        assert_eq!(s.end(c).await, Status::Success);
        wait_until(|| gauge() == Some(0)).await;
    }

    #[tokio::test]
    async fn video_feed_overflow_increments_drops() {
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let pacer = PacerHandle {
            tx,
            reset: tokio::sync::watch::channel(0).0,
        };
        let metrics = crate::metrics::Metrics::new();
        let handle = metrics.camera("front");
        let mut f = VideoFeed::new(Codec::H265, pacer, counters(), handle);
        let idr = rtp_frame(true, true);
        let p = rtp_frame(false, false);
        assert_eq!(f.send(&idr, false), Ok(FeedStatus::Sent { first: true }));
        assert_eq!(f.send(&p, false), Ok(FeedStatus::Skipped));
        assert_eq!(f.send(&p, false), Ok(FeedStatus::Skipped));
        assert_eq!(
            metric_value(
                &metrics,
                r#"frigate_clip_live_video_drops_total{camera="front"}"#
            ),
            Some(2),
            "{}",
            metrics.render()
        );
    }

    #[tokio::test]
    async fn run_lag_and_exit_metrics() {
        init_tracing();
        let metrics = crate::metrics::Metrics::new();
        let handle = metrics.camera("front");
        let stream = Stream::detached_with_metrics(info(640, 360), Codec::H265, None, handle);
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("started");
        let stop = dir.path().join("stop");
        let (_d, bin) = script_bin(&format!(
            "touch '{}'\nwhile [ ! -f '{}' ]; do sleep 0.01; done\nexit 0",
            marker.display(),
            stop.display()
        ));
        let main = Ffmpeg::spawn_bin(&bin, vec![]).unwrap();
        let c = counters();
        let task = tokio::spawn(run(
            main,
            stream.clone(),
            None,
            direct_prep(),
            direct_release(),
            c.clone(),
        ));
        stream.push_frame(rtp_frame(true, true));
        wait_file(&marker, 0).await;
        for i in 1..=300i64 {
            stream.push_frame(tagged_frame(true, true, i * 3000, b"P"));
        }
        wait_until(|| c.resyncs.load(Ordering::Relaxed) > 0).await;
        wait_until(|| {
            metric_value(
                &metrics,
                r#"frigate_clip_live_video_lag_total{camera="front"}"#,
            )
            .is_some_and(|v| v >= 1)
        })
        .await;
        std::fs::write(&stop, b"").unwrap();
        wait_until(|| {
            metric_value(
                &metrics,
                r#"frigate_clip_live_ffmpeg_exit_total{camera="front"}"#,
            ) == Some(1)
        })
        .await;
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn run_audio_exit_and_rtcp_timeout_metrics() {
        init_tracing();
        let metrics = crate::metrics::Metrics::new();
        let handle = metrics.camera("front");
        let stream = Stream::detached_with_metrics(info(640, 360), Codec::H265, None, handle);
        let (_d1, main_bin) = script_bin("exec cat >/dev/null");
        let (_d2, aud_bin) = script_bin("exit 0");
        let main = Ffmpeg::spawn_bin(&main_bin, vec![]).unwrap();
        let audio = Ffmpeg::spawn_bin(&aud_bin, vec![]).unwrap();
        let task = tokio::spawn(run(
            main,
            stream.clone(),
            Some(audio),
            direct_prep(),
            direct_release(),
            counters(),
        ));
        stream.push_frame(rtp_frame(true, true));
        wait_until(|| {
            metric_value(
                &metrics,
                r#"frigate_clip_live_audio_ffmpeg_exit_total{camera="front"}"#,
            ) == Some(1)
        })
        .await;
        assert!(!task.is_finished());
        stream.disconnect();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn session_rtcp_timeout_increments_metric() {
        init_tracing();
        let (_d, bin) = fake_ffmpeg();
        let metrics = crate::metrics::Metrics::new();
        let handle = metrics.camera("front");
        let main = Stream::detached_with_metrics(info(640, 360), Codec::H265, None, handle.clone());
        let s = Sessions::new(
            main,
            Stream::detached(),
            tiers_for(&info(2560, 1440), &info(640, 360)),
            HwAccel::None,
        )
        .with_bin(bin)
        .with_metrics(handle);
        let a = prep(&s, 1);
        assert_eq!(s.start(cmd(a, 1)).await, Status::Success);
        tokio::time::sleep(Duration::from_secs(31)).await;
        wait_until(|| {
            metric_value(
                &metrics,
                r#"frigate_clip_live_rtcp_timeout_total{camera="front"}"#,
            ) == Some(1)
        })
        .await;
        wait_until(|| {
            metric_value(&metrics, r#"frigate_clip_live_sessions{camera="front"}"#) == Some(0)
        })
        .await;
    }
}
