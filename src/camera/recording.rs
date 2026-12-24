//! Classic HomeKit Secure Video (H.264 + AAC-LC in fMP4) over HDS `dataSend`.
//!
//! TLVs 205/206/207/209 per `RecordingManagement.ts` in HAP-NodeJS. Transcoding happens only
//! while a recording is in progress: an ffmpeg reads the HEVC from main (ring backlog + live) and the
//! A-law audio through a FIFO, and writes fMP4 to stdout. Here it is split by boxes (ftyp+moov = init,
//! moof+mdat = fragment) and sent over HDS.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;
use uuid::Uuid;

use crate::hap::model::Accessory;
use crate::hap::tlv8::Tlv8;
use crate::hap::uuids as u;
use crate::hds::{DsValue, HdsConn, HdsServer, Kind, Message, reason};
use crate::media::ffmpeg::Ffmpeg;
use crate::media::ingest::Stream;
use crate::media::{AudioPacket, Codec, Frame};
use crate::metrics::CameraMetrics;

pub const PREBUFFER_MS: u32 = 8000;
pub const FRAGMENT_MS: u32 = 4000;
/// Manual-camera default cap; if the hub does not close the stream, it is marked endOfStream here.
/// Frigate cameras pass `max_clip_secs` through `Recorder::with_max_duration`.
const MAX_DURATION: Duration = Duration::from_secs(180);
const RECORDING_TYPE: &str = "ipcamera.recording";
/// (width, height, fps) advertised in 206.
const RESOLUTIONS: [(u16, u16, u8); 2] = [(1920, 1080, 30), (1280, 720, 30)];
/// 0 = 8 kHz, 1 = 16 kHz, 2 = 24 kHz, 3 = 32, 4 = 44.1, 5 = 48.
const AUDIO_RATES: [u8; 2] = [1, 2];
const X264_PRESET: &str = "superfast";
const X264_THREADS: &str = "1";
const X264_PARAMS: &str = "scenecut=0:rc-lookahead=0:sync-lookahead=0:bframes=0:ref=1:subme=1:me=dia:trellis=0:weightp=0:8x8dct=0:mbtree=0";
const VIDEO_PROBESIZE: &str = "524288";
const VIDEO_ANALYZEDURATION: &str = "0";
const BACKLOG_BURST_MS: u64 = 2000;
const BACKLOG_SPEEDUP: f64 = 2.0;
const MAX_FINISH_DRAIN_MS: u64 = 2000;

/// HAP-NodeJS TLV8 list: items of the same type separated by an empty type-0 TLV.
fn list(mut t: Tlv8, tag: u8, items: &[Vec<u8>]) -> Tlv8 {
    for (i, it) in items.iter().enumerate() {
        if i > 0 {
            t = t.push(0, &[]);
        }
        t = t.push(tag, it);
    }
    t
}

/// Supported Camera Recording Configuration (205): prebuffer, Motion trigger, and fMP4.
pub fn supported_camera_tlv() -> Vec<u8> {
    let container = Tlv8::new()
        .push_u8(1, 0) // fragmented MP4
        .push(2, &Tlv8::new().push(1, &FRAGMENT_MS.to_le_bytes()).encode())
        .encode();
    Tlv8::new()
        .push(1, &PREBUFFER_MS.to_le_bytes())
        .push_u64(2, 1) // bit 0 = Motion
        .push(3, &container)
        .encode()
}

/// Supported Video Recording Configuration (206): H.264 Main/High, levels 3.1/3.2/4.0.
pub fn supported_video_tlv() -> Vec<u8> {
    let params = list(Tlv8::new(), 1, &[vec![1], vec![2]]);
    let params = list(params, 2, &[vec![0], vec![1], vec![2]]).encode();
    let attrs: Vec<Vec<u8>> = RESOLUTIONS
        .iter()
        .map(|&(w, h, fps)| {
            Tlv8::new()
                .push(1, &w.to_le_bytes())
                .push(2, &h.to_le_bytes())
                .push_u8(3, fps)
                .encode()
        })
        .collect();
    let codec = list(Tlv8::new().push_u8(1, 0).push(2, &params), 3, &attrs).encode();
    Tlv8::new().push(1, &codec).encode()
}

/// Supported Audio Recording Configuration (207): AAC-LC mono, VBR, 16/24 kHz.
pub fn supported_audio_tlv() -> Vec<u8> {
    let rates: Vec<Vec<u8>> = AUDIO_RATES.iter().map(|&r| vec![r]).collect();
    let params = list(Tlv8::new().push_u8(1, 1).push_u8(2, 0), 3, &rates).encode();
    let codec = Tlv8::new().push_u8(1, 0).push(2, &params).encode();
    Tlv8::new().push(1, &codec).encode()
}

/// Selected Camera Recording Configuration (209), already parsed.
#[derive(Clone, Debug, PartialEq)]
pub struct Selected {
    pub prebuffer_ms: u32,
    pub fragment_ms: u32,
    pub width: u16,
    pub height: u16,
    pub fps: u8,
    /// 0 = Baseline, 1 = Main, 2 = High.
    pub profile: u8,
    /// 0 = 3.1, 1 = 3.2, 2 = 4.0.
    pub level: u8,
    pub video_kbps: u32,
    pub iframe_ms: u32,
    pub audio_hz: u32,
    pub audio_kbps: u32,
}

impl Default for Selected {
    /// First advertised option; used if the hub has not yet written 209 (e.g. after a restart).
    fn default() -> Self {
        Selected {
            prebuffer_ms: PREBUFFER_MS,
            fragment_ms: FRAGMENT_MS,
            width: RESOLUTIONS[0].0,
            height: RESOLUTIONS[0].1,
            fps: RESOLUTIONS[0].2,
            profile: 2,
            level: 2,
            video_kbps: 2000,
            iframe_ms: FRAGMENT_MS,
            audio_hz: 16_000,
            audio_kbps: 32,
        }
    }
}

impl Selected {
    pub fn parse(raw: &[u8]) -> Result<Selected> {
        let sub = |t: &Tlv8, k: u8, what: &str| -> Result<Tlv8> {
            Tlv8::parse(t.get(k).with_context(|| format!("209 missing {what}"))?)
        };
        let top = Tlv8::parse(raw)?;
        let rec = sub(&top, 1, "recording")?;
        let video = sub(&top, 2, "video")?;
        let audio = sub(&top, 3, "audio")?;
        let container = Tlv8::parse(rec.get(3).context("209 missing container")?)?;
        let cparams = sub(&container, 2, "container params")?;
        let vparams = sub(&video, 2, "video params")?;
        let vattrs = sub(&video, 3, "video attrs")?;
        let aparams = sub(&audio, 2, "audio params")?;
        let num = |t: &Tlv8, k: u8| -> Result<u32> {
            t.get_u32(k)?.with_context(|| format!("missing field {k}"))
        };
        let hz = match num(&aparams, 3)? {
            0 => 8_000,
            1 => 16_000,
            2 => 24_000,
            3 => 32_000,
            4 => 44_100,
            5 => 48_000,
            n => bail!("unknown audio rate {n}"),
        };
        Ok(Selected {
            prebuffer_ms: num(&rec, 1)?,
            fragment_ms: num(&cparams, 1)?,
            width: num(&vattrs, 1)? as u16,
            height: num(&vattrs, 2)? as u16,
            fps: num(&vattrs, 3)? as u8,
            profile: num(&vparams, 1)? as u8,
            level: num(&vparams, 2)? as u8,
            video_kbps: num(&vparams, 3)?,
            iframe_ms: num(&vparams, 4)?,
            audio_hz: hz,
            audio_kbps: num(&aparams, 4).unwrap_or(32),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VideoMode {
    Copy,
    Transcode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AudioMode {
    #[cfg(test)]
    Copy,
    TranscodeAac,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceAudio {
    None,
    Alaw,
    #[cfg(test)]
    Aac {
        rate_hz: u32,
    },
    #[cfg(test)]
    Opus {
        rate_hz: u32,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourcePixelFormat {
    Yuv420p8,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordingPlan {
    pub video: VideoMode,
    pub audio: AudioMode,
}

/// Sample rates advertised in Supported Audio Recording Configuration (207).
#[cfg(test)]
const HKSV_AUDIO_RATES_HZ: [u32; 2] = [16_000, 24_000];

#[cfg(test)]
fn audio_copyable(source_audio: SourceAudio, selected: &Selected) -> bool {
    let (SourceAudio::Aac { rate_hz } | SourceAudio::Opus { rate_hz }) = &source_audio else {
        return false;
    };
    *rate_hz == selected.audio_hz && HKSV_AUDIO_RATES_HZ.contains(rate_hz)
}

fn audio_mode(source_audio: SourceAudio, selected: &Selected) -> AudioMode {
    #[cfg(test)]
    if audio_copyable(source_audio, selected) {
        return AudioMode::Copy;
    }
    let _ = (source_audio, selected);
    AudioMode::TranscodeAac
}

pub fn recording_policy(
    source_codec: Codec,
    source_width: u16,
    source_height: u16,
    source_pixel_format: SourcePixelFormat,
    source_audio: SourceAudio,
    selected: &Selected,
) -> RecordingPlan {
    let video = if source_codec == Codec::H264
        && source_width > 0
        && source_height > 0
        && source_width <= selected.width
        && source_height <= selected.height
        && source_width <= 1920
        && source_height <= 1080
        && source_pixel_format == SourcePixelFormat::Yuv420p8
    {
        VideoMode::Copy
    } else {
        VideoMode::Transcode
    };
    let audio = audio_mode(source_audio, selected);
    RecordingPlan { video, audio }
}

/// ffmpeg arguments: source Annex B via stdin (`fps` fixes the timestamps: the backlog enters more
/// quickly than real time), optional A-law via `audio_fifo`, fMP4 via stdout.
#[cfg(test)]
pub fn ffmpeg_args(
    codec: Codec,
    sel: &Selected,
    fps: f32,
    audio_fifo: Option<&Path>,
) -> Vec<String> {
    build_ffmpeg_args(
        codec,
        sel,
        fps,
        audio_fifo,
        RecordingPlan {
            video: VideoMode::Transcode,
            audio: AudioMode::TranscodeAac,
        },
    )
}

fn audio_args(audio: AudioMode, sel: &Selected) -> Vec<String> {
    #[cfg(test)]
    if audio == AudioMode::Copy {
        return vec!["-c:a".into(), "copy".into()];
    }
    let _ = audio;
    vec![
        "-c:a".into(),
        "aac".into(),
        "-profile:a".into(),
        "aac_low".into(),
        "-ac".into(),
        "1".into(),
        "-ar".into(),
        sel.audio_hz.to_string(),
        "-b:a".into(),
        format!("{}k", sel.audio_kbps.clamp(16, 64)),
    ]
}

pub fn build_ffmpeg_args(
    codec: Codec,
    sel: &Selected,
    fps: f32,
    audio_fifo: Option<&Path>,
    plan: RecordingPlan,
) -> Vec<String> {
    let mut a: Vec<String> = Vec::new();
    let mut add = |xs: &[&str]| a.extend(xs.iter().map(|s| s.to_string()));
    add(&[
        "-probesize",
        VIDEO_PROBESIZE,
        "-analyzeduration",
        VIDEO_ANALYZEDURATION,
    ]);
    add(&[
        "-framerate",
        &format!("{fps:.3}"),
        "-f",
        codec.ffmpeg_fmt(),
        "-i",
        "pipe:0",
    ]);
    if let Some(f) = audio_fifo {
        add(&["-probesize", "32", "-analyzeduration", "0"]);
        add(&["-f", "alaw", "-ar", "8000", "-ac", "1", "-i"]);
        add(&[&f.to_string_lossy()]);
    }
    add(&["-map", "0:v:0"]);
    if audio_fifo.is_some() {
        add(&["-map", "1:a:0"]);
    }
    // H.265 is never copied into HKSV output: anything but H.264 falls back to libx264.
    let video = match (plan.video, codec) {
        (VideoMode::Copy, Codec::H264) => VideoMode::Copy,
        _ => VideoMode::Transcode,
    };
    match video {
        VideoMode::Copy => add(&["-c:v", "copy"]),
        VideoMode::Transcode => {
            let profile = if sel.profile >= 2 { "high" } else { "main" };
            let level = ["3.1", "3.2", "4.0"][usize::from(sel.level.min(2))];
            let kbps = sel.video_kbps.max(500);
            let secs = (sel.iframe_ms.max(1000) as f32 / 1000.0).to_string();
            // Like Scrypted/homebridge-camera-ffmpeg: fps from the chosen config and no B-frames (no ctts nor
            // edit list: the hub is strict about the fMP4 timestamps).
            add(&[
                "-c:v",
                "libx264",
                "-preset",
                X264_PRESET,
                "-tune",
                "zerolatency",
                "-threads:v",
                X264_THREADS,
                "-bf",
                "0",
                "-r",
                &sel.fps.max(1).to_string(),
            ]);
            add(&[
                "-profile:v",
                profile,
                "-level",
                level,
                "-pix_fmt",
                "yuv420p",
            ]);
            add(&["-vf", &format!("scale={}:{}", sel.width, sel.height)]);
            add(&["-b:v", &format!("{kbps}k"), "-maxrate", &format!("{kbps}k")]);
            add(&["-bufsize", &format!("{}k", kbps * 2)]);
            add(&["-force_key_frames", &format!("expr:gte(t,n_forced*{secs})")]);
            add(&["-x264-params", X264_PARAMS, "-forced-idr", "1"]);
        }
    }
    if audio_fifo.is_some() {
        let audio = audio_args(plan.audio, sel);
        add(&audio.iter().map(String::as_str).collect::<Vec<_>>());
    }
    add(&["-movflags", "frag_keyframe+empty_moov+default_base_moof"]);
    add(&["-f", "mp4", "pipe:1"]);
    a
}

fn nal_units(data: &[u8]) -> Vec<&[u8]> {
    let mut starts = Vec::new();
    let mut i = 0;
    while i + 3 <= data.len() {
        if data[i..].starts_with(&[0, 0, 1]) {
            starts.push(i + 3);
            i += 3;
        } else {
            i += 1;
        }
    }
    let mut out = Vec::new();
    for (k, &s) in starts.iter().enumerate() {
        let mut e = starts.get(k + 1).map_or(data.len(), |n| n - 3);
        while e > s && data[e - 1] == 0 {
            e -= 1;
        }
        if e > s {
            out.push(&data[s..e]);
        }
    }
    out
}

fn rbsp(nal: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nal.len());
    let mut zeros = 0u8;
    for &b in nal {
        if zeros >= 2 && b == 3 {
            zeros = 0;
            continue;
        }
        out.push(b);
        zeros = if b == 0 { zeros.saturating_add(1) } else { 0 };
    }
    out
}

struct BitReader<'a> {
    data: &'a [u8],
    bit: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BitReader { data, bit: 0 }
    }

    fn bit(&mut self) -> Option<u8> {
        let byte = *self.data.get(self.bit / 8)?;
        let v = (byte >> (7 - self.bit % 8)) & 1;
        self.bit += 1;
        Some(v)
    }

    fn bits(&mut self, n: u32) -> Option<u32> {
        let mut v = 0;
        for _ in 0..n {
            v = (v << 1) | u32::from(self.bit()?);
        }
        Some(v)
    }

    fn ue(&mut self) -> Option<u32> {
        let mut zeros = 0;
        while self.bit()? == 0 {
            zeros += 1;
            if zeros > 31 {
                return None;
            }
        }
        let rest = self.bits(zeros)?;
        Some(((1u32 << zeros) - 1) + rest)
    }
}

fn sps_is_8bit_420(nal: &[u8]) -> bool {
    let rbsp = rbsp(nal);
    let Some(payload) = rbsp.get(1..) else {
        return false;
    };
    let mut r = BitReader::new(payload);
    let (Some(profile_idc), Some(_), Some(_), Some(_)) = (r.bits(8), r.bits(8), r.bits(8), r.ue())
    else {
        return false;
    };
    match profile_idc {
        // Baseline, main and extended profiles are 8-bit 4:2:0 only.
        66 | 77 | 88 => true,
        100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135 => {
            let Some(chroma_format_idc) = r.ue() else {
                return false;
            };
            if chroma_format_idc == 3 && r.bit().is_none() {
                return false;
            }
            let (Some(luma), Some(chroma), Some(_), Some(scaling)) =
                (r.ue(), r.ue(), r.bit(), r.bit())
            else {
                return false;
            };
            chroma_format_idc == 1 && luma == 0 && chroma == 0 && scaling == 0
        }
        _ => false,
    }
}

/// Confirms 8-bit 4:2:0 from the H.264 SPS in an Annex B access unit; anything doubtful is rejected.
pub fn h264_pixel_format(annexb: &[u8]) -> SourcePixelFormat {
    let Some(sps) = nal_units(annexb).into_iter().find(|n| n[0] & 0x1f == 7) else {
        return SourcePixelFormat::Other;
    };
    if sps_is_8bit_420(sps) {
        SourcePixelFormat::Yuv420p8
    } else {
        SourcePixelFormat::Other
    }
}

#[derive(Debug, PartialEq)]
pub enum Segment {
    /// ftyp + moov.
    Init(Vec<u8>),
    /// moof + mdat.
    Fragment(Vec<u8>),
}

/// Splits ffmpeg's fMP4 output into init and fragments by walking the top-level boxes.
#[derive(Default)]
pub struct Mp4Splitter {
    buf: Vec<u8>,
    init: Vec<u8>,
    frag: Vec<u8>,
}

impl Mp4Splitter {
    pub fn push(&mut self, data: &[u8]) -> Vec<Segment> {
        self.buf.extend_from_slice(data);
        let buf = std::mem::take(&mut self.buf);
        let (mut out, mut pos) = (Vec::new(), 0);
        while let Some(b) = buf.get(pos..).filter(|b| b.len() >= 8) {
            let (mut size, mut hdr) = (u32::from_be_bytes(b[..4].try_into().unwrap()) as usize, 8);
            if size == 1 {
                let Some(l) = b.get(8..16) else { break };
                size = u64::from_be_bytes(l.try_into().unwrap()) as usize;
                hdr = 16;
            }
            if size < hdr {
                return out; // corrupt (or size 0 = until EOF, which ffmpeg does not emit): discarded
            }
            if b.len() < size {
                break;
            }
            let bx = &b[..size];
            match &b[4..8] {
                b"ftyp" => self.init = bx.to_vec(),
                b"moov" => {
                    self.init.extend_from_slice(bx);
                    out.push(Segment::Init(std::mem::take(&mut self.init)));
                }
                b"moof" => self.frag = bx.to_vec(),
                b"mdat" if !self.frag.is_empty() => {
                    self.frag.extend_from_slice(bx);
                    out.push(Segment::Fragment(std::mem::take(&mut self.frag)));
                }
                _ => {}
            }
            pos += size;
        }
        self.buf = buf[pos..].to_vec();
        out
    }
}

/// An A-law FIFO (ffmpeg reads it as a second input). Removed on drop.
struct Fifo(PathBuf);

impl Fifo {
    fn new() -> Result<Fifo> {
        Self::new_at(std::env::temp_dir().join(format!(
            "frigate-clip-rec-{}-{:08x}.fifo",
            std::process::id(),
            rand::random::<u32>()
        )))
    }

    fn new_at(p: PathBuf) -> Result<Fifo> {
        let c = std::ffi::CString::new(p.to_string_lossy().as_bytes())?;
        // SAFETY: `c` is a valid C string and lives for the duration of the call.
        if unsafe { libc::mkfifo(c.as_ptr(), 0o600) } != 0 {
            return Err(std::io::Error::last_os_error()).context("mkfifo");
        }
        Ok(Fifo(p))
    }
}

impl Drop for Fifo {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A-law silence (0xD5) to align the audio, which only exists from the open, with the end of the
/// video backlog.
const ALAW_SILENCE: u8 = 0xD5;

async fn pump_audio(
    mut arx: tokio::sync::broadcast::Receiver<AudioPacket>,
    mut tx: tokio::net::unix::pipe::Sender,
    silence: usize,
) -> Result<()> {
    tx.write_all(&vec![ALAW_SILENCE; silence]).await?;
    loop {
        match arx.recv().await {
            Ok(p) => tx.write_all(&p.alaw).await?,
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
            Err(_) => return anyhow::Ok(()),
        }
    }
}

struct VideoDeadline {
    t0: Instant,
    first_pts: i64,
}

impl VideoDeadline {
    fn new(t0: Instant, first_pts: i64) -> Self {
        VideoDeadline { t0, first_pts }
    }

    fn deadline(&self, pts90k: i64) -> Instant {
        let elapsed_ms = ((pts90k - self.first_pts).max(0) / 90) as u64;
        let paced_ms = (((elapsed_ms.saturating_sub(BACKLOG_BURST_MS)) as f64) / BACKLOG_SPEEDUP)
            .round() as u64;
        self.t0 + Duration::from_millis(paced_ms)
    }
}

async fn pump_video<W: AsyncWrite + Unpin>(
    writer: &mut W,
    backlog: Vec<Frame>,
    mut vrx: tokio::sync::broadcast::Receiver<Frame>,
    main: Stream,
    mut stop: oneshot::Receiver<()>,
    metrics: CameraMetrics,
) -> Result<()> {
    use tokio::sync::broadcast::error::RecvError;
    let mut video_q: VecDeque<(Instant, Bytes)> = VecDeque::new();
    let mut timeline: Option<VideoDeadline> = None;
    let span_ms = backlog
        .first()
        .zip(backlog.last())
        .map_or(0, |(a, b)| (b.pts90k - a.pts90k).max(0) / 90);
    tracing::info!(
        frames = backlog.len(),
        span_ms,
        burst_ms = BACKLOG_BURST_MS,
        speedup = BACKLOG_SPEEDUP,
        "recording: backlog"
    );
    for f in backlog {
        let due = timeline
            .get_or_insert_with(|| VideoDeadline::new(Instant::now(), f.pts90k))
            .deadline(f.pts90k);
        video_q.push_back((due, f.annexb));
    }
    let mut skipped: u64 = 0;
    loop {
        while let Some((due, data)) = video_q.pop_front() {
            if due > Instant::now() {
                video_q.push_front((due, data));
                break;
            }
            writer.write_all(&data).await?;
        }
        let next = video_q.front().map(|(due, _)| *due);
        let event = tokio::select! {
            _ = &mut stop => None,
            r = vrx.recv() => Some(r),
            _ = async {
                match next {
                    Some(due) => tokio::time::sleep_until(due).await,
                    None => std::future::pending::<()>().await,
                }
            } => continue,
        };
        match event {
            None => break,
            Some(Ok(f)) => {
                let due = timeline
                    .get_or_insert_with(|| VideoDeadline::new(Instant::now(), f.pts90k))
                    .deadline(f.pts90k);
                video_q.push_back((due, f.annexb));
            }
            Some(Err(RecvError::Lagged(n))) => {
                skipped += n;
                metrics.recording_video_lag(n);
                tracing::warn!(
                    camera = %metrics.name(),
                    skipped,
                    "recording: video lagging ({n} frames), skipping to last keyframe"
                );
                let (b, r) = main.subscribe();
                vrx = r;
                video_q.clear();
                // Anchor on the newest recovered frame so following live frames stay due now.
                timeline = b
                    .last()
                    .map(|f| VideoDeadline::new(Instant::now(), f.pts90k));
                for f in &b {
                    writer.write_all(&f.annexb).await?;
                }
            }
            Some(Err(RecvError::Closed)) => {
                writer.shutdown().await?;
                return anyhow::Ok(());
            }
        }
    }
    let drain_span =
        Duration::from_millis(((MAX_FINISH_DRAIN_MS as f64) / BACKLOG_SPEEDUP).round() as u64);
    let cutoff = video_q.front().map(|(due, _)| *due + drain_span);
    let mut dropped = 0usize;
    while let Some((due, data)) = video_q.pop_front() {
        if cutoff.is_some_and(|limit| due > limit) {
            dropped = 1 + video_q.len();
            break;
        }
        writer.write_all(&data).await?;
    }
    if dropped > 0 {
        tracing::warn!("recording: dropped {dropped} queued frames after finish drain cap");
    }
    writer.shutdown().await?;
    anyhow::Ok(())
}

async fn stop_video(stop: oneshot::Sender<()>, mut video: tokio::task::JoinHandle<Result<()>>) {
    let _ = stop.send(());
    if tokio::time::timeout(Duration::from_secs(2), &mut video)
        .await
        .is_err()
    {
        tracing::warn!("recording: video pump did not stop in time");
        video.abort();
    }
}

async fn read_segments<R: AsyncRead + Unpin>(mut stdout: R, seg_tx: mpsc::Sender<Segment>) {
    let (mut sp, mut buf) = (Mp4Splitter::default(), vec![0u8; 64 * 1024]);
    while let Ok(n) = stdout.read(&mut buf).await {
        if n == 0 {
            break;
        }
        for s in sp.push(&buf[..n]) {
            if seg_tx.send(s).await.is_err() {
                return;
            }
        }
    }
}

/// Serves a camera's HDS connections and records when the hub opens `dataSend`.
pub struct Recorder {
    pub main: Stream,
    pub motion: watch::Receiver<bool>,
    pub accessory: Arc<RwLock<Accessory>>,
    pub bin: Option<String>,
    pub max_duration: Duration,
    metrics: CameraMetrics,
    busy: AtomicBool,
    retry: Mutex<RetryGate>,
    #[cfg(test)]
    fifo_dir: Option<PathBuf>,
}

struct BusyGuard<'a>(&'a AtomicBool);

impl Drop for BusyGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

struct ActiveRecording(CameraMetrics);

impl Drop for ActiveRecording {
    fn drop(&mut self) {
        self.0.recording_active(false);
    }
}

/// After an early ffmpeg exit, refuses opens until motion changes (false→true) again.
struct RetryGate {
    failed: bool,
    rx: watch::Receiver<bool>,
}

impl RetryGate {
    fn fail(&mut self) {
        let _ = self.rx.borrow_and_update();
        self.failed = true;
    }

    fn allows_open(&mut self) -> bool {
        if !self.failed {
            return true;
        }
        if !matches!(self.rx.has_changed(), Ok(true)) {
            return false;
        }
        if *self.rx.borrow_and_update() {
            self.failed = false;
            true
        } else {
            false
        }
    }
}

impl Recorder {
    // Kept for tests and non-metric callers; delegates with detached metrics.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn new(
        main: Stream,
        motion: watch::Receiver<bool>,
        accessory: Arc<RwLock<Accessory>>,
    ) -> Arc<Recorder> {
        Self::new_with_metrics(main, motion, accessory, CameraMetrics::detached())
    }

    pub fn new_with_metrics(
        main: Stream,
        motion: watch::Receiver<bool>,
        accessory: Arc<RwLock<Accessory>>,
        metrics: CameraMetrics,
    ) -> Arc<Recorder> {
        Self::with_max_duration_and_metrics(main, motion, accessory, MAX_DURATION, metrics)
    }

    // Kept for tests and callers of the previous API; delegates with detached metrics.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn with_max_duration(
        main: Stream,
        motion: watch::Receiver<bool>,
        accessory: Arc<RwLock<Accessory>>,
        max_duration: Duration,
    ) -> Arc<Recorder> {
        Self::with_max_duration_and_metrics(
            main,
            motion,
            accessory,
            max_duration,
            CameraMetrics::detached(),
        )
    }

    pub fn with_max_duration_and_metrics(
        main: Stream,
        motion: watch::Receiver<bool>,
        accessory: Arc<RwLock<Accessory>>,
        max_duration: Duration,
        metrics: CameraMetrics,
    ) -> Arc<Recorder> {
        let retry = RetryGate {
            failed: false,
            rx: motion.clone(),
        };
        Arc::new(Recorder {
            main,
            motion,
            accessory,
            bin: None,
            max_duration,
            metrics,
            busy: AtomicBool::new(false),
            retry: Mutex::new(retry),
            #[cfg(test)]
            fifo_dir: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn main_is(&self, stream: &Stream) -> bool {
        self.main.ptr_eq(stream)
    }

    #[cfg(test)]
    pub(crate) fn metrics(&self) -> &CameraMetrics {
        &self.metrics
    }

    #[cfg(test)]
    pub(crate) fn max_duration(&self) -> Duration {
        self.max_duration
    }

    /// Takes the HDS server's connections (once) and serves them.
    pub fn start(self: &Arc<Self>, hds: &HdsServer) {
        let Some(rx) = hds.connections() else {
            return;
        };
        tokio::spawn(self.clone().serve_connections(rx));
    }

    async fn serve_connections<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        self: Arc<Self>,
        mut rx: mpsc::Receiver<HdsConn<S>>,
    ) {
        while let Some(conn) = rx.recv().await {
            tokio::spawn(self.clone().handle_conn(conn));
        }
    }

    fn value(&self, svc: Uuid, ch: Uuid) -> Option<Value> {
        let acc = self.accessory.read().unwrap();
        acc.services
            .iter()
            .filter(|s| s.ty == svc)
            .flat_map(|s| &s.chars)
            .find(|c| c.ty == ch)
            .map(|c| c.value.clone())
    }

    fn flag(&self, svc: Uuid, ch: Uuid) -> bool {
        self.value(svc, ch).is_some_and(|v| {
            v.as_bool()
                .unwrap_or_else(|| v.as_u64().is_some_and(|n| n != 0))
        })
    }

    fn selected(&self) -> Selected {
        self.value(
            u::CAMERA_EVENT_RECORDING_MANAGEMENT,
            u::SELECTED_CAMERA_RECORDING_CONFIG,
        )
        .and_then(|v| B64.decode(v.as_str()?).ok())
        .and_then(|raw| match Selected::parse(&raw) {
            Ok(s) => Some(s),
            Err(e) if !raw.is_empty() => {
                tracing::warn!("recording: invalid 209 ({e:#}), using default config");
                None
            }
            Err(_) => None,
        })
        .unwrap_or_default()
    }

    /// Frames to transcode on open: starting from the keyframe that covers `prebuffer_ms`.
    fn backlog(&self, sel: &Selected) -> (Vec<Frame>, tokio::sync::broadcast::Receiver<Frame>) {
        self.main
            .subscribe_back(i64::from(sel.prebuffer_ms.min(PREBUFFER_MS)) * 90)
    }

    pub async fn handle_conn<S: AsyncRead + AsyncWrite + Unpin>(
        self: Arc<Self>,
        mut conn: HdsConn<S>,
    ) {
        while let Ok(msg) = conn.next_message().await {
            let line = format!(
                "HDS hub -> {:?} {}/{} id={:?} body={:?}{}",
                msg.kind,
                msg.protocol,
                msg.topic,
                msg.id,
                msg.body,
                reason_note(&msg)
            );
            tracing::info!("{line}");
            let Some(req) = msg.as_data_send_open() else {
                continue;
            };
            if req.type_ != RECORDING_TYPE || req.target != "controller" {
                if conn
                    .reject_open(&req, reason::UNEXPECTED_FAILURE)
                    .await
                    .is_err()
                {
                    return;
                }
                continue;
            }
            if self.busy.swap(true, Ordering::AcqRel) {
                self.metrics.recording_rejected("busy");
                tracing::info!("recording: one already in progress, rejecting open");
                if conn.reject_open(&req, reason::BUSY).await.is_err() {
                    return;
                }
                continue;
            }
            let guard = BusyGuard(&self.busy);
            // ponytail: Active (204) is not required: after a restart it goes back to 0 and the hub does not always
            // rewrite it; if it opens a dataSend, recording is enabled.
            let active = self.flag(u::CAMERA_OPERATING_MODE, u::HOMEKIT_CAMERA_ACTIVE);
            let motion = *self.motion.borrow();
            let retry_ok = self.retry.lock().unwrap().allows_open();
            let rejection = if !active {
                Some("inactive")
            } else if !motion {
                Some("no_motion")
            } else if !retry_ok {
                Some("retry")
            } else {
                None
            };
            if let Some(reason_key) = rejection {
                self.metrics.recording_rejected(reason_key);
                let note = format!(
                    "recording: open rejected (NOT_ALLOWED) active={active} motion={motion} retry_ok={retry_ok}"
                );
                tracing::info!("{note}");
                drop(guard);
                if conn.reject_open(&req, reason::NOT_ALLOWED).await.is_err() {
                    return;
                }
                continue;
            }
            if conn.accept_open(&req).await.is_err() {
                return;
            }
            tracing::info!(reason = ?req.reason, "recording: dataSend open");
            self.metrics.recording_started();
            self.metrics.recording_active(true);
            let _active = ActiveRecording(self.metrics.clone());
            match self.record(&mut conn, req.stream_id).await {
                Ok(()) => tracing::info!("recording: finished"),
                Err(e) => {
                    tracing::warn!("recording: {e:#}");
                    let _ = conn
                        .send_close(req.stream_id, reason::UNEXPECTED_FAILURE)
                        .await;
                }
            }
            drop(guard);
        }
    }

    async fn record<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        conn: &mut HdsConn<S>,
        sid: i64,
    ) -> Result<()> {
        match self.record_inner(conn, sid).await {
            Ok(reason) => {
                self.metrics.recording_finished(reason);
                Ok(())
            }
            Err(e) => {
                self.metrics.recording_finished("error");
                Err(e)
            }
        }
    }

    async fn record_inner<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        conn: &mut HdsConn<S>,
        sid: i64,
    ) -> Result<&'static str> {
        let t0 = Instant::now();
        let sel = self.selected();
        tracing::info!("recording: effective 209 {sel:?}");
        let info = self.main.info();
        let codec = self.main.codec();
        let fps = info.as_ref().map_or(25.0, |i| i.fps.clamp(5.0, 60.0));
        let has_audio_alaw =
            info.as_ref().is_some_and(|i| i.has_audio_alaw) || self.main.audio_alaw_hint();
        let source_audio = if has_audio_alaw {
            SourceAudio::Alaw
        } else {
            SourceAudio::None
        };
        let want_audio = self.flag(
            u::CAMERA_EVENT_RECORDING_MANAGEMENT,
            u::RECORDING_AUDIO_ACTIVE,
        ) && has_audio_alaw;
        let pixel_format = self
            .main
            .latest_keyframe()
            .map_or(SourcePixelFormat::Other, |f| {
                if codec == Codec::H264 {
                    h264_pixel_format(&f.annexb)
                } else {
                    SourcePixelFormat::Other
                }
            });
        let (source_width, source_height) = info.as_ref().map_or((0, 0), |i| (i.width, i.height));
        let plan = recording_policy(
            codec,
            source_width,
            source_height,
            pixel_format,
            source_audio,
            &sel,
        );
        let plan_note = format!(
            "recording: plan {plan:?} (source {codec:?} {source_width}x{source_height} {pixel_format:?})"
        );
        tracing::info!("{plan_note}");
        let video_plan = match plan.video {
            VideoMode::Copy => "copy",
            VideoMode::Transcode => "transcode",
        };
        let audio_plan = match plan.audio {
            #[cfg(test)]
            AudioMode::Copy => "copy",
            AudioMode::TranscodeAac => "transcode_aac",
        };
        self.metrics.recording_plan(video_plan, audio_plan);
        let fifo = want_audio
            .then(|| self.new_fifo())
            .transpose()
            .map_err(|e| self.fail_retry(e))?;
        let args = build_ffmpeg_args(codec, &sel, fps, fifo.as_ref().map(|f| f.0.as_path()), plan);
        let camera_note = format!(
            "recording: camera fps {fps:.1}, audio={}, ffmpeg {}",
            fifo.is_some(),
            args.join(" ")
        );
        tracing::info!("{camera_note}");
        let spawned = match &self.bin {
            Some(b) => Ffmpeg::spawn_bin(b, args),
            None => Ffmpeg::spawn(args),
        };
        match &spawned {
            Ok(_) => self.metrics.ffmpeg_spawn("recording"),
            Err(_) => self.metrics.ffmpeg_spawn_error("recording"),
        }
        let mut ff = spawned.map_err(|e| self.fail_retry(e))?;
        let stdin = ff.take_stdin().context("ffmpeg has no stdin")?;
        let stdout = ff.take_stdout().context("ffmpeg has no stdout")?;

        let (backlog, vrx) = self.backlog(&sel);
        let silence = backlog.first().zip(backlog.last()).map_or(0, |(a, b)| {
            ((b.pts90k - a.pts90k).max(0) as usize / 90 * 8) & !1 // 8 samples per ms
        });
        let main = self.main.clone();
        let (stop_tx, stop_rx) = oneshot::channel();
        let metrics = self.metrics.clone();
        let video = tokio::spawn(async move {
            let mut stdin = stdin;
            pump_video(&mut stdin, backlog, vrx, main, stop_rx, metrics).await
        });
        let audio = match &fifo {
            Some(f) => {
                let arx = self.main.subscribe_audio();
                // read_write: does not block waiting for the reader (ffmpeg opens it later).
                let file = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&f.0)?;
                let tx = tokio::net::unix::pipe::Sender::from_file(file)?;
                Some(tokio::spawn(pump_audio(arx, tx, silence)))
            }
            None => None,
        };
        let (seg_tx, mut seg_rx) = mpsc::channel::<Segment>(16);
        let reader = tokio::spawn(read_segments(stdout, seg_tx));

        let result = self.pump(conn, sid, &mut seg_rx, t0).await;
        // End: drain the video queue, close stdin/FIFO, then let ffmpeg flush and send endOfStream.
        stop_video(stop_tx, video).await;
        if let Some(a) = &audio {
            a.abort();
        }
        let result = match result {
            Ok((PumpEnd::HubClosed, _)) => Ok("hub_closed"),
            Ok((PumpEnd::Cap, held)) => {
                self.finish(conn, sid, &mut seg_rx, held).await?;
                Ok("cap")
            }
            Ok((PumpEnd::FfmpegExited, _)) => {
                self.early_exit(conn, sid, &mut ff).await?;
                Ok("ffmpeg_exit")
            }
            Err(e) => Err(e),
        };
        reader.abort();
        drop(ff);
        result
    }

    fn fail_retry(&self, err: anyhow::Error) -> anyhow::Error {
        self.retry.lock().unwrap().fail();
        err
    }

    fn new_fifo(&self) -> Result<Fifo> {
        #[cfg(test)]
        if let Some(dir) = &self.fifo_dir {
            return Fifo::new_at(dir.join("rec.fifo"));
        }
        Fifo::new()
    }

    async fn early_exit<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        conn: &mut HdsConn<S>,
        sid: i64,
        ff: &mut Ffmpeg,
    ) -> Result<()> {
        let note = match tokio::time::timeout(Duration::from_secs(2), ff.wait_status()).await {
            Ok(status) => exit_status_note(status),
            Err(_) => "status unavailable".to_string(),
        };
        tracing::warn!(camera = %self.metrics.name(), "recording: ffmpeg exited early ({note})");
        self.metrics.recording_early_exit();
        self.retry.lock().unwrap().fail();
        let _ = conn.send_close(sid, reason::NORMAL).await;
        Ok(())
    }

    /// Sends init and fragments (without retaining any) until the hub closes, the duration cap is
    /// reached, or ffmpeg exits.
    async fn pump<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        conn: &mut HdsConn<S>,
        sid: i64,
        segs: &mut mpsc::Receiver<Segment>,
        t0: Instant,
    ) -> Result<(PumpEnd, Held)> {
        let mut motion = self.motion.clone();
        let end_at = t0 + self.max_duration;
        let mut held = Held {
            seq: 1,
            frag: None,
            ts: Vec::new(),
        };
        loop {
            tokio::select! {
                s = segs.recv() => match s {
                    Some(Segment::Init(b)) => {
                        held.ts = inspect::init_timescales(&b);
                        let note = format!(
                            "recording: init {} bytes at {:?}: {}",
                            b.len(),
                            t0.elapsed(),
                            inspect::describe_init(&b)
                        );
                        tracing::info!("{note}");
                        conn.send_data(sid, "mediaInitialization", held.seq, &b, false).await?;
                        held.seq += 1;
                    }
                    Some(Segment::Fragment(f)) => {
                        let note = format!(
                            "recording: fragment seq={} {} bytes at {:?}: {}",
                            held.seq,
                            f.len(),
                            t0.elapsed(),
                            inspect::describe_fragment(&f, &held.ts)
                        );
                        tracing::info!("{note}");
                        conn.send_data(sid, "mediaFragment", held.seq, &f, false).await?;
                        held.seq += 1;
                    }
                    None => {
                        tracing::info!("recording: ended by ffmpeg (stdout closed) at {:?}", t0.elapsed());
                        return Ok((PumpEnd::FfmpegExited, held));
                    }
                },
                m = conn.next_message() => {
                    let m = m?;
                    let note = format!(
                        "recording: hub -> {:?} {}/{} id={:?} status={:?} body={:?}{}",
                        m.kind, m.protocol, m.topic, m.id, m.status, m.body, reason_note(&m)
                    );
                    tracing::info!("{note}");
                    if m.is(Kind::Event, "dataSend", "close") && m.stream_id() == Some(sid) {
                        tracing::info!("recording: ended because hub closed the stream");
                        return Ok((PumpEnd::HubClosed, held));
                    }
                    let open = m.as_data_send_open();
                    if let Some(r) = open { conn.reject_open(&r, reason::BUSY).await?; }
                }
                _ = async {
                    if motion.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                } => {
                    // Informational only: the hub decides the end (it closes the stream).
                    let on = *motion.borrow_and_update();
                    tracing::info!("recording: motion={on} at {:?}", t0.elapsed());
                }
                _ = tokio::time::sleep_until(end_at) => {
                    tracing::info!("recording: ended by cap of {:?} at {:?}", self.max_duration, t0.elapsed());
                    return Ok((PumpEnd::Cap, held));
                }
            }
        }
    }

    async fn finish<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        conn: &mut HdsConn<S>,
        sid: i64,
        segs: &mut mpsc::Receiver<Segment>,
        mut held: Held,
    ) -> Result<()> {
        // ffmpeg has already seen EOF and flushes the last (partial) fragment. One is held back so it can
        // mark the last one with endOfStream.
        let drain = async {
            while let Some(s) = segs.recv().await {
                match s {
                    Segment::Init(b) => {
                        held.ts = inspect::init_timescales(&b);
                        let note = format!(
                            "recording: init {} bytes while finishing: {}",
                            b.len(),
                            inspect::describe_init(&b)
                        );
                        tracing::info!("{note}");
                        conn.send_data(sid, "mediaInitialization", held.seq, &b, false)
                            .await?;
                        held.seq += 1;
                    }
                    Segment::Fragment(f) => {
                        let note = format!(
                            "recording: final fragment {} bytes: {}",
                            f.len(),
                            inspect::describe_fragment(&f, &held.ts)
                        );
                        tracing::info!("{note}");
                        if let Some(prev) = held.frag.replace(f) {
                            conn.send_data(sid, "mediaFragment", held.seq, &prev, false)
                                .await?;
                            held.seq += 1;
                        }
                    }
                }
            }
            anyhow::Ok(())
        };
        if tokio::time::timeout(Duration::from_secs(10), drain)
            .await
            .is_err()
        {
            tracing::warn!("recording: ffmpeg did not finish in time");
        }
        match held.frag.take() {
            Some(last) => {
                tracing::info!("recording: last fragment seq={} with endOfStream", held.seq);
                conn.send_data(sid, "mediaFragment", held.seq, &last, true)
                    .await?;
            }
            None => {
                tracing::info!("recording: no final fragment to mark endOfStream, closing stream");
                conn.send_close(sid, reason::NORMAL).await?;
            }
        }
        Ok(())
    }
}

enum PumpEnd {
    HubClosed,
    Cap,
    FfmpegExited,
}

fn exit_status_note(status: std::io::Result<std::process::ExitStatus>) -> String {
    match status {
        Ok(s) => s.to_string(),
        Err(e) => format!("wait error: {:?}", e.kind()),
    }
}

/// Name of a message's numeric `reason` (HDSProtocolSpecificErrorReason in HAP-NodeJS).
fn reason_note(m: &Message) -> String {
    let name = match m.body.get("reason").and_then(DsValue::as_int) {
        Some(0) => "NORMAL",
        Some(1) => "NOT_ALLOWED",
        Some(2) => "BUSY",
        Some(3) => "CANCELLED",
        Some(4) => "UNSUPPORTED",
        Some(5) => "UNEXPECTED_FAILURE",
        Some(6) => "TIMEOUT",
        Some(7) => "BAD_DATA",
        Some(8) => "PROTOCOL_ERROR",
        Some(9) => "INVALID_CONFIGURATION",
        _ => return String::new(),
    };
    format!(" [reason={name}]")
}

struct Held {
    /// Next dataSequenceNumber (init = 1, fragments start at 2).
    seq: i64,
    frag: Option<Vec<u8>>,
    /// timescale per track_ID (from init), used to describe fragments.
    ts: Vec<(u32, u32)>,
}

/// Human-readable description of init/fragments for the logs (diagnostics against the hub).
mod inspect {
    /// Child boxes (type, payload) of a box buffer.
    fn boxes(mut b: &[u8]) -> Vec<([u8; 4], &[u8])> {
        let mut v = Vec::new();
        while b.len() >= 8 {
            let size = u32::from_be_bytes(b[..4].try_into().unwrap()) as usize;
            if size < 8 || size > b.len() {
                break;
            }
            v.push((b[4..8].try_into().unwrap(), &b[8..size]));
            b = &b[size..];
        }
        v
    }

    fn find<'a>(b: &'a [u8], ty: &[u8; 4]) -> Option<&'a [u8]> {
        boxes(b).into_iter().find(|(t, _)| t == ty).map(|(_, p)| p)
    }

    fn path<'a>(b: &'a [u8], p: &[&[u8; 4]]) -> Option<&'a [u8]> {
        p.iter().try_fold(b, |b, t| find(b, t))
    }

    fn u32at(b: &[u8], o: usize) -> Option<u32> {
        Some(u32::from_be_bytes(b.get(o..o + 4)?.try_into().ok()?))
    }

    fn u64at(b: &[u8], o: usize) -> Option<u64> {
        Some(u64::from_be_bytes(b.get(o..o + 8)?.try_into().ok()?))
    }

    fn names(b: &[u8]) -> String {
        boxes(b)
            .iter()
            .map(|(t, p)| format!("{}({})", String::from_utf8_lossy(t), p.len() + 8))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// (track_ID, timescale) for each trak in the moov.
    pub fn init_timescales(init: &[u8]) -> Vec<(u32, u32)> {
        let Some(moov) = find(init, b"moov") else {
            return vec![];
        };
        boxes(moov)
            .iter()
            .filter(|(t, _)| t == b"trak")
            .filter_map(|(_, trak)| {
                let tkhd = find(trak, b"tkhd")?;
                let id = u32at(tkhd, if tkhd.first() == Some(&1) { 20 } else { 12 })?;
                let mdhd = path(trak, &[b"mdia", b"mdhd"])?;
                Some((
                    id,
                    u32at(mdhd, if mdhd.first() == Some(&1) { 20 } else { 12 })?,
                ))
            })
            .collect()
    }

    pub fn describe_init(init: &[u8]) -> String {
        let mut out = names(init);
        if let Some(moov) = find(init, b"moov") {
            out += &format!(" moov[{}]", names(moov));
            for (t, trak) in boxes(moov) {
                if &t != b"trak" {
                    continue;
                }
                let id = find(trak, b"tkhd")
                    .and_then(|k| u32at(k, if k.first() == Some(&1) { 20 } else { 12 }))
                    .unwrap_or(0);
                let hdlr = path(trak, &[b"mdia", b"hdlr"])
                    .and_then(|h| h.get(8..12))
                    .map(|h| String::from_utf8_lossy(h).into_owned())
                    .unwrap_or_default();
                let stsd = path(trak, &[b"mdia", b"minf", b"stbl", b"stsd"]);
                let entry = stsd.and_then(|s| boxes(s.get(8..)?).into_iter().next());
                let detail = entry.map_or(String::new(), |(ty, e)| {
                    let name = String::from_utf8_lossy(&ty).into_owned();
                    if hdlr == "vide" {
                        let wh = (e.get(24..26), e.get(26..28));
                        let (w, h) = match wh {
                            (Some(w), Some(h)) => (
                                u16::from_be_bytes([w[0], w[1]]),
                                u16::from_be_bytes([h[0], h[1]]),
                            ),
                            _ => (0, 0),
                        };
                        // avcC: version, profile_idc, compat, level_idc.
                        let avcc = e.get(78..).and_then(|r| find(r, b"avcC"));
                        let pl = avcc
                            .and_then(|a| a.get(1).zip(a.get(3)))
                            .map_or(String::new(), |(p, l)| {
                                format!(" profile_idc={p} level_idc={l}")
                            });
                        format!("{name} {w}x{h}{pl}")
                    } else {
                        let ch = e
                            .get(16..18)
                            .map_or(0, |c| u16::from_be_bytes([c[0], c[1]]));
                        let rate = u32at(e, 24).map_or(0, |r| r >> 16);
                        let esds = e.get(28..).and_then(|r| find(r, b"esds"));
                        format!(
                            "{name} ch={ch} rate={rate} esds={}",
                            esds.map_or(0, |x| x.len() + 8)
                        )
                    }
                });
                out += &format!(" | trak {id} {hdlr} {detail}");
            }
        }
        out
    }

    /// Per traf: track, baseMediaDecodeTime, sample count, duration, and whether the first sample is a sync sample.
    pub fn describe_fragment(frag: &[u8], ts: &[(u32, u32)]) -> String {
        let Some(moof) = find(frag, b"moof") else {
            return "no moof".into();
        };
        let mut out = vec![format!("cajas: {}", names(frag))];
        for (t, traf) in boxes(moof) {
            if &t != b"traf" {
                continue;
            }
            let (mut id, mut def_dur, mut def_flags, mut bmdt) = (0, 0, 0u32, None);
            if let Some(h) = find(traf, b"tfhd") {
                let fl = u32at(h, 0).unwrap_or(0) & 0xff_ffff;
                id = u32at(h, 4).unwrap_or(0);
                let mut o = 8;
                if fl & 1 != 0 {
                    o += 8;
                }
                if fl & 2 != 0 {
                    o += 4;
                }
                if fl & 8 != 0 {
                    def_dur = u32at(h, o).unwrap_or(0);
                    o += 4;
                }
                if fl & 0x10 != 0 {
                    o += 4;
                }
                if fl & 0x20 != 0 {
                    def_flags = u32at(h, o).unwrap_or(0);
                }
            }
            if let Some(d) = find(traf, b"tfdt") {
                bmdt = if d.first() == Some(&1) {
                    u64at(d, 4)
                } else {
                    u32at(d, 4).map(u64::from)
                };
            }
            let (mut n, mut dur, mut first_flags) = (0u32, 0u64, None);
            if let Some(r) = find(traf, b"trun") {
                let fl = u32at(r, 0).unwrap_or(0) & 0xff_ffff;
                n = u32at(r, 4).unwrap_or(0);
                let mut o = 8;
                if fl & 1 != 0 {
                    o += 4;
                }
                if fl & 4 != 0 {
                    first_flags = u32at(r, o);
                    o += 4;
                }
                let per = [0x100, 0x200, 0x400, 0x800]
                    .iter()
                    .map(|f| if fl & f != 0 { 4 } else { 0 })
                    .collect::<Vec<usize>>();
                let stride: usize = per.iter().sum();
                for k in 0..n as usize {
                    let base = o + k * stride;
                    let d = if fl & 0x100 != 0 {
                        u32at(r, base).unwrap_or(0)
                    } else {
                        def_dur
                    };
                    dur += u64::from(d);
                    if k == 0 && first_flags.is_none() && fl & 0x400 != 0 {
                        first_flags = u32at(r, base + per[0] + per[1]);
                    }
                }
            }
            let flags = first_flags.unwrap_or(def_flags);
            let scale = ts.iter().find(|(i, _)| *i == id).map_or(1, |x| x.1.max(1));
            out.push(format!(
                "traf {id}: bmdt={} ({:.3}s) samples={n} dur={:.3}s first_sync={}",
                bmdt.unwrap_or(0),
                bmdt.unwrap_or(0) as f64 / f64::from(scale),
                dur as f64 / f64::from(scale),
                flags & 0x10000 == 0
            ));
        }
        out.join("; ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::camera::services::build_classic_accessory;
    use crate::config::MaxResolution;
    use crate::hds::{DsValue, HdsKeys, Message};
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{DuplexStream, duplex};

    #[test]
    fn camera_recording_tlv_has_prebuffer_and_fragment() {
        // HAP-NodeJS: prebuffer i32 | triggers u64 (Motion = 1) | container {fMP4, {fragment i32}}.
        assert_eq!(
            hex::encode(supported_camera_tlv()),
            concat!(
                "0104401f0000",
                "02080100000000000000",
                "030b",
                "010100",
                "02060104a00f0000"
            )
        );
    }

    #[test]
    fn video_recording_tlv_lists() {
        let t = Tlv8::parse(&supported_video_tlv()).unwrap();
        let codec = Tlv8::parse(t.get(1).unwrap()).unwrap();
        assert_eq!(codec.get_u8(1).unwrap(), Some(0)); // H.264
        // Main/High profiles and levels 3.1/3.2/4.0; items separated by an empty type-0 TLV.
        assert_eq!(
            hex::encode(codec.get(2).unwrap()),
            concat!(
                "010101", "0000", "010102", "020100", "0000", "020101", "0000", "020102"
            )
        );
        let attrs = codec.get_all(3);
        assert_eq!(attrs.len(), 2);
        let a = Tlv8::parse(attrs[0]).unwrap();
        assert_eq!(a.get(1), Some(&1920u16.to_le_bytes()[..]));
        assert_eq!(a.get(2), Some(&1080u16.to_le_bytes()[..]));
        assert_eq!(a.get_u8(3).unwrap(), Some(30));
        let b = Tlv8::parse(attrs[1]).unwrap();
        assert_eq!(b.get(1), Some(&1280u16.to_le_bytes()[..]));
    }

    #[test]
    fn audio_recording_tlv_is_aac_lc_mono_16_24k() {
        let t = Tlv8::parse(&supported_audio_tlv()).unwrap();
        let codec = Tlv8::parse(t.get(1).unwrap()).unwrap();
        assert_eq!(codec.get_u8(1).unwrap(), Some(0)); // AAC-LC
        assert_eq!(
            hex::encode(codec.get(2).unwrap()),
            "010101020100030101000003 0102".replace(' ', "")
        );
    }

    /// 209 as the hub writes it (structure of `parseSelectedConfiguration` in HAP-NodeJS).
    fn selected_tlv() -> Vec<u8> {
        let rec = Tlv8::new()
            .push(1, &8000u32.to_le_bytes())
            .push_u64(2, 1)
            .push(
                3,
                &Tlv8::new()
                    .push_u8(1, 0)
                    .push(2, &Tlv8::new().push(1, &4000u32.to_le_bytes()).encode())
                    .encode(),
            )
            .encode();
        let video = Tlv8::new()
            .push_u8(1, 0)
            .push(
                2,
                &Tlv8::new()
                    .push_u8(1, 1)
                    .push_u8(2, 1)
                    .push(3, &1500u32.to_le_bytes())
                    .push(4, &4000u32.to_le_bytes())
                    .encode(),
            )
            .push(
                3,
                &Tlv8::new()
                    .push(1, &1280u16.to_le_bytes())
                    .push(2, &720u16.to_le_bytes())
                    .push_u8(3, 30)
                    .encode(),
            )
            .encode();
        let audio = Tlv8::new()
            .push_u8(1, 0)
            .push(
                2,
                &Tlv8::new()
                    .push_u8(1, 1)
                    .push_u8(2, 0)
                    .push_u8(3, 2)
                    .push(4, &24u32.to_le_bytes())
                    .encode(),
            )
            .encode();
        Tlv8::new()
            .push(1, &rec)
            .push(2, &video)
            .push(3, &audio)
            .encode()
    }

    #[test]
    fn selected_config_parses() {
        let s = Selected::parse(&selected_tlv()).unwrap();
        assert_eq!(
            s,
            Selected {
                prebuffer_ms: 8000,
                fragment_ms: 4000,
                width: 1280,
                height: 720,
                fps: 30,
                profile: 1,
                level: 1,
                video_kbps: 1500,
                iframe_ms: 4000,
                audio_hz: 24_000,
                audio_kbps: 24,
            }
        );
        assert!(Selected::parse(&[]).is_err());
    }

    #[test]
    fn ffmpeg_args_follow_selection() {
        let sel = Selected::parse(&selected_tlv()).unwrap();
        let j = |a: Vec<String>| a.join(" ");
        let with = j(ffmpeg_args(
            Codec::H265,
            &sel,
            25.0,
            Some(Path::new("/x/a.fifo")),
        ));
        assert!(
            with.contains("-framerate 25.000 -f hevc -i pipe:0"),
            "{with}"
        );
        assert!(
            with.contains("-f alaw -ar 8000 -ac 1 -i /x/a.fifo"),
            "{with}"
        );
        assert!(with.contains("scale=1280:720"), "{with}");
        assert!(
            with.contains("-preset superfast -tune zerolatency -threads:v 1 -bf 0 -r 30"),
            "{with}"
        );
        assert!(with.contains("-forced-idr 1"), "{with}");
        assert!(!with.contains("veryfast"), "{with}");
        assert!(with.contains("-profile:v main -level 3.2"), "{with}");
        assert!(
            with.contains("-c:a aac -profile:a aac_low -ac 1 -ar 24000 -b:a 24k"),
            "{with}"
        );
        assert!(
            with.contains("-movflags frag_keyframe+empty_moov+default_base_moof"),
            "{with}"
        );
        assert!(with.contains("n_forced*4"), "{with}");
        assert!(with.ends_with("-f mp4 pipe:1"), "{with}");
        let without = j(ffmpeg_args(Codec::H265, &sel, 25.0, None));
        assert!(
            !without.contains("alaw") && !without.contains("-c:a"),
            "{without}"
        );
    }

    #[test]
    fn ffmpeg_args_transcode_uses_low_cpu_options() {
        let sel = Selected::default();
        let joined = ffmpeg_args(Codec::H265, &sel, 25.0, None).join(" ");
        assert!(joined.contains("-preset superfast"), "{joined}");
        assert!(joined.contains("-tune zerolatency"), "{joined}");
        assert!(joined.contains("-threads:v 1"), "{joined}");
        assert!(
            joined.contains(&format!("-x264-params {X264_PARAMS}")),
            "{joined}"
        );
        assert!(joined.contains("-bf 0"), "{joined}");
        assert!(joined.contains("-r 30"), "{joined}");
        assert!(joined.contains("scale=1920:1080"), "{joined}");
        assert!(joined.contains("-b:v 2000k"), "{joined}");
        assert!(
            joined.contains("-force_key_frames expr:gte(t,n_forced*4)"),
            "{joined}"
        );
        assert!(joined.contains("-forced-idr 1"), "{joined}");
        assert!(!joined.contains("veryfast"), "{joined}");
    }

    #[test]
    fn ffmpeg_args_video_probe_is_bounded() {
        let sel = Selected::default();
        let args = ffmpeg_args(Codec::H265, &sel, 25.0, Some(Path::new("/x/a.fifo")));
        let joined = args.join(" ");
        let probe = joined.find("-probesize 524288 -analyzeduration 0").unwrap();
        let video_input = joined.find("-f hevc -i pipe:0").unwrap();
        assert!(probe < video_input, "{joined}");
        assert!(!joined.contains("2000000"), "{joined}");
        assert!(!joined.contains("1000000"), "{joined}");
        assert!(
            joined.contains("-probesize 32 -analyzeduration 0 -f alaw -ar 8000 -ac 1 -i /x/a.fifo"),
            "{joined}"
        );
    }

    #[test]
    fn ffmpeg_args_copy_path_unchanged() {
        let sel = Selected::default();
        let plan = RecordingPlan {
            video: VideoMode::Copy,
            audio: AudioMode::TranscodeAac,
        };
        let copy = build_ffmpeg_args(Codec::H264, &sel, 30.0, None, plan).join(" ");
        assert!(copy.contains("-c:v copy"), "{copy}");
        assert!(!copy.contains("libx264"), "{copy}");
        assert!(!copy.contains("-preset"), "{copy}");
        assert!(!copy.contains("-forced-idr"), "{copy}");
        assert!(!copy.contains("-x264-params"), "{copy}");
        let transcoded = build_ffmpeg_args(Codec::H265, &sel, 25.0, None, plan).join(" ");
        assert!(
            transcoded.contains(
                "-c:v libx264 -preset superfast -tune zerolatency -threads:v 1 -bf 0 -r 30"
            ),
            "{transcoded}"
        );
        assert!(transcoded.contains("-forced-idr 1"), "{transcoded}");
    }

    #[test]
    fn supported_video_tlv_keeps_1080p_then_720p() {
        let t = Tlv8::parse(&supported_video_tlv()).unwrap();
        let codec = Tlv8::parse(t.get(1).unwrap()).unwrap();
        let attrs = codec.get_all(3);
        let parsed: Vec<(u16, u16, u8)> = attrs
            .iter()
            .map(|a| {
                let t = Tlv8::parse(a).unwrap();
                (
                    u16::from_le_bytes(t.get(1).unwrap().try_into().unwrap()),
                    u16::from_le_bytes(t.get(2).unwrap().try_into().unwrap()),
                    t.get_u8(3).unwrap().unwrap(),
                )
            })
            .collect();
        assert_eq!(parsed, vec![(1920, 1080, 30), (1280, 720, 30)]);
        let d = Selected::default();
        assert_eq!((d.width, d.height, d.fps), (1920, 1080, 30));
    }

    #[test]
    fn video_deadline_bursts_then_paces() {
        let t0 = Instant::now();
        let d = VideoDeadline::new(t0, 0);
        for (pts, ms) in [(0, 0), (90_000, 0), (270_000, 500), (540_000, 2000)] {
            assert_eq!(
                d.deadline(pts).duration_since(t0),
                Duration::from_millis(ms),
                "pts {pts}"
            );
        }
    }

    fn strings(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn policy_copies_compliant_h264() {
        let sel = Selected::default();
        for (w, h) in [(1920, 1080), (1280, 720)] {
            let plan = recording_policy(
                Codec::H264,
                w,
                h,
                SourcePixelFormat::Yuv420p8,
                SourceAudio::Alaw,
                &sel,
            );
            assert_eq!(
                plan,
                RecordingPlan {
                    video: VideoMode::Copy,
                    audio: AudioMode::TranscodeAac,
                }
            );
        }
        let copy_h264 = |audio| {
            recording_policy(
                Codec::H264,
                1280,
                720,
                SourcePixelFormat::Yuv420p8,
                audio,
                &sel,
            )
        };
        assert_eq!(
            copy_h264(SourceAudio::Aac { rate_hz: 16_000 }).audio,
            AudioMode::Copy
        );
        assert_eq!(
            copy_h264(SourceAudio::Opus { rate_hz: 16_000 }).audio,
            AudioMode::Copy
        );
        assert_eq!(
            copy_h264(SourceAudio::Aac { rate_hz: 48_000 }).audio,
            AudioMode::TranscodeAac
        );
        assert_eq!(
            copy_h264(SourceAudio::Aac { rate_hz: 24_000 }).audio,
            AudioMode::TranscodeAac
        );
        assert_eq!(copy_h264(SourceAudio::None).audio, AudioMode::TranscodeAac);
        let low_rate = Selected {
            audio_hz: 8_000,
            ..Selected::default()
        };
        let plan = recording_policy(
            Codec::H264,
            1280,
            720,
            SourcePixelFormat::Yuv420p8,
            SourceAudio::Aac { rate_hz: 8_000 },
            &low_rate,
        );
        assert_eq!(plan.audio, AudioMode::TranscodeAac);
    }

    #[test]
    fn policy_transcodes_non_compliant_sources() {
        let full = Selected::default();
        let small = Selected {
            width: 640,
            height: 360,
            ..Selected::default()
        };
        let cases = [
            (Codec::H265, 1920, 1080, SourcePixelFormat::Yuv420p8, &full),
            (Codec::H264, 2560, 1440, SourcePixelFormat::Yuv420p8, &full),
            (Codec::H264, 1280, 720, SourcePixelFormat::Yuv420p8, &small),
            (Codec::H264, 1280, 720, SourcePixelFormat::Other, &full),
            (Codec::H264, 0, 0, SourcePixelFormat::Yuv420p8, &full),
        ];
        for (codec, w, h, pf, sel) in cases {
            let plan = recording_policy(codec, w, h, pf, SourceAudio::Alaw, sel);
            assert_eq!(plan.video, VideoMode::Transcode);
            assert_eq!(plan.audio, AudioMode::TranscodeAac);
            let joined = build_ffmpeg_args(codec, sel, 25.0, None, plan).join(" ");
            assert!(joined.contains("-c:v libx264"), "{joined}");
            assert!(joined.contains("-profile:v high -level 4.0"), "{joined}");
            assert!(joined.contains("-pix_fmt yuv420p"), "{joined}");
            assert!(joined.contains("-bf 0"), "{joined}");
            assert!(
                joined.contains(&format!("scale={}:{}", sel.width, sel.height)),
                "{joined}"
            );
            assert!(!joined.contains("-c:v copy"), "{joined}");
        }
    }

    #[test]
    fn ffmpeg_args_match_plan() {
        let sel = Selected::parse(&selected_tlv()).unwrap();
        let transcode = build_ffmpeg_args(
            Codec::H265,
            &sel,
            25.0,
            Some(Path::new("/x/a.fifo")),
            RecordingPlan {
                video: VideoMode::Transcode,
                audio: AudioMode::TranscodeAac,
            },
        );
        assert_eq!(
            transcode,
            strings(&[
                "-probesize",
                "524288",
                "-analyzeduration",
                "0",
                "-framerate",
                "25.000",
                "-f",
                "hevc",
                "-i",
                "pipe:0",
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
                "/x/a.fifo",
                "-map",
                "0:v:0",
                "-map",
                "1:a:0",
                "-c:v",
                "libx264",
                "-preset",
                "superfast",
                "-tune",
                "zerolatency",
                "-threads:v",
                "1",
                "-bf",
                "0",
                "-r",
                "30",
                "-profile:v",
                "main",
                "-level",
                "3.2",
                "-pix_fmt",
                "yuv420p",
                "-vf",
                "scale=1280:720",
                "-b:v",
                "1500k",
                "-maxrate",
                "1500k",
                "-bufsize",
                "3000k",
                "-force_key_frames",
                "expr:gte(t,n_forced*4)",
                "-x264-params",
                X264_PARAMS,
                "-forced-idr",
                "1",
                "-c:a",
                "aac",
                "-profile:a",
                "aac_low",
                "-ac",
                "1",
                "-ar",
                "24000",
                "-b:a",
                "24k",
                "-movflags",
                "frag_keyframe+empty_moov+default_base_moof",
                "-f",
                "mp4",
                "pipe:1",
            ])
        );
        assert_eq!(
            ffmpeg_args(Codec::H265, &sel, 25.0, Some(Path::new("/x/a.fifo"))),
            transcode
        );

        let copy = build_ffmpeg_args(
            Codec::H264,
            &sel,
            25.0,
            Some(Path::new("/x/a.fifo")),
            RecordingPlan {
                video: VideoMode::Copy,
                audio: AudioMode::TranscodeAac,
            },
        );
        assert_eq!(
            copy,
            strings(&[
                "-probesize",
                "524288",
                "-analyzeduration",
                "0",
                "-framerate",
                "25.000",
                "-f",
                "h264",
                "-i",
                "pipe:0",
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
                "/x/a.fifo",
                "-map",
                "0:v:0",
                "-map",
                "1:a:0",
                "-c:v",
                "copy",
                "-c:a",
                "aac",
                "-profile:a",
                "aac_low",
                "-ac",
                "1",
                "-ar",
                "24000",
                "-b:a",
                "24k",
                "-movflags",
                "frag_keyframe+empty_moov+default_base_moof",
                "-f",
                "mp4",
                "pipe:1",
            ])
        );
        let copy_joined = copy.join(" ");
        assert!(!copy_joined.contains("libx264"));
        assert!(!copy_joined.contains("scale="));
        assert!(!copy_joined.contains("force_key_frames"));
        assert!(!copy_joined.contains("-profile:v"));

        let audio_copy = build_ffmpeg_args(
            Codec::H264,
            &sel,
            25.0,
            Some(Path::new("/x/a.fifo")),
            RecordingPlan {
                video: VideoMode::Copy,
                audio: AudioMode::Copy,
            },
        )
        .join(" ");
        assert!(audio_copy.contains("-c:v copy -c:a copy"), "{audio_copy}");
        assert!(!audio_copy.contains("aac_low"), "{audio_copy}");

        let hevc_copy = build_ffmpeg_args(
            Codec::H265,
            &sel,
            25.0,
            None,
            RecordingPlan {
                video: VideoMode::Copy,
                audio: AudioMode::Copy,
            },
        )
        .join(" ");
        assert!(hevc_copy.contains("-c:v libx264"), "{hevc_copy}");
        assert!(!hevc_copy.contains("-c:v copy"), "{hevc_copy}");
        assert!(!hevc_copy.contains("-c:a"), "{hevc_copy}");
    }

    struct Bits(Vec<bool>);

    impl Bits {
        fn put(&mut self, v: u32, n: u32) {
            for i in (0..n).rev() {
                self.0.push((v >> i) & 1 == 1);
            }
        }

        fn ue(&mut self, v: u32) {
            let n = 32 - (v + 1).leading_zeros();
            for _ in 0..n - 1 {
                self.0.push(false);
            }
            self.put(v + 1, n);
        }

        fn bytes(&self) -> Vec<u8> {
            let mut out = Vec::new();
            for chunk in self.0.chunks(8) {
                let mut b = 0u8;
                for (i, &bit) in chunk.iter().enumerate() {
                    if bit {
                        b |= 1 << (7 - i);
                    }
                }
                out.push(b);
            }
            out
        }
    }

    fn h264_sps(profile: u32, fields: &dyn Fn(&mut Bits)) -> Vec<u8> {
        let mut bits = Bits(Vec::new());
        bits.put(profile, 8);
        bits.put(0, 8);
        bits.put(30, 8);
        bits.ue(0);
        fields(&mut bits);
        let mut nal = vec![0, 0, 0, 1, 0x67];
        nal.extend(bits.bytes());
        nal
    }

    #[test]
    fn h264_sps_confirms_8bit_420() {
        let baseline = h264_sps(66, &|_| {});
        assert_eq!(h264_pixel_format(&baseline), SourcePixelFormat::Yuv420p8);
        let high8 = h264_sps(100, &|b| {
            b.ue(1);
            b.ue(0);
            b.ue(0);
            b.put(0, 1);
            b.put(0, 1);
        });
        assert_eq!(h264_pixel_format(&high8), SourcePixelFormat::Yuv420p8);
        // Emulation prevention (00 00 03) is stripped before parsing.
        let high8_epb = [0, 0, 0, 1, 0x67, 0x64, 0x00, 0x00, 0x03, 0xac];
        assert_eq!(h264_pixel_format(&high8_epb), SourcePixelFormat::Yuv420p8);
        let high10 = h264_sps(100, &|b| {
            b.ue(1);
            b.ue(2);
            b.ue(2);
            b.put(0, 1);
            b.put(0, 1);
        });
        assert_eq!(h264_pixel_format(&high10), SourcePixelFormat::Other);
        let high422 = h264_sps(100, &|b| {
            b.ue(2);
            b.ue(0);
            b.ue(0);
            b.put(0, 1);
            b.put(0, 1);
        });
        assert_eq!(h264_pixel_format(&high422), SourcePixelFormat::Other);
        let scaling = h264_sps(100, &|b| {
            b.ue(1);
            b.ue(0);
            b.ue(0);
            b.put(0, 1);
            b.put(1, 1);
        });
        assert_eq!(h264_pixel_format(&scaling), SourcePixelFormat::Other);
        let unknown = h264_sps(99, &|_| {});
        assert_eq!(h264_pixel_format(&unknown), SourcePixelFormat::Other);
        let truncated = [0, 0, 0, 1, 0x67, 0x64, 0x00, 0x03];
        assert_eq!(h264_pixel_format(&truncated), SourcePixelFormat::Other);
        let long_zeros = [0, 0, 0, 1, 0x67, 0x64, 0x00, 0x1e, 0x80, 0, 0, 0, 0, 0x80];
        assert_eq!(h264_pixel_format(&long_zeros), SourcePixelFormat::Other);
        let chroma3_end = [0, 0, 0, 1, 0x67, 0x64, 0x00, 0x1e, 0x44];
        assert_eq!(h264_pixel_format(&chroma3_end), SourcePixelFormat::Other);
        let trunc_after_chroma = [0, 0, 0, 1, 0x67, 0x64, 0x00, 0x1e, 0xa0];
        assert_eq!(
            h264_pixel_format(&trunc_after_chroma),
            SourcePixelFormat::Other
        );
        assert!(!sps_is_8bit_420(&[]));
        let no_sps = [0, 0, 0, 1, 0x65, 1, 2, 3];
        assert_eq!(h264_pixel_format(&no_sps), SourcePixelFormat::Other);
        let with_pps = [
            0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1f, 0x80, 0, 0, 0, 1, 0x68, 1,
        ];
        assert_eq!(h264_pixel_format(&with_pps), SourcePixelFormat::Yuv420p8);
        assert_eq!(h264_pixel_format(&[0, 0, 1]), SourcePixelFormat::Other);
        assert_eq!(rbsp(&[1, 0, 0, 3, 0]), vec![1, 0, 0, 0]);
    }

    fn boxed(ty: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut v = (8 + payload.len() as u32).to_be_bytes().to_vec();
        v.extend_from_slice(ty);
        v.extend_from_slice(payload);
        v
    }

    fn sample_mp4(frags: usize) -> Vec<u8> {
        let mut v = [boxed(b"ftyp", b"isom0000"), boxed(b"moov", &[7; 40])].concat();
        for i in 0..frags {
            v.extend(boxed(b"moof", &[i as u8; 24]));
            v.extend(boxed(b"mdat", &vec![i as u8; 300 + i]));
        }
        v
    }

    #[test]
    fn splitter_separates_init_and_fragments_in_any_chunking() {
        let mp4 = sample_mp4(3);
        let expect = |segs: &[Segment]| {
            assert_eq!(segs.len(), 4);
            let Segment::Init(i) = &segs[0] else { panic!() };
            assert_eq!(
                i,
                &[boxed(b"ftyp", b"isom0000"), boxed(b"moov", &[7; 40])].concat()
            );
            for (k, s) in segs[1..].iter().enumerate() {
                let Segment::Fragment(f) = s else { panic!() };
                let want = [
                    boxed(b"moof", &[k as u8; 24]),
                    boxed(b"mdat", &vec![k as u8; 300 + k]),
                ]
                .concat();
                assert_eq!(f, &want);
            }
        };
        for chunk in [1usize, 7, 64, 100_000] {
            let mut sp = Mp4Splitter::default();
            let segs: Vec<Segment> = mp4.chunks(chunk).flat_map(|c| sp.push(c)).collect();
            expect(&segs);
        }
    }

    // Real: ffmpeg generates fMP4 from a synthetic source and the splitter divides it without losing bytes.
    #[tokio::test]
    #[ignore = "requiere ffmpeg"]
    async fn splitter_on_real_ffmpeg_output() {
        let out = std::process::Command::new("ffmpeg")
            .args([
                "-hide_banner",
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "testsrc=size=320x240:rate=25:duration=9",
            ])
            .args([
                "-c:v",
                "libx264",
                "-g",
                "50",
                "-movflags",
                "frag_keyframe+empty_moov+default_base_moof",
                "-f",
                "mp4",
                "pipe:1",
            ])
            .output()
            .unwrap();
        assert!(out.status.success());
        let mut sp = Mp4Splitter::default();
        let segs: Vec<Segment> = out.stdout.chunks(4096).flat_map(|c| sp.push(c)).collect();
        let Segment::Init(init) = &segs[0] else {
            panic!("no init")
        };
        let ts = inspect::init_timescales(init);
        assert_eq!(ts.len(), 1);
        assert!(inspect::describe_init(init).contains("avc1 320x240"));
        let Segment::Fragment(f0) = &segs[1] else {
            panic!()
        };
        let d = inspect::describe_fragment(f0, &ts);
        assert!(d.contains("bmdt=0") && d.contains("first_sync=true"), "{d}");
        let frags = segs
            .iter()
            .filter(|s| matches!(s, Segment::Fragment(_)))
            .count();
        assert!(frags >= 4, "fragmentos: {frags}");
        let total: usize = segs
            .iter()
            .map(|s| match s {
                Segment::Init(b) | Segment::Fragment(b) => b.len(),
            })
            .sum();
        // Only the trailing `mfra` is discarded (random-access index, useless in streaming).
        let mfra = out.stdout.windows(4).rposition(|w| w == b"mfra").unwrap() - 4;
        assert_eq!(total, mfra, "splitter must not lose bytes");
    }

    fn frame(i: i64, gop: i64) -> Frame {
        Frame {
            pts90k: i * 9_000, // 10 fps
            keyframe: i % gop == 0,
            annexb: bytes::Bytes::from_static(b"\0\0\0\x01x"),
        }
    }

    fn classic_acc() -> Arc<RwLock<Accessory>> {
        Arc::new(RwLock::new(build_classic_accessory(
            "cam",
            "AA:BB:CC:DD:EE:FF",
            MaxResolution::P720,
            true,
        )))
    }

    #[test]
    fn backlog_starts_at_keyframe_covering_prebuffer() {
        let main = Stream::detached_secs(8);
        for i in 0..100 {
            main.push_frame(frame(i, 20)); // 10 s, 2 s GOP
        }
        let rec = Recorder::new(main, watch::channel(false).1, classic_acc());
        let (b, _rx) = rec.backlog(&Selected::default());
        let open = 99 * 9_000;
        let gop = 2 * 90_000;
        assert!(b[0].keyframe);
        assert!(
            b[0].pts90k <= open - (8 * 90_000 - gop),
            "first pts {}",
            b[0].pts90k
        );
        assert_eq!(b.last().unwrap().pts90k, open);
    }

    #[test]
    fn classic_accessory_has_recording_services_appended_and_linked() {
        let a = build_classic_accessory("cam", "AA:BB:CC:DD:EE:FF", MaxResolution::P720, true);
        let ty = |t| a.services.iter().find(|s| s.ty == t).unwrap();
        let (rm, dsm, motion) = (
            ty(u::CAMERA_EVENT_RECORDING_MANAGEMENT),
            ty(u::DATA_STREAM_TRANSPORT_MANAGEMENT),
            ty(u::MOTION_SENSOR),
        );
        assert!(rm.iid > dsm.iid && ty(u::CAMERA_OPERATING_MODE).iid > rm.iid);
        assert_eq!(rm.linked, vec![dsm.iid, motion.iid]);
        for c in [
            u::ACTIVE,
            u::SUPPORTED_CAMERA_RECORDING_CONFIG,
            u::SUPPORTED_VIDEO_RECORDING_CONFIG,
            u::SUPPORTED_AUDIO_RECORDING_CONFIG,
            u::SELECTED_CAMERA_RECORDING_CONFIG,
            u::RECORDING_AUDIO_ACTIVE,
        ] {
            assert!(rm.chars.iter().any(|x| x.ty == c), "{c}");
        }
        for c in [
            u::EVENT_SNAPSHOTS_ACTIVE,
            u::HOMEKIT_CAMERA_ACTIVE,
            u::PERIODIC_SNAPSHOTS_ACTIVE,
        ] {
            assert!(
                ty(u::CAMERA_OPERATING_MODE).chars.iter().any(|x| x.ty == c),
                "{c}"
            );
        }
    }

    /// Fake ffmpeg: emits `mp4`, waits for EOF on stdin (end of recording), then emits `tail`
    /// (the final partial fragment).
    fn fake_ffmpeg(mp4: &[u8], tail: &[u8]) -> (tempfile::TempDir, String) {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("out.mp4"), mp4).unwrap();
        std::fs::write(d.path().join("tail.mp4"), tail).unwrap();
        let p = d.path().join("ffmpeg");
        let script = format!(
            "#!/bin/sh\ntouch '{}'\ncat '{}'\ncat >/dev/null\ncat '{}'\n",
            d.path().join("started").display(),
            d.path().join("out.mp4").display(),
            d.path().join("tail.mp4").display()
        );
        std::fs::write(&p, script).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        let s = p.to_string_lossy().into_owned();
        (d, s)
    }

    /// Simulated hub: (accessory connection, controller connection).
    async fn peers() -> (HdsConn<DuplexStream>, HdsConn<DuplexStream>) {
        let (a, b) = duplex(1 << 22);
        let acc = HdsKeys::derive(&[7; 32], &[1; 32], &[2; 32]);
        let ctl = HdsKeys {
            encrypt: acc.decrypt,
            decrypt: acc.encrypt,
        };
        (HdsConn::new(a, acc), HdsConn::new(b, ctl))
    }

    async fn send_open(c: &mut HdsConn<DuplexStream>, id: i64, stream: i64) {
        let h = DsValue::dict([
            ("protocol", DsValue::Str("dataSend".into())),
            ("request", DsValue::Str("open".into())),
            ("id", DsValue::Int(id)),
        ]);
        let body = DsValue::dict([
            ("streamId", DsValue::Int(stream)),
            ("type", DsValue::Str(RECORDING_TYPE.into())),
            ("target", DsValue::Str("controller".into())),
            ("reason", DsValue::Str("event".into())),
        ]);
        c.send_raw_for_test(h, body).await;
    }

    /// (dataType, dataSequenceNumber, endOfStream, bytes) of a `dataSend/data`.
    fn data_of(m: &Message) -> (String, i64, bool, usize) {
        let Some(DsValue::Array(p)) = m.body.get("packets") else {
            panic!("no packets")
        };
        let meta = p[0].get("metadata").unwrap();
        let Some(DsValue::Data(d)) = p[0].get("data") else {
            panic!()
        };
        (
            meta.get("dataType")
                .and_then(DsValue::as_str)
                .unwrap()
                .to_string(),
            meta.get("dataSequenceNumber")
                .and_then(DsValue::as_int)
                .unwrap(),
            m.body.get("endOfStream") == Some(&DsValue::Bool(true)),
            d.len(),
        )
    }

    #[test]
    #[should_panic(expected = "no packets")]
    fn data_of_panics_without_packets() {
        let m = Message {
            kind: Kind::Event,
            protocol: "dataSend".into(),
            topic: "data".into(),
            id: None,
            status: None,
            body: DsValue::dict([]),
        };
        let _ = data_of(&m);
    }

    #[test]
    #[should_panic]
    fn data_of_panics_without_data() {
        let meta = DsValue::dict([
            ("dataType", DsValue::Str("mediaInitialization".into())),
            ("dataSequenceNumber", DsValue::Int(1)),
        ]);
        let packets = DsValue::Array(vec![DsValue::dict([("metadata", meta)])]);
        let m = Message {
            kind: Kind::Event,
            protocol: "dataSend".into(),
            topic: "data".into(),
            id: None,
            status: None,
            body: DsValue::dict([("packets", packets)]),
        };
        let _ = data_of(&m);
    }

    #[tokio::test]
    async fn next_data_type_skips_non_data_messages() {
        let (_d, bin) = fake_ffmpeg(&sample_mp4(1), &[]);
        let main = Stream::detached_secs(8);
        main.push_frame(frame(0, 20));
        let mut rec = Recorder::new(main, watch::channel(true).1, classic_acc());
        Arc::get_mut(&mut rec).unwrap().bin = Some(bin);
        let (acc, mut hub) = peers().await;
        let task = tokio::spawn(rec.clone().handle_conn(acc));
        send_open(&mut hub, 1, 1).await;
        assert_eq!(
            next_data_type(&mut hub).await,
            ("mediaInitialization".into(), 1, false)
        );
        drop(hub);
        let _ = task.await;
    }

    #[tokio::test]
    async fn session_sends_init_then_increasing_fragments_and_eos_at_motion_end() {
        let (_d, bin) = fake_ffmpeg(
            &sample_mp4(2),
            &boxed(b"moof", &[9; 24])
                .into_iter()
                .chain(boxed(b"mdat", &[9; 50]))
                .collect::<Vec<u8>>(),
        );
        let main = Stream::detached_secs(8);
        main.push_frame(frame(0, 20));
        let (mtx, mrx) = watch::channel(true);
        let mut rec = Recorder::new(main.clone(), mrx, classic_acc());
        Arc::get_mut(&mut rec).unwrap().bin = Some(bin);
        Arc::get_mut(&mut rec).unwrap().max_duration = Duration::from_millis(1500);
        let (acc, mut hub) = peers().await;
        let task = tokio::spawn(rec.clone().handle_conn(acc));

        send_open(&mut hub, 77, 5).await;
        let m = hub.next_message().await.unwrap();
        assert!(m.is(Kind::Response, "dataSend", "open"));
        assert_eq!(m.status, Some(0));

        // init + 2 fragments flow without retention while there is motion.
        let mut got = vec![];
        for _ in 0..3 {
            got.push(data_of(&hub.next_message().await.unwrap()));
        }
        assert_eq!(got[0].0, "mediaInitialization");
        assert_eq!(got[0].1, 1);
        assert_eq!((got[1].0.as_str(), got[1].1), ("mediaFragment", 2));
        assert_eq!(got[2].1, 3);
        assert!(got.iter().all(|g| !g.2));

        // A second concurrent open is rejected with BUSY.
        send_open(&mut hub, 78, 6).await;
        let m = hub.next_message().await.unwrap();
        assert_eq!(m.status, Some(6));
        assert_eq!(
            m.body.get("status").and_then(DsValue::as_int),
            Some(reason::BUSY)
        );

        // The end of motion does NOT end the recording (the hub decides): nothing arrives within 400 ms.
        mtx.send(false).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(400), hub.next_message())
                .await
                .is_err()
        );
        // Duration cap: the last fragment carries endOfStream.
        let last = data_of(&hub.next_message().await.unwrap());
        assert_eq!(
            (last.0.as_str(), last.1, last.2),
            ("mediaFragment", 4, true)
        );
        // The hub closes after endOfStream.
        let h = DsValue::dict([
            ("protocol", DsValue::Str("dataSend".into())),
            ("event", DsValue::Str("close".into())),
        ]);
        hub.send_raw_for_test(h, DsValue::dict([("streamId", DsValue::Int(5))]))
            .await;
        drop(hub);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn session_stops_when_hub_closes_and_frees_the_slot() {
        let (_d, bin) = fake_ffmpeg(&sample_mp4(2), &[]);
        let main = Stream::detached_secs(8);
        main.push_frame(frame(0, 20));
        let mut rec = Recorder::new(main, watch::channel(true).1, classic_acc());
        Arc::get_mut(&mut rec).unwrap().bin = Some(bin);
        let (acc, mut hub) = peers().await;
        let task = tokio::spawn(rec.clone().handle_conn(acc));
        send_open(&mut hub, 1, 9).await;
        assert_eq!(hub.next_message().await.unwrap().status, Some(0));
        assert_eq!(
            data_of(&hub.next_message().await.unwrap()).0,
            "mediaInitialization"
        );
        let h = DsValue::dict([
            ("protocol", DsValue::Str("dataSend".into())),
            ("event", DsValue::Str("close".into())),
        ]);
        hub.send_raw_for_test(h, DsValue::dict([("streamId", DsValue::Int(9))]))
            .await;
        // Another recording can be opened: the previous one released its turn.
        send_open(&mut hub, 2, 10).await;
        let m = loop {
            let m = hub.next_message().await.unwrap();
            if m.is(Kind::Response, "dataSend", "open") {
                break m;
            }
        };
        assert_eq!(m.status, Some(0));
        drop(hub);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn open_rejected_when_camera_inactive() {
        let main = Stream::detached_secs(8);
        let acc_model = classic_acc();
        {
            let mut a = acc_model.write().unwrap();
            let c = a
                .services
                .iter_mut()
                .filter(|s| s.ty == u::CAMERA_OPERATING_MODE)
                .flat_map(|s| &mut s.chars)
                .find(|c| c.ty == u::HOMEKIT_CAMERA_ACTIVE)
                .unwrap();
            c.value = serde_json::json!(0);
        }
        let rec = Recorder::new(main, watch::channel(true).1, acc_model);
        let (acc, mut hub) = peers().await;
        let task = tokio::spawn(rec.handle_conn(acc));
        send_open(&mut hub, 1, 1).await;
        let m = hub.next_message().await.unwrap();
        assert_eq!(
            m.body.get("status").and_then(DsValue::as_int),
            Some(reason::NOT_ALLOWED)
        );
        drop(hub);
        task.await.unwrap();
    }

    async fn next_data_type(hub: &mut HdsConn<DuplexStream>) -> (String, i64, bool) {
        loop {
            let m = hub.next_message().await.unwrap();
            if m.body.get("packets").is_some() {
                let d = data_of(&m);
                return (d.0, d.1, d.2);
            }
        }
    }

    async fn wait_open_response(hub: &mut HdsConn<DuplexStream>) -> Message {
        loop {
            let m = hub.next_message().await.unwrap();
            if m.is(Kind::Response, "dataSend", "open") {
                return m;
            }
        }
    }

    #[tokio::test]
    async fn open_with_wrong_type_or_target_is_rejected() {
        let main = Stream::detached_secs(8);
        let rec = Recorder::new(main, watch::channel(true).1, classic_acc());
        let (acc, mut hub) = peers().await;
        let task = tokio::spawn(rec.handle_conn(acc));
        for (id, ty, target) in [(1, "bogus", "controller"), (2, RECORDING_TYPE, "accessory")] {
            let h = DsValue::dict([
                ("protocol", DsValue::Str("dataSend".into())),
                ("request", DsValue::Str("open".into())),
                ("id", DsValue::Int(id)),
            ]);
            let body = DsValue::dict([
                ("streamId", DsValue::Int(id)),
                ("type", DsValue::Str(ty.into())),
                ("target", DsValue::Str(target.into())),
            ]);
            hub.send_raw_for_test(h, body).await;
            let m = hub.next_message().await.unwrap();
            assert_eq!(
                m.body.get("status").and_then(DsValue::as_int),
                Some(reason::UNEXPECTED_FAILURE)
            );
        }
        drop(hub);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn second_connection_rejected_busy() {
        let (_d, bin) = fake_ffmpeg(&sample_mp4(1), &[]);
        let main = Stream::detached_secs(8);
        main.push_frame(frame(0, 20));
        let mut rec = Recorder::new(main, watch::channel(true).1, classic_acc());
        Arc::get_mut(&mut rec).unwrap().bin = Some(bin);
        let (acc1, mut hub1) = peers().await;
        let (acc2, mut hub2) = peers().await;
        let t1 = tokio::spawn(rec.clone().handle_conn(acc1));
        let t2 = tokio::spawn(rec.clone().handle_conn(acc2));
        send_open(&mut hub1, 1, 1).await;
        assert_eq!(wait_open_response(&mut hub1).await.status, Some(0));
        assert_eq!(next_data_type(&mut hub1).await.0, "mediaInitialization");
        send_open(&mut hub2, 2, 2).await;
        let m = hub2.next_message().await.unwrap();
        assert_eq!(
            m.body.get("status").and_then(DsValue::as_int),
            Some(reason::BUSY)
        );
        drop(hub1);
        drop(hub2);
        let _ = t1.await;
        t2.await.unwrap();
    }

    #[tokio::test]
    async fn motion_false_rejects_recording_open() {
        let (d, bin) = fake_ffmpeg(&sample_mp4(1), &[]);
        let main = Stream::detached_secs(8);
        main.push_frame(frame(0, 20));
        let (mtx, mrx) = watch::channel(false);
        let mut rec = Recorder::new(main, mrx, classic_acc());
        Arc::get_mut(&mut rec).unwrap().bin = Some(bin);
        let (acc, mut hub) = peers().await;
        let task = tokio::spawn(rec.clone().handle_conn(acc));
        send_open(&mut hub, 1, 1).await;
        let m = hub.next_message().await.unwrap();
        assert_eq!(
            m.body.get("status").and_then(DsValue::as_int),
            Some(reason::NOT_ALLOWED)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!d.path().join("started").exists(), "ffmpeg must not spawn");
        // The connection keeps serving opens once motion is true.
        mtx.send(true).unwrap();
        send_open(&mut hub, 2, 2).await;
        let m = wait_open_response(&mut hub).await;
        assert_eq!(m.status, Some(0));
        drop(hub);
        let _ = task.await;
    }

    #[tokio::test]
    async fn motion_true_accepts_recording_open() {
        let (_d, bin) = fake_ffmpeg(&sample_mp4(1), &[]);
        let main = Stream::detached_secs(8);
        main.push_frame(frame(0, 20));
        let mut rec = Recorder::new(main, watch::channel(true).1, classic_acc());
        Arc::get_mut(&mut rec).unwrap().bin = Some(bin);
        let (acc, mut hub) = peers().await;
        let task = tokio::spawn(rec.clone().handle_conn(acc));
        send_open(&mut hub, 1, 1).await;
        assert_eq!(wait_open_response(&mut hub).await.status, Some(0));
        let d = next_data_type(&mut hub).await;
        assert_eq!((d.0.as_str(), d.1, d.2), ("mediaInitialization", 1, false));
        drop(hub);
        let _ = task.await;
    }

    #[tokio::test]
    async fn cap_ends_session_with_end_of_stream() {
        let tail = [boxed(b"moof", &[9; 24]), boxed(b"mdat", &[9; 50])].concat();
        let (_d, bin) = fake_ffmpeg(&sample_mp4(2), &tail);
        let main = Stream::detached_secs(8);
        main.push_frame(frame(0, 20));
        let mut rec = Recorder::with_max_duration(
            main,
            watch::channel(true).1,
            classic_acc(),
            Duration::from_millis(50),
        );
        Arc::get_mut(&mut rec).unwrap().bin = Some(bin);
        let (acc, mut hub) = peers().await;
        let t0 = Instant::now();
        let task = tokio::spawn(rec.clone().handle_conn(acc));
        send_open(&mut hub, 1, 1).await;
        assert_eq!(wait_open_response(&mut hub).await.status, Some(0));
        let eos = loop {
            let m = tokio::time::timeout(Duration::from_secs(2), hub.next_message())
                .await
                .expect("no endOfStream")
                .unwrap();
            let d = data_of(&m);
            if d.2 {
                break d;
            }
        };
        assert_eq!((eos.0.as_str(), eos.2), ("mediaFragment", true));
        assert!(t0.elapsed() < Duration::from_secs(2));
        // Busy was released: another open is accepted despite motion still true.
        send_open(&mut hub, 2, 2).await;
        assert_eq!(wait_open_response(&mut hub).await.status, Some(0));
        drop(hub);
        let _ = task.await;
    }

    #[tokio::test]
    async fn cap_without_final_fragment_closes_stream() {
        let init = [boxed(b"ftyp", b"isom0000"), boxed(b"moov", &[7; 40])].concat();
        let (_d, bin) = fake_ffmpeg(&init, &[]);
        let main = Stream::detached_secs(8);
        main.push_frame(frame(0, 20));
        let mut rec = Recorder::with_max_duration(
            main,
            watch::channel(true).1,
            classic_acc(),
            Duration::from_millis(50),
        );
        Arc::get_mut(&mut rec).unwrap().bin = Some(bin);
        let (acc, mut hub) = peers().await;
        let task = tokio::spawn(rec.clone().handle_conn(acc));
        send_open(&mut hub, 1, 1).await;
        assert_eq!(wait_open_response(&mut hub).await.status, Some(0));
        loop {
            let m = hub.next_message().await.unwrap();
            if m.is(Kind::Event, "dataSend", "close") && m.stream_id() == Some(1) {
                assert_eq!(
                    m.body.get("reason").and_then(DsValue::as_int),
                    Some(reason::NORMAL)
                );
                break;
            }
        }
        drop(hub);
        let _ = task.await;
    }

    #[tokio::test]
    async fn restarts_after_cap_while_motion_continues() {
        let tail = [boxed(b"moof", &[9; 24]), boxed(b"mdat", &[9; 50])].concat();
        let (_d, bin) = fake_ffmpeg(&sample_mp4(2), &tail);
        let main = Stream::detached_secs(8);
        main.push_frame(frame(0, 20));
        let mut rec = Recorder::with_max_duration(
            main,
            watch::channel(true).1,
            classic_acc(),
            Duration::from_millis(50),
        );
        Arc::get_mut(&mut rec).unwrap().bin = Some(bin);
        let (acc, mut hub) = peers().await;
        let task = tokio::spawn(rec.clone().handle_conn(acc));
        send_open(&mut hub, 1, 1).await;
        assert_eq!(wait_open_response(&mut hub).await.status, Some(0));
        loop {
            let m = hub.next_message().await.unwrap();
            if m.body.get("packets").is_some() && data_of(&m).2 {
                break;
            }
        }
        send_open(&mut hub, 2, 2).await;
        let resp = wait_open_response(&mut hub).await;
        assert_eq!(resp.status, Some(0));
        let init = next_data_type(&mut hub).await;
        assert_eq!(
            (init.0.as_str(), init.1, init.2),
            ("mediaInitialization", 1, false)
        );
        let frag = next_data_type(&mut hub).await;
        assert_eq!((frag.0.as_str(), frag.1), ("mediaFragment", 2));
        drop(hub);
        let _ = task.await;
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

    #[test]
    fn capture_writer_collects_bytes_and_flushes() {
        use std::io::Write;
        let mut cap = Capture::default();
        cap.write_all(b"abc").unwrap();
        cap.flush().unwrap();
        assert_eq!(&*cap.0.lock().unwrap(), b"abc");
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
        type Writer = Capture;

        fn make_writer(&'a self) -> Capture {
            self.clone()
        }
    }

    #[tokio::test]
    async fn early_exit_warns_once_and_retries_on_next_motion() {
        use std::os::unix::fs::PermissionsExt;
        let cap = Capture::default();
        let sub = tracing_subscriber::fmt()
            .with_writer(cap.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let _log = tracing::subscriber::set_default(sub);

        let d = tempfile::tempdir().unwrap();
        let init = [boxed(b"ftyp", b"isom0000"), boxed(b"moov", &[7; 40])].concat();
        std::fs::write(d.path().join("out.mp4"), &init).unwrap();
        let p = d.path().join("ffmpeg");
        let script = format!(
            "#!/bin/sh\nif [ ! -f '{}' ]; then\n  touch '{}'\n  cat '{}'\n  exit 1\nfi\ncat '{}'\ncat >/dev/null\n",
            d.path().join("ran").display(),
            d.path().join("ran").display(),
            d.path().join("out.mp4").display(),
            d.path().join("out.mp4").display(),
        );
        std::fs::write(&p, script).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        let bin = p.to_string_lossy().into_owned();

        let main = Stream::detached_secs(8);
        main.push_frame(frame(0, 20));
        let (mtx, mrx) = watch::channel(true);
        let mut rec = Recorder::new(main, mrx, classic_acc());
        Arc::get_mut(&mut rec).unwrap().bin = Some(bin);
        let (acc, mut hub) = peers().await;
        let task = tokio::spawn(rec.clone().handle_conn(acc));
        send_open(&mut hub, 1, 1).await;
        assert_eq!(wait_open_response(&mut hub).await.status, Some(0));
        assert_eq!(
            next_data_type(&mut hub).await,
            ("mediaInitialization".into(), 1, false)
        );
        // Early exit closes the stream cleanly on the same connection.
        let m = hub.next_message().await.unwrap();
        assert!(m.is(Kind::Event, "dataSend", "close"));
        let logs = String::from_utf8_lossy(&cap.0.lock().unwrap()).to_string();
        let warnings: Vec<&str> = logs
            .lines()
            .filter(|l| l.contains("ffmpeg exited early"))
            .collect();
        assert_eq!(warnings.len(), 1, "{logs}");
        assert!(warnings[0].contains("exit status"), "{logs}");
        assert!(!logs.contains("rtsp://"), "{logs}");

        // Open while motion is still true is refused (no fresh motion transition).
        send_open(&mut hub, 2, 2).await;
        let m = hub.next_message().await.unwrap();
        assert_eq!(
            m.body.get("status").and_then(DsValue::as_int),
            Some(reason::NOT_ALLOWED)
        );
        // Motion false rejects (and is observed) without arming the retry yet.
        mtx.send(false).unwrap();
        send_open(&mut hub, 3, 3).await;
        let m = hub.next_message().await.unwrap();
        assert_eq!(
            m.body.get("status").and_then(DsValue::as_int),
            Some(reason::NOT_ALLOWED)
        );
        // Motion false→true arms the retry; the next open runs ffmpeg normally.
        mtx.send(true).unwrap();
        send_open(&mut hub, 4, 4).await;
        assert_eq!(wait_open_response(&mut hub).await.status, Some(0));
        assert_eq!(
            next_data_type(&mut hub).await,
            ("mediaInitialization".into(), 1, false)
        );
        drop(hub);
        let _ = task.await;
    }

    #[tokio::test]
    async fn spawn_failure_arms_retry_gate_until_motion_retriggers() {
        let main = Stream::detached_secs(8);
        main.push_frame(frame(0, 20));
        let (mtx, mrx) = watch::channel(true);
        let mut rec = Recorder::new(main, mrx, classic_acc());
        Arc::get_mut(&mut rec).unwrap().bin = Some("/nonexistent/ffmpeg".into());
        let (acc, mut hub) = peers().await;
        let task = tokio::spawn(rec.clone().handle_conn(acc));

        send_open(&mut hub, 1, 1).await;
        assert_eq!(wait_open_response(&mut hub).await.status, Some(0));
        let close = hub.next_message().await.unwrap();
        assert!(close.is(Kind::Event, "dataSend", "close"));
        assert_eq!(
            close.body.get("reason").and_then(DsValue::as_int),
            Some(reason::UNEXPECTED_FAILURE)
        );

        send_open(&mut hub, 2, 2).await;
        let m = hub.next_message().await.unwrap();
        assert_eq!(
            m.body.get("status").and_then(DsValue::as_int),
            Some(reason::NOT_ALLOWED)
        );
        mtx.send(false).unwrap();
        send_open(&mut hub, 3, 3).await;
        let m = hub.next_message().await.unwrap();
        assert_eq!(
            m.body.get("status").and_then(DsValue::as_int),
            Some(reason::NOT_ALLOWED)
        );
        mtx.send(true).unwrap();
        send_open(&mut hub, 4, 4).await;
        assert_eq!(wait_open_response(&mut hub).await.status, Some(0));
        drop(hub);
        let _ = task.await;
    }

    thread_local! {
        static FAKE_TOOLS: std::cell::RefCell<Option<(String, String)>> =
            const { std::cell::RefCell::new(None) };
    }

    fn ffmpeg_bin() -> String {
        FAKE_TOOLS
            .with(|f| f.borrow().as_ref().map(|(ff, _)| ff.clone()))
            .unwrap_or_else(|| "ffmpeg".into())
    }

    fn ffprobe_bin() -> String {
        FAKE_TOOLS
            .with(|f| f.borrow().as_ref().map(|(_, fp)| fp.clone()))
            .unwrap_or_else(|| "ffprobe".into())
    }

    struct FakeTools;

    impl Drop for FakeTools {
        fn drop(&mut self) {
            FAKE_TOOLS.with(|f| *f.borrow_mut() = None);
        }
    }

    fn set_fake_tools(ffmpeg: &str, ffprobe: &str) -> FakeTools {
        FAKE_TOOLS.with(|f| *f.borrow_mut() = Some((ffmpeg.into(), ffprobe.into())));
        FakeTools
    }

    fn write_tool(dir: &Path, name: &str, body: &str) -> String {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p.to_string_lossy().into_owned()
    }

    fn ffmpeg_available() -> bool {
        [ffmpeg_bin(), ffprobe_bin()].iter().all(|bin| {
            std::process::Command::new(bin)
                .arg("-version")
                .output()
                .is_ok_and(|o| o.status.success())
        })
    }

    fn gen_media(args: &[&str]) -> Option<Vec<u8>> {
        let out = std::process::Command::new(ffmpeg_bin())
            .args(["-hide_banner", "-loglevel", "error"])
            .args(args)
            .output()
            .ok()?;
        out.status.success().then_some(out.stdout)
    }

    fn run_builder(
        plan: RecordingPlan,
        codec: Codec,
        sel: &Selected,
        fps: f32,
        video: &[u8],
        alaw: &[u8],
    ) -> Vec<u8> {
        use std::io::Write;
        let fifo = Fifo::new().unwrap();
        let args = build_ffmpeg_args(codec, sel, fps, Some(&fifo.0), plan);
        let mut child = std::process::Command::new(ffmpeg_bin())
            .args(["-hide_banner", "-loglevel", "error"])
            .args(&args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        let video = video.to_vec();
        let v = std::thread::spawn(move || {
            stdin.write_all(&video).unwrap();
        });
        let fifo_path = fifo.0.clone();
        let alaw = alaw.to_vec();
        let a = std::thread::spawn(move || {
            let mut f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&fifo_path)
                .unwrap();
            f.write_all(&alaw).unwrap();
            f.flush().unwrap();
            std::thread::sleep(Duration::from_millis(400));
        });
        let o = std::thread::spawn(move || {
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut stdout, &mut buf).unwrap();
            buf
        });
        let e = std::thread::spawn(move || {
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut stderr, &mut buf).unwrap();
            buf
        });
        let status = child.wait().unwrap();
        v.join().unwrap();
        a.join().unwrap();
        let out = o.join().unwrap();
        let err = e.join().unwrap();
        assert!(
            status.success(),
            "ffmpeg failed: {}",
            String::from_utf8_lossy(&err)
        );
        assert!(
            !out.is_empty(),
            "no fMP4 output: {}",
            String::from_utf8_lossy(&err)
        );
        out
    }

    fn probe(mp4: &[u8]) -> String {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("out.mp4");
        std::fs::write(&path, mp4).unwrap();
        let out = std::process::Command::new(ffprobe_bin())
            .args([
                "-v",
                "error",
                "-show_entries",
                "stream=codec_name,width,height",
                "-of",
                "default=nw=1",
            ])
            .arg(&path)
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).to_string()
    }

    fn probe_field(text: &str, key: &str) -> Vec<u32> {
        text.lines()
            .filter_map(|l| l.strip_prefix(&format!("{key}=")))
            .filter_map(|v| v.parse().ok())
            .collect()
    }

    #[test]
    fn default_tool_names_are_ffmpeg_and_ffprobe() {
        assert_eq!(ffmpeg_bin(), "ffmpeg");
        assert_eq!(ffprobe_bin(), "ffprobe");
    }

    #[test]
    fn fake_tools_cover_ffmpeg_helpers() {
        let d = tempfile::tempdir().unwrap();
        let ff = write_tool(d.path(), "ffmpeg", "printf 'media-data'; exit 0");
        let fp = write_tool(
            d.path(),
            "ffprobe",
            "printf 'codec_name=h264\\nwidth=640\\nheight=360\\n'",
        );
        let _g = set_fake_tools(&ff, &fp);
        assert!(ffmpeg_available());
        assert_eq!(gen_media(&["-version"]).unwrap(), b"media-data");
        let info = probe(b"mp4");
        assert!(info.contains("codec_name=h264"));
        assert_eq!(probe_field(&info, "width"), vec![640]);
        assert_eq!(probe_field(&info, "height"), vec![360]);
    }

    #[test]
    fn failing_fake_tools_report_unavailable_and_no_media() {
        let d = tempfile::tempdir().unwrap();
        let ff = write_tool(d.path(), "ffmpeg", "exit 2");
        let fp = write_tool(d.path(), "ffprobe", "exit 0");
        let _g = set_fake_tools(&ff, &fp);
        assert!(!ffmpeg_available());
        assert!(gen_media(&["-version"]).is_none());
    }

    fn run_builder_with_fake(body: &str) -> (tempfile::TempDir, FakeTools) {
        let d = tempfile::tempdir().unwrap();
        let ff = write_tool(d.path(), "ffmpeg", body);
        let fp = write_tool(d.path(), "ffprobe", "exit 0");
        let g = set_fake_tools(&ff, &fp);
        (d, g)
    }

    #[test]
    fn run_builder_streams_fake_ffmpeg_output() {
        let (_d, _g) = run_builder_with_fake("cat >/dev/null; printf 'ftyp-mp4'");
        let plan = RecordingPlan {
            video: VideoMode::Transcode,
            audio: AudioMode::TranscodeAac,
        };
        let out = run_builder(
            plan,
            Codec::H265,
            &Selected::default(),
            25.0,
            b"\0\0\0\x01x",
            &[0xd5, 0xd5],
        );
        assert_eq!(out, b"ftyp-mp4");
    }

    #[test]
    #[should_panic(expected = "ffmpeg failed")]
    fn run_builder_panics_when_fake_ffmpeg_fails() {
        let (_d, _g) = run_builder_with_fake("cat >/dev/null; exit 1");
        let plan = RecordingPlan {
            video: VideoMode::Transcode,
            audio: AudioMode::TranscodeAac,
        };
        let _ = run_builder(
            plan,
            Codec::H265,
            &Selected::default(),
            25.0,
            b"\0\0\0\x01x",
            &[0xd5],
        );
    }

    #[test]
    #[should_panic(expected = "no fMP4 output")]
    fn run_builder_panics_on_empty_output() {
        let (_d, _g) = run_builder_with_fake("cat >/dev/null");
        let plan = RecordingPlan {
            video: VideoMode::Transcode,
            audio: AudioMode::TranscodeAac,
        };
        let _ = run_builder(
            plan,
            Codec::H265,
            &Selected::default(),
            25.0,
            b"\0\0\0\x01x",
            &[0xd5],
        );
    }

    #[test]
    #[ignore = "requires ffmpeg/ffprobe"]
    fn remux_and_transcode_outputs_probe_clean() {
        if !ffmpeg_available() {
            eprintln!("skip: ffmpeg/ffprobe not installed");
            return;
        }
        let h264 = gen_media(&[
            "-f",
            "lavfi",
            "-i",
            "testsrc2=size=1920x1080:rate=30:duration=2",
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            "-pix_fmt",
            "yuv420p",
            "-profile:v",
            "high",
            "-bf",
            "0",
            "-g",
            "30",
            "-f",
            "h264",
            "pipe:1",
        ]);
        let alaw = gen_media(&[
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=440:sample_rate=8000:duration=2",
            "-c:a",
            "pcm_alaw",
            "-ar",
            "8000",
            "-ac",
            "1",
            "-f",
            "alaw",
            "pipe:1",
        ]);
        let (Some(h264), Some(alaw)) = (h264, alaw) else {
            eprintln!("skip: ffmpeg lacks libx264 or pcm_alaw");
            return;
        };
        let sel = Selected::default();
        let remux_plan = recording_policy(
            Codec::H264,
            1920,
            1080,
            h264_pixel_format(&h264),
            SourceAudio::Alaw,
            &sel,
        );
        assert_eq!(remux_plan.video, VideoMode::Copy);
        let remux = run_builder(remux_plan, Codec::H264, &sel, 30.0, &h264, &alaw);
        let info = probe(&remux);
        assert!(info.contains("codec_name=h264"), "{info}");
        assert!(info.contains("codec_name=aac"), "{info}");
        assert!(!info.contains("hevc"), "{info}");
        let widths = probe_field(&info, "width");
        let heights = probe_field(&info, "height");
        assert!(
            widths.iter().all(|w| *w <= 1920) && heights.iter().all(|h| *h <= 1080),
            "{info}"
        );

        let hevc = gen_media(&[
            "-f",
            "lavfi",
            "-i",
            "testsrc2=size=1280x720:rate=30:duration=2",
            "-c:v",
            "libx265",
            "-preset",
            "ultrafast",
            "-x265-params",
            "log-level=error",
            "-pix_fmt",
            "yuv420p",
            "-f",
            "hevc",
            "pipe:1",
        ]);
        let Some(hevc) = hevc else {
            eprintln!("skip: ffmpeg lacks libx265");
            return;
        };
        let small = Selected {
            width: 640,
            height: 360,
            ..Selected::default()
        };
        let transcode_plan = recording_policy(
            Codec::H265,
            1280,
            720,
            SourcePixelFormat::Other,
            SourceAudio::Alaw,
            &small,
        );
        assert_eq!(transcode_plan.video, VideoMode::Transcode);
        let transcoded = run_builder(transcode_plan, Codec::H265, &small, 30.0, &hevc, &alaw);
        let info = probe(&transcoded);
        assert!(info.contains("codec_name=h264"), "{info}");
        assert!(info.contains("codec_name=aac"), "{info}");
        assert!(!info.contains("hevc"), "{info}");
        let widths = probe_field(&info, "width");
        let heights = probe_field(&info, "height");
        assert!(
            widths.iter().all(|w| *w <= 640) && heights.iter().all(|h| *h <= 360),
            "{info}"
        );
    }

    fn env(k: &str) -> String {
        std::env::var(k).unwrap_or_else(|_| panic!("missing {k}"))
    }

    #[test]
    fn env_reads_existing_variable() {
        assert!(!env("PATH").is_empty());
    }

    #[test]
    #[should_panic(expected = "missing HKSV_TEST_MISSING_VAR")]
    fn env_panics_when_variable_is_missing() {
        let _ = env("HKSV_TEST_MISSING_VAR");
    }

    /// ~12 s of real motion + prebuffer: validates the fMP4 with ffprobe (h264 + aac, >= 10 s).
    #[tokio::test]
    #[ignore = "requires a real camera (SPIKE_RTSP_MAIN_URL) and ffmpeg/ffprobe"]
    async fn real_camera_records_fmp4() {
        let _ = tracing_subscriber::fmt().with_env_filter("info").try_init();
        let main = Stream::spawn(env("SPIKE_RTSP_MAIN_URL"), 8);
        for _ in 0..300 {
            if main.info().is_some() && main.ring().read().unwrap().last_pts().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        tokio::time::sleep(Duration::from_secs(9)).await; // fills the prebuffer
        let (_mtx, mrx) = watch::channel(true);
        let acc_model = classic_acc();
        {
            let mut a = acc_model.write().unwrap();
            let c = a
                .services
                .iter_mut()
                .filter(|s| s.ty == u::CAMERA_EVENT_RECORDING_MANAGEMENT)
                .flat_map(|s| &mut s.chars)
                .find(|c| c.ty == u::RECORDING_AUDIO_ACTIVE)
                .unwrap();
            c.value = serde_json::json!(1);
        }
        let rec = Recorder::new(main, mrx, acc_model);

        let (acc, mut hub) = peers().await;
        let task = tokio::spawn(rec.clone().handle_conn(acc));
        send_open(&mut hub, 1, 1).await;
        assert_eq!(hub.next_message().await.unwrap().status, Some(0));
        let t0 = Instant::now();
        let mut mp4 = vec![];
        loop {
            if t0.elapsed() > Duration::from_secs(12) {
                // The hub decides the end: it closes the stream.
                let h = DsValue::dict([
                    ("protocol", DsValue::Str("dataSend".into())),
                    ("event", DsValue::Str("close".into())),
                ]);
                hub.send_raw_for_test(h, DsValue::dict([("streamId", DsValue::Int(1))]))
                    .await;
                break;
            }
            let m = tokio::time::timeout(Duration::from_secs(30), hub.next_message())
                .await
                .expect("no data")
                .unwrap();
            if m.is(Kind::Event, "dataSend", "close") {
                break;
            }
            let Some(DsValue::Array(p)) = m.body.get("packets") else {
                continue;
            };
            if let Some(DsValue::Data(d)) = p[0].get("data") {
                mp4.extend_from_slice(d);
            }
            if m.body.get("endOfStream") == Some(&DsValue::Bool(true)) {
                break;
            }
        }
        let out = std::env::var("REC_OUT").unwrap_or_else(|_| "/tmp/frigate-clip-rec.mp4".into());
        std::fs::write(&out, &mp4).unwrap();
        println!("fMP4: {} bytes in {:?}", mp4.len(), t0.elapsed());
        drop(hub);
        let _ = task.await;
        let probe = std::process::Command::new("ffprobe")
            .args([
                "-v",
                "error",
                "-show_entries",
                "stream=codec_name,codec_type:format=duration",
                "-of",
                "default=nw=1",
            ])
            .arg(&out)
            .output()
            .unwrap();
        let txt = String::from_utf8_lossy(&probe.stdout).to_string();
        println!("{txt}");
        assert!(
            txt.contains("codec_name=h264") && txt.contains("codec_name=aac"),
            "{txt}"
        );
        let dur: f64 = txt
            .lines()
            .find_map(|l| l.strip_prefix("duration="))
            .unwrap()
            .parse()
            .unwrap();
        assert!(dur >= 10.0, "duration {dur}");
    }

    fn script_bin(dir: &Path, body: &str) -> String {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join("ffmpeg");
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p.to_string_lossy().into_owned()
    }

    fn set_char(acc: &Arc<RwLock<Accessory>>, svc: Uuid, ch: Uuid, value: Value) {
        let mut a = acc.write().unwrap();
        let c = a
            .services
            .iter_mut()
            .filter(|s| s.ty == svc)
            .flat_map(|s| &mut s.chars)
            .find(|c| c.ty == ch)
            .unwrap();
        c.value = value;
    }

    fn selected_tlv_with_audio(rate: u8, kbps: Option<u32>) -> Vec<u8> {
        let rec = Tlv8::new()
            .push(1, &8000u32.to_le_bytes())
            .push_u64(2, 1)
            .push(
                3,
                &Tlv8::new()
                    .push_u8(1, 0)
                    .push(2, &Tlv8::new().push(1, &4000u32.to_le_bytes()).encode())
                    .encode(),
            )
            .encode();
        let video = Tlv8::new()
            .push_u8(1, 0)
            .push(
                2,
                &Tlv8::new()
                    .push_u8(1, 1)
                    .push_u8(2, 1)
                    .push(3, &1500u32.to_le_bytes())
                    .push(4, &4000u32.to_le_bytes())
                    .encode(),
            )
            .push(
                3,
                &Tlv8::new()
                    .push(1, &1280u16.to_le_bytes())
                    .push(2, &720u16.to_le_bytes())
                    .push_u8(3, 30)
                    .encode(),
            )
            .encode();
        let mut ap = Tlv8::new().push_u8(1, 1).push_u8(2, 0).push_u8(3, rate);
        if let Some(k) = kbps {
            ap = ap.push(4, &k.to_le_bytes());
        }
        let audio = Tlv8::new().push_u8(1, 0).push(2, &ap.encode()).encode();
        Tlv8::new()
            .push(1, &rec)
            .push(2, &video)
            .push(3, &audio)
            .encode()
    }

    #[test]
    fn selected_config_parses_all_audio_rates_and_default_kbps() {
        for (code, hz) in [
            (0u8, 8000u32),
            (1, 16_000),
            (2, 24_000),
            (3, 32_000),
            (4, 44_100),
            (5, 48_000),
        ] {
            let s = Selected::parse(&selected_tlv_with_audio(code, Some(10))).unwrap();
            assert_eq!(s.audio_hz, hz);
            assert_eq!(s.audio_kbps, 10);
        }
        let s = Selected::parse(&selected_tlv_with_audio(1, None)).unwrap();
        assert_eq!(s.audio_kbps, 32);
        assert!(Selected::parse(&selected_tlv_with_audio(6, Some(10))).is_err());
    }

    #[test]
    fn fifo_new_creates_and_drop_removes() {
        use std::os::unix::fs::FileTypeExt;
        let f = Fifo::new().unwrap();
        let md = std::fs::symlink_metadata(&f.0).unwrap();
        assert!(md.file_type().is_fifo());
        let path = f.0.clone();
        drop(f);
        assert!(!path.exists());
    }

    #[test]
    fn fifo_new_at_reports_cstring_and_mkfifo_errors() {
        use std::os::unix::ffi::OsStringExt;
        let bad = PathBuf::from(std::ffi::OsString::from_vec(b"/tmp/bad\0name".to_vec()));
        let err = Fifo::new_at(bad).err().unwrap();
        assert!(err.to_string().contains("nul"), "{err:#}");
        let d = tempfile::tempdir().unwrap();
        let existing = d.path().join("regular");
        std::fs::write(&existing, b"x").unwrap();
        let err = Fifo::new_at(existing).err().unwrap();
        assert!(format!("{err:#}").contains("mkfifo"), "{err:#}");
    }

    #[test]
    fn recorder_accessors_expose_main_and_max_duration() {
        let main = Stream::detached();
        let rec = Recorder::new(main.clone(), watch::channel(true).1, classic_acc());
        assert!(rec.main_is(&main));
        assert!(!rec.main_is(&Stream::detached()));
        assert_eq!(rec.max_duration(), Duration::from_secs(180));
        let rec = Recorder::with_max_duration(
            main.clone(),
            watch::channel(true).1,
            classic_acc(),
            Duration::from_secs(9),
        );
        assert!(rec.main_is(&main));
        assert_eq!(rec.max_duration(), Duration::from_secs(9));
    }

    #[test]
    fn selected_falls_back_to_default_when_209_is_missing_or_invalid() {
        let acc = classic_acc();
        let rec = Recorder::new(Stream::detached(), watch::channel(true).1, acc.clone());
        assert_eq!(rec.selected(), Selected::default());
        for bad in [
            serde_json::json!("%%%"),
            serde_json::json!(B64.encode([1u8, 2, 3])),
            serde_json::json!(""),
        ] {
            set_char(
                &acc,
                u::CAMERA_EVENT_RECORDING_MANAGEMENT,
                u::SELECTED_CAMERA_RECORDING_CONFIG,
                bad,
            );
            assert_eq!(rec.selected(), Selected::default());
        }
        set_char(
            &acc,
            u::CAMERA_EVENT_RECORDING_MANAGEMENT,
            u::SELECTED_CAMERA_RECORDING_CONFIG,
            serde_json::json!(B64.encode(selected_tlv())),
        );
        assert_eq!(rec.selected(), Selected::parse(&selected_tlv()).unwrap());
    }

    #[test]
    fn retry_gate_opens_only_after_false_to_true_motion() {
        let (tx, rx) = watch::channel(false);
        let mut gate = RetryGate { failed: false, rx };
        assert!(gate.allows_open());
        gate.fail();
        assert!(!gate.allows_open());
        tx.send(true).unwrap();
        assert!(gate.allows_open());
        assert!(gate.allows_open());
        gate.fail();
        tx.send(false).unwrap();
        assert!(!gate.allows_open());
        tx.send(true).unwrap();
        assert!(gate.allows_open());
    }

    #[tokio::test]
    async fn start_ignores_missing_and_spawns_available_connection_channels() {
        let rec = Recorder::new(Stream::detached(), watch::channel(false).1, classic_acc());
        let srv = HdsServer::new();
        rec.start(&srv);
        let taken = HdsServer::new();
        let _rx = taken.connections().unwrap();
        rec.start(&taken);
    }

    #[tokio::test]
    async fn serve_connections_hands_socket_to_handler() {
        let rec = Recorder::new(Stream::detached(), watch::channel(false).1, classic_acc());
        let (tx, rx) = mpsc::channel::<HdsConn<DuplexStream>>(1);
        let serve = tokio::spawn(rec.clone().serve_connections(rx));
        let (acc, mut hub) = peers().await;
        tx.send(acc).await.unwrap();
        drop(tx);
        send_open(&mut hub, 1, 1).await;
        let m = wait_open_response(&mut hub).await;
        assert_eq!(
            m.body.get("status").and_then(DsValue::as_int),
            Some(reason::NOT_ALLOWED)
        );
        drop(hub);
        serve.await.unwrap();
    }

    async fn send_open_fields(
        c: &mut HdsConn<DuplexStream>,
        id: i64,
        stream: i64,
        ty: &str,
        target: &str,
    ) {
        let h = DsValue::dict([
            ("protocol", DsValue::Str("dataSend".into())),
            ("request", DsValue::Str("open".into())),
            ("id", DsValue::Int(id)),
        ]);
        let body = DsValue::dict([
            ("streamId", DsValue::Int(stream)),
            ("type", DsValue::Str(ty.into())),
            ("target", DsValue::Str(target.into())),
        ]);
        c.send_raw_for_test(h, body).await;
    }

    #[tokio::test]
    async fn handler_returns_when_reply_writes_fail() {
        let rec = Recorder::new(Stream::detached(), watch::channel(true).1, classic_acc());
        let (acc, mut hub) = peers().await;
        let task = tokio::spawn(rec.clone().handle_conn(acc));
        send_open_fields(&mut hub, 1, 1, "bogus", "controller").await;
        drop(hub);
        task.await.unwrap();

        let rec = Recorder::new(Stream::detached(), watch::channel(true).1, classic_acc());
        rec.busy.store(true, Ordering::Release);
        let (acc, mut hub) = peers().await;
        let task = tokio::spawn(rec.handle_conn(acc));
        send_open(&mut hub, 1, 1).await;
        drop(hub);
        task.await.unwrap();

        let rec = Recorder::new(Stream::detached(), watch::channel(false).1, classic_acc());
        let (acc, mut hub) = peers().await;
        let task = tokio::spawn(rec.handle_conn(acc));
        send_open(&mut hub, 1, 1).await;
        drop(hub);
        task.await.unwrap();

        let rec = Recorder::new(Stream::detached(), watch::channel(true).1, classic_acc());
        let (acc, mut hub) = peers().await;
        let task = tokio::spawn(rec.handle_conn(acc));
        send_open(&mut hub, 1, 1).await;
        drop(hub);
        task.await.unwrap();
    }

    fn h264_keyframe(pts90k: i64) -> Frame {
        Frame {
            pts90k,
            keyframe: true,
            annexb: bytes::Bytes::from(h264_sps(66, &|_| {})),
        }
    }

    fn audio_main(codec: Codec) -> Stream {
        let main = Stream::detached_with(
            crate::media::StreamInfo {
                width: 1280,
                height: 720,
                fps: 25.0,
                has_audio_alaw: true,
            },
            codec,
            None,
        );
        main.push_frame(h264_keyframe(0));
        main.push_frame(h264_keyframe(90_000));
        main
    }

    #[tokio::test]
    async fn audio_fifo_creation_failure_arms_retry_gate() {
        let acc = classic_acc();
        set_char(
            &acc,
            u::CAMERA_EVENT_RECORDING_MANAGEMENT,
            u::RECORDING_AUDIO_ACTIVE,
            serde_json::json!(1),
        );
        let d = tempfile::tempdir().unwrap();
        let blocker = d.path().join("not-a-dir");
        std::fs::write(&blocker, b"x").unwrap();
        let mut rec = Recorder::new(audio_main(Codec::H264), watch::channel(true).1, acc);
        Arc::get_mut(&mut rec).unwrap().fifo_dir = Some(blocker);
        let (conn, mut hub) = peers().await;
        let task = tokio::spawn(rec.clone().handle_conn(conn));
        send_open(&mut hub, 1, 1).await;
        assert_eq!(wait_open_response(&mut hub).await.status, Some(0));
        let close = hub.next_message().await.unwrap();
        assert!(close.is(Kind::Event, "dataSend", "close"));
        assert_eq!(
            close.body.get("reason").and_then(DsValue::as_int),
            Some(reason::UNEXPECTED_FAILURE)
        );
        send_open(&mut hub, 2, 2).await;
        let m = wait_open_response(&mut hub).await;
        assert_eq!(
            m.body.get("status").and_then(DsValue::as_int),
            Some(reason::NOT_ALLOWED)
        );
        drop(hub);
        let _ = task.await;
    }

    #[tokio::test]
    async fn h264_copy_recording_with_alaw_audio_aborts_fifo_pump() {
        let (_d, bin) = fake_ffmpeg(&sample_mp4(1), &[]);
        let acc = classic_acc();
        set_char(
            &acc,
            u::CAMERA_EVENT_RECORDING_MANAGEMENT,
            u::RECORDING_AUDIO_ACTIVE,
            serde_json::json!(1),
        );
        let mut rec = Recorder::new(audio_main(Codec::H264), watch::channel(true).1, acc);
        Arc::get_mut(&mut rec).unwrap().bin = Some(bin);
        let (conn, mut hub) = peers().await;
        let task = tokio::spawn(rec.clone().handle_conn(conn));
        send_open(&mut hub, 1, 1).await;
        assert_eq!(wait_open_response(&mut hub).await.status, Some(0));
        assert_eq!(
            next_data_type(&mut hub).await,
            ("mediaInitialization".into(), 1, false)
        );
        let h = DsValue::dict([
            ("protocol", DsValue::Str("dataSend".into())),
            ("event", DsValue::Str("close".into())),
        ]);
        hub.send_raw_for_test(h, DsValue::dict([("streamId", DsValue::Int(1))]))
            .await;
        drop(hub);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn audio_decision_uses_hint_when_info_missing() {
        use std::os::unix::fs::PermissionsExt;
        let acc = classic_acc();
        set_char(
            &acc,
            u::CAMERA_EVENT_RECORDING_MANAGEMENT,
            u::RECORDING_AUDIO_ACTIVE,
            serde_json::json!(1),
        );
        let main = Stream::detached_with(
            crate::media::StreamInfo {
                width: 1280,
                height: 720,
                fps: 25.0,
                has_audio_alaw: true,
            },
            Codec::H264,
            Some(Duration::from_secs(60)),
        );
        main.push_frame(h264_keyframe(0));
        main.push_frame(h264_keyframe(90_000));
        assert!(main.info().is_none());
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("out.mp4"), sample_mp4(1)).unwrap();
        let args_path = d.path().join("args");
        let p = d.path().join("ffmpeg");
        std::fs::write(
            &p,
            format!(
                "#!/bin/sh\necho \"$@\" >> '{}'\ncat '{}'\ncat >/dev/null\n",
                args_path.display(),
                d.path().join("out.mp4").display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut rec = Recorder::new(main, watch::channel(true).1, acc);
        Arc::get_mut(&mut rec).unwrap().bin = Some(p.to_string_lossy().into_owned());
        let (conn, mut hub) = peers().await;
        let task = tokio::spawn(rec.clone().handle_conn(conn));
        send_open(&mut hub, 1, 1).await;
        assert_eq!(wait_open_response(&mut hub).await.status, Some(0));
        let end = tokio::time::Instant::now() + Duration::from_secs(2);
        let text = loop {
            let text = std::fs::read_to_string(&args_path).unwrap_or_default();
            if text.contains("-f alaw") {
                break text;
            }
            assert!(
                tokio::time::Instant::now() < end,
                "audio not enabled: {text}"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        assert!(text.contains("-map 1:a:0"), "{text}");
        drop(hub);
        let _ = task.await;
    }

    #[tokio::test]
    async fn pump_audio_writes_silence_and_audio_and_stops_on_close() {
        let (tx, rx) = tokio::net::unix::pipe::pipe().unwrap();
        let (ptx, prx) = tokio::sync::broadcast::channel::<AudioPacket>(4);
        let mut rx = rx;
        let reader = tokio::spawn(async move {
            let mut out = Vec::new();
            let mut buf = [0u8; 32];
            loop {
                let n = rx.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
            out
        });
        let task = tokio::spawn(pump_audio(prx, tx, 3));
        for i in 0..8u8 {
            let _ = ptx.send(AudioPacket {
                pts: i64::from(i),
                alaw: bytes::Bytes::from(vec![i; 2]),
            });
        }
        ptx.send(AudioPacket {
            pts: 9,
            alaw: bytes::Bytes::from_static(&[0xAA, 0xBB]),
        })
        .unwrap();
        drop(ptx);
        task.await.unwrap().unwrap();
        let out = reader.await.unwrap();
        assert_eq!(&out[..3], &[ALAW_SILENCE; 3]);
        assert!(out.windows(2).position(|w| w == [0xAA, 0xBB]).is_some());
        assert!(out.len() > 3);
    }

    #[tokio::test]
    async fn pump_audio_propagates_write_errors() {
        let (tx, rx) = tokio::net::unix::pipe::pipe().unwrap();
        drop(rx);
        let (_ptx, prx) = tokio::sync::broadcast::channel::<AudioPacket>(1);
        let err = pump_audio(prx, tx, 1).await.unwrap_err();
        assert!(!err.to_string().is_empty());
    }

    #[tokio::test]
    async fn read_segments_forwards_and_stops_on_dropped_receiver() {
        let mp4 = sample_mp4(2);
        let (mut tx, rx) = tokio::io::duplex(1024);
        let (seg_tx, mut seg_rx) = mpsc::channel::<Segment>(8);
        let reader = tokio::spawn(read_segments(rx, seg_tx));
        tx.write_all(&mp4).await.unwrap();
        tx.shutdown().await.unwrap();
        let mut got = 0;
        while seg_rx.recv().await.is_some() {
            got += 1;
        }
        reader.await.unwrap();
        assert_eq!(got, 3);

        let (mut tx, rx) = tokio::io::duplex(1024);
        let (seg_tx, seg_rx) = mpsc::channel::<Segment>(1);
        drop(seg_rx);
        tx.write_all(&mp4).await.unwrap();
        tx.shutdown().await.unwrap();
        read_segments(rx, seg_tx).await;
    }

    #[test]
    fn splitter_handles_extended_corrupt_and_unknown_boxes() {
        let ext = |ty: &[u8; 4], payload: &[u8]| {
            let total = 16 + payload.len() as u64;
            let mut v = 1u32.to_be_bytes().to_vec();
            v.extend_from_slice(ty);
            v.extend_from_slice(&total.to_be_bytes());
            v.extend_from_slice(payload);
            v
        };
        let mut sp = Mp4Splitter::default();
        let ftyp = ext(b"ftyp", b"isom0000");
        assert!(sp.push(&ftyp[..8]).is_empty());
        let moov = ext(b"moov", &[7; 4]);
        let moof = ext(b"moof", &[1; 8]);
        let mdat = ext(b"mdat", &[2; 12]);
        let mut mp4 = ftyp[8..].to_vec();
        mp4.extend_from_slice(&moov);
        mp4.extend(boxed(b"free", b"junk"));
        mp4.extend_from_slice(&boxed(b"mdat", b"orphan"));
        mp4.extend_from_slice(&moof);
        mp4.extend_from_slice(&mdat);
        let mut segs = sp.push(&mp4);
        segs.extend(sp.push(&[]));
        assert_eq!(segs.len(), 2);
        assert!(matches!(&segs[0], Segment::Init(b) if b.len() == ftyp.len() + moov.len()));
        assert!(matches!(&segs[1], Segment::Fragment(b) if b.len() == moof.len() + mdat.len()));

        let mut sp = Mp4Splitter::default();
        let init = [boxed(b"ftyp", b"isom"), boxed(b"moov", &[7; 4])].concat();
        let bad = [0u32.to_be_bytes().as_slice(), b"free"].concat();
        let segs = sp.push(&[init.as_slice(), bad.as_slice()].concat());
        assert_eq!(segs.len(), 1);
        assert_eq!(sp.push(&[]), vec![]);
    }

    #[test]
    fn reason_note_names_all_reasons() {
        let msg = |body| Message {
            kind: Kind::Request,
            protocol: "dataSend".into(),
            topic: "x".into(),
            id: Some(1),
            status: None,
            body,
        };
        for (n, name) in [
            (0, "NORMAL"),
            (1, "NOT_ALLOWED"),
            (2, "BUSY"),
            (3, "CANCELLED"),
            (4, "UNSUPPORTED"),
            (5, "UNEXPECTED_FAILURE"),
            (6, "TIMEOUT"),
            (7, "BAD_DATA"),
            (8, "PROTOCOL_ERROR"),
            (9, "INVALID_CONFIGURATION"),
        ] {
            assert_eq!(
                reason_note(&msg(DsValue::dict([("reason", DsValue::Int(n))]))),
                format!(" [reason={name}]")
            );
        }
        assert_eq!(reason_note(&msg(DsValue::dict([]))), "");
        assert_eq!(
            reason_note(&msg(DsValue::dict([("reason", DsValue::Str("x".into()))]))),
            ""
        );
        assert_eq!(
            reason_note(&msg(DsValue::dict([("reason", DsValue::Int(10))]))),
            ""
        );
    }

    fn fbox(ty: &[u8; 4], version: u8, flags: u32, rest: &[u8]) -> Vec<u8> {
        let mut p = vec![
            version,
            (flags >> 16) as u8,
            (flags >> 8) as u8,
            flags as u8,
        ];
        p.extend_from_slice(rest);
        boxed(ty, &p)
    }

    fn tkhd_or_mdhd(ty: &[u8; 4], version: u8, value: u32) -> Vec<u8> {
        let mut rest = vec![0u8; if version == 1 { 20 } else { 12 }];
        let off = if version == 1 { 16 } else { 8 };
        rest[off..off + 4].copy_from_slice(&value.to_be_bytes());
        fbox(ty, version, 0, &rest)
    }

    fn hdlr_box(kind: &[u8; 4]) -> Vec<u8> {
        let mut rest = vec![0u8; 4];
        rest.extend_from_slice(kind);
        fbox(b"hdlr", 0, 0, &rest)
    }

    fn avc_entry(w: Option<u16>, h: Option<u16>, avcc: bool) -> Vec<u8> {
        let mut payload = vec![0u8; if w.is_some() || h.is_some() { 78 } else { 0 }];
        if let Some(w) = w {
            payload[24..26].copy_from_slice(&w.to_be_bytes());
        }
        if let Some(h) = h {
            payload[26..28].copy_from_slice(&h.to_be_bytes());
        }
        if avcc {
            payload.extend(boxed(b"avcC", &[1, 0x64, 0, 0x1f]));
        }
        boxed(b"avc1", &payload)
    }

    fn mp4a_entry(ch: Option<u16>, rate: Option<u32>, esds: bool) -> Vec<u8> {
        let mut payload = vec![
            0u8;
            if ch.is_some() || rate.is_some() || esds {
                28
            } else {
                0
            }
        ];
        if let Some(ch) = ch {
            payload[16..18].copy_from_slice(&ch.to_be_bytes());
        }
        if let Some(rate) = rate {
            payload[24..28].copy_from_slice(&(rate << 16).to_be_bytes());
        }
        if esds {
            payload.extend(boxed(b"esds", &[0, 0, 0, 0]));
        }
        boxed(b"mp4a", &payload)
    }

    fn stsd_box(entry: Option<Vec<u8>>) -> Vec<u8> {
        let mut payload = vec![0u8; 8];
        if let Some(e) = entry {
            payload.extend(e);
        }
        boxed(b"stsd", &payload)
    }

    fn trak(
        version: u8,
        id: u32,
        timescale: u32,
        hdlr: Option<&[u8; 4]>,
        stsd: Option<Vec<u8>>,
    ) -> Vec<u8> {
        let tkhd = tkhd_or_mdhd(b"tkhd", version, id);
        let mut mdia = tkhd_or_mdhd(b"mdhd", version, timescale);
        if let Some(k) = hdlr {
            mdia.extend(hdlr_box(k));
        }
        if let Some(s) = stsd {
            mdia.extend(boxed(b"minf", &boxed(b"stbl", &s)));
        }
        boxed(b"trak", &[tkhd, boxed(b"mdia", &mdia)].concat())
    }

    #[test]
    fn inspect_boxes_and_init_timescales() {
        let init = [
            boxed(b"ftyp", b"isom0000"),
            boxed(
                b"moov",
                &[
                    trak(0, 1, 90_000, Some(b"vide"), None),
                    trak(1, 2, 48_000, Some(b"soun"), None),
                    boxed(b"free", b"x"),
                ]
                .concat(),
            ),
        ]
        .concat();
        assert_eq!(
            inspect::init_timescales(&init),
            vec![(1, 90_000), (2, 48_000)]
        );
        assert!(inspect::init_timescales(&boxed(b"ftyp", b"isom")).is_empty());
        let bad = boxed(
            b"moov",
            &[
                boxed(b"trak", &[]),
                boxed(b"trak", &boxed(b"tkhd", &[])),
                boxed(
                    b"trak",
                    &[tkhd_or_mdhd(b"tkhd", 0, 4), boxed(b"mdia", &[])].concat(),
                ),
                boxed(
                    b"trak",
                    &[
                        tkhd_or_mdhd(b"tkhd", 0, 5),
                        boxed(b"mdia", &boxed(b"mdhd", &[])),
                    ]
                    .concat(),
                ),
            ]
            .concat(),
        );
        assert!(inspect::init_timescales(&bad).is_empty());
        let mut junk = bad.clone();
        junk.extend_from_slice(&[0, 0, 0, 2, b'x', b'y', b'z', b'w']);
        assert!(inspect::init_timescales(&junk).is_empty());
    }

    #[test]
    fn inspect_describe_init_reports_track_details() {
        let video = trak(
            0,
            1,
            90_000,
            Some(b"vide"),
            Some(stsd_box(Some(avc_entry(Some(1280), Some(720), true)))),
        );
        let audio = trak(
            1,
            2,
            48_000,
            Some(b"soun"),
            Some(stsd_box(Some(mp4a_entry(Some(2), Some(48_000), true)))),
        );
        let init = [
            boxed(b"ftyp", b"isom0000"),
            boxed(b"moov", &[video, audio].concat()),
        ]
        .concat();
        let d = inspect::describe_init(&init);
        assert!(
            d.contains("trak 1 vide avc1 1280x720 profile_idc=100 level_idc=31"),
            "{d}"
        );
        assert!(
            d.contains("trak 2 soun mp4a ch=2 rate=48000 esds=12"),
            "{d}"
        );

        let bare_video = trak(
            0,
            3,
            900,
            Some(b"vide"),
            Some(stsd_box(Some(avc_entry(None, None, false)))),
        );
        let bare_audio = trak(
            0,
            4,
            8000,
            Some(b"soun"),
            Some(stsd_box(Some(mp4a_entry(None, None, false)))),
        );
        let init2 = boxed(
            b"moov",
            &[
                bare_video,
                boxed(b"free", b"x"),
                bare_audio,
                trak(0, 5, 1, None, None),
            ]
            .concat(),
        );
        let d2 = inspect::describe_init(&init2);
        assert!(d2.contains("trak 3 vide avc1 0x0"), "{d2}");
        assert!(!d2.contains("profile_idc"), "{d2}");
        assert!(d2.contains("trak 4 soun mp4a ch=0 rate=0 esds=0"), "{d2}");
        assert!(d2.contains("trak 5  "), "{d2}");

        let empty_stsd = trak(0, 6, 1, Some(b"vide"), Some(stsd_box(None)));
        let d3 = inspect::describe_init(&boxed(b"moov", &empty_stsd));
        assert!(d3.contains("trak 6 vide "), "{d3}");
        let d4 = inspect::describe_init(&boxed(b"ftyp", b"isom"));
        assert!(d4.contains("ftyp"), "{d4}");
    }

    #[test]
    fn inspect_describe_fragment_covers_tfhd_tfdt_trun_flags() {
        let mut rest1 = 1u32.to_be_bytes().to_vec();
        rest1.extend_from_slice(
            &[
                vec![0u8; 8],
                vec![0u8; 4],
                100u32.to_be_bytes().to_vec(),
                vec![0u8; 4],
                vec![0u8; 4],
            ]
            .concat(),
        );
        let tfhd1 = fbox(b"tfhd", 0, 0x3b, &rest1);
        let tfdt1 = fbox(b"tfdt", 1, 0, &[0, 0, 0, 0, 0, 1, 0x5f, 0x90]);
        let mut trun1 = 2u32.to_be_bytes().to_vec();
        trun1.extend_from_slice(&0u32.to_be_bytes());
        trun1.extend_from_slice(&0x10000u32.to_be_bytes());
        for k in 0..2u32 {
            trun1.extend_from_slice(&(100 + k).to_be_bytes());
            trun1.extend_from_slice(&4u32.to_be_bytes());
            trun1.extend_from_slice(&0x10u32.to_be_bytes());
        }
        let trun1 = fbox(b"trun", 0, 0x705, &trun1);
        let traf1 = boxed(b"traf", &[tfhd1, tfdt1, trun1].concat());

        let tfhd2 = fbox(
            b"tfhd",
            0,
            0x8,
            &[2u32.to_be_bytes(), 500u32.to_be_bytes()].concat(),
        );
        let trun2 = fbox(
            b"trun",
            0,
            0x400,
            &[2u32.to_be_bytes(), 0u32.to_be_bytes(), 0u32.to_be_bytes()].concat(),
        );
        let traf2 = boxed(b"traf", &[tfhd2, trun2].concat());

        let tfhd3 = fbox(
            b"tfhd",
            0,
            0x20,
            &[3u32.to_be_bytes(), 0x10000u32.to_be_bytes()].concat(),
        );
        let tfdt3 = fbox(b"tfdt", 0, 0, &45_000u32.to_be_bytes());
        let traf3 = boxed(b"traf", &[tfhd3, tfdt3].concat());

        let tfdt4 = fbox(b"tfdt", 0, 0, &10u32.to_be_bytes());
        let trun4 = fbox(
            b"trun",
            0,
            0x100,
            &[1u32.to_be_bytes(), 250u32.to_be_bytes()].concat(),
        );
        let traf4 = boxed(b"traf", &[tfdt4, trun4].concat());

        let moof = boxed(
            b"moof",
            &[boxed(b"free", b"x"), traf1, traf2, traf3, traf4].concat(),
        );
        let frag = [moof, boxed(b"mdat", &[0; 8])].concat();
        let d = inspect::describe_fragment(&frag, &[(1, 90_000)]);
        assert!(
            d.contains("traf 1: bmdt=90000 (1.000s) samples=2 dur=0.002s first_sync=false"),
            "{d}"
        );
        assert!(
            d.contains("traf 2: bmdt=0 (0.000s) samples=2 dur=1000.000s first_sync=true"),
            "{d}"
        );
        assert!(
            d.contains("traf 3: bmdt=45000 (45000.000s) samples=0 dur=0.000s first_sync=false"),
            "{d}"
        );
        assert!(
            d.contains("traf 0: bmdt=10 (10.000s) samples=1 dur=250.000s first_sync=true"),
            "{d}"
        );
        assert_eq!(inspect::describe_fragment(&[], &[]), "no moof");
        let d2 = inspect::describe_fragment(&frag, &[]);
        assert!(d2.contains("bmdt=10 (10.000s)"), "{d2}");
    }

    #[test]
    fn exit_status_note_formats_success_and_error() {
        let st = std::process::Command::new("sh")
            .args(["-c", "exit 4"])
            .status()
            .unwrap();
        assert!(exit_status_note(Ok(st)).contains("exit status"));
        let err = exit_status_note(Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "boom",
        )));
        assert_eq!(err, "wait error: PermissionDenied");
    }

    #[tokio::test(start_paused = true)]
    async fn early_exit_timeout_reports_status_unavailable() {
        let cap = Capture::default();
        let sub = tracing_subscriber::fmt()
            .with_writer(cap.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let _log = tracing::subscriber::set_default(sub);
        let d = tempfile::tempdir().unwrap();
        let bin = script_bin(d.path(), "exec sleep 5");
        let mut ff = Ffmpeg::spawn_bin(&bin, vec![]).unwrap();
        let rec = Recorder::new(Stream::detached(), watch::channel(true).1, classic_acc());
        let (mut acc, mut hub) = peers().await;
        rec.early_exit(&mut acc, 3, &mut ff).await.unwrap();
        let m = hub.next_message().await.unwrap();
        assert!(m.is(Kind::Event, "dataSend", "close"));
        assert_eq!(m.stream_id(), Some(3));
        let logs = String::from_utf8_lossy(&cap.0.lock().unwrap()).to_string();
        assert!(logs.contains("status unavailable"), "{logs}");
        drop(ff);
    }

    #[tokio::test]
    async fn finish_drains_init_and_fragments_with_info_logs() {
        let cap = Capture::default();
        let sub = tracing_subscriber::fmt()
            .with_writer(cap.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        let _log = tracing::subscriber::set_default(sub);
        let rec = Recorder::new(Stream::detached(), watch::channel(true).1, classic_acc());
        let (tx, mut rx) = mpsc::channel::<Segment>(8);
        let (mut acc, mut hub) = peers().await;
        let init = sample_mp4(0);
        let f1 = [boxed(b"moof", &[1; 24]), boxed(b"mdat", &[1; 30])].concat();
        let f2 = [boxed(b"moof", &[2; 24]), boxed(b"mdat", &[2; 30])].concat();
        tx.send(Segment::Init(init.clone())).await.unwrap();
        tx.send(Segment::Fragment(f1.clone())).await.unwrap();
        tx.send(Segment::Fragment(f2.clone())).await.unwrap();
        drop(tx);
        let held = Held {
            seq: 1,
            frag: None,
            ts: vec![],
        };
        rec.finish(&mut acc, 5, &mut rx, held).await.unwrap();
        let m1 = data_of(&hub.next_message().await.unwrap());
        assert_eq!(
            (m1.0.as_str(), m1.1, m1.2, m1.3),
            ("mediaInitialization", 1, false, init.len())
        );
        let m2 = data_of(&hub.next_message().await.unwrap());
        assert_eq!(
            (m2.0.as_str(), m2.1, m2.2, m2.3),
            ("mediaFragment", 2, false, f1.len())
        );
        let m3 = data_of(&hub.next_message().await.unwrap());
        assert_eq!(
            (m3.0.as_str(), m3.1, m3.2, m3.3),
            ("mediaFragment", 3, true, f2.len())
        );
        let logs = String::from_utf8_lossy(&cap.0.lock().unwrap()).to_string();
        assert!(
            logs.contains("init") && logs.contains("final fragment"),
            "{logs}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn finish_times_out_when_drain_never_closes() {
        let cap = Capture::default();
        let sub = tracing_subscriber::fmt()
            .with_writer(cap.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let _log = tracing::subscriber::set_default(sub);
        let rec = Recorder::new(Stream::detached(), watch::channel(true).1, classic_acc());
        let (tx, mut rx) = mpsc::channel::<Segment>(1);
        let (mut acc, mut hub) = peers().await;
        let held = Held {
            seq: 1,
            frag: None,
            ts: vec![],
        };
        rec.finish(&mut acc, 7, &mut rx, held).await.unwrap();
        drop(tx);
        let m = hub.next_message().await.unwrap();
        assert!(m.is(Kind::Event, "dataSend", "close"));
        assert_eq!(m.stream_id(), Some(7));
        assert_eq!(
            m.body.get("reason").and_then(DsValue::as_int),
            Some(reason::NORMAL)
        );
        let logs = String::from_utf8_lossy(&cap.0.lock().unwrap()).to_string();
        assert!(logs.contains("did not finish in time"), "{logs}");
    }

    #[tokio::test]
    async fn info_logs_cover_open_pump_finish_and_second_open_rejection() {
        let cap = Capture::default();
        let sub = tracing_subscriber::fmt()
            .with_writer(cap.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        let _log = tracing::subscriber::set_default(sub);
        let tail = [boxed(b"moof", &[9; 24]), boxed(b"mdat", &[9; 50])].concat();
        let (_d, bin) = fake_ffmpeg(&sample_mp4(2), &tail);
        let main = Stream::detached_secs(8);
        main.push_frame(frame(0, 20));
        let mut rec = Recorder::with_max_duration(
            main,
            watch::channel(true).1,
            classic_acc(),
            Duration::from_millis(400),
        );
        Arc::get_mut(&mut rec).unwrap().bin = Some(bin);
        let (conn, mut hub) = peers().await;
        let task = tokio::spawn(rec.clone().handle_conn(conn));
        let hello = DsValue::dict([
            ("protocol", DsValue::Str("control".into())),
            ("request", DsValue::Str("hello".into())),
            ("id", DsValue::Int(99)),
        ]);
        hub.send_raw_for_test(hello, DsValue::dict([])).await;
        send_open(&mut hub, 1, 1).await;
        assert_eq!(wait_open_response(&mut hub).await.status, Some(0));
        assert_eq!(
            next_data_type(&mut hub).await,
            ("mediaInitialization".into(), 1, false)
        );
        let ping = DsValue::dict([
            ("protocol", DsValue::Str("control".into())),
            ("request", DsValue::Str("hello".into())),
            ("id", DsValue::Int(100)),
        ]);
        hub.send_raw_for_test(ping, DsValue::dict([])).await;
        send_open(&mut hub, 2, 2).await;
        let m = loop {
            let m = hub.next_message().await.unwrap();
            if m.is(Kind::Response, "dataSend", "open") {
                break m;
            }
        };
        assert_eq!(
            m.body.get("status").and_then(DsValue::as_int),
            Some(reason::BUSY)
        );
        let m = hub.next_message().await.unwrap();
        assert!(data_of(&m).2);
        drop(hub);
        let _ = task.await;
        let logs = String::from_utf8_lossy(&cap.0.lock().unwrap()).to_string();
        for needle in [
            "HDS hub ->",
            "recording: effective 209",
            "recording: plan",
            "recording: camera fps",
            "recording: backlog",
            "recording: init",
            "recording: fragment",
            "recording: ended by cap",
            "recording: final fragment",
            "recording: last fragment",
        ] {
            assert!(logs.contains(needle), "missing {needle:?} in {logs}");
        }
    }

    #[tokio::test]
    async fn pump_fails_cleanly_when_busy_rejection_write_fails() {
        let (_d, bin) = fake_ffmpeg(&sample_mp4(1), &[]);
        let main = Stream::detached_secs(8);
        main.push_frame(frame(0, 20));
        let mut rec = Recorder::with_max_duration(
            main,
            watch::channel(true).1,
            classic_acc(),
            Duration::from_secs(5),
        );
        Arc::get_mut(&mut rec).unwrap().bin = Some(bin);
        let (conn, mut hub) = peers().await;
        let task = tokio::spawn(rec.clone().handle_conn(conn));
        send_open(&mut hub, 1, 1).await;
        assert_eq!(wait_open_response(&mut hub).await.status, Some(0));
        assert_eq!(
            next_data_type(&mut hub).await,
            ("mediaInitialization".into(), 1, false)
        );
        send_open(&mut hub, 2, 2).await;
        drop(hub);
        let _ = task.await;
    }

    #[tokio::test]
    async fn recording_with_default_binary_handles_missing_or_installed_ffmpeg() {
        let main = Stream::detached_secs(8);
        main.push_frame(frame(0, 20));
        let mut rec = Recorder::with_max_duration(
            main,
            watch::channel(true).1,
            classic_acc(),
            Duration::from_millis(100),
        );
        Arc::get_mut(&mut rec).unwrap().bin = None;
        let (conn, mut hub) = peers().await;
        let task = tokio::spawn(rec.clone().handle_conn(conn));
        send_open(&mut hub, 1, 1).await;
        assert_eq!(wait_open_response(&mut hub).await.status, Some(0));
        let m = tokio::time::timeout(Duration::from_secs(3), hub.next_message())
            .await
            .expect("recording must finish")
            .unwrap();
        assert!(m.is(Kind::Event, "dataSend", "close") || m.body.get("packets").is_some());
        drop(hub);
        let _ = task.await;
    }

    #[tokio::test]
    async fn live_frames_lag_recovery_and_disconnect_are_handled() {
        let cap = Capture::default();
        let sub = tracing_subscriber::fmt()
            .with_writer(cap.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let _log = tracing::subscriber::set_default(sub);
        let d = tempfile::tempdir().unwrap();
        let out = d.path().join("out.mp4");
        let inp = d.path().join("in.bin");
        std::fs::write(&out, sample_mp4(1)).unwrap();
        let bin = script_bin(
            d.path(),
            &format!("cat '{}'\ncat > '{}'", out.display(), inp.display()),
        );
        let main = Stream::detached_secs(8);
        main.push_frame(frame(0, 20));
        let mut rec = Recorder::new(main.clone(), watch::channel(true).1, classic_acc());
        Arc::get_mut(&mut rec).unwrap().bin = Some(bin);
        let (conn, mut hub) = peers().await;
        let task = tokio::spawn(rec.clone().handle_conn(conn));
        send_open(&mut hub, 1, 1).await;
        assert_eq!(wait_open_response(&mut hub).await.status, Some(0));
        assert_eq!(
            next_data_type(&mut hub).await,
            ("mediaInitialization".into(), 1, false)
        );
        main.push_frame(frame(1, 20));
        let mut live = false;
        for _ in 0..200 {
            if std::fs::metadata(&inp)
                .map(|m| m.len() >= 10)
                .unwrap_or(false)
            {
                live = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(live, "ffmpeg must receive live frames");
        for i in 2..=596i64 {
            main.push_frame(frame(i, 20));
        }
        let mut grew = false;
        for _ in 0..200 {
            if std::fs::metadata(&inp)
                .map(|m| m.len() >= 40)
                .unwrap_or(false)
            {
                grew = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(grew, "ffmpeg must receive recovered frames after lag");
        main.disconnect();
        let h = DsValue::dict([
            ("protocol", DsValue::Str("dataSend".into())),
            ("event", DsValue::Str("close".into())),
        ]);
        hub.send_raw_for_test(h, DsValue::dict([("streamId", DsValue::Int(1))]))
            .await;
        drop(hub);
        let _ = task.await;
        let logs = String::from_utf8_lossy(&cap.0.lock().unwrap()).to_string();
        assert!(logs.contains("video lagging"), "{logs}");
    }

    fn labeled_frame(i: i64, gop: i64) -> Frame {
        Frame {
            pts90k: i * 9_000,
            keyframe: i % gop == 0,
            annexb: bytes::Bytes::from(format!("f{i}")),
        }
    }

    fn frame_60ms(i: i64, gop: i64) -> Frame {
        Frame {
            pts90k: i * 5_400,
            keyframe: i % gop == 0,
            annexb: bytes::Bytes::from(format!("f{i}")),
        }
    }

    fn labeled_id(f: &Frame) -> i64 {
        std::str::from_utf8(&f.annexb[1..])
            .unwrap()
            .parse()
            .unwrap()
    }

    type WriteLog = Arc<Mutex<Vec<(Instant, Vec<u8>)>>>;

    #[derive(Clone, Default)]
    struct MemWriter {
        writes: WriteLog,
        closed: Arc<AtomicBool>,
    }

    impl AsyncWrite for MemWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.writes
                .lock()
                .unwrap()
                .push((Instant::now(), buf.to_vec()));
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            self.closed.store(true, Ordering::SeqCst);
            Poll::Ready(Ok(()))
        }
    }

    fn write_ids(writes: &[(Instant, Vec<u8>)]) -> Vec<i64> {
        writes
            .iter()
            .map(|(_, b)| std::str::from_utf8(&b[1..]).unwrap().parse().unwrap())
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn pump_video_backlog_and_live_share_deadline_without_live_burst() {
        let main = Stream::detached_secs(8);
        for i in 0..=133 {
            main.push_frame(frame_60ms(i, 34));
        }
        let (backlog, vrx) = main.subscribe_back(8 * 90_000);
        assert_eq!(backlog.len(), 134);
        let writer = MemWriter::default();
        let (stop_tx, stop_rx) = oneshot::channel();
        let mut w = writer.clone();
        let main_for_pump = main.clone();
        let pump = tokio::spawn(async move {
            pump_video(
                &mut w,
                backlog,
                vrx,
                main_for_pump,
                stop_rx,
                CameraMetrics::detached(),
            )
            .await
        });
        let producer = tokio::spawn({
            let main = main.clone();
            async move {
                for i in 134..=266 {
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    main.push_frame(frame_60ms(i, 34));
                }
            }
        });
        producer.await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        stop_tx.send(()).unwrap();
        pump.await.unwrap().unwrap();
        assert!(writer.closed.load(Ordering::SeqCst));
        let writes = writer.writes.lock().unwrap().clone();
        assert_eq!(write_ids(&writes), (0..=266).collect::<Vec<_>>());
        let t0 = writes[0].0;
        let times: Vec<Duration> = writes.iter().map(|(t, _)| t.duration_since(t0)).collect();
        let last_backlog = times[134 - 1];
        assert!(
            (Duration::from_millis(2950)..=Duration::from_millis(3050)).contains(&last_backlog),
            "last backlog frame at {last_backlog:?}"
        );
        let live_edge = times[233];
        assert!(
            (Duration::from_millis(5900)..=Duration::from_millis(6100)).contains(&live_edge),
            "live edge frame at {live_edge:?}"
        );
        for pair in times[1..].windows(2) {
            let gap = pair[1].saturating_sub(pair[0]);
            assert!(
                gap <= Duration::from_millis(120),
                "write gap {gap:?} after {:?}",
                pair[0]
            );
        }
        let after_burst: Vec<Duration> = times
            .iter()
            .copied()
            .filter(|t| *t > Duration::ZERO)
            .collect();
        let mut same_instant = std::collections::BTreeMap::new();
        for t in after_burst {
            *same_instant.entry(t).or_insert(0usize) += 1;
        }
        assert!(
            same_instant.values().all(|&n| n == 1),
            "no burst after the initial one: {same_instant:?}"
        );
        let burst = times.iter().take_while(|t| **t == Duration::ZERO).count();
        assert!(
            (34..=40).contains(&burst),
            "initial burst of {burst} frames"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn recording_lag_recovery_writes_latest_keyframe_immediately() {
        let cap = Capture::default();
        let sub = tracing_subscriber::fmt()
            .with_writer(cap.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let _log = tracing::subscriber::set_default(sub);
        let main = Stream::detached_secs(8);
        for i in 0..80 {
            main.push_frame(labeled_frame(i, 20));
        }
        let (backlog, vrx) = main.subscribe_back(8 * 90_000);
        assert_eq!(backlog.len(), 80);
        for i in 80..380 {
            main.push_frame(labeled_frame(i, 20));
        }
        let recovered: Vec<i64> = main
            .ring()
            .read()
            .unwrap()
            .from_last_keyframe()
            .iter()
            .map(labeled_id)
            .collect();
        assert_eq!(recovered.first(), Some(&360));
        assert_eq!(recovered.last(), Some(&379));
        let writer = MemWriter::default();
        let (stop_tx, stop_rx) = oneshot::channel();
        let mut w = writer.clone();
        let pump = tokio::spawn(async move {
            pump_video(
                &mut w,
                backlog,
                vrx,
                main,
                stop_rx,
                CameraMetrics::detached(),
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(1)).await;
        stop_tx.send(()).unwrap();
        pump.await.unwrap().unwrap();
        let writes = writer.writes.lock().unwrap().clone();
        let ids = write_ids(&writes);
        let mut expected: Vec<i64> = (0..=20).collect();
        expected.extend(&recovered);
        assert_eq!(ids, expected);
        let t0 = writes[0].0;
        assert!(
            writes.iter().all(|(t, _)| *t == t0),
            "lag recovery must write immediately without pacing"
        );
        let logs = String::from_utf8_lossy(&cap.0.lock().unwrap()).to_string();
        assert!(logs.contains("video lagging (44 frames)"), "{logs}");
        assert!(logs.contains("skipped=44"), "{logs}");
    }

    #[tokio::test]
    async fn pump_video_finish_drains_queue_then_closes() {
        let main = Stream::detached_secs(8);
        for i in 0..80 {
            main.push_frame(labeled_frame(i, 20));
        }
        let (backlog, vrx) = main.subscribe_back(8 * 90_000);
        assert_eq!(backlog.len(), 80);
        let writer = MemWriter::default();
        let (stop_tx, stop_rx) = oneshot::channel();
        stop_tx.send(()).unwrap();
        let mut w = writer.clone();
        pump_video(
            &mut w,
            backlog,
            vrx,
            main,
            stop_rx,
            CameraMetrics::detached(),
        )
        .await
        .unwrap();
        assert!(writer.closed.load(Ordering::SeqCst));
        let writes = writer.writes.lock().unwrap().clone();
        let ids = write_ids(&writes);
        assert_eq!(ids, (0..=41).collect::<Vec<_>>());
        let span = writes.last().unwrap().0.duration_since(writes[0].0);
        assert!(span < Duration::from_millis(100), "drain took {span:?}");

        let d = tempfile::tempdir().unwrap();
        let out = d.path().join("out.mp4");
        let inp = d.path().join("inp.bin");
        let done = d.path().join("done");
        let tail = d.path().join("tail.mp4");
        std::fs::write(&out, sample_mp4(1)).unwrap();
        std::fs::write(
            &tail,
            [boxed(b"moof", &[9; 24]), boxed(b"mdat", &[9; 50])].concat(),
        )
        .unwrap();
        let bin = script_bin(
            d.path(),
            &format!(
                "cat '{}'\ncat > '{}'\ntouch '{}'\ncat '{}'",
                out.display(),
                inp.display(),
                done.display(),
                tail.display()
            ),
        );
        let main = Stream::detached_secs(8);
        for i in 0..80 {
            main.push_frame(frame(i, 20));
        }
        let mut rec = Recorder::with_max_duration(
            main,
            watch::channel(true).1,
            classic_acc(),
            Duration::from_millis(30),
        );
        Arc::get_mut(&mut rec).unwrap().bin = Some(bin);
        let (acc, mut hub) = peers().await;
        let task = tokio::spawn(rec.clone().handle_conn(acc));
        send_open(&mut hub, 1, 1).await;
        assert_eq!(wait_open_response(&mut hub).await.status, Some(0));
        let eos = loop {
            let m = tokio::time::timeout(Duration::from_secs(2), hub.next_message())
                .await
                .expect("no endOfStream")
                .unwrap();
            let d = data_of(&m);
            if d.2 {
                break d;
            }
        };
        assert_eq!(eos.0, "mediaFragment");
        assert!(done.exists());
        let stdin_bytes = std::fs::read(&inp).unwrap();
        assert!(stdin_bytes.len() >= 42 * 5, "{}", stdin_bytes.len());
        assert!(stdin_bytes.len() < 80 * 5, "{}", stdin_bytes.len());
        drop(hub);
        let _ = task.await;

        let d = tempfile::tempdir().unwrap();
        let out = d.path().join("out.mp4");
        let inp = d.path().join("inp.bin");
        let done = d.path().join("done");
        let ready = d.path().join("ready");
        std::fs::write(&out, sample_mp4(1)).unwrap();
        let bin = script_bin(
            d.path(),
            &format!(
                "cat '{}'\nexec 3<&0\n( cat <&3 > '{}'; touch '{}' ) &\ntouch '{}'\nwait",
                out.display(),
                inp.display(),
                done.display(),
                ready.display()
            ),
        );
        let main = Stream::detached_secs(8);
        for i in 0..80 {
            main.push_frame(frame(i, 20));
        }
        let mut rec = Recorder::new(main, watch::channel(true).1, classic_acc());
        Arc::get_mut(&mut rec).unwrap().bin = Some(bin);
        let (acc, mut hub) = peers().await;
        let task = tokio::spawn(rec.clone().handle_conn(acc));
        send_open(&mut hub, 1, 2).await;
        assert_eq!(wait_open_response(&mut hub).await.status, Some(0));
        assert_eq!(
            next_data_type(&mut hub).await,
            ("mediaInitialization".into(), 1, false)
        );
        let mut reader_ready = false;
        for _ in 0..200 {
            if ready.exists() {
                reader_ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(reader_ready, "fake ffmpeg did not start reading stdin");
        let h = DsValue::dict([
            ("protocol", DsValue::Str("dataSend".into())),
            ("event", DsValue::Str("close".into())),
        ]);
        hub.send_raw_for_test(h, DsValue::dict([("streamId", DsValue::Int(2))]))
            .await;
        drop(hub);
        task.await.unwrap();
        let mut done_seen = false;
        for _ in 0..200 {
            if done.exists() {
                done_seen = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(done_seen, "video pump must close stdin on hub close");
        let stdin_bytes = std::fs::read(&inp).unwrap();
        assert!(stdin_bytes.len() >= 42 * 5, "{}", stdin_bytes.len());
        assert!(stdin_bytes.len() < 80 * 5, "{}", stdin_bytes.len());
    }

    #[tokio::test(start_paused = true)]
    async fn stop_video_times_out_and_aborts_stuck_task() {
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let _rx = rx;
            std::future::pending::<Result<()>>().await
        });
        let t0 = Instant::now();
        stop_video(tx, task).await;
        assert_eq!(t0.elapsed(), Duration::from_secs(2));
    }

    #[tokio::test]
    async fn audio_silence_length_uses_backlog_span() {
        let d = tempfile::tempdir().unwrap();
        let fifo_dir = tempfile::tempdir().unwrap();
        let out = d.path().join("out.mp4");
        let args_file = d.path().join("args.txt");
        std::fs::write(&out, sample_mp4(1)).unwrap();
        let bin = script_bin(
            d.path(),
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\ncat '{}'\ncat >/dev/null",
                args_file.display(),
                out.display()
            ),
        );
        let acc = classic_acc();
        set_char(
            &acc,
            u::CAMERA_EVENT_RECORDING_MANAGEMENT,
            u::RECORDING_AUDIO_ACTIVE,
            serde_json::json!(1),
        );
        let mut rec = Recorder::new(audio_main(Codec::H264), watch::channel(true).1, acc);
        Arc::get_mut(&mut rec).unwrap().bin = Some(bin);
        Arc::get_mut(&mut rec).unwrap().fifo_dir = Some(fifo_dir.path().to_path_buf());
        let (conn, mut hub) = peers().await;
        let task = tokio::spawn(rec.clone().handle_conn(conn));
        send_open(&mut hub, 1, 1).await;
        assert_eq!(wait_open_response(&mut hub).await.status, Some(0));
        assert_eq!(
            next_data_type(&mut hub).await,
            ("mediaInitialization".into(), 1, false)
        );
        let args = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(s) = std::fs::read_to_string(&args_file) {
                    break s;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("ffmpeg args");
        let fifo = args
            .lines()
            .find(|l| l.ends_with("rec.fifo"))
            .expect("fifo arg")
            .to_string();
        let silence = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::task::spawn_blocking(move || {
                let mut f = std::fs::OpenOptions::new().read(true).open(&fifo).unwrap();
                let mut buf = vec![0u8; 8000];
                std::io::Read::read_exact(&mut f, &mut buf).unwrap();
                buf
            }),
        )
        .await
        .expect("fifo silence timeout")
        .unwrap();
        assert!(silence.iter().all(|b| *b == ALAW_SILENCE));
        let h = DsValue::dict([
            ("protocol", DsValue::Str("dataSend".into())),
            ("event", DsValue::Str("close".into())),
        ]);
        hub.send_raw_for_test(h, DsValue::dict([("streamId", DsValue::Int(1))]))
            .await;
        drop(hub);
        let _ = task.await;
    }

    fn metric_value(metrics: &crate::metrics::Metrics, series: &str) -> Option<u64> {
        let prefix = format!("{series} ");
        metrics
            .render()
            .lines()
            .find_map(|l| l.strip_prefix(&prefix).and_then(|v| v.trim().parse().ok()))
    }

    #[tokio::test]
    async fn recording_metrics_track_open_reject_finish_and_plan() {
        let (_d, bin) = fake_ffmpeg(&sample_mp4(1), &[]);
        let main = Stream::detached_secs(8);
        main.push_frame(frame(0, 20));
        let metrics = crate::metrics::Metrics::new();
        let handle = metrics.camera("front");
        let mut rec =
            Recorder::new_with_metrics(main, watch::channel(true).1, classic_acc(), handle);
        Arc::get_mut(&mut rec).unwrap().bin = Some(bin);
        let (acc1, mut hub1) = peers().await;
        let (acc2, mut hub2) = peers().await;
        let t1 = tokio::spawn(rec.clone().handle_conn(acc1));
        let t2 = tokio::spawn(rec.clone().handle_conn(acc2));
        send_open(&mut hub1, 1, 1).await;
        assert_eq!(wait_open_response(&mut hub1).await.status, Some(0));
        assert_eq!(next_data_type(&mut hub1).await.0, "mediaInitialization");
        let active = metrics.render();
        assert!(
            active
                .lines()
                .any(|l| l == r#"frigate_clip_recording_active{camera="front"} 1"#),
            "{active}"
        );
        assert!(
            active
                .lines()
                .any(|l| l == r#"frigate_clip_recording_started_total{camera="front"} 1"#),
            "{active}"
        );
        assert!(
            active.lines().any(|l| l
                == r#"frigate_clip_recording_plan_total{camera="front",video="transcode",audio="transcode_aac"} 1"#),
            "{active}"
        );
        assert!(
            active
                .lines()
                .any(|l| l
                    == r#"frigate_clip_ffmpeg_spawns_total{camera="front",kind="recording"} 1"#),
            "{active}"
        );
        send_open(&mut hub2, 2, 2).await;
        let m = hub2.next_message().await.unwrap();
        assert_eq!(
            m.body.get("status").and_then(DsValue::as_int),
            Some(reason::BUSY)
        );
        let h = DsValue::dict([
            ("protocol", DsValue::Str("dataSend".into())),
            ("event", DsValue::Str("close".into())),
        ]);
        hub1.send_raw_for_test(h, DsValue::dict([("streamId", DsValue::Int(1))]))
            .await;
        drop(hub1);
        drop(hub2);
        t1.await.unwrap();
        t2.await.unwrap();
        let text = metrics.render();
        assert!(
            text.lines()
                .any(|l| l == r#"frigate_clip_recording_active{camera="front"} 0"#),
            "{text}"
        );
        assert!(
            text.lines().any(|l| l
                == r#"frigate_clip_recording_finished_total{camera="front",reason="hub_closed"} 1"#),
            "{text}"
        );
        assert!(
            text.lines()
                .any(|l| l
                    == r#"frigate_clip_recording_rejected_total{camera="front",reason="busy"} 1"#),
            "{text}"
        );

        let metrics = crate::metrics::Metrics::new();
        let acc = classic_acc();
        set_char(
            &acc,
            u::CAMERA_OPERATING_MODE,
            u::HOMEKIT_CAMERA_ACTIVE,
            serde_json::json!(0),
        );
        let rec = Recorder::new_with_metrics(
            Stream::detached_secs(8),
            watch::channel(true).1,
            acc,
            metrics.camera("inactive"),
        );
        let (acc, mut hub) = peers().await;
        let task = tokio::spawn(rec.handle_conn(acc));
        send_open(&mut hub, 1, 1).await;
        let m = hub.next_message().await.unwrap();
        assert_eq!(
            m.body.get("status").and_then(DsValue::as_int),
            Some(reason::NOT_ALLOWED)
        );
        drop(hub);
        task.await.unwrap();
        assert_eq!(
            metric_value(
                &metrics,
                r#"frigate_clip_recording_rejected_total{camera="inactive",reason="inactive"}"#
            ),
            Some(1),
            "{}",
            metrics.render()
        );
        assert_eq!(
            metric_value(
                &metrics,
                r#"frigate_clip_recording_active{camera="inactive"}"#
            ),
            Some(0)
        );
        assert_eq!(
            metric_value(
                &metrics,
                r#"frigate_clip_recording_started_total{camera="inactive"}"#
            ),
            Some(0)
        );

        let metrics = crate::metrics::Metrics::new();
        let rec = Recorder::new_with_metrics(
            Stream::detached_secs(8),
            watch::channel(false).1,
            classic_acc(),
            metrics.camera("nomotion"),
        );
        let (acc, mut hub) = peers().await;
        let task = tokio::spawn(rec.handle_conn(acc));
        send_open(&mut hub, 1, 1).await;
        let m = hub.next_message().await.unwrap();
        assert_eq!(
            m.body.get("status").and_then(DsValue::as_int),
            Some(reason::NOT_ALLOWED)
        );
        drop(hub);
        task.await.unwrap();
        assert_eq!(
            metric_value(
                &metrics,
                r#"frigate_clip_recording_rejected_total{camera="nomotion",reason="no_motion"}"#
            ),
            Some(1),
            "{}",
            metrics.render()
        );

        let metrics = crate::metrics::Metrics::new();
        let main = Stream::detached_secs(8);
        main.push_frame(frame(0, 20));
        let mut rec = Recorder::new_with_metrics(
            main,
            watch::channel(true).1,
            classic_acc(),
            metrics.camera("retry"),
        );
        Arc::get_mut(&mut rec).unwrap().bin = Some("/nonexistent/ffmpeg".into());
        let (acc, mut hub) = peers().await;
        let task = tokio::spawn(rec.handle_conn(acc));
        send_open(&mut hub, 1, 1).await;
        assert_eq!(wait_open_response(&mut hub).await.status, Some(0));
        let close = hub.next_message().await.unwrap();
        assert!(close.is(Kind::Event, "dataSend", "close"));
        send_open(&mut hub, 2, 2).await;
        let m = hub.next_message().await.unwrap();
        assert_eq!(
            m.body.get("status").and_then(DsValue::as_int),
            Some(reason::NOT_ALLOWED)
        );
        drop(hub);
        task.await.unwrap();
        let text = metrics.render();
        assert!(
            text.lines().any(|l| l
                == r#"frigate_clip_recording_rejected_total{camera="retry",reason="retry"} 1"#),
            "{text}"
        );
        assert!(
            text.lines().any(|l| l
                == r#"frigate_clip_ffmpeg_spawn_errors_total{camera="retry",kind="recording"} 1"#),
            "{text}"
        );
        assert!(
            text.lines()
                .any(|l| l == r#"frigate_clip_recording_active{camera="retry"} 0"#),
            "{text}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn recording_lag_metrics() {
        let metrics = crate::metrics::Metrics::new();
        let handle = metrics.camera("front");
        let main = Stream::detached_secs(8);
        for i in 0..80 {
            main.push_frame(labeled_frame(i, 20));
        }
        let (backlog, vrx) = main.subscribe_back(8 * 90_000);
        for i in 80..380 {
            main.push_frame(labeled_frame(i, 20));
        }
        let writer = MemWriter::default();
        let (stop_tx, stop_rx) = oneshot::channel();
        let mut w = writer.clone();
        let pump =
            tokio::spawn(
                async move { pump_video(&mut w, backlog, vrx, main, stop_rx, handle).await },
            );
        tokio::time::sleep(Duration::from_millis(1)).await;
        stop_tx.send(()).unwrap();
        pump.await.unwrap().unwrap();
        let text = metrics.render();
        assert!(
            text.lines()
                .any(|l| l == r#"frigate_clip_recording_video_lag_total{camera="front"} 1"#),
            "{text}"
        );
        assert!(
            text.lines()
                .any(|l| l
                    == r#"frigate_clip_recording_lag_skipped_frames_total{camera="front"} 44"#),
            "{text}"
        );
    }

    #[tokio::test]
    async fn recording_active_cleared_on_all_error_paths() {
        // Ffmpeg spawn failure.
        let metrics = crate::metrics::Metrics::new();
        let main = Stream::detached_secs(8);
        main.push_frame(frame(0, 20));
        let mut rec = Recorder::new_with_metrics(
            main,
            watch::channel(true).1,
            classic_acc(),
            metrics.camera("spawn"),
        );
        Arc::get_mut(&mut rec).unwrap().bin = Some("/nonexistent/ffmpeg".into());
        let (acc, mut hub) = peers().await;
        let task = tokio::spawn(rec.handle_conn(acc));
        send_open(&mut hub, 1, 1).await;
        assert_eq!(wait_open_response(&mut hub).await.status, Some(0));
        let close = hub.next_message().await.unwrap();
        assert!(close.is(Kind::Event, "dataSend", "close"));
        drop(hub);
        task.await.unwrap();
        let text = metrics.render();
        assert!(
            text.lines()
                .any(|l| l == r#"frigate_clip_recording_active{camera="spawn"} 0"#),
            "{text}"
        );
        assert!(
            text.lines().any(|l| l
                == r#"frigate_clip_recording_finished_total{camera="spawn",reason="error"} 1"#),
            "{text}"
        );
        assert!(
            text.lines().any(|l| l
                == r#"frigate_clip_ffmpeg_spawn_errors_total{camera="spawn",kind="recording"} 1"#),
            "{text}"
        );

        // Audio FIFO creation failure.
        let metrics = crate::metrics::Metrics::new();
        let acc = classic_acc();
        set_char(
            &acc,
            u::CAMERA_EVENT_RECORDING_MANAGEMENT,
            u::RECORDING_AUDIO_ACTIVE,
            serde_json::json!(1),
        );
        let d = tempfile::tempdir().unwrap();
        let blocker = d.path().join("not-a-dir");
        std::fs::write(&blocker, b"x").unwrap();
        let mut rec = Recorder::new_with_metrics(
            audio_main(Codec::H264),
            watch::channel(true).1,
            acc,
            metrics.camera("fifo"),
        );
        Arc::get_mut(&mut rec).unwrap().fifo_dir = Some(blocker);
        let (acc, mut hub) = peers().await;
        let task = tokio::spawn(rec.handle_conn(acc));
        send_open(&mut hub, 1, 1).await;
        assert_eq!(wait_open_response(&mut hub).await.status, Some(0));
        let close = hub.next_message().await.unwrap();
        assert!(close.is(Kind::Event, "dataSend", "close"));
        drop(hub);
        task.await.unwrap();
        let text = metrics.render();
        assert!(
            text.lines()
                .any(|l| l == r#"frigate_clip_recording_active{camera="fifo"} 0"#),
            "{text}"
        );
        assert!(
            text.lines()
                .any(|l| l
                    == r#"frigate_clip_recording_finished_total{camera="fifo",reason="error"} 1"#),
            "{text}"
        );

        // Error during the recording pump (hub connection lost).
        let metrics = crate::metrics::Metrics::new();
        let (_d, bin) = fake_ffmpeg(&sample_mp4(1), &[]);
        let main = Stream::detached_secs(8);
        main.push_frame(frame(0, 20));
        let mut rec = Recorder::new_with_metrics(
            main,
            watch::channel(true).1,
            classic_acc(),
            metrics.camera("pump"),
        );
        Arc::get_mut(&mut rec).unwrap().bin = Some(bin);
        let (acc, mut hub) = peers().await;
        let task = tokio::spawn(rec.handle_conn(acc));
        send_open(&mut hub, 1, 1).await;
        assert_eq!(wait_open_response(&mut hub).await.status, Some(0));
        assert_eq!(next_data_type(&mut hub).await.0, "mediaInitialization");
        drop(hub);
        task.await.unwrap();
        let text = metrics.render();
        assert!(
            text.lines()
                .any(|l| l == r#"frigate_clip_recording_active{camera="pump"} 0"#),
            "{text}"
        );
        assert!(
            text.lines()
                .any(|l| l
                    == r#"frigate_clip_recording_finished_total{camera="pump",reason="error"} 1"#),
            "{text}"
        );
    }
}
