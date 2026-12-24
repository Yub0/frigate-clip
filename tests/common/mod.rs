use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::BytesMut;
use rumqttc::mqttbytes::v4::{
    ConnAck, ConnectReturnCode, Packet, Publish, SubAck, SubscribeReasonCode,
};
use rumqttc::mqttbytes::{Error as MqttError, QoS};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;

pub const MAX_PACKET: usize = 1024 * 1024;

pub fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

pub fn free_port_outside(base: u16, span: u16) -> u16 {
    let end = base.saturating_add(span);
    loop {
        let port = free_port();
        if port < base || port > end {
            return port;
        }
    }
}

pub fn free_consecutive_ports(count: u16) -> u16 {
    for _ in 0..200 {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let start = probe.local_addr().expect("local addr").port();
        drop(probe);
        let ok = start.checked_add(count).is_some_and(|end| end < 65535);
        let mut held = Vec::new();
        if ok {
            for offset in 0..count {
                match std::net::TcpListener::bind(("127.0.0.1", start + offset)) {
                    Ok(listener) => held.push(listener),
                    Err(_) => break,
                }
            }
        }
        if held.len() == count as usize {
            drop(held);
            return start;
        }
    }
    panic!("could not reserve {count} consecutive free ports on 127.0.0.1");
}

pub struct MockFrigate {
    pub url: String,
    pub requests: Arc<Mutex<Vec<FrigateRequest>>>,
    accept: JoinHandle<()>,
}

#[derive(Debug, Clone)]
pub struct FrigateRequest {
    pub path: String,
    pub authorization: Option<String>,
}

impl MockFrigate {
    pub async fn start(token: Option<&str>) -> Self {
        use axum::extract::{Path, State};
        use axum::http::{HeaderMap, StatusCode, header};
        use axum::response::{IntoResponse, Response};
        use axum::routing::get;
        use axum::{Json, Router};

        #[derive(Clone)]
        struct FrontendState {
            token: Option<String>,
            requests: Arc<Mutex<Vec<FrigateRequest>>>,
        }

        fn authorized(state: &FrontendState, path: &str, headers: &HeaderMap) -> bool {
            let authorization = headers
                .get(header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .map(str::to_string);
            state.requests.lock().unwrap().push(FrigateRequest {
                path: path.to_string(),
                authorization: authorization.clone(),
            });
            match &state.token {
                Some(token) => {
                    let expected = format!("Bearer {token}");
                    authorization.as_deref() == Some(expected.as_str())
                }
                None => true,
            }
        }

        async fn config(State(state): State<FrontendState>, headers: HeaderMap) -> Response {
            if !authorized(&state, "/api/config", &headers) {
                return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
            }
            Json(serde_json::json!({
                "cameras": {
                    "front": {"friendly_name": "Front Door"},
                    "garden": {"friendly_name": "Garden"}
                }
            }))
            .into_response()
        }

        async fn snapshot(
            State(state): State<FrontendState>,
            Path(camera): Path<String>,
            headers: HeaderMap,
        ) -> Response {
            if !authorized(&state, &format!("/api/{camera}/latest.jpg"), &headers) {
                return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
            }
            let jpeg: &[u8] = &[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0xFF, 0xD9];
            ([(header::CONTENT_TYPE, "image/jpeg")], jpeg.to_vec()).into_response()
        }

        let requests = Arc::new(Mutex::new(Vec::new()));
        let state = FrontendState {
            token: token.map(str::to_string),
            requests: requests.clone(),
        };
        let router = Router::new()
            .route("/api/config", get(config))
            .route("/api/{camera}/latest.jpg", get(snapshot))
            .with_state(state);
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("mock frigate");
        let addr = listener.local_addr().expect("mock frigate addr");
        let accept = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        Self {
            url: format!("http://{addr}"),
            requests,
            accept,
        }
    }
}

impl Drop for MockFrigate {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

#[derive(Debug, Clone)]
pub struct ConnectRecord {
    pub client_id: String,
    pub clean_session: bool,
    pub username: Option<String>,
    pub password: Option<String>,
}

#[derive(Debug, Default)]
pub struct BrokerState {
    pub connects: Vec<ConnectRecord>,
    pub subscriptions: Vec<(String, u8)>,
}

struct BrokerShared {
    running: AtomicBool,
    writers: Mutex<Vec<WeakWriter>>,
    conns: Mutex<Vec<JoinHandle<()>>>,
}

type Writer = Arc<AsyncMutex<OwnedWriteHalf>>;
type WeakWriter = Weak<AsyncMutex<OwnedWriteHalf>>;

pub struct TestBroker {
    pub addr: SocketAddr,
    pub state: Arc<Mutex<BrokerState>>,
    shared: Arc<BrokerShared>,
    accept: Option<JoinHandle<()>>,
}

impl TestBroker {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("broker bind");
        let addr = listener.local_addr().expect("broker addr");
        let state = Arc::new(Mutex::new(BrokerState::default()));
        let shared = Arc::new(BrokerShared {
            running: AtomicBool::new(true),
            writers: Mutex::new(Vec::new()),
            conns: Mutex::new(Vec::new()),
        });
        let accept_state = state.clone();
        let accept_shared = shared.clone();
        let accept = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                if !accept_shared.running.load(Ordering::SeqCst) {
                    drop(stream);
                    continue;
                }
                let (read, write) = stream.into_split();
                let writer: Writer = Arc::new(AsyncMutex::new(write));
                accept_shared
                    .writers
                    .lock()
                    .unwrap()
                    .push(Arc::downgrade(&writer));
                let state = accept_state.clone();
                let shared = accept_shared.clone();
                let handle = tokio::spawn(async move {
                    handle_conn(read, writer, state, shared).await;
                });
                accept_shared.conns.lock().unwrap().push(handle);
            }
        });
        Self {
            addr,
            state,
            shared,
            accept: Some(accept),
        }
    }

    pub fn credential_url(&self, username: &str, password: &str) -> String {
        format!("mqtt://{username}:{password}@{}", self.addr)
    }

    pub async fn publish(&self, topic: &str, payload: &[u8]) {
        let mut buf = BytesMut::new();
        let packet = Packet::Publish(Publish::new(topic, QoS::AtMostOnce, payload.to_vec()));
        let _ = packet.write(&mut buf, MAX_PACKET);
        let writers: Vec<WeakWriter> = self.shared.writers.lock().unwrap().clone();
        for weak in writers {
            let Some(writer) = weak.upgrade() else {
                continue;
            };
            let mut out = writer.lock().await;
            let _ = out.write_all(&buf).await;
        }
    }

    pub async fn stop(&mut self) {
        self.shared.running.store(false, Ordering::SeqCst);
        let handles: Vec<JoinHandle<()>> = self.shared.conns.lock().unwrap().drain(..).collect();
        for handle in handles {
            handle.abort();
            let _ = handle.await;
        }
        self.shared.writers.lock().unwrap().clear();
    }

    pub fn restart(&mut self) {
        self.shared.running.store(true, Ordering::SeqCst);
    }

    pub fn subscription_count(&self, topic: &str) -> usize {
        self.state
            .lock()
            .unwrap()
            .subscriptions
            .iter()
            .filter(|(path, _)| path == topic)
            .count()
    }

    pub fn connect_count(&self) -> usize {
        self.state.lock().unwrap().connects.len()
    }
}

impl Drop for TestBroker {
    fn drop(&mut self) {
        if let Some(accept) = self.accept.take() {
            accept.abort();
        }
        for handle in self.shared.conns.lock().unwrap().drain(..) {
            handle.abort();
        }
    }
}

async fn handle_conn(
    mut read: OwnedReadHalf,
    writer: Writer,
    state: Arc<Mutex<BrokerState>>,
    shared: Arc<BrokerShared>,
) {
    let mut buf = BytesMut::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = read.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            return;
        }
        if !shared.running.load(Ordering::SeqCst) {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
        loop {
            match Packet::read(&mut buf, MAX_PACKET) {
                Ok(Packet::Connect(connect)) => {
                    let (username, password) = connect
                        .login
                        .map(|login| (Some(login.username), Some(login.password)))
                        .unwrap_or((None, None));
                    state.lock().unwrap().connects.push(ConnectRecord {
                        client_id: connect.client_id,
                        clean_session: connect.clean_session,
                        username,
                        password,
                    });
                    send_packet(
                        &writer,
                        &Packet::ConnAck(ConnAck::new(ConnectReturnCode::Success, false)),
                    )
                    .await;
                }
                Ok(Packet::Subscribe(subscribe)) => {
                    {
                        let mut current = state.lock().unwrap();
                        for filter in &subscribe.filters {
                            current
                                .subscriptions
                                .push((filter.path.clone(), filter.qos as u8));
                        }
                    }
                    let codes = subscribe
                        .filters
                        .iter()
                        .map(|filter| SubscribeReasonCode::Success(filter.qos))
                        .collect();
                    send_packet(&writer, &Packet::SubAck(SubAck::new(subscribe.pkid, codes))).await;
                }
                Ok(Packet::PingReq) => {
                    send_packet(&writer, &Packet::PingResp).await;
                }
                Ok(Packet::Disconnect) => return,
                Ok(_) => {}
                Err(MqttError::InsufficientBytes(_)) => break,
                Err(_) => return,
            }
        }
    }
}

async fn send_packet(writer: &Writer, packet: &Packet) {
    let mut buf = BytesMut::new();
    let _ = packet.write(&mut buf, MAX_PACKET);
    let mut out = writer.lock().await;
    let _ = out.write_all(&buf).await;
}

const KEYFRAME: &[u8] = include_bytes!("../fixtures/keyframe_360p.hevc");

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

pub struct FakeRtsp {
    pub port: u16,
    accept: Option<JoinHandle<()>>,
}

impl FakeRtsp {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("rtsp bind");
        let port = listener.local_addr().expect("rtsp addr").port();
        let accept = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let (read, write) = stream.into_split();
                    handle_rtsp(read, write).await;
                });
            }
        });
        Self {
            port,
            accept: Some(accept),
        }
    }

    pub fn template(&self, suffix: &str) -> String {
        format!("rtsp://127.0.0.1:{}/{{camera}}{suffix}", self.port)
    }
}

impl Drop for FakeRtsp {
    fn drop(&mut self) {
        if let Some(accept) = self.accept.take() {
            accept.abort();
        }
    }
}

async fn handle_rtsp(mut read: OwnedReadHalf, mut write: OwnedWriteHalf) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        let n = read.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
        while let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos]).to_string();
            buf.drain(..pos + 4);
            let method = head
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().next())
                .unwrap_or("");
            let cseq = head
                .lines()
                .find_map(|line| {
                    line.split_once(':').and_then(|(key, value)| {
                        key.trim()
                            .eq_ignore_ascii_case("cseq")
                            .then(|| value.trim().to_string())
                    })
                })
                .unwrap_or_else(|| "1".to_string());
            match method {
                "DESCRIBE" => {
                    let sdp = format!(
                        "v=0\r\n\
                         o=- 1 1 IN IP4 127.0.0.1\r\n\
                         s=Mock Camera\r\n\
                         c=IN IP4 127.0.0.1\r\n\
                         t=0 0\r\n\
                         a=control:*\r\n\
                         m=video 0 RTP/AVP 96\r\n\
                         a=control:trackID=0\r\n\
                         a=rtpmap:96 H265/90000\r\n\
                         a=fmtp:96 {}\r\n\
                         a=recvonly\r\n",
                        sprop_sdp()
                    );
                    let resp = format!(
                        "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
                        sdp.len()
                    );
                    if write.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
                "SETUP" => {
                    let resp = format!(
                        "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: 12345678;timeout=60\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n"
                    );
                    if write.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
                "PLAY" => {
                    let resp = format!(
                        "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: 12345678;timeout=60\r\nRange: npt=0.000-\r\nRTP-Info: url=trackID=0;seq=1;rtptime=0\r\n\r\n"
                    );
                    if write.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                    let _ = write.flush().await;
                    if write.write_all(&rtp_stream()).await.is_err() {
                        return;
                    }
                }
                "TEARDOWN" => {
                    let resp =
                        format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: 12345678\r\n\r\n");
                    let _ = write.write_all(resp.as_bytes()).await;
                    return;
                }
                _ => {
                    let resp =
                        format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: 12345678\r\n\r\n");
                    if write.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            }
        }
        if buf.len() > 64 * 1024 {
            return;
        }
    }
}

fn rtp_stream() -> Vec<u8> {
    let nals = annexb_nals();
    let mut out = Vec::new();
    let mut seq: u16 = 1;
    for ts in [90_000u32, 93_000] {
        for (i, nal) in nals.iter().enumerate() {
            let marker = i + 1 == nals.len();
            let mut packet = vec![0x80, if marker { 0x80 } else { 0x00 } | 96];
            packet.extend_from_slice(&seq.to_be_bytes());
            packet.extend_from_slice(&ts.to_be_bytes());
            packet.extend_from_slice(&0x0102_0304u32.to_be_bytes());
            packet.extend_from_slice(nal);
            out.push(b'$');
            out.push(0);
            out.extend_from_slice(&(packet.len() as u16).to_be_bytes());
            out.extend_from_slice(&packet);
            seq = seq.wrapping_add(1);
        }
    }
    out
}
