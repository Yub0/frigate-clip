use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use rumqttc::{
    AsyncClient, ConnectReturnCode, ConnectionError, Event, EventLoop, MqttOptions, Packet, QoS,
    TlsConfiguration, Transport,
};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use uuid::Uuid;

use super::config::FrigateConfig;
use super::event::{self, CameraFilter, EventCounters};
use super::motion_state::{MotionBook, MotionTransition};
use super::status::Status;
use crate::health::SharedStatus;
use crate::redact::redact;

pub const CHANNEL_CAPACITY: usize = 256;
const MAX_INCOMING_PACKET_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectPolicy {
    pub initial: Duration,
    pub max: Duration,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            initial: Duration::from_secs(1),
            max: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Clone)]
struct Backoff {
    policy: ReconnectPolicy,
    delay: Duration,
}

impl Backoff {
    fn new(policy: ReconnectPolicy) -> Self {
        Self {
            policy,
            delay: policy.initial,
        }
    }

    fn reset(&mut self) {
        self.delay = self.policy.initial;
    }

    fn next_delay(&mut self) -> Duration {
        let delay = self.delay;
        self.delay = delay.saturating_mul(2).min(self.policy.max);
        delay
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnState {
    Connected,
    Disconnected(Option<&'static str>),
}

#[derive(Debug)]
struct MqttMessage {
    topic: String,
    payload: Vec<u8>,
}

pub struct Bridge {
    pub receivers: BTreeMap<String, watch::Receiver<bool>>,
}

pub fn spawn(
    servers: &mut JoinSet<Result<()>>,
    frigate: &FrigateConfig,
    filters: BTreeMap<String, CameraFilter>,
    hold: Duration,
    status: SharedStatus,
    policy: ReconnectPolicy,
    broker_url_override: Option<&str>,
) -> Result<Bridge> {
    let broker_url = broker_url_override.unwrap_or(&frigate.mqtt_url);
    let (options, redacted_url) = build_options(frigate, broker_url)?;
    let expected_topic = event::events_topic(&frigate.mqtt_prefix);
    let (client, eventloop) = AsyncClient::new(options, 64);
    let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
    let (conn_tx, conn_rx) = watch::channel(ConnState::Disconnected(None));
    let dropped = Arc::new(AtomicU64::new(0));
    let mut watches = BTreeMap::new();
    let mut receivers = BTreeMap::new();
    for key in filters.keys() {
        let (watch_tx, watch_rx) = watch::channel(false);
        watches.insert(key.clone(), watch_tx);
        receivers.insert(key.clone(), watch_rx);
    }
    let state = DispatcherState {
        book: MotionBook::new(filters.keys().cloned()),
        filters,
        watches,
        counters: EventCounters::default(),
        status: status.clone(),
        hold,
        dropped: dropped.clone(),
        expected_topic: expected_topic.clone(),
        connected: false,
        last_error: None,
    };
    state.apply_status();
    servers.spawn(
        NetworkLoop {
            eventloop,
            client,
            expected_topic,
            tx,
            conn_tx,
            status,
            dropped,
            policy,
            redacted_url,
        }
        .run(),
    );
    servers.spawn(state.run(rx, conn_rx));
    Ok(Bridge { receivers })
}

fn build_options(frigate: &FrigateConfig, broker_url: &str) -> Result<(MqttOptions, String)> {
    let parsed = url::Url::parse(broker_url)
        .with_context(|| format!("invalid MQTT broker URL {:?}", redact(broker_url)))?;
    let host = parsed
        .host_str()
        .filter(|host| !host.is_empty())
        .with_context(|| format!("MQTT broker URL has no host: {:?}", redact(broker_url)))?
        .to_string();
    let port = parsed.port().unwrap_or(match parsed.scheme() {
        "mqtts" => 8883,
        _ => 1883,
    });
    let client_id = format!("frigate-clip-{}", Uuid::new_v4().simple());
    let mut options = MqttOptions::new(client_id, host, port);
    match parsed.scheme() {
        "mqtt" => {}
        "mqtts" => {
            options.set_transport(Transport::tls_with_config(TlsConfiguration::Native));
        }
        other => bail!(
            "unsupported MQTT URL scheme {other:?} for {:?}",
            redact(broker_url)
        ),
    }
    options.set_clean_session(true);
    options.set_max_packet_size(MAX_INCOMING_PACKET_BYTES, 1024);
    let url_user = decode_url_part(parsed.username());
    let mut username = if url_user.is_empty() {
        None
    } else {
        Some(url_user)
    };
    let mut password = parsed.password().map(decode_url_part);
    if let Some(user) = &frigate.mqtt_username {
        username = Some(user.expose().to_string());
    }
    if let Some(secret) = &frigate.mqtt_password {
        password = Some(secret.expose().to_string());
    }
    if let Some(user) = username {
        options.set_credentials(user, password.unwrap_or_default());
    }
    Ok((options, redact(broker_url)))
}

fn decode_url_part(part: &str) -> String {
    percent_encoding::percent_decode_str(part)
        .decode_utf8_lossy()
        .into_owned()
}

fn update_status(status: &SharedStatus, f: impl FnOnce(&mut Status)) {
    let mut current = status.write().unwrap_or_else(|e| e.into_inner());
    f(&mut current);
}

fn error_kind(err: &ConnectionError) -> &'static str {
    match err {
        ConnectionError::ConnectionRefused(
            ConnectReturnCode::BadUserNamePassword | ConnectReturnCode::NotAuthorized,
        ) => "auth",
        ConnectionError::ConnectionRefused(_) => "connect",
        ConnectionError::Io(_) => "io",
        ConnectionError::MqttState(_)
        | ConnectionError::FlushTimeout
        | ConnectionError::RequestsDone => "protocol",
        ConnectionError::NetworkTimeout
        | ConnectionError::NotConnAck(_)
        | ConnectionError::Tls(_) => "connect",
    }
}

fn publish_conn_state(tx: &watch::Sender<ConnState>, next: ConnState) {
    tx.send_if_modified(|state| {
        if *state == next {
            false
        } else {
            *state = next;
            true
        }
    });
}

async fn subscribe_events(client: &AsyncClient, topic: &str) {
    if client.subscribe(topic, QoS::AtMostOnce).await.is_err() {
        tracing::warn!(marker = "frigate_mqtt_subscribe_failed", "subscribe failed");
    }
}

fn try_forward(
    tx: &mpsc::Sender<MqttMessage>,
    dropped: &AtomicU64,
    status: &SharedStatus,
    topic: String,
    payload: Vec<u8>,
) {
    match tx.try_send(MqttMessage { topic, payload }) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            let count = dropped.fetch_add(1, Ordering::Relaxed) + 1;
            update_status(status, |s| s.mqtt_events_dropped = count);
            tracing::warn!(marker = "frigate_mqtt_channel_full", "channel full");
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {}
    }
}

struct NetworkLoop {
    eventloop: EventLoop,
    client: AsyncClient,
    expected_topic: String,
    tx: mpsc::Sender<MqttMessage>,
    conn_tx: watch::Sender<ConnState>,
    status: SharedStatus,
    dropped: Arc<AtomicU64>,
    policy: ReconnectPolicy,
    redacted_url: String,
}

impl NetworkLoop {
    async fn run(mut self) -> Result<()> {
        let mut backoff = Backoff::new(self.policy);
        loop {
            match self.eventloop.poll().await {
                Ok(Event::Incoming(Packet::ConnAck(_))) => {
                    backoff.reset();
                    subscribe_events(&self.client, &self.expected_topic).await;
                    publish_conn_state(&self.conn_tx, ConnState::Connected);
                    tracing::info!(url = %self.redacted_url, "MQTT connected");
                }
                Ok(Event::Incoming(Packet::Publish(publish))) => {
                    try_forward(
                        &self.tx,
                        &self.dropped,
                        &self.status,
                        publish.topic,
                        publish.payload.to_vec(),
                    );
                }
                Ok(_) => {}
                Err(err) => {
                    let kind = error_kind(&err);
                    publish_conn_state(&self.conn_tx, ConnState::Disconnected(Some(kind)));
                    tracing::warn!(kind = %kind, url = %self.redacted_url, "MQTT connection failed");
                    let delay = backoff.next_delay();
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }
}

struct DispatcherState {
    book: MotionBook,
    filters: BTreeMap<String, CameraFilter>,
    watches: BTreeMap<String, watch::Sender<bool>>,
    counters: EventCounters,
    status: SharedStatus,
    hold: Duration,
    dropped: Arc<AtomicU64>,
    expected_topic: String,
    connected: bool,
    last_error: Option<&'static str>,
}

impl DispatcherState {
    async fn run(
        mut self,
        mut rx: mpsc::Receiver<MqttMessage>,
        mut conn_rx: watch::Receiver<ConnState>,
    ) -> Result<()> {
        loop {
            let deadline = self.book.next_deadline();
            tokio::select! {
                Some(msg) = rx.recv() => self.on_message(msg),
                changed = conn_rx.changed() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                    self.on_conn_change(*conn_rx.borrow());
                }
                _ = sleep_until_opt(deadline) => self.on_tick(),
            }
        }
    }

    fn on_conn_change(&mut self, state: ConnState) {
        match state {
            ConnState::Connected => {
                self.connected = true;
                self.last_error = None;
            }
            ConnState::Disconnected(kind) => {
                let was_connected = self.connected;
                self.connected = false;
                self.last_error = kind;
                if was_connected || self.book.has_active_or_motion() {
                    self.book.on_disconnect(Instant::now(), self.hold);
                }
            }
        }
        self.apply_status();
    }

    fn on_message(&mut self, msg: MqttMessage) {
        let now = Instant::now();
        if let Some(parsed) = event::ingest(
            &msg.topic,
            &self.expected_topic,
            &msg.payload,
            &self.filters,
            &mut self.counters,
        ) && let Some(transition) = self.book.on_event(
            parsed.camera.as_ref(),
            parsed.kind,
            parsed.id.as_ref(),
            now,
            self.hold,
        ) {
            self.publish_motion(transition);
        }
        self.apply_status();
    }

    fn on_tick(&mut self) {
        let transitions = self.book.on_tick(Instant::now(), self.hold);
        for transition in transitions {
            self.publish_motion(transition);
        }
        self.apply_status();
    }

    fn publish_motion(&self, transition: MotionTransition) {
        let _ = self
            .watches
            .get(&transition.camera)
            .map(|tx| tx.send_replace(transition.motion));
        tracing::info!(camera = %transition.camera, motion = transition.motion, "frigate motion");
    }

    fn apply_status(&self) {
        let dropped = self.dropped.load(Ordering::Relaxed);
        update_status(&self.status, |s| {
            s.mqtt_connected = self.connected;
            s.mqtt_last_error_kind = self.last_error.map(str::to_string);
            self.counters.apply_to_status(s);
            s.mqtt_events_dropped = dropped;
            self.book.apply_to_status(s);
        });
    }
}

async fn sleep_until_opt(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending::<()>().await,
    }
}

#[cfg(test)]
pub(crate) mod test_broker {
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex, Weak};

    use bytes::BytesMut;
    use rumqttc::mqttbytes::v4::{
        ConnAck, ConnectReturnCode, Packet, Publish, SubAck, SubscribeReasonCode,
    };
    use rumqttc::mqttbytes::{Error as MqttError, QoS};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
    use tokio::sync::{Mutex as AsyncMutex, oneshot};
    use tokio::task::JoinHandle;

    const MAX_PACKET: usize = 1024 * 1024;

    #[derive(Debug, Clone)]
    pub(crate) struct ConnectRecord {
        pub client_id: String,
        pub clean_session: bool,
        pub username: Option<String>,
        pub password: Option<String>,
    }

    #[derive(Debug, Default)]
    pub(crate) struct BrokerState {
        pub connects: Vec<ConnectRecord>,
        pub subscriptions: Vec<(String, u8)>,
    }

    type Writer = Arc<AsyncMutex<OwnedWriteHalf>>;
    type WeakWriter = Weak<AsyncMutex<OwnedWriteHalf>>;

    pub(crate) struct TestBroker {
        pub addr: SocketAddr,
        pub state: Arc<Mutex<BrokerState>>,
        writers: Arc<Mutex<Vec<WeakWriter>>>,
        conns: Arc<Mutex<Vec<JoinHandle<()>>>>,
        accept: Option<JoinHandle<()>>,
        shutdown: Option<oneshot::Sender<()>>,
    }

    impl TestBroker {
        pub(crate) async fn start(addr: SocketAddr) -> Self {
            Self::start_with(addr, ConnectReturnCode::Success).await
        }

        pub(crate) async fn start_refusing(addr: SocketAddr, code: ConnectReturnCode) -> Self {
            Self::start_with(addr, code).await
        }

        async fn start_with(addr: SocketAddr, code: ConnectReturnCode) -> Self {
            let listener = TcpListener::bind(addr).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let state = Arc::new(Mutex::new(BrokerState::default()));
            let writers = Arc::new(Mutex::new(Vec::new()));
            let conns = Arc::new(Mutex::new(Vec::new()));
            let (shutdown, shutdown_rx) = oneshot::channel();
            let accept = tokio::spawn(accept_loop(
                listener,
                shutdown_rx,
                state.clone(),
                writers.clone(),
                conns.clone(),
                code,
            ));
            Self {
                addr,
                state,
                writers,
                conns,
                accept: Some(accept),
                shutdown: Some(shutdown),
            }
        }

        pub(crate) fn url(&self) -> String {
            format!("mqtt://{}", self.addr)
        }

        pub(crate) async fn publish(&self, topic: &str, payload: &[u8]) {
            let mut buf = BytesMut::new();
            let packet = Packet::Publish(Publish::new(topic, QoS::AtMostOnce, payload.to_vec()));
            let _ = packet.write(&mut buf, MAX_PACKET);
            let writers: Vec<WeakWriter> = self.writers.lock().unwrap().clone();
            for weak in writers {
                let Some(writer) = weak.upgrade() else {
                    continue;
                };
                let mut out = writer.lock().await;
                let _ = out.write_all(&buf).await;
            }
        }

        pub(crate) async fn stop(&mut self) {
            let _ = self.shutdown.take().unwrap().send(());
            let _ = self.accept.take().unwrap().await;
            self.drop_connections().await;
        }

        pub(crate) async fn drop_connections(&mut self) {
            let handles: Vec<JoinHandle<()>> = self.conns.lock().unwrap().drain(..).collect();
            for handle in handles {
                handle.abort();
                let _ = handle.await;
            }
        }
    }

    impl Drop for TestBroker {
        fn drop(&mut self) {
            if let Some(accept) = self.accept.take() {
                accept.abort();
            }
            for handle in self.conns.lock().unwrap().drain(..) {
                handle.abort();
            }
        }
    }

    async fn accept_loop(
        listener: TcpListener,
        mut shutdown: oneshot::Receiver<()>,
        state: Arc<Mutex<BrokerState>>,
        writers: Arc<Mutex<Vec<WeakWriter>>>,
        conns: Arc<Mutex<Vec<JoinHandle<()>>>>,
        code: ConnectReturnCode,
    ) {
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let (read, write) = stream.into_split();
                    let writer = Arc::new(AsyncMutex::new(write));
                    writers.lock().unwrap().push(Arc::downgrade(&writer));
                    let handle = tokio::spawn(handle_conn(read, writer, state.clone(), code));
                    conns.lock().unwrap().push(handle);
                }
            }
        }
    }

    async fn handle_conn(
        mut read: OwnedReadHalf,
        writer: Writer,
        state: Arc<Mutex<BrokerState>>,
        code: ConnectReturnCode,
    ) {
        let mut buf = BytesMut::new();
        let mut chunk = [0u8; 1024];
        loop {
            let n = read.read(&mut chunk).await.unwrap_or(0);
            if n == 0 {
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
                        send_packet(&writer, &Packet::ConnAck(ConnAck::new(code, false))).await;
                        if code != ConnectReturnCode::Success {
                            return;
                        }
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
                        send_packet(&writer, &Packet::SubAck(SubAck::new(subscribe.pkid, codes)))
                            .await;
                    }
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
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};
    use std::sync::Mutex;
    use std::time::Duration;

    use bytes::BytesMut;
    use rumqttc::StateError;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::sync::mpsc::error::TryRecvError;
    use tokio::task::JoinSet;

    use super::test_broker::{BrokerState, TestBroker};
    use super::*;
    use crate::frigate::config::RawFrigateConfig;

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Capture {
        fn text(&self) -> String {
            let mut copy = self.clone();
            let _ = copy.flush();
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    impl std::io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
        type Writer = Capture;

        fn make_writer(&'a self) -> Capture {
            self.clone()
        }
    }

    fn config(mqtt_url: &str, extra: &str) -> FrigateConfig {
        let raw: RawFrigateConfig = toml::from_str(&format!(
            r#"
url = "http://frigate:5000"
mqtt_url = "{mqtt_url}"
{extra}
"#
        ))
        .unwrap();
        FrigateConfig::resolve_with_env(raw, |_| None).unwrap()
    }

    fn filters_for(
        keys: &[&str],
        labels: &[&str],
        min_score: f32,
    ) -> BTreeMap<String, CameraFilter> {
        keys.iter()
            .map(|key| {
                (
                    (*key).to_string(),
                    CameraFilter {
                        labels: labels.iter().map(|label| (*label).to_string()).collect(),
                        zones: Vec::new(),
                        min_score,
                    },
                )
            })
            .collect()
    }

    fn status() -> SharedStatus {
        Arc::new(std::sync::RwLock::new(Status::default()))
    }

    fn event_json(kind: &str, id: &str, camera: &str, label: &str, score: f64) -> Vec<u8> {
        format!(
            r#"{{"type":"{kind}","after":{{"id":"{id}","camera":"{camera}","label":"{label}","score":{score},"current_zones":["porch"],"entered_zones":[]}}}}"#
        )
        .into_bytes()
    }

    fn local_addr() -> std::net::SocketAddr {
        "127.0.0.1:0".parse().unwrap()
    }

    async fn wait_for(mut cond: impl FnMut() -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            if cond() {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "condition not met before timeout"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn wait_status(status: &SharedStatus, cond: impl Fn(&Status) -> bool) {
        wait_for(|| cond(&status.read().unwrap())).await;
    }

    fn dispatcher_state(
        filters: BTreeMap<String, CameraFilter>,
        status: SharedStatus,
        hold: Duration,
    ) -> DispatcherState {
        let watches = filters
            .keys()
            .map(|key| (key.clone(), watch::channel(false).0))
            .collect();
        let book = MotionBook::new(filters.keys().cloned());
        DispatcherState {
            book,
            filters,
            watches,
            counters: EventCounters::default(),
            status,
            hold,
            dropped: Arc::new(AtomicU64::new(0)),
            expected_topic: "frigate/events".into(),
            connected: false,
            last_error: None,
        }
    }

    fn subscribed(state: &Mutex<BrokerState>, topic: &str) -> bool {
        state
            .lock()
            .unwrap()
            .subscriptions
            .iter()
            .any(|(path, qos)| path == topic && *qos == 0)
    }

    #[test]
    fn backoff_policy_doubles_to_cap_and_resets() {
        let mut backoff = Backoff::new(ReconnectPolicy::default());
        let mut delays = Vec::new();
        for _ in 0..7 {
            delays.push(backoff.next_delay());
        }
        assert_eq!(
            delays,
            vec![
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_secs(4),
                Duration::from_secs(8),
                Duration::from_secs(16),
                Duration::from_secs(30),
                Duration::from_secs(30),
            ]
        );
        backoff.reset();
        assert_eq!(backoff.next_delay(), Duration::from_secs(1));
    }

    #[test]
    fn error_kinds_are_coarse() {
        assert_eq!(
            error_kind(&ConnectionError::ConnectionRefused(
                ConnectReturnCode::BadUserNamePassword
            )),
            "auth"
        );
        assert_eq!(
            error_kind(&ConnectionError::ConnectionRefused(
                ConnectReturnCode::NotAuthorized
            )),
            "auth"
        );
        assert_eq!(
            error_kind(&ConnectionError::ConnectionRefused(
                ConnectReturnCode::ServiceUnavailable
            )),
            "connect"
        );
        assert_eq!(error_kind(&ConnectionError::NetworkTimeout), "connect");
        assert_eq!(
            error_kind(&ConnectionError::Io(io::Error::other("x"))),
            "io"
        );
        assert_eq!(error_kind(&ConnectionError::RequestsDone), "protocol");
        assert_eq!(
            error_kind(&ConnectionError::MqttState(StateError::ConnectionAborted)),
            "protocol"
        );
    }

    #[test]
    fn broker_url_parsing_defaults_and_errors() {
        let cfg = config("mqtt://user:Pa%40ss@broker:1884", "");
        let (options, redacted) = build_options(&cfg, &cfg.mqtt_url).unwrap();
        assert_eq!(options.broker_address(), ("broker".to_string(), 1884));
        assert!(options.client_id().starts_with("frigate-clip-"));
        assert!(options.clean_session());
        assert_eq!(options.max_packet_size(), MAX_INCOMING_PACKET_BYTES);
        assert!(options.max_packet_size() > event::MAX_PAYLOAD_BYTES + 1024);
        let credentials = options.credentials().unwrap();
        assert_eq!(credentials.username, "user");
        assert_eq!(credentials.password, "Pa@ss");
        assert_eq!(redacted, "mqtt://***:***@broker:1884");

        let cfg = config(
            "mqtt://urluser:urlpass@broker",
            "mqtt_username = \"cfguser\"\nmqtt_password = \"cfgpass\"\n",
        );
        let (options, _) = build_options(&cfg, &cfg.mqtt_url).unwrap();
        assert_eq!(options.broker_address(), ("broker".to_string(), 1883));
        let credentials = options.credentials().unwrap();
        assert_eq!(credentials.username, "cfguser");
        assert_eq!(credentials.password, "cfgpass");

        let cfg = config("mqtts://broker", "");
        let (options, _) = build_options(&cfg, &cfg.mqtt_url).unwrap();
        assert_eq!(options.broker_address(), ("broker".to_string(), 8883));
        assert!(matches!(options.transport(), Transport::Tls(_)));

        let cfg = config("mqtt://broker", "");
        let (options, _) = build_options(&cfg, &cfg.mqtt_url).unwrap();
        assert!(matches!(options.transport(), Transport::Tcp));
        assert!(options.credentials().is_none());

        let err = build_options(&cfg, "http://broker:1883")
            .unwrap_err()
            .to_string();
        assert!(err.contains("unsupported MQTT URL scheme"), "{err}");
        let err = build_options(&cfg, "mqtt:path").unwrap_err().to_string();
        assert!(err.contains("no host"), "{err}");
        let err = build_options(&cfg, "not a url").unwrap_err().to_string();
        assert!(err.contains("invalid MQTT broker URL"), "{err}");
    }

    #[tokio::test]
    async fn subscribe_failure_logs_warning() {
        let cfg = config("mqtt://broker", "");
        let (options, _) = build_options(&cfg, &cfg.mqtt_url).unwrap();
        let (client, eventloop) = AsyncClient::new(options, 1);
        drop(eventloop);
        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        subscribe_events(&client, "frigate/events").await;
        let logs = capture.text();
        assert!(logs.contains("frigate_mqtt_subscribe_failed"), "{logs}");
    }

    #[test]
    fn full_channel_drops_without_blocking() {
        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let status = status();
        let dropped = AtomicU64::new(0);
        let (tx, mut rx) = mpsc::channel(CHANNEL_CAPACITY);
        for i in 0..300 {
            try_forward(
                &tx,
                &dropped,
                &status,
                "frigate/events".to_string(),
                format!("msg-{i}").into_bytes(),
            );
        }
        assert_eq!(dropped.load(Ordering::Relaxed), 44);
        assert_eq!(status.read().unwrap().mqtt_events_dropped, 44);
        let logs = capture.text();
        assert_eq!(logs.matches("frigate_mqtt_channel_full").count(), 44);
        for i in 0..256 {
            let msg = rx.try_recv().unwrap();
            assert_eq!(msg.topic, "frigate/events");
            assert_eq!(msg.payload, format!("msg-{i}").into_bytes());
        }
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
        drop(rx);
        try_forward(
            &tx,
            &dropped,
            &status,
            "frigate/events".to_string(),
            b"closed".to_vec(),
        );
        assert_eq!(dropped.load(Ordering::Relaxed), 44);
    }

    #[tokio::test]
    async fn test_broker_handles_other_packets_malformed_input_and_eof() {
        let broker = TestBroker::start(local_addr()).await;
        let mut stream = TcpStream::connect(broker.addr).await.unwrap();
        let mut buf = BytesMut::new();
        let connect = Packet::Connect(rumqttc::Connect::new("raw"));
        let _ = connect.write(&mut buf, 1024);
        stream.write_all(&buf).await.unwrap();
        let mut reply = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(1), stream.read_exact(&mut reply))
            .await
            .expect("connack timeout")
            .unwrap();
        stream.write_all(&[0xC0, 0x00]).await.unwrap();
        stream.write_all(&[0x00, 0x00]).await.unwrap();
        let mut done = [0u8; 1];
        let _ = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut done))
            .await
            .expect("close timeout");
        drop(stream);
        let mut stream = TcpStream::connect(broker.addr).await.unwrap();
        let mut buf = BytesMut::new();
        let connect = Packet::Connect(rumqttc::Connect::new("raw-eof"));
        let _ = connect.write(&mut buf, 1024);
        stream.write_all(&buf).await.unwrap();
        let mut reply = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(1), stream.read_exact(&mut reply))
            .await
            .expect("connack timeout")
            .unwrap();
        drop(stream);
        broker.publish("frigate/events", b"{}").await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let state = broker.state.lock().unwrap();
        assert_eq!(state.connects.len(), 2);
        assert_eq!(state.connects[0].client_id, "raw");
        assert_eq!(state.connects[0].username, None);
        assert_eq!(state.connects[1].client_id, "raw-eof");
    }

    #[tokio::test]
    async fn one_connection_subscribes_prefix_events() {
        let broker = TestBroker::start(local_addr()).await;
        let cfg = config(
            &broker.url(),
            "mqtt_prefix = \"custom\"\nmqtt_username = \"mqttuser\"\nmqtt_password = \"mqttpass\"\n",
        );
        let filters = filters_for(&["front", "back"], &[], 0.0);
        let status = status();
        let mut servers = JoinSet::new();
        let bridge = spawn(
            &mut servers,
            &cfg,
            filters,
            Duration::from_secs(30),
            status.clone(),
            ReconnectPolicy::default(),
            None,
        )
        .unwrap();
        wait_status(&status, |s| s.mqtt_connected).await;
        wait_for(|| subscribed(&broker.state, "custom/events")).await;
        {
            let state = broker.state.lock().unwrap();
            assert_eq!(state.connects.len(), 1);
            let connect = &state.connects[0];
            assert!(connect.client_id.starts_with("frigate-clip-"));
            assert!(connect.clean_session);
            assert_eq!(connect.username.as_deref(), Some("mqttuser"));
            assert_eq!(connect.password.as_deref(), Some("mqttpass"));
            assert_eq!(state.subscriptions, vec![("custom/events".to_string(), 0)]);
        }
        assert_eq!(bridge.receivers.len(), 2);
        assert!(bridge.receivers.contains_key("front"));
        assert!(bridge.receivers.contains_key("back"));
        assert!(bridge.receivers.values().all(|rx| !*rx.borrow()));
        servers.abort_all();
    }

    #[tokio::test]
    async fn reconnect_backoff_resubscribes() {
        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let mut broker = TestBroker::start(local_addr()).await;
        let addr = broker.addr;
        let cfg = config(&broker.url(), "");
        let status = status();
        let mut servers = JoinSet::new();
        spawn(
            &mut servers,
            &cfg,
            filters_for(&["front"], &[], 0.0),
            Duration::from_secs(30),
            status.clone(),
            ReconnectPolicy {
                initial: Duration::from_millis(20),
                max: Duration::from_millis(60),
            },
            None,
        )
        .unwrap();
        wait_status(&status, |s| s.mqtt_connected).await;
        wait_for(|| subscribed(&broker.state, "frigate/events")).await;

        broker.stop().await;
        wait_status(&status, |s| {
            !s.mqtt_connected && s.mqtt_last_error_kind.is_some()
        })
        .await;
        wait_for(|| capture.text().matches("MQTT connection failed").count() >= 2).await;
        let logs = capture.text();
        assert!(
            logs.contains("kind=io") || logs.contains("kind=connect"),
            "{logs}"
        );

        let broker = TestBroker::start(addr).await;
        wait_status(&status, |s| s.mqtt_connected).await;
        wait_for(|| subscribed(&broker.state, "frigate/events")).await;
        {
            let state = broker.state.lock().unwrap();
            assert_eq!(state.subscriptions, vec![("frigate/events".to_string(), 0)]);
            assert!(!state.connects.is_empty());
        }
        servers.abort_all();
    }

    #[tokio::test]
    async fn auth_refusal_sets_auth_kind() {
        let broker =
            TestBroker::start_refusing(local_addr(), ConnectReturnCode::BadUserNamePassword).await;
        let cfg = config(&broker.url(), "");
        let status = status();
        let mut servers = JoinSet::new();
        spawn(
            &mut servers,
            &cfg,
            filters_for(&["front"], &[], 0.0),
            Duration::from_secs(30),
            status.clone(),
            ReconnectPolicy {
                initial: Duration::from_secs(3600),
                max: Duration::from_secs(3600),
            },
            None,
        )
        .unwrap();
        wait_status(&status, |s| {
            !s.mqtt_connected && s.mqtt_last_error_kind.as_deref() == Some("auth")
        })
        .await;
        assert_eq!(broker.state.lock().unwrap().connects.len(), 1);
        servers.abort_all();
    }

    #[tokio::test]
    async fn disconnect_clears_motion_after_hold() {
        let mut broker = TestBroker::start(local_addr()).await;
        let addr = broker.addr;
        let cfg = config(&broker.url(), "");
        let status = status();
        let mut servers = JoinSet::new();
        let bridge = spawn(
            &mut servers,
            &cfg,
            filters_for(&["front"], &[], 0.0),
            Duration::from_millis(200),
            status.clone(),
            ReconnectPolicy {
                initial: Duration::from_millis(20),
                max: Duration::from_millis(40),
            },
            None,
        )
        .unwrap();
        let mut rx = bridge.receivers["front"].clone();
        assert!(!*rx.borrow_and_update());
        wait_status(&status, |s| s.mqtt_connected).await;
        wait_for(|| subscribed(&broker.state, "frigate/events")).await;

        broker
            .publish(
                "frigate/events",
                &event_json("new", "e1", "front", "person", 0.8),
            )
            .await;
        tokio::time::timeout(Duration::from_secs(2), rx.changed())
            .await
            .unwrap()
            .unwrap();
        assert!(*rx.borrow_and_update());
        wait_status(&status, |s| {
            s.cameras
                .get("front")
                .is_some_and(|c| c.motion && c.active_events == 1)
        })
        .await;

        broker.stop().await;
        wait_status(&status, |s| {
            !s.mqtt_connected && s.cameras.get("front").is_some_and(|c| c.active_events == 0)
        })
        .await;
        assert!(*rx.borrow());
        tokio::time::timeout(Duration::from_secs(2), rx.changed())
            .await
            .unwrap()
            .unwrap();
        assert!(!*rx.borrow_and_update());
        wait_status(&status, |s| {
            s.cameras
                .get("front")
                .is_some_and(|c| !c.motion && c.active_events == 0)
        })
        .await;

        let broker = TestBroker::start(addr).await;
        wait_status(&status, |s| s.mqtt_connected).await;
        wait_for(|| subscribed(&broker.state, "frigate/events")).await;
        broker
            .publish(
                "frigate/events",
                &event_json("new", "e2", "front", "person", 0.9),
            )
            .await;
        tokio::time::timeout(Duration::from_secs(2), rx.changed())
            .await
            .unwrap()
            .unwrap();
        assert!(*rx.borrow_and_update());
        wait_status(&status, |s| {
            s.cameras
                .get("front")
                .is_some_and(|c| c.motion && c.active_events == 1)
        })
        .await;
        servers.abort_all();
    }

    #[tokio::test]
    async fn dispatcher_updates_watch_and_status() {
        let broker = TestBroker::start(local_addr()).await;
        let cfg = config(&broker.url(), "");
        let status = status();
        let mut servers = JoinSet::new();
        let bridge = spawn(
            &mut servers,
            &cfg,
            filters_for(&["front"], &["person"], 0.5),
            Duration::from_secs(30),
            status.clone(),
            ReconnectPolicy::default(),
            None,
        )
        .unwrap();
        let mut rx = bridge.receivers["front"].clone();
        assert!(!*rx.borrow_and_update());
        wait_status(&status, |s| s.mqtt_connected).await;
        wait_for(|| subscribed(&broker.state, "frigate/events")).await;

        broker
            .publish(
                "frigate/events",
                &event_json("new", "e1", "front", "person", 0.8),
            )
            .await;
        tokio::time::timeout(Duration::from_secs(2), rx.changed())
            .await
            .unwrap()
            .unwrap();
        assert!(*rx.borrow_and_update());
        wait_status(&status, |s| {
            s.cameras
                .get("front")
                .is_some_and(|c| c.motion && c.active_events == 1)
        })
        .await;

        broker
            .publish(
                "frigate/events",
                &event_json("update", "e1", "front", "car", 0.9),
            )
            .await;
        broker.publish("frigate/events", b"{bad").await;
        broker
            .publish(
                "other/events",
                &event_json("update", "e1", "front", "person", 0.9),
            )
            .await;
        wait_status(&status, |s| s.filtered == 1 && s.malformed == 2).await;
        assert!(!rx.has_changed().unwrap());
        let current = status.read().unwrap().clone();
        assert!(current.mqtt_connected);
        assert_eq!(current.mqtt_events_dropped, 0);
        assert_eq!(current.mqtt_last_error_kind, None);
        servers.abort_all();
    }

    #[tokio::test]
    async fn oversized_payload_is_counted_without_disconnecting() {
        let broker = TestBroker::start(local_addr()).await;
        let cfg = config(&broker.url(), "");
        let status = status();
        let mut servers = JoinSet::new();
        spawn(
            &mut servers,
            &cfg,
            filters_for(&["front"], &[], 0.0),
            Duration::from_secs(30),
            status.clone(),
            ReconnectPolicy::default(),
            None,
        )
        .unwrap();
        wait_status(&status, |s| s.mqtt_connected).await;
        wait_for(|| subscribed(&broker.state, "frigate/events")).await;

        broker
            .publish(
                "frigate/events",
                &vec![b'x'; event::MAX_PAYLOAD_BYTES + 2048],
            )
            .await;
        wait_status(&status, |s| s.mqtt_connected && s.malformed == 1).await;

        broker
            .publish(
                "frigate/events",
                &event_json("new", "e1", "front", "person", 0.8),
            )
            .await;
        wait_status(&status, |s| {
            s.mqtt_connected && s.cameras.get("front").is_some_and(|c| c.active_events == 1)
        })
        .await;
        servers.abort_all();
    }

    #[tokio::test]
    async fn dispatcher_exits_when_connection_watch_closes() {
        let status = status();
        let state = dispatcher_state(
            filters_for(&["front"], &[], 0.0),
            status,
            Duration::from_secs(30),
        );
        let (_tx, rx) = mpsc::channel(1);
        let (conn_tx, conn_rx) = watch::channel(ConnState::Disconnected(None));
        drop(conn_tx);
        let result = tokio::time::timeout(Duration::from_secs(1), state.run(rx, conn_rx))
            .await
            .expect("dispatcher must stop when the connection watch closes");
        assert!(result.is_ok());
    }

    #[test]
    fn coalesced_disconnect_clears_active_events() {
        let status = status();
        let mut state = dispatcher_state(
            filters_for(&["front"], &[], 0.0),
            status.clone(),
            Duration::from_secs(30),
        );
        state.on_message(MqttMessage {
            topic: "frigate/events".into(),
            payload: event_json("new", "e1", "front", "person", 0.8),
        });
        assert!(!state.connected);
        assert_eq!(
            state.book.camera("front").unwrap().active_events(),
            1,
            "event ingested while connected state was not observed"
        );

        state.on_conn_change(ConnState::Disconnected(Some("io")));
        let front = state.book.camera("front").unwrap();
        assert_eq!(front.active_events(), 0);
        assert!(front.motion());
        assert!(front.deadline().is_some());
        assert_eq!(status.read().unwrap().cameras["front"].active_events, 0);

        state.on_conn_change(ConnState::Connected);
        assert!(state.connected);
        state.on_conn_change(ConnState::Disconnected(Some("io")));
        assert!(!state.connected);
        assert_eq!(state.last_error, Some("io"));
    }

    #[tokio::test]
    async fn logs_redact_broker_credentials() {
        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let cfg = config(
            "mqtt://admin:SuperSecret@127.0.0.1:1",
            "mqtt_username = \"cfguser\"\nmqtt_password = \"ConfigPass\"\n",
        );
        let status = status();
        let mut servers = JoinSet::new();
        spawn(
            &mut servers,
            &cfg,
            filters_for(&["front"], &[], 0.0),
            Duration::from_secs(30),
            status.clone(),
            ReconnectPolicy {
                initial: Duration::from_secs(3600),
                max: Duration::from_secs(3600),
            },
            None,
        )
        .unwrap();
        wait_status(&status, |s| {
            !s.mqtt_connected && s.mqtt_last_error_kind.is_some()
        })
        .await;
        let logs = capture.text();
        assert!(logs.contains("MQTT connection failed"), "{logs}");
        assert!(logs.contains("mqtt://***:***@127.0.0.1:1"), "{logs}");
        assert!(logs.contains("kind=io"), "{logs}");
        assert!(!logs.contains("SuperSecret"), "{logs}");
        assert!(!logs.contains("ConfigPass"), "{logs}");
        assert!(!logs.contains("admin"), "{logs}");
        assert!(!logs.contains("cfguser"), "{logs}");
        assert_eq!(
            status.read().unwrap().mqtt_last_error_kind.as_deref(),
            Some("io")
        );
        servers.abort_all();
    }
}
