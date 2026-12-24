use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout_at};

use crate::camera::{self, CameraHandler};
use crate::config::{Config, LEGACY_PORT_OFFSET, Legacy};
use crate::frigate::api::{FrigateApi, FrigateCameras, ReqwestApi, RetryOptions};
use crate::frigate::discovery::{self, ResolvedCamera};
use crate::frigate::event;
use crate::frigate::mqtt::{self, ReconnectPolicy};
use crate::frigate::status::Status;
use crate::hap::crypto::Pairings;
use crate::hap::mdns::needs_update;
use crate::hap::model::Accessory;
use crate::hap::server::{Notifier, serve};
use crate::hap::store::FileStore;
use crate::hds::HdsServer;
use crate::health::{self, SharedStatus};
use crate::media::StreamInfo;
use crate::media::ingest::Stream;
use crate::media::snapshot::Snapshotter;
use crate::metrics::{CameraMetrics, Metrics};
use crate::motion;
use crate::redact;

pub type Shutdown = Pin<Box<dyn Future<Output = ()> + Send>>;
pub type AdvertiserFactory =
    Arc<dyn Fn(&MdnsRegistration) -> Result<Arc<dyn MdnsAdvertiser>> + Send + Sync>;
pub type StreamFactory = Arc<dyn Fn(String, u32, CameraMetrics) -> Stream + Send + Sync>;

pub trait MdnsAdvertiser: Send + Sync {
    fn update(&self, config_number: u32, paired: bool) -> Result<()>;
    fn stop(&self);
}

#[derive(Clone, Debug)]
pub struct MdnsRegistration {
    pub name: String,
    pub device_id: String,
    pub port: u16,
    pub config_number: u32,
    pub category: u8,
    pub paired: bool,
}

pub struct RunOptions {
    pub api: Option<Arc<dyn FrigateApi>>,
    pub retry: RetryOptions,
    pub info_wait_secs: Option<u64>,
    pub base_port: Option<u16>,
    pub shutdown: Shutdown,
    pub advertisers: AdvertiserFactory,
    pub streams: StreamFactory,
    pub ready: Option<oneshot::Sender<ReadyInfo>>,
    pub health_bound: Option<oneshot::Sender<SocketAddr>>,
    pub status: Option<SharedStatus>,
    pub shutdown_flush: Duration,
    pub mqtt_broker_url: Option<String>,
    pub mqtt_reconnect: ReconnectPolicy,
}

#[cfg(test)]
pub struct HostedCamera {
    #[cfg(test)]
    pub key: String,
    #[cfg(test)]
    pub name: String,
    #[cfg(test)]
    pub state_key: String,
    #[cfg(test)]
    pub index: usize,
    #[cfg(test)]
    pub device_id: String,
    #[cfg(test)]
    pub is_frigate: bool,
    #[cfg(test)]
    pub manual_motion: bool,
    #[cfg(test)]
    pub handler: Arc<CameraHandler>,
    #[cfg(test)]
    pub accessory: Arc<RwLock<Accessory>>,
    #[cfg(test)]
    pub recorder: Option<Arc<camera::recording::Recorder>>,
    #[cfg(test)]
    pub legacy_recorder: Option<Arc<camera::recording::Recorder>>,
}

pub struct ReadyInfo {
    #[cfg(test)]
    pub cameras: Vec<HostedCamera>,
    #[cfg(test)]
    pub motion: MotionHandles,
    #[cfg(test)]
    pub health_addr: Option<SocketAddr>,
}

pub struct MotionHandles {
    pub receivers: BTreeMap<String, watch::Receiver<bool>>,
}

struct NoApi;

#[async_trait]
impl FrigateApi for NoApi {
    async fn config(&self) -> Result<FrigateCameras> {
        Ok(FrigateCameras::default())
    }
}

struct Pending {
    resolved: ResolvedCamera,
    main: Stream,
    sub: Stream,
    main_info: StreamInfo,
    sub_info: StreamInfo,
    metrics: CameraMetrics,
}

struct Publish<'a> {
    name: &'a str,
    device_id: String,
    store: FileStore,
    accessory: Arc<RwLock<Accessory>>,
    handler: Arc<CameraHandler>,
    notifier: Notifier,
    source: &'a str,
    port: u16,
}

struct Publisher<'a> {
    bind: IpAddr,
    setup_code: &'a str,
    factory: &'a AdvertiserFactory,
    handles: &'a mut Vec<Arc<dyn MdnsAdvertiser>>,
    servers: &'a mut JoinSet<Result<()>>,
}

impl Publisher<'_> {
    async fn publish(&mut self, mut req: Publish<'_>) -> Result<()> {
        let config_number = req.store.bump_config_number()?;
        let is_paired = !req.store.is_empty();
        let listener = TcpListener::bind((self.bind, req.port))
            .await
            .with_context(|| format!("listening on {}:{}", self.bind, req.port))?;
        let port = listener.local_addr()?.port();
        let (paired_tx, paired_rx) = watch::channel(is_paired);
        let registration = MdnsRegistration {
            name: req.name.to_owned(),
            device_id: req.device_id.clone(),
            port,
            config_number,
            category: camera::CAMERA_CATEGORY,
            paired: is_paired,
        };
        let advertiser = (self.factory)(&registration)?;
        let listening = format!(
            "camera {:?} ({}) listening on {}:{port}, c#={config_number}, paired={is_paired}, main={}",
            req.name, req.device_id, self.bind, req.source
        );
        tracing::info!("{listening}");
        let watcher = advertiser.clone();
        let name = req.name.to_owned();
        tokio::spawn(async move {
            watch_pairing(watcher, name, config_number, paired_rx).await;
        });
        self.handles.push(advertiser);
        let code = self.setup_code.to_owned();
        self.servers.spawn(serve(
            listener,
            req.accessory,
            req.handler,
            Arc::new(std::sync::Mutex::new(req.store)),
            code,
            req.notifier,
            paired_tx,
        ));
        Ok(())
    }
}

async fn watch_pairing(
    adv: Arc<dyn MdnsAdvertiser>,
    name: String,
    config_number: u32,
    mut paired_rx: watch::Receiver<bool>,
) {
    let mut last = *paired_rx.borrow_and_update();
    while paired_rx.changed().await.is_ok() {
        let p = *paired_rx.borrow_and_update();
        if !needs_update(&mut last, p) {
            continue;
        }
        tracing::info!("{name}: paired={p}");
        if let Err(e) = adv.update(config_number, p) {
            tracing::warn!("{name}: could not update mDNS: {e}");
        }
    }
}

fn check_state_dir(dir: &Path) -> Result<()> {
    if !dir.is_dir() {
        bail!(
            "state_dir {} does not exist or is not a directory",
            dir.display()
        );
    }
    let probe = dir.join(format!(
        ".write-check-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .with_context(|| format!("state_dir {} is not writable", dir.display()))?;
    drop(file);
    let _ = std::fs::remove_file(&probe);
    Ok(())
}

fn with_status(status: &SharedStatus, f: impl FnOnce(&mut Status)) {
    let mut current = status.write().unwrap_or_else(|e| e.into_inner());
    f(&mut current);
}

fn mark_discovery_failed(status: &SharedStatus) {
    with_status(status, |s| s.discovery_failed = true);
}

fn desired_port(base_port: u16, index: usize) -> Result<u16> {
    if base_port == 0 {
        return Ok(0);
    }
    base_port
        .checked_add(index as u16)
        .context("camera port overflow")
}

fn ignore_frigate_motion(resolved: &ResolvedCamera) {
    if resolved.is_frigate && (resolved.motion.is_some() || resolved.manual_motion_ignored) {
        let name = &resolved.name;
        tracing::warn!("{name}: ignoring manual motion URL for Frigate-managed camera");
    }
}

async fn watch_ingest(key: String, main: Stream, sub: Stream, status: SharedStatus) -> Result<()> {
    let mut main_rx = main.connected_watch();
    let mut sub_rx = sub.connected_watch();
    loop {
        let connected = *main_rx.borrow() || *sub_rx.borrow();
        with_status(&status, |s| {
            s.cameras.entry(key.clone()).or_default().ingest_connected = connected;
        });
        tokio::select! {
            _ = main_rx.changed() => {}
            _ = sub_rx.changed() => {}
        }
    }
}

async fn wait_exit(servers: &mut JoinSet<Result<()>>, shutdown: Shutdown) -> Result<()> {
    tokio::select! {
        r = servers.join_next() => {
            let r = r.context("no background tasks")?;
            r??;
            Ok(())
        }
        _ = shutdown => {
            tracing::info!("exiting");
            Ok(())
        }
    }
}

pub async fn run(config: Config, options: RunOptions) -> Result<()> {
    let RunOptions {
        api,
        retry,
        info_wait_secs,
        base_port,
        shutdown,
        advertisers: factory,
        streams,
        ready,
        health_bound,
        status,
        shutdown_flush,
        mqtt_broker_url,
        mqtt_reconnect,
    } = options;
    let mut advertiser_handles: Vec<Arc<dyn MdnsAdvertiser>> = Vec::new();
    let mut servers: JoinSet<Result<()>> = JoinSet::new();
    let mut watchers: JoinSet<Result<()>> = JoinSet::new();
    let result = async {
        check_state_dir(&config.server.state_dir)?;
        let metrics = Arc::new(Metrics::new());
        let status = status.unwrap_or_else(|| Arc::new(RwLock::new(Status::default())));
        with_status(&status, |s| s.frigate_configured = config.frigate.is_some());
        let info_wait = info_wait_secs.unwrap_or(config.server.info_wait_secs);
        let deadline = Instant::now() + Duration::from_secs(info_wait);
        let base_port = base_port.unwrap_or(config.server.base_port);

        let _health_addr = if let Some(port) = config.server.health_port {
            let listener = TcpListener::bind((config.server.bind, port))
                .await
                .with_context(|| format!("binding health server on {}:{port}", config.server.bind))?;
            let addr = listener.local_addr()?;
            if let Some(tx) = health_bound {
                let _ = tx.send(addr);
            }
            let shared = status.clone();
            let shared_metrics = metrics.clone();
            let served = health::serve(listener, shared, shared_metrics);
            servers.spawn(async move { served.await.map_err(Into::into) });
            Some(addr)
        } else {
            None
        };

        let api: Arc<dyn FrigateApi> = match (api, &config.frigate) {
            (Some(api), _) => api,
            (None, Some(frigate)) => Arc::new(ReqwestApi::new(frigate)?),
            (None, None) => Arc::new(NoApi),
        };
        let resolution = match timeout_at(
            deadline,
            discovery::resolve(&config, api.as_ref(), &retry),
        )
        .await
        {
            Ok(Ok(resolution)) => resolution,
            Ok(Err(e)) => {
                mark_discovery_failed(&status);
                return Err(e);
            }
            Err(_) => {
                mark_discovery_failed(&status);
                bail!("info_wait_secs ({info_wait} s) exceeded during discovery; startup readiness failed");
            }
        };
        if resolution.discovery_failed {
            mark_discovery_failed(&status);
        }
        let resolved = resolution.cameras;

        let motion_filters = event::filters_from_resolved(&resolved);
        let count = resolved.len();
        let mut waiters = JoinSet::new();
        for (slot, cam) in resolved.into_iter().enumerate() {
            let cam_metrics = metrics.camera(&cam.key);
            let main = streams(
                cam.main.clone(),
                config.server.prebuffer_secs,
                cam_metrics.clone(),
            );
            let sub = streams(
                cam.sub.clone(),
                config.server.prebuffer_secs,
                cam_metrics.clone(),
            );
            let remaining = deadline.saturating_duration_since(Instant::now());
            let name = cam.name.clone();
            let (main_task, sub_task) = (main.clone(), sub.clone());
            waiters.spawn(async move {
                let (main_info, sub_info) =
                    camera::wait_infos(&name, &main_task, &sub_task, remaining).await;
                (
                    slot,
                    Pending {
                        resolved: cam,
                        main,
                        sub,
                        main_info,
                        sub_info,
                        metrics: cam_metrics,
                    },
                )
            });
        }
        let mut slots: Vec<Option<Pending>> = (0..count).map(|_| None).collect();
        while let Some(joined) = waiters.join_next().await {
            let (slot, pending) = joined.context("waiting for stream info")?;
            slots[slot] = Some(pending);
        }
        let pending: Vec<Pending> = slots.into_iter().flatten().collect();

        let mut motion_handles = MotionHandles {
            receivers: BTreeMap::new(),
        };
        if let Some(frigate) = config.frigate.as_ref() {
            let bridge = mqtt::spawn(
                &mut servers,
                frigate,
                motion_filters,
                Duration::from_secs(config.server.motion_hold_secs.into()),
                status.clone(),
                mqtt_reconnect,
                mqtt_broker_url.as_deref(),
            )?;
            motion_handles.receivers = bridge.receivers;
        }
        #[cfg(test)]
        let mut cameras = Vec::new();
        {
            let mut publisher = Publisher {
                bind: config.server.bind,
                setup_code: &config.server.setup_code,
                factory: &factory,
                handles: &mut advertiser_handles,
                servers: &mut servers,
            };
            for p in pending {
                let resolved = p.resolved;
                let cam_metrics = p.metrics;
                let store = FileStore::open(&config.server.state_dir, &resolved.state_key)?;
                let device_id = store.identity().device_id.clone();
                let tiers = camera::tiers_for(&p.main_info, &p.sub_info);
                let classic = !config.server.hsv3 || resolved.is_frigate;
                let recording = !resolved.is_frigate || resolved.recording;
                let cam_config = crate::config::Camera {
                    name: resolved.name.clone(),
                    main: resolved.main.clone(),
                    sub: resolved.sub.clone(),
                    motion: resolved.motion.clone(),
                    snapshot: resolved.snapshot_url.clone(),
                };
                let accessory = Arc::new(RwLock::new(if classic {
                    camera::build_classic_accessory(
                        &resolved.name,
                        &device_id,
                        config.server.max_resolution,
                        recording,
                    )
                } else {
                    camera::build_accessory(
                        &cam_config,
                        &device_id,
                        &tiers,
                        camera::sensor_uuid(&device_id),
                        config.server.legacy == Legacy::Same,
                        config.server.max_resolution,
                    )
                }));
                let notifier = Notifier::new();
                ignore_frigate_motion(&resolved);
                let mut motion_rx = watch::channel(false).1;
                #[cfg(test)]
                let mut manual_motion = false;
                if resolved.is_frigate {
                    let rx = motion_handles
                        .receivers
                        .get(&resolved.key)
                        .cloned()
                        .expect("motion receiver exists for every Frigate camera");
                    motion::hook(rx.clone(), accessory.clone(), notifier.clone());
                    motion_rx = rx;
                } else if let Some(url) = resolved.motion.as_deref() {
                    match motion::spawn(
                        url,
                        Duration::from_secs(config.server.motion_hold_secs.into()),
                    ) {
                        Ok(rx) => {
                            motion::hook(rx.clone(), accessory.clone(), notifier.clone());
                            motion_rx = rx;
                            #[cfg(test)]
                            {
                                manual_motion = true;
                            }
                        }
                        Err(e) => tracing::warn!("{}: motion disabled: {e}", resolved.name),
                    }
                }
                let snapshotter = Arc::new(
                    Snapshotter::new(
                        p.sub.clone(),
                        resolved.snapshot_url.clone(),
                        resolved.snapshot_auth.clone(),
                    )
                    .with_metrics(cam_metrics.clone()),
                );
                let remote_tier = tiers
                    .iter()
                    .find(|t| t.source == camera::tiers::TierSource::SubCopy)
                    .cloned()
                    .context("no video tiers")?;
                let webrtc = camera::WebRtc::new(
                    p.main.clone(),
                    p.sub.clone(),
                    remote_tier,
                    camera::count_hook(accessory.clone(), notifier.clone()),
                );
                let new_sessions = || {
                    Arc::new(
                        camera::Sessions::new(
                            p.main.clone(),
                            p.sub.clone(),
                            tiers.clone(),
                            config.server.hwaccel,
                        )
                        .with_max_sessions(config.server.max_live_sessions)
                        .with_metrics(cam_metrics.clone()),
                    )
                };
                let handler = Arc::new(camera::CameraHandler {
                    accessory: accessory.clone(),
                    snapshotter: snapshotter.clone(),
                    webrtc: webrtc.clone(),
                    sessions: new_sessions(),
                    hds: HdsServer::new(),
                });
                if resolved.is_frigate && std::env::var_os("HKSV_E2E_SNAPSHOT").is_some() {
                    let snapshotter = snapshotter.clone();
                    tokio::spawn(async move {
                        let _ = snapshotter.get(640, 360).await;
                    });
                }
                #[cfg(test)]
                let mut recorder = None;
                if classic && recording {
                    let rec = match (resolved.is_frigate, config.frigate.as_ref()) {
                        (true, Some(frigate)) => {
                            camera::recording::Recorder::with_max_duration_and_metrics(
                                p.main.clone(),
                                motion_rx.clone(),
                                accessory.clone(),
                                Duration::from_secs(frigate.max_clip_secs.into()),
                                cam_metrics.clone(),
                            )
                        }
                        _ => camera::recording::Recorder::new_with_metrics(
                            p.main.clone(),
                            motion_rx.clone(),
                            accessory.clone(),
                            cam_metrics.clone(),
                        ),
                    };
                    rec.start(&handler.hds);
                    #[cfg(test)]
                    {
                        recorder = Some(rec);
                    }
                }
                let source = redact::redact(&resolved.main);
                publisher
                    .publish(Publish {
                        name: &resolved.name,
                        device_id: device_id.clone(),
                        store,
                        accessory: accessory.clone(),
                        handler: handler.clone(),
                        notifier: notifier.clone(),
                        source: &source,
                        port: desired_port(base_port, resolved.index)?,
                    })
                    .await?;
                #[cfg(test)]
                let mut legacy_recorder = None;
                if !classic && config.server.legacy == Legacy::Separate {
                    let lname = camera::legacy::separate_name(&resolved.name);
                    let lstore = FileStore::open(
                        &config.server.state_dir,
                        &camera::legacy::separate_key(&resolved.state_key),
                    )?;
                    let ldevice_id = lstore.identity().device_id.clone();
                    let lacc = Arc::new(RwLock::new(camera::build_classic_accessory(
                        &lname,
                        &ldevice_id,
                        config.server.max_resolution,
                        true,
                    )));
                    let lnotifier = Notifier::new();
                    motion::hook(motion_rx.clone(), lacc.clone(), lnotifier.clone());
                    let lhandler = Arc::new(camera::CameraHandler {
                        accessory: lacc.clone(),
                        snapshotter: snapshotter.clone(),
                        webrtc: webrtc.clone(),
                        sessions: new_sessions(),
                        hds: HdsServer::new(),
                    });
                    let lrec = camera::recording::Recorder::new_with_metrics(
                        p.main.clone(),
                        motion_rx.clone(),
                        lacc.clone(),
                        cam_metrics.clone(),
                    );
                    lrec.start(&lhandler.hds);
                    #[cfg(test)]
                    {
                        legacy_recorder = Some(lrec);
                    }
                    publisher
                        .publish(Publish {
                            name: &lname,
                            device_id: ldevice_id,
                            store: lstore,
                            accessory: lacc,
                            handler: lhandler,
                            notifier: lnotifier,
                            source: "(H.264 from main/sub)",
                            port: desired_port(
                                base_port,
                                resolved.index + usize::from(LEGACY_PORT_OFFSET),
                            )?,
                        })
                        .await?;
                }
                let key = resolved.key;
                with_status(&status, |s| {
                    let entry = s.cameras.entry(key.clone()).or_default();
                    entry.ingest_connected = p.main.is_connected() || p.sub.is_connected();
                });
                watchers.spawn(watch_ingest(
                    key.clone(),
                    p.main.clone(),
                    p.sub.clone(),
                    status.clone(),
                ));
                #[cfg(test)]
                cameras.push(HostedCamera {
                    key,
                    name: resolved.name,
                    state_key: resolved.state_key,
                    index: resolved.index,
                    device_id,
                    is_frigate: resolved.is_frigate,
                    manual_motion,
                    handler,
                    accessory,
                    recorder,
                    legacy_recorder,
                });
            }
        }
        with_status(&status, |s| s.ready = true);
        #[cfg(not(test))]
        let ready_info = ReadyInfo {};
        #[cfg(test)]
        let ready_info = ReadyInfo {
            cameras,
            motion: motion_handles,
            health_addr: _health_addr,
        };
        tracing::info!("startup complete: {count} cameras hosted");
        if let Some(tx) = ready {
            let _ = tx.send(ready_info);
        }
        wait_exit(&mut servers, shutdown).await
    }
    .await;
    for handle in &advertiser_handles {
        handle.stop();
    }
    if !advertiser_handles.is_empty() && !shutdown_flush.is_zero() {
        tokio::time::sleep(shutdown_flush).await;
    }
    servers.abort_all();
    watchers.abort_all();
    if let Err(e) = &result {
        tracing::error!("startup readiness failed: {e:#}");
    }
    result
}

pub fn production_options(shutdown: impl Future<Output = ()> + Send + 'static) -> RunOptions {
    RunOptions {
        api: None,
        retry: RetryOptions::default(),
        info_wait_secs: None,
        base_port: None,
        shutdown: Box::pin(shutdown),
        advertisers: Arc::new(|reg| {
            let adv = crate::hap::mdns::Advertiser::start(
                &reg.name,
                &reg.device_id,
                reg.port,
                reg.config_number,
                reg.category,
                reg.paired,
            )?;
            Ok(Arc::new(adv))
        }),
        streams: Arc::new(Stream::spawn_with_metrics),
        ready: None,
        health_bound: None,
        status: None,
        shutdown_flush: Duration::from_millis(500),
        mqtt_broker_url: None,
        mqtt_reconnect: ReconnectPolicy::default(),
    }
}

impl MdnsAdvertiser for crate::hap::mdns::Advertiser {
    fn update(&self, config_number: u32, paired: bool) -> Result<()> {
        crate::hap::mdns::Advertiser::update(self, config_number, paired)
    }

    fn stop(&self) {
        crate::hap::mdns::Advertiser::stop(self)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use async_trait::async_trait;
    use serde_json::Value;
    use tokio::sync::Notify;

    use super::*;
    use crate::camera::tiers::TierSource;
    use crate::config::MaxResolution;
    use crate::frigate::api::CameraInfo;
    use crate::frigate::mqtt::test_broker::TestBroker;
    use crate::hap::crypto::Pairings;
    use crate::hap::uuids as u;
    use crate::media::Codec;

    type StreamLog = Arc<Mutex<Vec<(String, Stream)>>>;

    #[derive(Clone, Default)]
    struct CaptureLog(Arc<Mutex<Vec<u8>>>);

    impl CaptureLog {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    impl std::io::Write for CaptureLog {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CaptureLog {
        type Writer = CaptureLog;

        fn make_writer(&'a self) -> CaptureLog {
            self.clone()
        }
    }

    #[derive(Default)]
    struct MdnsLog {
        created: Mutex<Vec<MdnsRegistration>>,
        handles: Mutex<Vec<Arc<FakeAdvertiser>>>,
    }

    #[derive(Default)]
    struct FakeAdvertiser {
        updates: Mutex<Vec<(u32, bool)>>,
        fail_update: AtomicBool,
        stopped: AtomicBool,
    }

    impl MdnsAdvertiser for FakeAdvertiser {
        fn update(&self, config_number: u32, paired: bool) -> Result<()> {
            if self.fail_update.load(Ordering::SeqCst) {
                bail!("mdns down");
            }
            self.updates.lock().unwrap().push((config_number, paired));
            Ok(())
        }

        fn stop(&self) {
            self.stopped.store(true, Ordering::SeqCst);
        }
    }

    fn fake_mdns() -> (Arc<MdnsLog>, AdvertiserFactory) {
        let log = Arc::new(MdnsLog::default());
        let shared = log.clone();
        let factory: AdvertiserFactory = Arc::new(move |reg| {
            let handle = Arc::new(FakeAdvertiser::default());
            shared.created.lock().unwrap().push(reg.clone());
            shared.handles.lock().unwrap().push(handle.clone());
            Ok(handle)
        });
        (log, factory)
    }

    struct FakeApi {
        cameras: std::result::Result<FrigateCameras, String>,
        wait: Option<Arc<Notify>>,
        entered: Option<Arc<Notify>>,
    }

    #[async_trait]
    impl FrigateApi for FakeApi {
        async fn config(&self) -> Result<FrigateCameras> {
            if let Some(entered) = &self.entered {
                entered.notify_one();
            }
            if let Some(wait) = &self.wait {
                wait.notified().await;
            }
            match &self.cameras {
                Ok(cameras) => Ok(cameras.clone()),
                Err(e) => bail!("{e}"),
            }
        }
    }

    fn api_with(cams: &[(&str, Option<&str>)]) -> Arc<dyn FrigateApi> {
        let cameras = cams
            .iter()
            .map(|(key, friendly)| {
                (
                    (*key).to_string(),
                    CameraInfo {
                        friendly_name: friendly.map(str::to_string),
                    },
                )
            })
            .collect();
        Arc::new(FakeApi {
            cameras: Ok(FrigateCameras { cameras }),
            wait: None,
            entered: None,
        })
    }

    fn shared_status(mqtt_connected: bool) -> SharedStatus {
        Arc::new(RwLock::new(Status {
            mqtt_connected,
            ..Status::default()
        }))
    }

    fn stream_factory_with(
        log: StreamLog,
        delay: Option<Duration>,
        captures: Arc<Mutex<Vec<(String, CameraMetrics)>>>,
    ) -> StreamFactory {
        Arc::new(move |url, _secs, metrics| {
            let (width, height) = if url.ends_with("_sub") {
                (640, 360)
            } else {
                (1280, 720)
            };
            let info = StreamInfo {
                width,
                height,
                fps: 12.0,
                has_audio_alaw: false,
            };
            let stream = Stream::detached_with_metrics(info, Codec::H265, delay, metrics.clone());
            log.lock().unwrap().push((url.clone(), stream.clone()));
            captures.lock().unwrap().push((url, metrics));
            stream
        })
    }

    fn config_text(state_dir: &Path, server_extra: &str, body: &str) -> Config {
        let text = format!(
            "[server]\nsetup_code = \"031-45-154\"\nstate_dir = {:?}\nbind = \"127.0.0.1\"\n{server_extra}\n{body}\n",
            state_dir.to_str().unwrap()
        );
        crate::config::parse_with_env(&text, |_| None).unwrap()
    }

    fn manual_body(cams: &[(&str, &str, &str)]) -> String {
        cams.iter()
            .map(|(name, main, sub)| {
                format!("[[camera]]\nname = {name:?}\nmain = {main:?}\nsub = {sub:?}\n")
            })
            .collect()
    }

    fn frigate_body(extra: &str) -> String {
        format!(
            "[frigate]\nurl = \"http://frigate.local:5000\"\nmqtt_url = \"mqtt://broker:1883\"\n{extra}\n"
        )
    }

    struct Probe {
        mdns: Arc<MdnsLog>,
        streams: StreamLog,
        captures: Arc<Mutex<Vec<(String, CameraMetrics)>>>,
        ready: oneshot::Receiver<ReadyInfo>,
        health: Option<oneshot::Receiver<SocketAddr>>,
        shutdown: oneshot::Sender<()>,
        status: SharedStatus,
    }

    fn make_options(
        api: Option<Arc<dyn FrigateApi>>,
        health_port: bool,
        info_wait_secs: Option<u64>,
        status: SharedStatus,
    ) -> (RunOptions, Probe) {
        let (mdns, advertiser_factory) = fake_mdns();
        let streams: StreamLog = Arc::default();
        let captures: Arc<Mutex<Vec<(String, CameraMetrics)>>> = Arc::default();
        let stream_factory = stream_factory_with(streams.clone(), None, captures.clone());
        let (ready_tx, ready_rx) = oneshot::channel();
        let (health_tx, health_rx) = oneshot::channel();
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let options = RunOptions {
            api,
            retry: RetryOptions {
                attempts: 1,
                per_attempt_timeout: Duration::from_secs(1),
                backoff: Vec::new(),
                deadline: Duration::from_secs(1),
                ..RetryOptions::default()
            },
            info_wait_secs,
            base_port: Some(0),
            shutdown: Box::pin(async move {
                let _ = shutdown_rx.await;
            }),
            advertisers: advertiser_factory,
            streams: stream_factory,
            ready: Some(ready_tx),
            health_bound: health_port.then_some(health_tx),
            status: Some(status.clone()),
            shutdown_flush: Duration::from_millis(1),
            mqtt_broker_url: Some("mqtt://127.0.0.1:1".into()),
            mqtt_reconnect: ReconnectPolicy {
                initial: Duration::from_secs(3600),
                max: Duration::from_secs(3600),
            },
        };
        let probe = Probe {
            mdns,
            streams,
            captures,
            ready: ready_rx,
            health: health_port.then_some(health_rx),
            shutdown: shutdown_tx,
            status,
        };
        (options, probe)
    }

    fn motion_detected(acc: &Arc<RwLock<Accessory>>) -> Value {
        let a = acc.read().unwrap();
        a.services
            .iter()
            .filter(|s| s.ty == u::MOTION_SENSOR)
            .flat_map(|s| &s.chars)
            .find(|c| c.ty == u::MOTION_DETECTED)
            .expect("motion sensor")
            .value
            .clone()
    }

    async fn wait_for(mut cond: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if cond() {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "condition not met before timeout"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn event_new(camera: &str) -> Vec<u8> {
        format!(
            r#"{{"type":"new","after":{{"id":"e1","camera":"{camera}","label":"person","score":0.9,"current_zones":[],"entered_zones":[]}}}}"#
        )
        .into_bytes()
    }

    #[tokio::test]
    async fn missing_or_unwritable_state_dir_fails_before_hosting() {
        let tmp = tempfile::tempdir().unwrap();
        let body = manual_body(&[("Patio", "rtsp://cam/main", "rtsp://cam/sub")]);

        let missing = tmp.path().join("missing");
        let cfg = config_text(&missing, "", &body);
        let (options, probe) = make_options(None, false, None, shared_status(false));
        let err = run(cfg, options).await.unwrap_err().to_string();
        assert!(err.contains("state_dir"), "{err}");
        assert!(probe.mdns.created.lock().unwrap().is_empty());
        assert!(probe.streams.lock().unwrap().is_empty());

        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            let dir = tmp.path().join("readonly");
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            let cfg = config_text(&dir, "", &body);
            let (options, probe) = make_options(None, false, None, shared_status(false));
            let err = run(cfg, options).await.unwrap_err().to_string();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert!(err.contains("state_dir"), "{err}");
            assert!(err.contains("not writable"), "{err}");
            assert!(probe.mdns.created.lock().unwrap().is_empty());
            assert!(probe.streams.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn hosts_each_resolved_camera_with_mdns() {
        let tmp = tempfile::tempdir().unwrap();
        let broker = TestBroker::start("127.0.0.1:0".parse().unwrap()).await;
        let cfg = config_text(tmp.path(), "", &frigate_body(""));
        let api = api_with(&[("front", Some("Front Door")), ("back", None)]);
        let (mut options, probe) = make_options(Some(api), false, None, shared_status(true));
        options.mqtt_broker_url = Some(broker.url());
        let handle = tokio::spawn(run(cfg, options));
        let ready = probe.ready.await.unwrap();
        assert_eq!(ready.cameras.len(), 2);
        assert!(ready.health_addr.is_none());

        let regs = probe.mdns.created.lock().unwrap().clone();
        assert_eq!(regs.len(), 2);
        let mut names: Vec<&str> = regs.iter().map(|r| r.name.as_str()).collect();
        names.sort();
        assert_eq!(names, ["Front Door", "back"]);
        let mut ports: Vec<u16> = regs.iter().map(|r| r.port).collect();
        ports.sort();
        ports.dedup();
        assert_eq!(ports.len(), 2);
        assert!(ports.iter().all(|p| *p != 0));
        for reg in &regs {
            assert_eq!(reg.category, camera::CAMERA_CATEGORY);
            assert!(!reg.paired);
            assert_eq!(reg.config_number, 2);
            assert_eq!(reg.device_id.len(), 17);
        }

        for (i, cam) in ready.cameras.iter().enumerate() {
            assert!(cam.is_frigate);
            assert!(!cam.manual_motion);
            assert_eq!(cam.index, i);
            let reg = regs.iter().find(|r| r.name == cam.name).unwrap();
            assert_eq!(cam.device_id, reg.device_id);
            assert!(ready.motion.receivers.contains_key(&cam.key));
        }
        wait_for(|| probe.status.read().unwrap().mqtt_connected).await;
        let front = ready.cameras.iter().find(|c| c.key == "front").unwrap();
        assert_eq!(motion_detected(&front.accessory), Value::Bool(false));
        broker.publish("frigate/events", &event_new("front")).await;
        wait_for(|| motion_detected(&front.accessory) == Value::Bool(true)).await;

        {
            let streams = probe.streams.lock().unwrap();
            let urls: Vec<&str> = streams.iter().map(|(url, _)| url.as_str()).collect();
            assert_eq!(streams.len(), 4);
            for expected in [
                "rtsp://frigate.local:8554/back_main",
                "rtsp://frigate.local:8554/back_sub",
                "rtsp://frigate.local:8554/front_main",
                "rtsp://frigate.local:8554/front_sub",
            ] {
                assert!(urls.contains(&expected), "missing {expected}: {urls:?}");
            }
        }

        probe.shutdown.send(()).unwrap();
        handle.await.unwrap().unwrap();
        for adv in probe.mdns.handles.lock().unwrap().iter() {
            assert!(adv.stopped.load(Ordering::SeqCst));
        }
    }

    #[tokio::test]
    async fn pairing_state_survives_restart() {
        let tmp = tempfile::tempdir().unwrap();
        let body = manual_body(&[("Patio", "rtsp://cam/main", "rtsp://cam/sub")]);

        let cfg = config_text(tmp.path(), "", &body);
        let (options, probe) = make_options(None, false, None, shared_status(false));
        let handle = tokio::spawn(run(cfg, options));
        let ready = probe.ready.await.unwrap();
        let device_id = ready.cameras[0].device_id.clone();
        let state_key = ready.cameras[0].state_key.clone();
        probe.shutdown.send(()).unwrap();
        handle.await.unwrap().unwrap();
        let first = probe.mdns.created.lock().unwrap()[0].clone();
        assert!(!first.paired);
        assert_eq!(first.config_number, 2);

        let mut store = FileStore::open(tmp.path(), &state_key).unwrap();
        let ltpk = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]).verifying_key();
        store.add("controller-1".into(), ltpk, true).unwrap();

        let cfg = config_text(tmp.path(), "", &body);
        let (options, probe2) = make_options(None, false, None, shared_status(false));
        let handle2 = tokio::spawn(run(cfg, options));
        let ready2 = probe2.ready.await.unwrap();
        assert_eq!(ready2.cameras[0].device_id, device_id);
        let second = probe2.mdns.created.lock().unwrap()[0].clone();
        assert!(second.paired);
        assert_eq!(second.config_number, first.config_number + 1);

        let adv = probe2.mdns.handles.lock().unwrap()[0].clone();
        let trait_adv: Arc<dyn MdnsAdvertiser> = adv.clone();
        let (paired_tx, paired_rx) = watch::channel(false);
        let watcher = tokio::spawn(watch_pairing(
            trait_adv.clone(),
            "Patio".into(),
            second.config_number,
            paired_rx,
        ));
        tokio::time::sleep(Duration::from_millis(10)).await;
        paired_tx.send(true).unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            *adv.updates.lock().unwrap(),
            vec![(second.config_number, true)]
        );
        paired_tx.send(false).unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            *adv.updates.lock().unwrap(),
            vec![(second.config_number, true), (second.config_number, false)]
        );
        paired_tx.send(false).unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            *adv.updates.lock().unwrap(),
            vec![(second.config_number, true), (second.config_number, false)]
        );
        drop(paired_tx);
        watcher.await.unwrap();

        adv.fail_update.store(true, Ordering::SeqCst);
        let (paired_tx, paired_rx) = watch::channel(false);
        let watcher = tokio::spawn(watch_pairing(
            trait_adv.clone(),
            "Patio".into(),
            second.config_number,
            paired_rx,
        ));
        tokio::time::sleep(Duration::from_millis(10)).await;
        paired_tx.send(true).unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            *adv.updates.lock().unwrap(),
            vec![(second.config_number, true), (second.config_number, false)]
        );
        drop(paired_tx);
        watcher.await.unwrap();

        probe2.shutdown.send(()).unwrap();
        handle2.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn renamed_key_gets_new_state_file() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = config_text(tmp.path(), "", &frigate_body(""));
        let (options, probe) = make_options(
            Some(api_with(&[("front", Some("Front"))])),
            false,
            None,
            shared_status(true),
        );
        let handle = tokio::spawn(run(cfg, options));
        let ready = probe.ready.await.unwrap();
        let old_id = ready.cameras[0].device_id.clone();
        assert_eq!(ready.cameras[0].state_key, "front");
        assert!(tmp.path().join("front.json").is_file());
        probe.shutdown.send(()).unwrap();
        handle.await.unwrap().unwrap();
        let old_bytes = std::fs::read(tmp.path().join("front.json")).unwrap();

        let cfg = config_text(tmp.path(), "", &frigate_body(""));
        let (options, probe2) = make_options(
            Some(api_with(&[("front_door", Some("Front"))])),
            false,
            None,
            shared_status(true),
        );
        let handle2 = tokio::spawn(run(cfg, options));
        let ready2 = probe2.ready.await.unwrap();
        assert_eq!(ready2.cameras[0].state_key, "front_door");
        assert_eq!(ready2.cameras[0].name, "Front");
        assert_ne!(ready2.cameras[0].device_id, old_id);
        assert!(tmp.path().join("front_door.json").is_file());
        assert_eq!(
            std::fs::read(tmp.path().join("front.json")).unwrap(),
            old_bytes
        );
        probe2.shutdown.send(()).unwrap();
        handle2.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn recording_flag_controls_recorder_and_services() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = config_text(
            tmp.path(),
            "",
            &frigate_body("max_clip_secs = 42\n[frigate.overrides.garden]\nrecording = false\n"),
        );
        let api = api_with(&[("front", Some("Front")), ("garden", None)]);
        let (options, probe) = make_options(Some(api), false, None, shared_status(false));
        let handle = tokio::spawn(run(cfg, options));
        let ready = probe.ready.await.unwrap();
        let front = ready.cameras.iter().find(|c| c.key == "front").unwrap();
        let garden = ready.cameras.iter().find(|c| c.key == "garden").unwrap();

        let rec = front.recorder.as_ref().expect("front recorder");
        assert_eq!(rec.max_duration(), Duration::from_secs(42));
        assert!(
            front
                .accessory
                .read()
                .unwrap()
                .services
                .iter()
                .any(|s| s.ty == u::CAMERA_EVENT_RECORDING_MANAGEMENT)
        );
        assert!(garden.recorder.is_none());
        {
            let acc = garden.accessory.read().unwrap();
            for t in [
                u::CAMERA_EVENT_RECORDING_MANAGEMENT,
                u::CAMERA_OPERATING_MODE,
            ] {
                assert!(acc.services.iter().all(|s| s.ty != t), "unexpected {t}");
            }
            for t in [
                u::ACCESSORY_INFORMATION,
                u::HAP_PROTOCOL_INFORMATION,
                u::CAMERA_RTP_STREAM_MANAGEMENT,
                u::MICROPHONE,
                u::MOTION_SENSOR,
                u::DATA_STREAM_TRANSPORT_MANAGEMENT,
            ] {
                assert!(acc.services.iter().any(|s| s.ty == t), "missing {t}");
            }
            assert!(
                acc.services
                    .iter()
                    .flat_map(|s| &s.chars)
                    .all(|c| !matches!(
                        c.ty,
                        u::SUPPORTED_CAMERA_RECORDING_CONFIG
                            | u::SUPPORTED_VIDEO_RECORDING_CONFIG
                            | u::SUPPORTED_AUDIO_RECORDING_CONFIG
                            | u::SELECTED_CAMERA_RECORDING_CONFIG
                            | u::RECORDING_AUDIO_ACTIVE
                    ))
            );
        }
        assert!(
            garden.handler.webrtc.sub_stream().ptr_eq(
                &probe
                    .streams
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|(u, _)| u == "rtsp://frigate.local:8554/garden_sub")
                    .unwrap()
                    .1
            )
        );

        probe.shutdown.send(()).unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn frigate_recorder_uses_main_and_live_uses_sub() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = config_text(
            tmp.path(),
            "",
            &frigate_body("max_clip_secs = 37\napi_token = \"tok-123\""),
        );
        let api = api_with(&[("front", Some("Front"))]);
        let (options, probe) = make_options(Some(api), false, None, shared_status(false));
        let handle = tokio::spawn(run(cfg, options));
        let ready = probe.ready.await.unwrap();
        let cam = &ready.cameras[0];
        let (main, sub) = {
            let streams = probe.streams.lock().unwrap();
            let find = |url: &str| streams.iter().find(|(u, _)| u == url).unwrap().1.clone();
            (
                find("rtsp://frigate.local:8554/front_main"),
                find("rtsp://frigate.local:8554/front_sub"),
            )
        };
        let rec = cam.recorder.as_ref().expect("recorder");
        assert!(rec.main_is(&main));
        assert!(!rec.main_is(&sub));
        assert_eq!(rec.max_duration(), Duration::from_secs(37));
        assert!(cam.handler.webrtc.sub_stream().ptr_eq(&sub));
        assert!(!cam.handler.webrtc.sub_stream().ptr_eq(&main));
        let (s_main, s_sub) = cam.handler.sessions.streams();
        assert!(s_main.ptr_eq(&main));
        assert!(s_sub.ptr_eq(&sub));
        let (url, auth) = cam.handler.snapshotter.url_and_auth();
        assert_eq!(url, Some("http://frigate.local:5000/api/front/latest.jpg"));
        assert_eq!(auth.unwrap().authorization(), Some("Bearer tok-123"));

        probe.shutdown.send(()).unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn frigate_cameras_use_classic_accessory_only() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = config_text(tmp.path(), "", &frigate_body(""));
        let api = api_with(&[("front", Some("Front Door"))]);
        let (options, probe) = make_options(Some(api), false, None, shared_status(false));
        let handle = tokio::spawn(run(cfg, options));
        let ready = probe.ready.await.unwrap();
        let cam = &ready.cameras[0];
        {
            let acc = cam.accessory.read().unwrap();
            for t in [
                u::MULTI_TIER_RTP,
                u::WEBRTC,
                u::CAMERA_CAPABILITIES,
                u::GLOBAL_OPERATING_MODE,
                u::MOTION_ZONES,
            ] {
                assert!(acc.services.iter().all(|s| s.ty != t), "unexpected {t}");
            }
            let expected = camera::build_classic_accessory(
                &cam.name,
                &cam.device_id,
                MaxResolution::P720,
                true,
            );
            assert_eq!(acc.to_json(), expected.to_json());
        }

        probe.shutdown.send(()).unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn manual_recording_wiring_unchanged() {
        let tmp = tempfile::tempdir().unwrap();
        let body = "[[camera]]\nname = \"Patio\"\nmain = \"rtsp://cam/main\"\nsub = \"rtsp://cam/sub\"\nmotion = \"dvrip://user:pass@127.0.0.1:1\"\n";
        let cfg = config_text(tmp.path(), "", body);
        let (options, probe) = make_options(None, false, None, shared_status(false));
        let handle = tokio::spawn(run(cfg, options));
        let ready = probe.ready.await.unwrap();
        let cam = &ready.cameras[0];
        assert!(cam.manual_motion);
        let main = {
            let streams = probe.streams.lock().unwrap();
            streams
                .iter()
                .find(|(u, _)| u == "rtsp://cam/main")
                .unwrap()
                .1
                .clone()
        };
        let rec = cam.recorder.as_ref().expect("manual recorder");
        assert!(rec.main_is(&main));
        assert_eq!(rec.max_duration(), Duration::from_secs(180));
        assert!(cam.legacy_recorder.is_none());
        probe.shutdown.send(()).unwrap();
        handle.await.unwrap().unwrap();

        let tmp2 = tempfile::tempdir().unwrap();
        let body = manual_body(&[("Patio", "rtsp://cam/main", "rtsp://cam/sub")]);
        let cfg = config_text(tmp2.path(), "hsv3 = true\nlegacy = \"separate\"", &body);
        let (options, probe) = make_options(None, false, None, shared_status(false));
        let handle = tokio::spawn(run(cfg, options));
        let ready = probe.ready.await.unwrap();
        let cam = &ready.cameras[0];
        assert!(cam.recorder.is_none());
        let main = {
            let streams = probe.streams.lock().unwrap();
            streams
                .iter()
                .find(|(u, _)| u == "rtsp://cam/main")
                .unwrap()
                .1
                .clone()
        };
        let lrec = cam.legacy_recorder.as_ref().expect("legacy recorder");
        assert!(lrec.main_is(&main));
        assert_eq!(lrec.max_duration(), Duration::from_secs(180));
        {
            let acc = cam.accessory.read().unwrap();
            assert!(acc.services.iter().any(|s| s.ty == u::MULTI_TIER_RTP));
            assert!(acc.services.iter().any(|s| s.ty == u::WEBRTC));
        }
        assert_eq!(probe.mdns.created.lock().unwrap().len(), 2);
        probe.shutdown.send(()).unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn manual_hsv3_separate_legacy_still_hosts_second_accessory() {
        let tmp = tempfile::tempdir().unwrap();
        let body = manual_body(&[("Patio", "rtsp://cam/main", "rtsp://cam/sub")]);
        let cfg = config_text(tmp.path(), "hsv3 = true\nlegacy = \"separate\"", &body);
        let (options, probe) = make_options(None, false, None, shared_status(false));
        let handle = tokio::spawn(run(cfg, options));
        let ready = probe.ready.await.unwrap();
        assert_eq!(ready.cameras.len(), 1);
        assert_eq!(ready.cameras[0].name, "Patio");
        let regs = probe.mdns.created.lock().unwrap().clone();
        assert_eq!(regs.len(), 2);
        let names: Vec<&str> = regs.iter().map(|r| r.name.as_str()).collect();
        assert!(names.contains(&"Patio"), "{names:?}");
        assert!(names.contains(&"Patio (H.264)"), "{names:?}");
        assert_ne!(regs[0].port, regs[1].port);
        assert_ne!(regs[0].device_id, regs[1].device_id);
        assert!(tmp.path().join("patio.json").is_file());
        assert!(tmp.path().join("patio-legacy.json").is_file());
        probe.shutdown.send(()).unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn handler_uses_resolved_sub_stream_and_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = config_text(
            tmp.path(),
            "max_live_sessions = 3",
            &frigate_body("api_token = \"tok-123\""),
        );
        let api = api_with(&[("front", Some("Front Door"))]);
        let (options, probe) = make_options(Some(api), false, None, shared_status(true));
        let handle = tokio::spawn(run(cfg, options));
        let ready = probe.ready.await.unwrap();
        let cam = &ready.cameras[0];

        let (main, sub) = {
            let streams = probe.streams.lock().unwrap();
            let find = |url: &str| streams.iter().find(|(u, _)| u == url).unwrap().1.clone();
            (
                find("rtsp://frigate.local:8554/front_main"),
                find("rtsp://frigate.local:8554/front_sub"),
            )
        };
        assert!(cam.handler.webrtc.sub_stream().ptr_eq(&sub));
        assert!(!cam.handler.webrtc.sub_stream().ptr_eq(&main));
        let (s_main, s_sub) = cam.handler.sessions.streams();
        assert!(s_main.ptr_eq(&main));
        assert!(s_sub.ptr_eq(&sub));
        assert_eq!(cam.handler.sessions.max_sessions(), 3);
        assert_eq!(cam.handler.webrtc.tier().source, TierSource::SubCopy);
        let (url, auth) = cam.handler.snapshotter.url_and_auth();
        assert_eq!(url, Some("http://frigate.local:5000/api/front/latest.jpg"));
        assert_eq!(auth.unwrap().authorization(), Some("Bearer tok-123"));

        probe.shutdown.send(()).unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn health_ready_flips_after_hosting() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = config_text(tmp.path(), "health_port = 0", &frigate_body(""));
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let api: Arc<dyn FrigateApi> = Arc::new(FakeApi {
            cameras: Ok(FrigateCameras {
                cameras: BTreeMap::from([(
                    "front".to_string(),
                    CameraInfo {
                        friendly_name: None,
                    },
                )]),
            }),
            wait: Some(release.clone()),
            entered: Some(entered.clone()),
        });
        let broker = TestBroker::start("127.0.0.1:0".parse().unwrap()).await;
        let (mut options, mut probe) = make_options(Some(api), true, None, shared_status(true));
        options.mqtt_broker_url = Some(broker.url());
        let handle = tokio::spawn(run(cfg, options));
        entered.notified().await;
        let addr = probe.health.take().unwrap().await.unwrap();
        let base = format!("http://{addr}");
        let client = reqwest::Client::new();

        let resp = client.get(format!("{base}/healthz")).send().await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "ok");
        let resp = client.get(format!("{base}/readyz")).send().await.unwrap();
        assert_eq!(resp.status(), 503);
        assert_eq!(resp.text().await.unwrap(), "starting");
        assert!(!probe.status.read().unwrap().ready);

        release.notify_one();
        let ready = probe.ready.await.unwrap();
        assert_eq!(ready.health_addr, Some(addr));
        wait_for(|| probe.status.read().unwrap().mqtt_connected).await;
        let resp = client.get(format!("{base}/readyz")).send().await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "ok");
        let body = client
            .get(format!("{base}/statusz"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let status: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(status["ready"], true);
        let cameras = status["cameras"].as_array().unwrap();
        let front = cameras.iter().find(|c| c["key"] == "front").unwrap();
        assert_eq!(front["ingest_connected"], true);

        let main = {
            let streams = probe.streams.lock().unwrap();
            streams
                .iter()
                .find(|(u, _)| u == "rtsp://frigate.local:8554/front_main")
                .unwrap()
                .1
                .clone()
        };
        let sub = {
            let streams = probe.streams.lock().unwrap();
            streams
                .iter()
                .find(|(u, _)| u == "rtsp://frigate.local:8554/front_sub")
                .unwrap()
                .1
                .clone()
        };
        main.set_connected(false);
        sub.set_connected(false);
        wait_for(|| !probe.status.read().unwrap().cameras["front"].ingest_connected).await;
        main.set_connected(true);
        wait_for(|| probe.status.read().unwrap().cameras["front"].ingest_connected).await;

        probe.shutdown.send(()).unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn manual_only_startup_matches_upstream() {
        let tmp = tempfile::tempdir().unwrap();
        let body = "[[camera]]\nname = \"Patio\"\nmain = \"rtsp://cam/main\"\nsub = \"rtsp://cam/sub\"\nmotion = \"dvrip://user:pass@127.0.0.1:1\"\nsnapshot = \"http://cam/snap.jpg\"\n";
        let cfg = config_text(tmp.path(), "", body);
        let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = reserved.local_addr().unwrap().port();
        drop(reserved);
        let (mut options, probe) = make_options(None, false, None, shared_status(false));
        options.base_port = Some(port);
        let handle = tokio::spawn(run(cfg, options));
        let ready = probe.ready.await.unwrap();
        let cam = &ready.cameras[0];
        assert!(!cam.is_frigate);
        assert!(cam.manual_motion);
        assert_eq!(cam.key, "patio");
        assert_eq!(cam.state_key, "patio");
        assert_eq!(cam.name, "Patio");
        let (url, auth) = cam.handler.snapshotter.url_and_auth();
        assert_eq!(url, Some("http://cam/snap.jpg"));
        assert!(auth.is_none());

        let reg = probe.mdns.created.lock().unwrap()[0].clone();
        assert_eq!(reg.name, "Patio");
        assert_eq!(reg.port, port);
        assert_eq!(reg.category, camera::CAMERA_CATEGORY);
        let persisted = FileStore::open(tmp.path(), "patio").unwrap();
        assert_eq!(reg.device_id, persisted.identity().device_id);
        let expected =
            camera::build_classic_accessory("Patio", &reg.device_id, MaxResolution::P720, true);
        assert_eq!(cam.accessory.read().unwrap().to_json(), expected.to_json());
        let no_api = NoApi;
        assert!(no_api.config().await.unwrap().cameras.is_empty());

        {
            let streams = probe.streams.lock().unwrap();
            let urls: Vec<&str> = streams.iter().map(|(u, _)| u.as_str()).collect();
            assert_eq!(urls, ["rtsp://cam/main", "rtsp://cam/sub"]);
        }

        probe.shutdown.send(()).unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn manual_camera_with_bad_motion_url_keeps_hosting() {
        let tmp = tempfile::tempdir().unwrap();
        let body = "[[camera]]\nname = \"Patio\"\nmain = \"rtsp://cam/main\"\nsub = \"rtsp://cam/sub\"\nmotion = \"unsupported://x\"\n";
        let cfg = config_text(tmp.path(), "", body);
        let (options, probe) = make_options(None, false, None, shared_status(false));
        let handle = tokio::spawn(run(cfg, options));
        let ready = probe.ready.await.unwrap();
        assert!(!ready.cameras[0].manual_motion);
        assert_eq!(probe.mdns.created.lock().unwrap().len(), 1);
        probe.shutdown.send(()).unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn run_serves_metrics_and_wires_camera_handles() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = config_text(tmp.path(), "health_port = 0", &frigate_body(""));
        let api = api_with(&[("front", Some("Front Door"))]);
        let (options, mut probe) = make_options(Some(api), true, None, shared_status(false));
        let handle = tokio::spawn(run(cfg, options));
        let addr = probe.health.take().unwrap().await.unwrap();
        let ready = probe.ready.await.unwrap();
        let cam = &ready.cameras[0];
        assert_eq!(cam.key, "front");
        assert_eq!(cam.handler.snapshotter.metrics().name(), "front");
        assert_eq!(cam.handler.sessions.metrics().name(), "front");
        assert_eq!(
            cam.recorder.as_ref().expect("recorder").metrics().name(),
            "front"
        );
        let client = reqwest::Client::new();
        let base = format!("http://{addr}");
        let resp = client.get(format!("{base}/metrics")).send().await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(
            resp.headers()
                .get("content-type")
                .unwrap()
                .to_str()
                .unwrap(),
            crate::metrics::CONTENT_TYPE
        );
        let body = resp.text().await.unwrap();
        assert!(
            body.lines()
                .any(|l| { l == r#"frigate_clip_snapshot_requests_total{camera="front"} 0"# }),
            "{body}"
        );
        assert!(
            body.lines()
                .any(|l| l == r#"frigate_clip_camera_ingest_connected{camera="front"} 1"#),
            "{body}"
        );
        assert!(!body.contains("Front Door"), "{body}");
        let metrics_handle = probe
            .captures
            .lock()
            .unwrap()
            .iter()
            .find(|(url, _)| url.ends_with("front_main"))
            .expect("main capture")
            .1
            .clone();
        assert_eq!(metrics_handle.name(), "front");
        metrics_handle.snapshot_request();
        let body = client
            .get(format!("{base}/metrics"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            body.lines()
                .any(|l| { l == r#"frigate_clip_snapshot_requests_total{camera="front"} 1"# }),
            "{body}"
        );
        probe.shutdown.send(()).unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn production_options_use_production_defaults() {
        let (tx, rx) = oneshot::channel::<()>();
        let mut options = production_options(async move {
            let _ = rx.await;
        });
        tx.send(()).unwrap();
        options.shutdown.as_mut().await;
        assert!(options.api.is_none());
        assert!(options.info_wait_secs.is_none());
        assert!(options.base_port.is_none());
        assert_eq!(options.shutdown_flush, Duration::from_millis(500));
        assert!(options.ready.is_none());
        assert!(options.health_bound.is_none());
        assert!(options.status.is_none());
        assert_eq!(options.retry.attempts, crate::frigate::api::ATTEMPTS);
        assert!(options.mqtt_broker_url.is_none());
        assert_eq!(options.mqtt_reconnect, ReconnectPolicy::default());
        drop(options);
    }

    #[test]
    fn desired_port_keeps_production_math_and_ephemeral_tests() {
        assert_eq!(desired_port(0, 0).unwrap(), 0);
        assert_eq!(desired_port(0, 7).unwrap(), 0);
        assert_eq!(desired_port(51830, 0).unwrap(), 51830);
        assert_eq!(desired_port(51830, 3).unwrap(), 51833);
        assert!(desired_port(65535, 1).is_err());
    }

    #[test]
    fn frigate_motion_url_warns_once_and_is_ignored() {
        let capture = CaptureLog::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .finish();
        let cam = ResolvedCamera {
            key: "front".into(),
            name: "Front".into(),
            state_key: "front".into(),
            index: 0,
            main: "rtsp://m".into(),
            sub: "rtsp://s".into(),
            motion: Some("dvrip://u:p@h".into()),
            snapshot_url: None,
            snapshot_auth: None,
            recording: true,
            labels: Vec::new(),
            zones: Vec::new(),
            min_score: 0.0,
            is_frigate: true,
            manual_motion_ignored: false,
        };
        tracing::subscriber::with_default(subscriber, || ignore_frigate_motion(&cam));
        let mut w = capture.clone();
        std::io::Write::flush(&mut w).unwrap();
        let logs = capture.text();
        assert_eq!(
            logs.matches("ignoring manual motion URL").count(),
            1,
            "{logs}"
        );
        assert!(logs.contains("Front"), "{logs}");
    }

    #[tokio::test]
    async fn frigate_manual_motion_config_warns_once_and_uses_dispatcher() {
        let tmp = tempfile::tempdir().unwrap();
        let broker = TestBroker::start("127.0.0.1:0".parse().unwrap()).await;
        let body = format!(
            "{}\n[[camera]]\nname = \"front\"\nmain = \"rtsp://manual/main\"\nsub = \"rtsp://manual/sub\"\nmotion = \"dvrip://user:pass@127.0.0.1:1\"\n",
            frigate_body("")
        );
        let cfg = config_text(tmp.path(), "", &body);
        let capture = CaptureLog::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let (mut options, probe) = make_options(
            Some(api_with(&[("front", Some("Front"))])),
            false,
            None,
            shared_status(false),
        );
        options.mqtt_broker_url = Some(broker.url());
        let handle = tokio::spawn(run(cfg, options));
        let ready = probe.ready.await.unwrap();
        assert_eq!(ready.cameras.len(), 1);
        let cam = &ready.cameras[0];
        assert!(cam.is_frigate);
        assert!(!cam.manual_motion);
        assert!(ready.motion.receivers.contains_key("front"));
        probe.shutdown.send(()).unwrap();
        handle.await.unwrap().unwrap();
        let logs = capture.text();
        assert_eq!(
            logs.matches("ignoring manual motion URL").count(),
            1,
            "{logs}"
        );
        assert!(logs.contains("Front"), "{logs}");
    }

    #[tokio::test]
    async fn frigate_camera_ignores_manual_motion_and_uses_dispatcher() {
        let tmp = tempfile::tempdir().unwrap();
        let broker = TestBroker::start("127.0.0.1:0".parse().unwrap()).await;
        let cfg = config_text(tmp.path(), "", &frigate_body(""));
        let (mut options, probe) = make_options(
            Some(api_with(&[("front", Some("Front"))])),
            false,
            None,
            shared_status(false),
        );
        options.mqtt_broker_url = Some(broker.url());
        let handle = tokio::spawn(run(cfg, options));
        let ready = probe.ready.await.unwrap();
        let cam = &ready.cameras[0];
        assert!(cam.is_frigate);
        assert!(!cam.manual_motion);
        assert!(ready.motion.receivers.contains_key("front"));
        wait_for(|| probe.status.read().unwrap().mqtt_connected).await;
        assert_eq!(motion_detected(&cam.accessory), Value::Bool(false));
        broker.publish("frigate/events", &event_new("front")).await;
        wait_for(|| motion_detected(&cam.accessory) == Value::Bool(true)).await;
        probe.shutdown.send(()).unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn manual_motion_path_unchanged_without_frigate() {
        let tmp = tempfile::tempdir().unwrap();
        let body = "[[camera]]\nname = \"Patio\"\nmain = \"rtsp://cam/main\"\nsub = \"rtsp://cam/sub\"\nmotion = \"dvrip://user:pass@127.0.0.1:1\"\n";
        let cfg = config_text(tmp.path(), "", body);
        let (options, probe) = make_options(None, false, None, shared_status(false));
        let handle = tokio::spawn(run(cfg, options));
        let ready = probe.ready.await.unwrap();
        assert_eq!(ready.cameras.len(), 1);
        assert!(!ready.cameras[0].is_frigate);
        assert!(ready.cameras[0].manual_motion);
        assert!(ready.motion.receivers.is_empty());
        let status = probe.status.read().unwrap().clone();
        assert!(!status.mqtt_connected);
        assert_eq!(status.mqtt_last_error_kind, None);
        assert_eq!(status.mqtt_events_dropped, 0);
        probe.shutdown.send(()).unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn manual_fallback_after_discovery_failure_keeps_readyz_503() {
        let tmp = tempfile::tempdir().unwrap();
        let broker = TestBroker::start("127.0.0.1:0".parse().unwrap()).await;
        let body = format!(
            "{}\n{}",
            frigate_body(""),
            manual_body(&[("Patio", "rtsp://cam/main", "rtsp://cam/sub")])
        );
        let cfg = config_text(tmp.path(), "health_port = 0", &body);
        let api: Arc<dyn FrigateApi> = Arc::new(FakeApi {
            cameras: Err("unreachable".into()),
            wait: None,
            entered: None,
        });
        let (mut options, mut probe) = make_options(Some(api), true, None, shared_status(false));
        options.mqtt_broker_url = Some(broker.url());
        let handle = tokio::spawn(run(cfg, options));
        let addr = probe.health.take().unwrap().await.unwrap();
        let ready = probe.ready.await.unwrap();
        assert_eq!(ready.cameras.len(), 1);
        assert!(!ready.cameras[0].is_frigate);
        wait_for(|| probe.status.read().unwrap().mqtt_connected).await;
        let status = probe.status.read().unwrap().clone();
        assert!(status.ready);
        assert!(status.discovery_failed);
        let resp = reqwest::get(format!("http://{addr}/readyz")).await.unwrap();
        assert_eq!(resp.status(), 503);
        assert_eq!(resp.text().await.unwrap(), "discovery_failed");
        probe.shutdown.send(()).unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn discovery_failure_marks_status_and_stops() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = config_text(tmp.path(), "", &frigate_body(""));
        let api: Arc<dyn FrigateApi> = Arc::new(FakeApi {
            cameras: Err("unreachable".into()),
            wait: None,
            entered: None,
        });
        let (options, probe) = make_options(Some(api), false, None, shared_status(true));
        let err = run(cfg, options).await.unwrap_err().to_string();
        assert!(err.contains("Frigate discovery"), "{err}");
        assert!(probe.status.read().unwrap().discovery_failed);
        assert!(probe.mdns.created.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn startup_respects_info_wait_secs() {
        let tmp = tempfile::tempdir().unwrap();
        let never = Arc::new(Notify::new());
        let api: Arc<dyn FrigateApi> = Arc::new(FakeApi {
            cameras: Ok(FrigateCameras::default()),
            wait: Some(never),
            entered: None,
        });
        let cfg = config_text(tmp.path(), "", &frigate_body(""));
        let (mut options, probe) = make_options(Some(api), false, Some(1), shared_status(true));
        options.retry = RetryOptions {
            attempts: 1,
            per_attempt_timeout: Duration::from_secs(30),
            backoff: Vec::new(),
            deadline: Duration::from_secs(30),
            ..RetryOptions::default()
        };
        let started = Instant::now();
        let err = run(cfg, options).await.unwrap_err().to_string();
        assert!(err.contains("info_wait_secs"), "{err}");
        assert_eq!(started.elapsed(), Duration::from_secs(1));
        assert!(probe.status.read().unwrap().discovery_failed);
    }

    #[tokio::test(start_paused = true)]
    async fn startup_with_no_stream_info_logs_fallback_and_continues() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = config_text(
            tmp.path(),
            "health_port = 0",
            &manual_body(&[("Patio", "rtsp://cam/main", "rtsp://cam/sub")]),
        );
        let (mut options, mut probe) = make_options(None, true, Some(1), shared_status(false));
        options.streams = stream_factory_with(
            probe.streams.clone(),
            Some(Duration::from_secs(60)),
            probe.captures.clone(),
        );
        let handle = tokio::spawn(run(cfg, options));
        let addr = probe.health.take().unwrap().await.unwrap();
        let ready = tokio::time::timeout(Duration::from_secs(5), probe.ready)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ready.cameras.len(), 1);
        let body = reqwest::get(format!("http://{addr}/metrics"))
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            body.lines()
                .any(|l| { l == r#"frigate_clip_ingest_info_fallbacks_total{camera="patio"} 2"# }),
            "{body}"
        );
        probe.shutdown.send(()).unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn startup_fallback_metric_counts_only_fallbacks() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = config_text(
            tmp.path(),
            "health_port = 0",
            &manual_body(&[("Patio", "rtsp://cam/main", "rtsp://cam/sub")]),
        );
        let (options, mut probe) = make_options(None, true, None, shared_status(false));
        let handle = tokio::spawn(run(cfg, options));
        let addr = probe.health.take().unwrap().await.unwrap();
        let _ready = tokio::time::timeout(Duration::from_secs(5), probe.ready)
            .await
            .unwrap()
            .unwrap();
        let body = reqwest::get(format!("http://{addr}/metrics"))
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            body.lines()
                .any(|l| l == r#"frigate_clip_ingest_info_fallbacks_total{camera="patio"} 0"#),
            "{body}"
        );
        probe.shutdown.send(()).unwrap();
        handle.await.unwrap().unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let cfg = config_text(
            tmp.path(),
            "health_port = 0",
            &manual_body(&[("Patio", "rtsp://cam/main", "rtsp://cam/sub")]),
        );
        let (mut options, mut probe) = make_options(None, true, Some(1), shared_status(false));
        options.streams = stream_factory_with(
            probe.streams.clone(),
            Some(Duration::from_secs(60)),
            probe.captures.clone(),
        );
        let handle = tokio::spawn(run(cfg, options));
        let addr = probe.health.take().unwrap().await.unwrap();
        let _ready = tokio::time::timeout(Duration::from_secs(5), probe.ready)
            .await
            .unwrap()
            .unwrap();
        let body = reqwest::get(format!("http://{addr}/metrics"))
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            body.lines()
                .any(|l| l == r#"frigate_clip_ingest_info_fallbacks_total{camera="patio"} 2"#),
            "{body}"
        );
        probe.shutdown.send(()).unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn health_bind_failure_is_reported() {
        let tmp = tempfile::tempdir().unwrap();
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = occupied.local_addr().unwrap().port();
        let cfg = config_text(
            tmp.path(),
            &format!("health_port = {port}\nbase_port = 0"),
            &manual_body(&[("Patio", "rtsp://cam/main", "rtsp://cam/sub")]),
        );
        let (options, _probe) = make_options(None, false, None, shared_status(false));
        let err = run(cfg, options).await.unwrap_err();
        assert!(
            format!("{err:#}").contains(&format!("binding health server on 127.0.0.1:{port}")),
            "{err:#}"
        );
    }

    #[tokio::test]
    async fn camera_port_bind_failure_is_reported() {
        let tmp = tempfile::tempdir().unwrap();
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = occupied.local_addr().unwrap().port();
        let cfg = config_text(
            tmp.path(),
            "",
            &manual_body(&[("Patio", "rtsp://cam/main", "rtsp://cam/sub")]),
        );
        let (mut options, _probe) = make_options(None, false, None, shared_status(false));
        options.base_port = Some(port);
        let err = run(cfg, options).await.unwrap_err();
        assert!(
            format!("{err:#}").contains(&format!("listening on 127.0.0.1:{port}")),
            "{err:#}"
        );
    }

    #[tokio::test]
    async fn wait_exit_reports_empty_and_failed_servers() {
        let mut empty = JoinSet::new();
        let shutdown: Shutdown = Box::pin(std::future::pending());
        let err = wait_exit(&mut empty, shutdown).await.unwrap_err();
        assert!(err.to_string().contains("no background tasks"), "{err:#}");

        let mut ok = JoinSet::new();
        ok.spawn(async { Ok(()) });
        let shutdown: Shutdown = Box::pin(std::future::pending());
        wait_exit(&mut ok, shutdown).await.unwrap();

        let mut failed = JoinSet::new();
        failed.spawn(async { anyhow::bail!("boom") });
        let shutdown: Shutdown = Box::pin(std::future::pending());
        let err = wait_exit(&mut failed, shutdown).await.unwrap_err();
        assert!(err.to_string().contains("boom"), "{err:#}");
    }

    #[tokio::test]
    async fn production_options_real_mdns_advertiser_updates_and_stops() {
        let options = production_options(std::future::pending::<()>());
        let reg = MdnsRegistration {
            name: "AppMdnsProbe".into(),
            device_id: "AA:BB:CC:DD:EE:01".into(),
            port: 51992,
            config_number: 1,
            category: camera::CAMERA_CATEGORY,
            paired: false,
        };
        let adv = (options.advertisers)(&reg).unwrap();
        adv.update(2, true).unwrap();
        adv.stop();
    }
}
