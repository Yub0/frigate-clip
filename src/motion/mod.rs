//! Motion source from the camera itself (DVRIP; ONVIF is not available on iCSee).
pub mod dvrip;

use std::sync::{Arc, RwLock};

use anyhow::{Result, bail};
use serde_json::Value;
use tokio::sync::watch;

use crate::hap::model::Accessory;
use crate::hap::server::Notifier;
use crate::hap::uuids as u;

/// The scheme picks the implementation. Fails fast on an invalid URL; the connection
/// (and its retries) runs in the background.
pub fn spawn(url: &str, hold: std::time::Duration) -> Result<watch::Receiver<bool>> {
    match url.split_once("://").map(|(s, _)| s) {
        Some("dvrip") => dvrip::spawn(url, hold),
        _ => bail!("unsupported motion scheme (expected dvrip://)"),
    }
}

/// Each receiver change is stored in MotionDetected and notified to the controllers.
pub fn hook(mut rx: watch::Receiver<bool>, acc: Arc<RwLock<Accessory>>, notifier: Notifier) {
    tokio::spawn(async move {
        while rx.changed().await.is_ok() {
            let on = *rx.borrow_and_update();
            let iid = {
                let mut a = acc.write().unwrap();
                let Some(c) = a
                    .services
                    .iter_mut()
                    .filter(|s| s.ty == u::MOTION_SENSOR)
                    .flat_map(|s| &mut s.chars)
                    .find(|c| c.ty == u::MOTION_DETECTED)
                else {
                    continue;
                };
                c.value = Value::from(on);
                c.iid
            };
            notifier.notify(iid, Value::from(on));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hap::model::{Characteristic, Format, Perms, Service};

    fn accessory(with_motion: bool) -> Arc<RwLock<Accessory>> {
        let services = if with_motion {
            vec![Service {
                iid: 10,
                ty: u::MOTION_SENSOR,
                primary: false,
                hidden: false,
                linked: vec![],
                chars: vec![Characteristic {
                    iid: 11,
                    ty: u::MOTION_DETECTED,
                    format: Format::Bool,
                    perms: Perms::PR | Perms::EV,
                    value: Value::from(false),
                }],
            }]
        } else {
            vec![Service {
                iid: 10,
                ty: u::ACCESSORY_INFORMATION,
                primary: false,
                hidden: false,
                linked: vec![],
                chars: vec![],
            }]
        };
        Arc::new(RwLock::new(Accessory { aid: 1, services }))
    }

    async fn wait_value(acc: &Arc<RwLock<Accessory>>, iid: u64, expected: bool) {
        let mut matched = false;
        for _ in 0..100 {
            if acc.read().unwrap().find(iid).unwrap().value == expected {
                matched = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(matched, "characteristic {iid} did not become {expected}");
    }

    #[tokio::test]
    async fn spawn_rejects_unknown_scheme() {
        assert!(spawn("http://camera/motion", std::time::Duration::from_secs(1)).is_err());
        assert!(spawn("dvrip-no-scheme", std::time::Duration::from_secs(1)).is_err());
    }

    #[tokio::test]
    async fn hook_updates_motion_characteristic_and_ignores_missing_sensor() {
        let acc = accessory(true);
        let (tx, rx) = watch::channel(false);
        hook(rx, acc.clone(), Notifier::new());
        tx.send(true).unwrap();
        wait_value(&acc, 11, true).await;
        tx.send(false).unwrap();
        wait_value(&acc, 11, false).await;
        drop(tx);

        let missing = accessory(false);
        let (tx, rx) = watch::channel(false);
        hook(rx, missing.clone(), Notifier::new());
        tx.send(true).unwrap();
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        drop(tx);
    }
}
