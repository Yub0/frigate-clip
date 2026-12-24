use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use tokio::time::Instant;

use super::event::EventKind;
use super::status::Status;

pub const MAX_ACTIVE_EVENTS: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ActiveEvent {
    last_seen: Instant,
    seen_order: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CameraMotion {
    motion: bool,
    active: HashMap<String, ActiveEvent>,
    deadline: Option<Instant>,
    next_order: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepOutcome {
    pub state: CameraMotion,
    pub transition: Option<bool>,
    pub deadline: Option<Instant>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MotionTransition {
    pub camera: String,
    pub motion: bool,
}

fn later_deadline(current: Option<Instant>, candidate: Instant) -> Option<Instant> {
    Some(current.map_or(candidate, |deadline| deadline.max(candidate)))
}

impl CameraMotion {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn motion(&self) -> bool {
        self.motion
    }

    pub fn active_events(&self) -> u64 {
        self.active.len() as u64
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    fn evict_oldest(&mut self) {
        let oldest = self
            .active
            .iter()
            .min_by_key(|(_, entry)| (entry.last_seen, entry.seen_order))
            .map(|(oldest_id, _)| oldest_id.clone());
        let Some(oldest) = oldest else {
            return;
        };
        self.active.remove(&oldest);
        tracing::warn!(marker = "frigate_motion_active_cap", evicted = %oldest, "evicted");
    }

    fn into_outcome(self, transition: Option<bool>) -> StepOutcome {
        let deadline = self.deadline;
        StepOutcome {
            state: self,
            transition,
            deadline,
        }
    }

    pub fn on_event(
        mut self,
        kind: EventKind,
        id: &str,
        now: Instant,
        hold: Duration,
    ) -> StepOutcome {
        let candidate = now + hold;
        match kind {
            EventKind::New | EventKind::Update => {
                if !self.active.contains_key(id) && self.active.len() >= MAX_ACTIVE_EVENTS {
                    self.evict_oldest();
                }
                let order = self.next_order;
                self.next_order += 1;
                self.active.insert(
                    id.to_string(),
                    ActiveEvent {
                        last_seen: now,
                        seen_order: order,
                    },
                );
                let transition = if self.motion {
                    None
                } else {
                    self.motion = true;
                    Some(true)
                };
                self.deadline = later_deadline(self.deadline, candidate);
                self.into_outcome(transition)
            }
            EventKind::End => {
                let removed = self.active.remove(id).is_some();
                if removed || self.motion {
                    self.deadline = later_deadline(self.deadline, candidate);
                }
                self.into_outcome(None)
            }
        }
    }

    pub fn on_deadline(mut self, now: Instant, hold: Duration) -> StepOutcome {
        let Some(deadline) = self.deadline else {
            return self.into_outcome(None);
        };
        if now < deadline {
            return self.into_outcome(None);
        }
        // An active event whose own hold already elapsed cannot keep the deadline in the past,
        // otherwise the driver would wake immediately in a loop.
        self.active.retain(|_, entry| entry.last_seen + hold > now);
        if let Some(rearm) = self
            .active
            .values()
            .map(|entry| entry.last_seen + hold)
            .max()
        {
            self.deadline = Some(rearm);
            return self.into_outcome(None);
        }
        self.deadline = None;
        let transition = if self.motion {
            self.motion = false;
            Some(false)
        } else {
            None
        };
        self.into_outcome(transition)
    }

    pub fn on_disconnect(mut self, now: Instant, hold: Duration) -> StepOutcome {
        self.active.clear();
        if self.motion {
            self.deadline = later_deadline(self.deadline, now + hold);
        } else {
            self.deadline = None;
        }
        self.into_outcome(None)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MotionBook {
    cameras: BTreeMap<String, CameraMotion>,
}

impl MotionBook {
    pub fn new(cameras: impl IntoIterator<Item = String>) -> Self {
        Self {
            cameras: cameras
                .into_iter()
                .map(|key| (key, CameraMotion::new()))
                .collect(),
        }
    }

    #[cfg(test)]
    pub fn camera(&self, key: &str) -> Option<&CameraMotion> {
        self.cameras.get(key)
    }

    pub fn has_active_or_motion(&self) -> bool {
        self.cameras
            .values()
            .any(|state| state.motion() || state.active_events() > 0)
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        self.cameras
            .values()
            .filter_map(CameraMotion::deadline)
            .min()
    }

    pub fn on_event(
        &mut self,
        camera: &str,
        kind: EventKind,
        id: &str,
        now: Instant,
        hold: Duration,
    ) -> Option<MotionTransition> {
        let state = self.cameras.remove(camera)?;
        let outcome = state.on_event(kind, id, now, hold);
        self.cameras.insert(camera.to_string(), outcome.state);
        outcome.transition.map(|motion| MotionTransition {
            camera: camera.to_string(),
            motion,
        })
    }

    pub fn on_tick(&mut self, now: Instant, hold: Duration) -> Vec<MotionTransition> {
        let mut transitions = Vec::new();
        for (camera, state) in &mut self.cameras {
            let outcome = std::mem::take(state).on_deadline(now, hold);
            *state = outcome.state;
            if let Some(motion) = outcome.transition {
                transitions.push(MotionTransition {
                    camera: camera.clone(),
                    motion,
                });
            }
        }
        transitions
    }

    pub fn on_disconnect(&mut self, now: Instant, hold: Duration) {
        for state in self.cameras.values_mut() {
            *state = std::mem::take(state).on_disconnect(now, hold).state;
        }
    }

    pub fn apply_to_status(&self, status: &mut Status) {
        for (key, camera) in &self.cameras {
            let entry = status.cameras.entry(key.clone()).or_default();
            entry.motion = camera.motion();
            entry.active_events = camera.active_events();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frigate::status::CameraStatus;

    fn t0() -> Instant {
        Instant::now()
    }

    fn at(base: Instant, secs: u64) -> Instant {
        base + Duration::from_secs(secs)
    }

    #[test]
    fn new_and_update_extend_without_flapping() {
        let base = t0();
        let hold = Duration::from_secs(10);
        let state = CameraMotion::new();
        assert!(!state.motion());
        assert_eq!(state.active_events(), 0);
        assert_eq!(state.deadline(), None);

        let out = state.on_event(EventKind::New, "e1", at(base, 0), hold);
        assert_eq!(out.transition, Some(true));
        assert!(out.state.motion());
        assert_eq!(out.state.active_events(), 1);
        assert_eq!(out.deadline, Some(at(base, 10)));
        assert_eq!(out.state.deadline(), Some(at(base, 10)));

        let out = out
            .state
            .on_event(EventKind::Update, "e1", at(base, 5), hold);
        assert_eq!(out.transition, None);
        assert!(out.state.motion());
        assert_eq!(out.state.active_events(), 1);
        assert_eq!(out.deadline, Some(at(base, 15)));

        let out = out
            .state
            .on_event(EventKind::Update, "e1", at(base, 5), hold);
        assert_eq!(out.transition, None);
        assert!(out.state.motion());
        assert_eq!(out.deadline, Some(at(base, 15)));

        let out = out
            .state
            .on_event(EventKind::Update, "e2", at(base, 7), hold);
        assert_eq!(out.transition, None);
        assert_eq!(out.state.active_events(), 2);
        assert_eq!(out.deadline, Some(at(base, 17)));
    }

    #[test]
    fn end_holds_until_deadline_and_unknown_end_ignored() {
        let base = t0();
        let hold = Duration::from_secs(10);

        let unknown = CameraMotion::new().on_event(EventKind::End, "missing", at(base, 0), hold);
        assert_eq!(unknown.transition, None);
        assert!(!unknown.state.motion());
        assert_eq!(unknown.state.active_events(), 0);
        assert_eq!(unknown.deadline, None);

        let state = CameraMotion::new()
            .on_event(EventKind::New, "e1", at(base, 0), hold)
            .state;
        let out = state.on_event(EventKind::End, "e1", at(base, 2), hold);
        assert_eq!(out.transition, None);
        assert!(out.state.motion());
        assert_eq!(out.state.active_events(), 0);
        assert_eq!(out.deadline, Some(at(base, 12)));

        let unknown_while_true = out
            .state
            .on_event(EventKind::End, "other", at(base, 3), hold);
        assert_eq!(unknown_while_true.transition, None);
        assert!(unknown_while_true.state.motion());
        assert_eq!(unknown_while_true.deadline, Some(at(base, 13)));

        let early = unknown_while_true.state.on_deadline(at(base, 9), hold);
        assert_eq!(early.transition, None);
        assert!(early.state.motion());
        assert_eq!(early.deadline, Some(at(base, 13)));

        let tick = early.state.on_deadline(at(base, 12), hold);
        assert_eq!(tick.transition, None);
        assert!(tick.state.motion());
        assert_eq!(tick.deadline, Some(at(base, 13)));

        let cleared = tick.state.on_deadline(at(base, 13), hold);
        assert_eq!(cleared.transition, Some(false));
        assert!(!cleared.state.motion());
        assert_eq!(cleared.deadline, None);

        let no_deadline = cleared.state.on_deadline(at(base, 20), hold);
        assert_eq!(no_deadline.transition, None);
        assert!(!no_deadline.state.motion());
        assert_eq!(no_deadline.deadline, None);

        let duplicate_end = CameraMotion::new()
            .on_event(EventKind::End, "e1", at(base, 0), hold)
            .state
            .on_event(EventKind::End, "e1", at(base, 1), hold);
        assert_eq!(duplicate_end.transition, None);
        assert!(!duplicate_end.state.motion());
        assert_eq!(duplicate_end.deadline, None);
    }

    #[test]
    fn expiry_rearms_to_newest_active_event() {
        let base = t0();
        let hold = Duration::from_secs(10);
        let state = CameraMotion::new()
            .on_event(EventKind::New, "A", at(base, 0), hold)
            .state
            .on_event(EventKind::New, "B", at(base, 8), hold)
            .state;
        assert_eq!(state.deadline(), Some(at(base, 18)));

        let at_ten = state.clone().on_deadline(at(base, 10), hold);
        assert_eq!(at_ten.transition, None);
        assert!(at_ten.state.motion());
        assert_eq!(at_ten.deadline, Some(at(base, 18)));
        assert_eq!(at_ten.state.active_events(), 2);

        let at_eighteen = at_ten.state.on_deadline(at(base, 18), hold);
        assert_eq!(at_eighteen.transition, Some(false));
        assert!(!at_eighteen.state.motion());
        assert_eq!(at_eighteen.state.active_events(), 0);
        assert_eq!(at_eighteen.deadline, None);

        let mut stale = CameraMotion::new()
            .on_event(EventKind::New, "A", at(base, 0), hold)
            .state;
        stale.deadline = Some(at(base, 5));
        let refreshed = stale
            .clone()
            .on_event(EventKind::Update, "A", at(base, 8), hold);
        assert_eq!(refreshed.deadline, Some(at(base, 18)));

        let mut forced = state;
        forced.deadline = Some(at(base, 10));
        let rearmed = forced.on_deadline(at(base, 10), hold);
        assert_eq!(rearmed.transition, None);
        assert!(rearmed.state.motion());
        assert_eq!(rearmed.deadline, Some(at(base, 18)));
        assert_eq!(rearmed.state.active_events(), 1);
    }

    #[test]
    fn active_map_cap_evicts_oldest_and_monotonic_deadline() {
        let base = t0();
        let hold = Duration::from_secs(10);
        let mut state = CameraMotion::new();

        for i in 0..MAX_ACTIVE_EVENTS {
            let id = format!("id-{i:04}");
            let out = state.on_event(EventKind::New, &id, at(base, 0), hold);
            state = out.state;
            assert_eq!(out.transition, (i == 0).then_some(true));
        }
        assert_eq!(state.active_events(), MAX_ACTIVE_EVENTS as u64);

        let out = state.on_event(EventKind::New, "id-1024", at(base, 1), hold);
        state = out.state;
        assert_eq!(out.transition, None);
        assert_eq!(state.active_events(), MAX_ACTIVE_EVENTS as u64);
        assert!(!state.active.contains_key("id-0000"));
        assert!(state.active.contains_key("id-1024"));
        assert_eq!(out.deadline, Some(at(base, 11)));

        let out = state.on_event(EventKind::Update, "id-0001", at(base, 2), hold);
        state = out.state;
        assert_eq!(out.transition, None);
        assert_eq!(state.active_events(), MAX_ACTIVE_EVENTS as u64);
        assert!(state.active.contains_key("id-0001"));
        assert_eq!(out.deadline, Some(at(base, 12)));

        let out = state.on_event(EventKind::Update, "id-0000", at(base, 3), hold);
        state = out.state;
        assert_eq!(out.transition, None);
        assert_eq!(state.active_events(), MAX_ACTIVE_EVENTS as u64);
        assert!(!state.active.contains_key("id-0002"));
        assert!(state.active.contains_key("id-0000"));
        assert_eq!(out.deadline, Some(at(base, 13)));

        let regressed = state
            .clone()
            .on_event(EventKind::Update, "id-0000", at(base, 1), hold);
        assert_eq!(regressed.deadline, Some(at(base, 13)));
        assert_eq!(state.deadline(), Some(at(base, 13)));

        let capped_end = state.on_event(EventKind::End, "id-0000", at(base, 4), hold);
        assert_eq!(capped_end.transition, None);
        assert_eq!(capped_end.deadline, Some(at(base, 14)));
        assert_eq!(capped_end.state.active_events(), 1023);
    }

    #[test]
    fn disconnect_clears_active_and_arms_hold() {
        let base = t0();
        let hold = Duration::from_secs(10);
        let state = CameraMotion::new()
            .on_event(EventKind::New, "e1", at(base, 0), hold)
            .state;
        let out = state.on_disconnect(at(base, 3), hold);
        assert_eq!(out.transition, None);
        assert!(out.state.motion());
        assert_eq!(out.state.active_events(), 0);
        assert_eq!(out.deadline, Some(at(base, 13)));

        let still_true = out.state.clone().on_deadline(at(base, 12), hold);
        assert_eq!(still_true.transition, None);
        assert!(still_true.state.motion());

        let cleared = out.state.on_deadline(at(base, 13), hold);
        assert_eq!(cleared.transition, Some(false));
        assert!(!cleared.state.motion());
        assert_eq!(cleared.deadline, None);

        let raised = cleared
            .state
            .on_event(EventKind::New, "e2", at(base, 14), hold);
        assert_eq!(raised.transition, Some(true));
        assert!(raised.state.motion());
        assert_eq!(raised.deadline, Some(at(base, 24)));

        let idle = CameraMotion::new().on_disconnect(at(base, 0), hold);
        assert_eq!(idle.transition, None);
        assert!(!idle.state.motion());
        assert_eq!(idle.deadline, None);

        let later_disconnect = raised
            .state
            .on_disconnect(at(base, 1), hold)
            .state
            .on_disconnect(at(base, 2), hold);
        assert_eq!(later_disconnect.deadline, Some(at(base, 24)));
    }

    #[test]
    fn deadline_with_false_motion_clears_without_transition() {
        let base = t0();
        let stale = CameraMotion {
            motion: false,
            active: HashMap::new(),
            deadline: Some(base),
            next_order: 0,
        };
        let out = stale.on_deadline(base, Duration::from_secs(10));
        assert_eq!(out.transition, None);
        assert!(!out.state.motion());
        assert_eq!(out.deadline, None);

        let mut empty = CameraMotion::new();
        empty.evict_oldest();
        assert_eq!(empty.active_events(), 0);
    }

    #[test]
    fn zero_hold_releases_on_next_tick() {
        let base = t0();
        let out = CameraMotion::new().on_event(EventKind::New, "e1", base, Duration::ZERO);
        assert_eq!(out.transition, Some(true));
        assert_eq!(out.deadline, Some(base));
        let tick = out.state.on_deadline(base, Duration::ZERO);
        assert_eq!(tick.transition, Some(false));
        assert!(!tick.state.motion());
        assert_eq!(tick.deadline, None);
    }

    #[test]
    fn book_drives_cameras_ticks_disconnect_and_status() {
        let base = t0();
        let hold = Duration::from_secs(10);
        let mut book = MotionBook::new(["front".to_string(), "garden".to_string()]);
        assert_eq!(book.next_deadline(), None);
        assert_eq!(book.camera("front").map(CameraMotion::motion), Some(false));
        assert!(book.camera("unknown").is_none());

        assert!(
            book.on_event("unknown", EventKind::New, "x", at(base, 0), hold)
                .is_none()
        );
        assert!(
            book.on_event("front", EventKind::New, "e1", at(base, 0), hold)
                .is_some()
        );
        assert_eq!(
            book.on_event("front", EventKind::New, "e1", at(base, 1), hold),
            None
        );
        assert_eq!(
            book.on_event("garden", EventKind::Update, "g1", at(base, 2), hold),
            Some(MotionTransition {
                camera: "garden".into(),
                motion: true,
            })
        );
        assert_eq!(book.next_deadline(), Some(at(base, 11)));
        assert!(book.on_tick(at(base, 10), hold).is_empty());
        assert_eq!(book.next_deadline(), Some(at(base, 11)));

        assert_eq!(
            book.on_tick(at(base, 11), hold),
            vec![MotionTransition {
                camera: "front".into(),
                motion: false,
            }]
        );
        assert_eq!(book.next_deadline(), Some(at(base, 12)));
        assert_eq!(book.camera("front").map(CameraMotion::motion), Some(false));

        book.on_disconnect(at(base, 11), hold);
        assert_eq!(
            book.camera("garden").map(CameraMotion::active_events),
            Some(0)
        );
        assert_eq!(book.camera("garden").map(CameraMotion::motion), Some(true));
        assert_eq!(book.next_deadline(), Some(at(base, 21)));

        assert_eq!(
            book.on_tick(at(base, 21), hold),
            vec![MotionTransition {
                camera: "garden".into(),
                motion: false,
            }]
        );
        assert_eq!(book.next_deadline(), None);

        let mut status = Status::default();
        status.cameras.insert(
            "front".into(),
            CameraStatus {
                motion: true,
                active_events: 0,
                ingest_connected: true,
            },
        );
        status.cameras.insert(
            "manual".into(),
            CameraStatus {
                motion: true,
                active_events: 9,
                ingest_connected: false,
            },
        );
        assert!(
            book.on_event("front", EventKind::New, "e2", at(base, 30), hold)
                .is_some()
        );
        assert!(
            book.on_event("front", EventKind::New, "e3", at(base, 30), hold)
                .is_none()
        );
        book.apply_to_status(&mut status);
        assert!(status.cameras["front"].motion);
        assert_eq!(status.cameras["front"].active_events, 2);
        assert!(status.cameras["front"].ingest_connected);
        assert!(!status.cameras["garden"].motion);
        assert_eq!(status.cameras["garden"].active_events, 0);
        assert!(!status.cameras["garden"].ingest_connected);
        assert!(status.cameras["manual"].motion);
        assert_eq!(status.cameras["manual"].active_events, 9);
        assert_eq!(status.cameras.len(), 3);

        let empty_book = MotionBook::default();
        empty_book.apply_to_status(&mut status);
        assert_eq!(status.cameras.len(), 3);
    }
}
