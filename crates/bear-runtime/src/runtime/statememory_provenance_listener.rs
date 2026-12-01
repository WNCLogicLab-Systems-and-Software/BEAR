use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::RuntimeError;
use super::events::{EventListener, RuntimeEvent};
use super::statememory_provenance::{
    BearEventIdGenerator, BearProvenanceContext, BearProvenanceMapper, ProvenancePriority,
    ProvenanceRetryQueue,
};
use super::statememory_provenance_sender::{
    ProvenanceBackoff, ProvenanceSender, serialize_bear_provenance,
};

struct ListenerState {
    event_ids: BearEventIdGenerator,
    queue: ProvenanceRetryQueue,
}

#[derive(Default)]
struct DeliveryWorkerControl {
    stop: Option<Arc<AtomicBool>>,
    handle: Option<JoinHandle<()>>,
}

pub struct StateMemoryProvenanceListener {
    state: Arc<Mutex<ListenerState>>,
    worker: Mutex<DeliveryWorkerControl>,
}

impl StateMemoryProvenanceListener {
    pub fn new(process_id: u32, startup_unix_seconds: u64) -> Self {
        Self {
            state: Arc::new(Mutex::new(ListenerState {
                event_ids: BearEventIdGenerator::new(process_id, startup_unix_seconds),
                queue: ProvenanceRetryQueue::new(),
            })),
            worker: Mutex::new(DeliveryWorkerControl::default()),
        }
    }

    pub fn pending_len(&self) -> usize {
        self.state
            .lock()
            .map(|state| state.queue.len())
            .unwrap_or(0)
    }

    pub fn delivery_worker_running(&self) -> bool {
        self.worker
            .lock()
            .ok()
            .and_then(|worker| worker.handle.as_ref().map(|handle| !handle.is_finished()))
            .unwrap_or(false)
    }

    pub fn start_delivery_worker_with_timeout(
        &self,
        socket_path: PathBuf,
        timeout: Duration,
    ) -> Result<(), RuntimeError> {
        let mut worker = self.worker.lock().map_err(|_| {
            RuntimeError::InitializationFailed(
                "StateMemory provenance worker control lock poisoned".to_string(),
            )
        })?;

        if worker
            .handle
            .as_ref()
            .is_some_and(|handle| !handle.is_finished())
        {
            return Ok(());
        }

        if let Some(handle) = worker.handle.take() {
            handle.join().map_err(|_| {
                RuntimeError::InitializationFailed(
                    "StateMemory provenance delivery worker panicked".to_string(),
                )
            })?;
        }

        let state = self.state.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = stop.clone();
        let handle = thread::Builder::new()
            .name("statememory-provenance-delivery".to_string())
            .spawn(move || {
                run_delivery_worker(
                    state,
                    worker_stop,
                    ProvenanceSender::with_timeout(socket_path, timeout),
                );
            })
            .map_err(|error| {
                RuntimeError::InitializationFailed(format!(
                    "Unable to start StateMemory provenance delivery worker: {error}"
                ))
            })?;

        worker.stop = Some(stop);
        worker.handle = Some(handle);
        Ok(())
    }

    pub fn shutdown_delivery_worker(&self) -> Result<(), RuntimeError> {
        let (stop, handle) = {
            let mut worker = self.worker.lock().map_err(|_| {
                RuntimeError::InitializationFailed(
                    "StateMemory provenance worker control lock poisoned".to_string(),
                )
            })?;
            (worker.stop.take(), worker.handle.take())
        };

        if let Some(stop) = stop {
            stop.store(true, Ordering::Release);
        }
        if let Some(handle) = handle {
            handle.join().map_err(|_| {
                RuntimeError::InitializationFailed(
                    "StateMemory provenance delivery worker panicked".to_string(),
                )
            })?;
        }
        Ok(())
    }
}

impl EventListener for StateMemoryProvenanceListener {
    fn on_event(&self, event: &RuntimeEvent) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };

        let context = BearProvenanceContext::new(
            state.event_ids.next_id(),
            unix_seconds_to_rfc3339(current_unix_seconds()),
        );
        let Some(provenance) = BearProvenanceMapper::from_runtime_event(event, &context) else {
            return;
        };
        let Ok(serialized) = serialize_bear_provenance(&provenance) else {
            return;
        };

        let priority = provenance_priority(&provenance.category);
        let _ = state.queue.push(provenance.event_id, serialized, priority);
    }
}

fn run_delivery_worker(
    state: Arc<Mutex<ListenerState>>,
    stop: Arc<AtomicBool>,
    sender: ProvenanceSender,
) {
    let mut backoff = ProvenanceBackoff::new();

    while !stop.load(Ordering::Acquire) {
        let pending = state.lock().ok().and_then(|state| {
            let event_id = state.queue.front_event_id()?.to_string();
            let serialized = state.queue.front_serialized()?.to_vec();
            Some((event_id, serialized))
        });

        let Some((event_id, serialized)) = pending else {
            interruptible_sleep(&stop, Duration::from_millis(25));
            continue;
        };

        match sender.send_serialized(&event_id, &serialized) {
            Ok(ack) => {
                if let Ok(mut state) = state.lock() {
                    let _ = state.queue.apply_ack(&ack);
                }
                backoff.reset();
            }
            Err(_) => {
                let delay = backoff.current();
                backoff.advance();
                interruptible_sleep(&stop, delay);
            }
        }
    }
}

fn interruptible_sleep(stop: &AtomicBool, duration: Duration) {
    let slice = Duration::from_millis(50);
    let mut remaining = duration;
    while remaining > Duration::ZERO && !stop.load(Ordering::Acquire) {
        let current = remaining.min(slice);
        thread::sleep(current);
        remaining = remaining.saturating_sub(current);
    }
}

fn provenance_priority(category: &str) -> ProvenancePriority {
    match category {
        "resource-authority" | "operating-profile" | "capability" | "project-memory" => {
            ProvenancePriority::Authority
        }
        "service-health" | "project" => ProvenancePriority::Lifecycle,
        _ => ProvenancePriority::Routine,
    }
}

fn current_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn unix_seconds_to_rfc3339(seconds: u64) -> String {
    let days = i64::try_from(seconds / 86_400).unwrap_or(i64::MAX);
    let seconds_of_day = seconds % 86_400;
    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(days_since_unix_epoch: i64) -> (i64, i64, i64) {
    let z = days_since_unix_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    (year, month, day)
}
