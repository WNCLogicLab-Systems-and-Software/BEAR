use std::sync::{Arc, RwLock};

use crate::runtime::event_journal::RuntimeEventJournal;
use crate::runtime::events::{EventListener, RuntimeEvent};

/// Central event distribution backbone for runtime subsystems.
///
/// The bus owns listener registrations and dispatches immutable runtime events
/// in a deterministic order. It also owns the bounded current-boot event journal
/// used to provide compact runtime context to the AI service.
pub struct EventBus {
    listeners: RwLock<Vec<(usize, Arc<dyn EventListener>)>>,
    next_id: RwLock<usize>,
    journal: Arc<RuntimeEventJournal>,
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl EventBus {
    pub fn new() -> Self {
        Self {
            listeners: RwLock::new(Vec::new()),
            next_id: RwLock::new(1),
            journal: Arc::new(RuntimeEventJournal::new()),
        }
    }

    pub fn publish(&self, event: &RuntimeEvent) {
        self.journal.on_event(event);

        let listeners = self
            .listeners
            .read()
            .unwrap()
            .iter()
            .map(|(_, listener)| listener.clone())
            .collect::<Vec<_>>();
        for listener in listeners {
            listener.on_event(event);
        }
    }

    pub fn subscribe(&self, listener: Arc<dyn EventListener>) -> usize {
        let id = {
            let mut next_id = self.next_id.write().unwrap();
            let current = *next_id;
            *next_id += 1;
            current
        };

        self.listeners.write().unwrap().push((id, listener));
        id
    }

    pub fn unsubscribe(&self, id: usize) -> bool {
        let mut listeners = self.listeners.write().unwrap();
        let before = listeners.len();
        listeners.retain(|(listener_id, _)| *listener_id != id);
        listeners.len() != before
    }

    pub fn listener_count(&self) -> usize {
        self.listeners.read().unwrap().len()
    }

    pub fn journal(&self) -> Arc<RuntimeEventJournal> {
        self.journal.clone()
    }

    pub fn recent_summaries(&self, limit: usize) -> Vec<String> {
        self.journal.summaries(limit)
    }

    pub fn clear(&self) {
        self.listeners.write().unwrap().clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct RecordingListener {
        events: Arc<Mutex<Vec<String>>>,
    }

    impl EventListener for RecordingListener {
        fn on_event(&self, event: &RuntimeEvent) {
            self.events.lock().unwrap().push(format!("{:?}", event));
        }
    }

    #[test]
    fn subscribe_and_publish() {
        let bus = EventBus::new();
        let listener = Arc::new(RecordingListener::default());
        let id = bus.subscribe(listener.clone());

        assert_eq!(bus.listener_count(), 1);
        bus.publish(&RuntimeEvent::StateLoaded);

        let events = listener.events.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert!(events[0].contains("StateLoaded"));
        drop(events);

        assert!(bus.unsubscribe(id));
        assert_eq!(bus.listener_count(), 0);
    }

    #[test]
    fn multiple_listeners_receive_events_in_order() {
        let bus = EventBus::new();
        let listener_a = Arc::new(RecordingListener::default());
        let listener_b = Arc::new(RecordingListener::default());
        bus.subscribe(listener_a.clone());
        bus.subscribe(listener_b.clone());

        bus.publish(&RuntimeEvent::ConfigurationLoaded);
        bus.publish(&RuntimeEvent::StateSaved);

        let events_a = listener_a.events.lock().unwrap();
        assert_eq!(events_a.len(), 2);
        assert!(events_a[0].contains("ConfigurationLoaded"));
        assert!(events_a[1].contains("StateSaved"));
        drop(events_a);

        let events_b = listener_b.events.lock().unwrap();
        assert_eq!(events_b.len(), 2);
        assert!(events_b[0].contains("ConfigurationLoaded"));
        assert!(events_b[1].contains("StateSaved"));
    }

    #[test]
    fn clear_and_empty_bus() {
        let bus = EventBus::new();
        let listener = Arc::new(RecordingListener::default());
        bus.subscribe(listener.clone());
        bus.clear();

        assert_eq!(bus.listener_count(), 0);
        bus.publish(&RuntimeEvent::StateLoaded);

        let events = listener.events.lock().unwrap();
        assert!(events.is_empty());
    }

    #[test]
    fn unsubscribe_and_many_events() {
        let bus = EventBus::new();
        let listener = Arc::new(RecordingListener::default());
        let id = bus.subscribe(listener.clone());

        for i in 0..10 {
            bus.publish(&RuntimeEvent::TaskCreated {
                task_id: format!("task-{i}"),
                name: format!("task-{i}"),
                owner: "AI".to_string(),
            });
        }

        assert_eq!(bus.listener_count(), 1);
        assert!(bus.unsubscribe(id));
        assert!(!bus.unsubscribe(id));

        bus.publish(&RuntimeEvent::StateSaved);

        let events = listener.events.lock().unwrap();
        assert_eq!(events.len(), 10);
    }

    #[test]
    fn thread_safe_publishing() {
        let bus = Arc::new(EventBus::new());
        let listener = Arc::new(RecordingListener::default());
        bus.subscribe(listener.clone());

        let mut handles = Vec::new();
        for i in 0..4 {
            let bus_clone = bus.clone();
            handles.push(std::thread::spawn(move || {
                bus_clone.publish(&RuntimeEvent::TaskQueued {
                    task_id: format!("task-{i}"),
                    priority: crate::runtime::task::TaskPriority::High,
                });
            }));
        }

        for handle in handles {
            handle.join().unwrap();
        }

        let events = listener.events.lock().unwrap();
        assert_eq!(events.len(), 4);
    }

    #[test]
    fn publish_also_records_the_current_boot_journal() {
        let bus = EventBus::new();
        bus.publish(&RuntimeEvent::TaskFailed {
            task_id: "task-1".to_string(),
            name: "build".to_string(),
            error: "boom".to_string(),
        });

        assert_eq!(bus.recent_summaries(6), vec!["Task failed: build (boom)"]);
    }
}
