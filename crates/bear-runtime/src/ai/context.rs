use std::collections::VecDeque;

/// Lightweight workspace context for AI requests.
#[derive(Debug, Clone, Default)]
pub struct AIContext {
    pub active_project: Option<String>,
    pub current_task: Option<String>,
    pub recent_events: VecDeque<String>,
    pub system_state: Option<String>,
}

impl AIContext {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_event(&mut self, event: impl Into<String>) {
        self.recent_events.push_back(event.into());
        if self.recent_events.len() > 8 {
            self.recent_events.pop_front();
        }
    }
}
