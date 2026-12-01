use crate::runtime::task::{Task, TaskStatus};

/// Priority-ordered Task Queue for pending runtime tasks.
#[derive(Default)]
pub struct TaskQueue {
    tasks: Vec<Task>,
}

impl TaskQueue {
    /// Create an empty TaskQueue.
    pub fn new() -> Self {
        Self { tasks: Vec::new() }
    }

    /// Insert a task into the queue, maintaining priority order (Critical -> Background, FIFO within priority).
    pub fn push(&mut self, mut task: Task) {
        task.set_status(TaskStatus::Queued);
        self.tasks.push(task);
        self.sort_queue();
    }

    /// Sort tasks by priority descending (highest first) and creation time ascending (FIFO).
    fn sort_queue(&mut self) {
        self.tasks.sort_by(|a, b| {
            b.priority()
                .cmp(&a.priority())
                .then_with(|| a.created_at().cmp(&b.created_at()))
        });
    }

    /// Peek at the highest priority runnable task without removing it.
    pub fn peek_next(&self) -> Option<&Task> {
        self.tasks.first()
    }

    /// Remove and return the highest priority runnable task.
    pub fn pop_next(&mut self) -> Option<Task> {
        if self.tasks.is_empty() {
            None
        } else {
            Some(self.tasks.remove(0))
        }
    }

    /// Remove task by ID from queue.
    pub fn cancel(&mut self, task_id: &str) -> Option<Task> {
        if let Some(pos) = self.tasks.iter().position(|t| t.id() == task_id) {
            let mut removed = self.tasks.remove(pos);
            removed.set_status(TaskStatus::Cancelled);
            Some(removed)
        } else {
            None
        }
    }

    /// Get slice of all queued tasks.
    pub fn tasks(&self) -> &[Task] {
        &self.tasks
    }

    /// Number of queued tasks.
    pub fn len(&self) -> usize {
        self.tasks.len()
    }

    /// Check if queue is empty.
    pub fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }
}
