use std::sync::Arc;

use crate::runtime::error::RuntimeError;
use crate::runtime::event_bus::EventBus;
use crate::runtime::events::{EventListener, RuntimeEvent};
use crate::runtime::executor::TaskExecutor;
use crate::runtime::resource_manager::ResourceManager;
use crate::runtime::resource_request::ResourceAllocation;
use crate::runtime::task::{Task, TaskPriority};
use crate::runtime::task_queue::TaskQueue;

/// OS-style Runtime Scheduler managing work submission, priority queues, and resource-aware task dispatch.
pub struct Scheduler {
    queue: TaskQueue,
    executor: TaskExecutor,
    next_task_id: u64,
    event_bus: Arc<EventBus>,
}

impl Default for Scheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl Scheduler {
    /// Create a new Scheduler.
    pub fn new() -> Self {
        Self {
            queue: TaskQueue::new(),
            executor: TaskExecutor::new(),
            next_task_id: 1,
            event_bus: Arc::new(EventBus::new()),
        }
    }

    /// Attach this scheduler to the shared runtime event bus.
    pub fn set_event_bus(&mut self, event_bus: Arc<EventBus>) {
        self.event_bus = event_bus;
    }

    /// Add an event listener to receive task scheduler events.
    pub fn add_event_listener(&mut self, listener: Box<dyn EventListener>) {
        self.event_bus.subscribe(Arc::from(listener));
    }

    /// Notify listeners of a runtime event.
    fn notify_event(&self, event: &RuntimeEvent) {
        self.event_bus.publish(event);
    }

    /// Submit a work task to the scheduler queue. Returns generated task ID.
    pub fn submit(
        &mut self,
        name: impl Into<String>,
        owner_service: impl Into<String>,
        priority: TaskPriority,
        resource_requirements: Vec<ResourceAllocation>,
    ) -> String {
        let task_id = format!("task-{}", self.next_task_id);
        self.next_task_id += 1;

        let name_str = name.into();
        let owner_str = owner_service.into();

        let task = Task::new(
            &task_id,
            &name_str,
            &owner_str,
            priority,
            resource_requirements,
        );

        self.notify_event(&RuntimeEvent::TaskCreated {
            task_id: task_id.clone(),
            name: name_str.clone(),
            owner: owner_str.clone(),
        });

        self.queue.push(task);

        self.notify_event(&RuntimeEvent::TaskQueued {
            task_id: task_id.clone(),
            priority,
        });

        task_id
    }

    /// Process queued tasks and attempt resource-aware execution.
    pub fn schedule(&mut self, resource_manager: &mut ResourceManager) {
        let mut unrunnable = Vec::new();

        while let Some(task) = self.queue.pop_next() {
            let task_id = task.id().to_string();
            let task_name = task.name().to_string();
            let owner_service = task.owner_service().to_string();

            // Attempt to start task with resource manager
            match self.executor.start_task(task.clone(), resource_manager) {
                Ok(()) => {
                    self.notify_event(&RuntimeEvent::TaskStarted {
                        task_id,
                        name: task_name,
                        owner: owner_service,
                    });
                }
                Err(_resource_err) => {
                    // Not enough resources currently -> notify & hold task
                    self.notify_event(&RuntimeEvent::TaskWaitingForResources {
                        task_id,
                        name: task_name,
                    });
                    unrunnable.push(task);
                }
            }
        }

        // Return unrunnable tasks back to queue
        for task in unrunnable {
            self.queue.push(task);
        }
    }

    /// Mark an active task completed, release its resources, and schedule next pending tasks.
    pub fn complete_task(
        &mut self,
        task_id: &str,
        resource_manager: &mut ResourceManager,
    ) -> Result<(), RuntimeError> {
        let task = self.executor.complete_task(task_id, resource_manager)?;
        self.notify_event(&RuntimeEvent::TaskCompleted {
            task_id: task.id().to_string(),
            name: task.name().to_string(),
        });
        self.schedule(resource_manager);
        Ok(())
    }

    /// Mark an active task failed, release its resources, and schedule next pending tasks.
    pub fn fail_task(
        &mut self,
        task_id: &str,
        error: impl Into<String>,
        resource_manager: &mut ResourceManager,
    ) -> Result<(), RuntimeError> {
        let err_str = error.into();
        let task = self.executor.fail_task(task_id, resource_manager)?;
        self.notify_event(&RuntimeEvent::TaskFailed {
            task_id: task.id().to_string(),
            name: task.name().to_string(),
            error: err_str,
        });
        self.schedule(resource_manager);
        Ok(())
    }

    /// Cancel a task from queue or active state.
    pub fn cancel(
        &mut self,
        task_id: &str,
        resource_manager: &mut ResourceManager,
    ) -> Result<(), RuntimeError> {
        if let Some(_cancelled_task) = self.queue.cancel(task_id) {
            self.notify_event(&RuntimeEvent::TaskCancelled {
                task_id: task_id.to_string(),
            });
            return Ok(());
        }

        if let Ok(_cancelled_task) = self.executor.cancel_task(task_id, resource_manager) {
            self.notify_event(&RuntimeEvent::TaskCancelled {
                task_id: task_id.to_string(),
            });
            self.schedule(resource_manager);
            return Ok(());
        }

        Err(RuntimeError::ResourceUnavailable(format!(
            "Task '{}' not found in queue or active executor",
            task_id
        )))
    }

    /// Clear and cancel all queued and active tasks on system shutdown.
    pub fn shutdown(&mut self, resource_manager: &mut ResourceManager) {
        let queued_ids: Vec<String> = self
            .queue
            .tasks()
            .iter()
            .map(|t| t.id().to_string())
            .collect();
        for id in queued_ids {
            let _ = self.cancel(&id, resource_manager);
        }

        let active_ids: Vec<String> = self.executor.active_tasks().keys().cloned().collect();
        for id in active_ids {
            let _ = self.cancel(&id, resource_manager);
        }
    }

    /// Number of queued tasks.
    pub fn queued_count(&self) -> usize {
        self.queue.len()
    }

    /// Number of running tasks.
    pub fn active_count(&self) -> usize {
        self.executor.len()
    }

    /// Access queue instance.
    pub fn queue(&self) -> &TaskQueue {
        &self.queue
    }

    /// Access executor instance.
    pub fn executor(&self) -> &TaskExecutor {
        &self.executor
    }

    /// Format clean console status report of scheduler operations.
    pub fn status_report(&self) -> String {
        let mut report = String::new();
        report.push_str("\nSCHEDULER STATUS\n");
        report.push_str("=========================================\n");
        report.push_str(&format!("  Active Tasks : {}\n", self.active_count()));
        report.push_str(&format!("  Queued Tasks : {}\n", self.queued_count()));

        if !self.executor.is_empty() {
            report.push_str("\n  Running Tasks:\n");
            for task in self.executor.active_tasks().values() {
                let res_strs: Vec<String> = task
                    .resource_requirements()
                    .iter()
                    .map(|r| format!("{}: {}", r.resource_type, r.amount))
                    .collect();
                let res_display = if res_strs.is_empty() {
                    "None".to_string()
                } else {
                    res_strs.join(", ")
                };
                report.push_str(&format!(
                    "    - {} [{}] (Owner: {}, Priority: {}) -> Resources: {}\n",
                    task.name(),
                    task.id(),
                    task.owner_service(),
                    task.priority(),
                    res_display
                ));
            }
        }

        if !self.queue.is_empty() {
            report.push_str("\n  Queued Tasks:\n");
            for task in self.queue.tasks() {
                report.push_str(&format!(
                    "    - {} [{}] (Owner: {}, Priority: {})\n",
                    task.name(),
                    task.id(),
                    task.owner_service(),
                    task.priority()
                ));
            }
        }

        report.push_str("=========================================\n");
        report
    }
}
