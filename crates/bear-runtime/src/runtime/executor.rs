use std::collections::HashMap;

use crate::runtime::error::RuntimeError;
use crate::runtime::resource_manager::ResourceManager;
use crate::runtime::resource_request::ResourceRequest;
use crate::runtime::task::{Task, TaskStatus};

/// Task Executor tracking actively executing tasks and managing hardware resource allocations.
#[derive(Default)]
pub struct TaskExecutor {
    active_tasks: HashMap<String, Task>,
}

impl TaskExecutor {
    /// Create a new TaskExecutor.
    pub fn new() -> Self {
        Self {
            active_tasks: HashMap::new(),
        }
    }

    /// Dispatch a task for execution, allocating required hardware resources.
    pub fn start_task(
        &mut self,
        mut task: Task,
        resource_manager: &mut ResourceManager,
    ) -> Result<(), RuntimeError> {
        let task_id = task.id().to_string();

        if !task.resource_requirements().is_empty() {
            let request = ResourceRequest::new(
                format!("task:{}", task_id),
                task.resource_requirements().to_vec(),
            );
            resource_manager.allocate(&request)?;
        }

        task.set_status(TaskStatus::Running);
        self.active_tasks.insert(task_id, task);
        Ok(())
    }

    /// Mark active task as completed and release its hardware resources.
    pub fn complete_task(
        &mut self,
        task_id: &str,
        resource_manager: &mut ResourceManager,
    ) -> Result<Task, RuntimeError> {
        match self.active_tasks.remove(task_id) {
            Some(mut task) => {
                resource_manager.release(&format!("task:{}", task_id));
                task.set_status(TaskStatus::Completed);
                Ok(task)
            }
            None => Err(RuntimeError::ResourceUnavailable(format!(
                "Task '{}' is not actively running",
                task_id
            ))),
        }
    }

    /// Mark active task as failed and release its hardware resources.
    pub fn fail_task(
        &mut self,
        task_id: &str,
        resource_manager: &mut ResourceManager,
    ) -> Result<Task, RuntimeError> {
        match self.active_tasks.remove(task_id) {
            Some(mut task) => {
                resource_manager.release(&format!("task:{}", task_id));
                task.set_status(TaskStatus::Failed);
                Ok(task)
            }
            None => Err(RuntimeError::ResourceUnavailable(format!(
                "Task '{}' is not actively running",
                task_id
            ))),
        }
    }

    /// Cancel active running task and release its resources.
    pub fn cancel_task(
        &mut self,
        task_id: &str,
        resource_manager: &mut ResourceManager,
    ) -> Result<Task, RuntimeError> {
        match self.active_tasks.remove(task_id) {
            Some(mut task) => {
                resource_manager.release(&format!("task:{}", task_id));
                task.set_status(TaskStatus::Cancelled);
                Ok(task)
            }
            None => Err(RuntimeError::ResourceUnavailable(format!(
                "Task '{}' is not actively running",
                task_id
            ))),
        }
    }

    /// Query active running task by ID.
    pub fn get_task(&self, task_id: &str) -> Option<&Task> {
        self.active_tasks.get(task_id)
    }

    /// Access map of all active running tasks.
    pub fn active_tasks(&self) -> &HashMap<String, Task> {
        &self.active_tasks
    }

    /// Count of currently running tasks.
    pub fn len(&self) -> usize {
        self.active_tasks.len()
    }

    /// Check if no tasks are currently running.
    pub fn is_empty(&self) -> bool {
        self.active_tasks.is_empty()
    }
}
