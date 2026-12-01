#[cfg(test)]
mod tests {
    use crate::runtime::resource_manager::ResourceManager;
    use crate::runtime::resource_request::ResourceAllocation;
    use crate::runtime::resources::ResourceType;
    use crate::runtime::scheduler::Scheduler;
    use crate::runtime::task::{TaskPriority, TaskStatus};
    use crate::runtime::task_queue::TaskQueue;

    #[test]
    fn task_creation_test() {
        let mut scheduler = Scheduler::new();
        let task_id = scheduler.submit(
            "Exoplanet Candidate Analysis",
            "AIService",
            TaskPriority::High,
            vec![ResourceAllocation::new(ResourceType::GPU, 4096)],
        );

        assert_eq!(task_id, "task-1");
        assert_eq!(scheduler.queued_count(), 1);
        assert_eq!(scheduler.active_count(), 0);
    }

    #[test]
    fn priority_order_test() {
        let mut queue = TaskQueue::new();
        let t1 = crate::runtime::task::Task::new(
            "t1",
            "Background Indexing",
            "Storage",
            TaskPriority::Background,
            vec![],
        );
        let t2 = crate::runtime::task::Task::new(
            "t2",
            "Critical Recovery",
            "Core",
            TaskPriority::Critical,
            vec![],
        );
        let t3 =
            crate::runtime::task::Task::new("t3", "User Prompt", "AI", TaskPriority::High, vec![]);

        queue.push(t1);
        queue.push(t2);
        queue.push(t3);

        // Highest priority (Critical) must pop first
        let first = queue.pop_next().unwrap();
        assert_eq!(first.priority(), TaskPriority::Critical);

        // Second highest (High)
        let second = queue.pop_next().unwrap();
        assert_eq!(second.priority(), TaskPriority::High);

        // Third (Background)
        let third = queue.pop_next().unwrap();
        assert_eq!(third.priority(), TaskPriority::Background);
    }

    #[test]
    fn queue_behavior_test() {
        let mut queue = TaskQueue::new();
        assert!(queue.is_empty());

        let t1 =
            crate::runtime::task::Task::new("t1", "Task 1", "AI", TaskPriority::Normal, vec![]);
        queue.push(t1);

        assert_eq!(queue.len(), 1);
        assert_eq!(queue.peek_next().unwrap().name(), "Task 1");

        let popped = queue.pop_next().unwrap();
        assert_eq!(popped.name(), "Task 1");
        assert!(queue.is_empty());
    }

    #[test]
    fn resource_aware_execution_test() {
        let mut scheduler = Scheduler::new();
        let mut res_manager = ResourceManager::new();
        res_manager.register_resource(ResourceType::GPU, 8192);

        let task_id = scheduler.submit(
            "GPT Inference Task",
            "AIService",
            TaskPriority::High,
            vec![ResourceAllocation::new(ResourceType::GPU, 4096)],
        );

        scheduler.schedule(&mut res_manager);

        assert_eq!(scheduler.queued_count(), 0);
        assert_eq!(scheduler.active_count(), 1);

        let active_task = scheduler.executor().get_task(&task_id).unwrap();
        assert_eq!(active_task.status(), TaskStatus::Running);
        assert_eq!(
            res_manager
                .get_state(ResourceType::GPU)
                .unwrap()
                .allocated_amount(),
            4096
        );
    }

    #[test]
    fn resource_blocking_test() {
        let mut scheduler = Scheduler::new();
        let mut res_manager = ResourceManager::new();
        // Register total GPU of 8192 MB
        res_manager.register_resource(ResourceType::GPU, 8192);

        // Task 1 requests 6144 MB GPU -> fits
        let t1_id = scheduler.submit(
            "Heavy Model Training Part 1",
            "AIService",
            TaskPriority::High,
            vec![ResourceAllocation::new(ResourceType::GPU, 6144)],
        );

        // Task 2 requests 4096 MB GPU -> 6144 + 4096 = 10240 > 8192 -> must wait
        let t2_id = scheduler.submit(
            "Heavy Model Training Part 2",
            "AIService",
            TaskPriority::High,
            vec![ResourceAllocation::new(ResourceType::GPU, 4096)],
        );

        scheduler.schedule(&mut res_manager);

        // Task 1 runs, Task 2 is waiting in queue
        assert_eq!(scheduler.active_count(), 1);
        assert_eq!(scheduler.queued_count(), 1);
        assert!(scheduler.executor().get_task(&t1_id).is_some());

        // When Task 1 completes, resources are freed and Task 2 automatically starts
        scheduler.complete_task(&t1_id, &mut res_manager).unwrap();

        assert_eq!(scheduler.active_count(), 1);
        assert_eq!(scheduler.queued_count(), 0);
        assert!(scheduler.executor().get_task(&t2_id).is_some());
    }

    #[test]
    fn task_completion_test() {
        let mut scheduler = Scheduler::new();
        let mut res_manager = ResourceManager::new();
        res_manager.register_resource(ResourceType::Memory, 8192);

        let task_id = scheduler.submit(
            "Data Preprocessing",
            "MemoryService",
            TaskPriority::Normal,
            vec![ResourceAllocation::new(ResourceType::Memory, 2048)],
        );

        scheduler.schedule(&mut res_manager);
        assert_eq!(
            res_manager
                .get_state(ResourceType::Memory)
                .unwrap()
                .allocated_amount(),
            2048
        );

        scheduler.complete_task(&task_id, &mut res_manager).unwrap();

        assert_eq!(scheduler.active_count(), 0);
        assert_eq!(
            res_manager
                .get_state(ResourceType::Memory)
                .unwrap()
                .allocated_amount(),
            0
        );
    }

    #[test]
    fn task_failure_test() {
        let mut scheduler = Scheduler::new();
        let mut res_manager = ResourceManager::new();
        res_manager.register_resource(ResourceType::GPU, 4096);

        let task_id = scheduler.submit(
            "Faulty CUDA Task",
            "AIService",
            TaskPriority::High,
            vec![ResourceAllocation::new(ResourceType::GPU, 2048)],
        );

        scheduler.schedule(&mut res_manager);
        assert_eq!(scheduler.active_count(), 1);

        // Fail task -> releases GPU resources
        scheduler
            .fail_task(&task_id, "CUDA Out of Memory", &mut res_manager)
            .unwrap();

        assert_eq!(scheduler.active_count(), 0);
        assert_eq!(
            res_manager
                .get_state(ResourceType::GPU)
                .unwrap()
                .allocated_amount(),
            0
        );
    }

    #[test]
    fn task_cancellation_test() {
        let mut scheduler = Scheduler::new();
        let mut res_manager = ResourceManager::new();

        let task_id = scheduler.submit(
            "Long Running Background Job",
            "StorageService",
            TaskPriority::Background,
            vec![],
        );

        assert_eq!(scheduler.queued_count(), 1);

        // Cancel queued task
        scheduler.cancel(&task_id, &mut res_manager).unwrap();
        assert_eq!(scheduler.queued_count(), 0);
    }

    #[test]
    fn shutdown_cleanup_test() {
        let mut scheduler = Scheduler::new();
        let mut res_manager = ResourceManager::new();
        res_manager.register_resource(ResourceType::Memory, 16384);

        scheduler.submit(
            "Job A",
            "AI",
            TaskPriority::Normal,
            vec![ResourceAllocation::new(ResourceType::Memory, 2048)],
        );
        scheduler.submit(
            "Job B",
            "AI",
            TaskPriority::High,
            vec![ResourceAllocation::new(ResourceType::Memory, 2048)],
        );

        scheduler.schedule(&mut res_manager);
        assert_eq!(scheduler.active_count(), 2);

        // Shutdown clears all active and queued tasks and releases resources
        scheduler.shutdown(&mut res_manager);

        assert_eq!(scheduler.active_count(), 0);
        assert_eq!(scheduler.queued_count(), 0);
        assert_eq!(
            res_manager
                .get_state(ResourceType::Memory)
                .unwrap()
                .allocated_amount(),
            0
        );
    }
}
