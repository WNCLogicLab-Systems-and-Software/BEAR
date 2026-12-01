use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::ai::MockAIProvider;
use crate::runtime::authorization::{AuthorizationDecision, AuthorizationDenialReason};
use crate::runtime::capability::Capability;
use crate::runtime::capability_manager::{CapabilityManager, CapabilityRequest};
use crate::runtime::database::{FileStateStorage, StateStorage};
use crate::runtime::grant_scope::{GrantLimits, ResourceScope};
use crate::runtime::operation_registry::OperationId;
use crate::runtime::permission::{Permission, PermissionSet};
use crate::runtime::requester_policy::{RequesterPolicy, RiskTier};
use crate::runtime::resource_manager::ResourceManager;
use crate::runtime::state::RuntimeState;
use crate::runtime::statememory_transport::StateMemoryPaths;
use crate::service::runtime_host::{RuntimeHost, RuntimeHostConfig};

fn unique_benchmark_root(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("bear-perf-{label}-{}-{nonce}", std::process::id()))
}

fn read_vm_rss_kib() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if line.starts_with("VmRSS:") {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                return parts[1].parse::<u64>().ok();
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
#[test]
fn test_benchmark_performance_qualification() {
    println!("\n=== BEAR Performance Qualification Benchmark ===");

    // 1. Memory footprint of base process before runtime creation
    let base_rss_kib = read_vm_rss_kib().unwrap_or(0);
    println!(
        "Base Process VmRSS: {} KiB ({:.2} MiB)",
        base_rss_kib,
        base_rss_kib as f64 / 1024.0
    );

    // 2. Runtime construction & startup overhead (50 cycles)
    let startup_iterations = 50;
    let mut startup_durations: Vec<Duration> = Vec::with_capacity(startup_iterations);
    let mut post_startup_rss_kib = 0;

    for i in 0..startup_iterations {
        let root = unique_benchmark_root(&format!("startup-{i}"));
        let state_root = root.join("state");
        let start_time = Instant::now();

        let mut host = RuntimeHost::new_for_test(
            RuntimeHostConfig {
                state_root: state_root.clone(),
                statememory_paths: StateMemoryPaths::from_roots(
                    root.join("statememory-state"),
                    root.join("statememory-runtime"),
                ),
            },
            Arc::new(MockAIProvider::new("benchmark reply")),
        )
        .unwrap();

        host.start().unwrap();
        let elapsed = start_time.elapsed();
        startup_durations.push(elapsed);

        if i == startup_iterations - 1 {
            post_startup_rss_kib = read_vm_rss_kib().unwrap_or(0);
        }

        host.stop();
        drop(host);
        let _ = fs::remove_dir_all(&root);
    }

    startup_durations.sort();
    let startup_median = startup_durations[startup_iterations / 2];
    let startup_p90 = startup_durations[(startup_iterations * 9) / 10];
    let startup_max = startup_durations[startup_iterations - 1];
    let startup_mean = startup_durations.iter().sum::<Duration>() / startup_iterations as u32;

    println!(
        "Runtime Construction & Startup ({} runs):\n  median: {:?}\n  p90:    {:?}\n  max:    {:?}\n  mean:   {:?}",
        startup_iterations, startup_median, startup_p90, startup_max, startup_mean
    );
    println!(
        "Raw Startup Durations (ms): {:?}",
        startup_durations
            .iter()
            .map(|d| d.as_secs_f64() * 1000.0)
            .collect::<Vec<_>>()
    );
    println!(
        "Post-Startup VmRSS: {} KiB ({:.2} MiB, delta: +{} KiB)",
        post_startup_rss_kib,
        post_startup_rss_kib as f64 / 1024.0,
        post_startup_rss_kib.saturating_sub(base_rss_kib)
    );

    // 3. State persistence throughput/latency (save/load cycles)
    let persistence_iterations = 500;
    let root = unique_benchmark_root("persistence");
    let mut storage = FileStateStorage::new(&root);
    storage.acquire_runtime_ownership().unwrap();

    let mut state = RuntimeState::default();
    state.system_status = crate::runtime::health::HealthStatus::Healthy;
    state.uptime = 12345;

    let mut save_durations: Vec<Duration> = Vec::with_capacity(persistence_iterations);
    let mut load_durations: Vec<Duration> = Vec::with_capacity(persistence_iterations);

    for i in 0..persistence_iterations {
        state.last_boot_time = i as u64;

        let save_start = Instant::now();
        storage.save_state(&state).unwrap();
        save_durations.push(save_start.elapsed());

        let load_start = Instant::now();
        let loaded = storage.load_state().unwrap().unwrap();
        load_durations.push(load_start.elapsed());

        assert_eq!(loaded.last_boot_time, i as u64);
    }

    drop(storage);
    let _ = fs::remove_dir_all(&root);

    save_durations.sort();
    let save_median = save_durations[persistence_iterations / 2];
    let save_p90 = save_durations[(persistence_iterations * 9) / 10];
    let save_mean = save_durations.iter().sum::<Duration>() / persistence_iterations as u32;

    load_durations.sort();
    let load_median = load_durations[persistence_iterations / 2];
    let load_p90 = load_durations[(persistence_iterations * 9) / 10];
    let load_mean = load_durations.iter().sum::<Duration>() / persistence_iterations as u32;

    println!(
        "State Persistence Save ({} runs):\n  median: {:?}\n  p90:    {:?}\n  mean:   {:?}",
        persistence_iterations, save_median, save_p90, save_mean
    );
    println!(
        "State Persistence Load ({} runs):\n  median: {:?}\n  p90:    {:?}\n  mean:   {:?}",
        persistence_iterations, load_median, load_p90, load_mean
    );

    // 4. Actual Cryptographic & Policy Capability Authorization (1,000 cycles)
    let mut manager = CapabilityManager::new();
    let resources = ResourceManager::new();
    let requester = manager
        .register_service_requester("perf-capability-authorizer")
        .unwrap();

    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: requester.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Write, Permission::Execute]),
            max_risk: RiskTier::Elevated,
            auto_authorize_low_risk: false,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();

    manager.register_capability(
        Capability::new(
            "workspace.benchmark_mutation",
            "Benchmark Mutation",
            "Perform state change in benchmark",
            "BenchmarkService",
            PermissionSet::from_slice(&[Permission::Write]),
            vec![],
        )
        .with_allowed_operations(&[OperationId::ProjectSet]),
    );

    let auth_iterations = 1000;
    let mut auth_durations: Vec<Duration> = Vec::with_capacity(auth_iterations);

    let credential = manager
        .mint_requester_session_credential(&requester.requester_uid, &requester.instance_uid, 300)
        .unwrap();

    let mut last_grant = None;
    for g in 0..10 {
        let req = manager
            .request_typed_capability_with_effect(
                CapabilityRequest {
                    requester_uid: requester.requester_uid.clone(),
                    requester_instance_uid: requester.instance_uid.clone(),
                    capability_id: "workspace.benchmark_mutation".to_string(),
                    operation_id: OperationId::ProjectSet,
                    resource_scope: ResourceScope::exact(
                        "workspace".to_string(),
                        format!("project:bench-{g}"),
                    )
                    .unwrap(),
                    limits: GrantLimits {
                        ttl_seconds: 3600,
                        max_uses: 100,
                    },
                },
                &[("mutation_id", b"bench-payload-001")],
                &resources,
            )
            .unwrap();

        let pending = match req {
            AuthorizationDecision::RequiresApproval(pending) => pending,
            other => panic!("expected approval required, got: {other:?}"),
        };

        let grant = manager.approve_pending_capability(&pending, 0).unwrap();

        for _ in 0..100 {
            let auth_start = Instant::now();
            let res = manager.authorize_grant_use_with_effect(
                &grant.delegation_uid,
                &credential,
                &grant.requester_uid,
                &grant.requester_instance_uid,
                &grant.capability_id,
                grant.operation_id,
                "workspace",
                &format!("project:bench-{g}"),
                &[("mutation_id", b"bench-payload-001")],
                0,
            );
            auth_durations.push(auth_start.elapsed());
            if let Err(ref e) = res {
                panic!("grant authorization must succeed, got: {e:?}");
            }
        }
        last_grant = Some(grant);
    }
    let grant = last_grant.unwrap();

    auth_durations.sort();
    let auth_median = auth_durations[auth_iterations / 2];
    let auth_p90 = auth_durations[(auth_iterations * 9) / 10];
    let auth_p99 = auth_durations[auth_iterations - 1];
    let auth_mean = auth_durations.iter().sum::<Duration>() / auth_iterations as u32;

    println!(
        "\n[4. Cryptographic Capability Authorization] ({} samples):\n  median: {:?}\n  p90:    {:?}\n  p99:    {:?}\n  mean:   {:?}",
        auth_iterations, auth_median, auth_p90, auth_p99, auth_mean
    );

    // 5. Capability Denial Latency (1,000 cycles with cryptographic forgery)
    let forged_credential = credential.with_one_signature_bit_flipped_for_test();
    let denial_iterations = 1000;
    let mut denial_durations: Vec<Duration> = Vec::with_capacity(denial_iterations);

    for _ in 0..denial_iterations {
        let denial_start = Instant::now();
        let res = manager.authorize_grant_use_with_effect(
            &grant.delegation_uid,
            &forged_credential,
            &grant.requester_uid,
            &grant.requester_instance_uid,
            &grant.capability_id,
            grant.operation_id,
            "workspace",
            "project:bench-9",
            &[("mutation_id", b"bench-payload-001")],
            0,
        );
        denial_durations.push(denial_start.elapsed());
        match res {
            Err(denial) => {
                assert_eq!(
                    denial.reason,
                    AuthorizationDenialReason::CryptographicVerificationFailed
                );
            }
            Ok(_) => panic!("forged credential must be denied"),
        }
    }

    denial_durations.sort();
    let denial_median = denial_durations[denial_iterations / 2];
    let denial_p90 = denial_durations[(denial_iterations * 9) / 10];
    let denial_mean = denial_durations.iter().sum::<Duration>() / denial_iterations as u32;

    println!(
        "\n[5. Fail-Closed Capability Denial] ({} samples):\n  median: {:?}\n  p90:    {:?}\n  mean:   {:?}",
        denial_iterations, denial_median, denial_p90, denial_mean
    );

    // 6. Approval-Required Lifecycle Operations Flow (200 complete cycles)
    let approval_iterations = 200;
    let mut approval_flow_durations: Vec<Duration> = Vec::with_capacity(approval_iterations);

    for i in 0..approval_iterations {
        let flow_start = Instant::now();
        let req = manager
            .request_typed_capability(
                CapabilityRequest {
                    requester_uid: requester.requester_uid.clone(),
                    requester_instance_uid: requester.instance_uid.clone(),
                    capability_id: "workspace.benchmark_mutation".to_string(),
                    operation_id: OperationId::ProjectSet,
                    resource_scope: ResourceScope::exact(
                        "workspace".to_string(),
                        format!("project:flow-{i}"),
                    )
                    .unwrap(),
                    limits: GrantLimits {
                        ttl_seconds: 60,
                        max_uses: 1,
                    },
                },
                &resources,
            )
            .unwrap();

        let pending_approval = match req {
            AuthorizationDecision::RequiresApproval(pending) => pending,
            other => panic!("expected RequiresApproval, got: {other:?}"),
        };

        let minted_grant = manager
            .approve_pending_capability(&pending_approval, 0)
            .unwrap();
        approval_flow_durations.push(flow_start.elapsed());
        assert_eq!(
            minted_grant.resource_scope,
            ResourceScope::exact("workspace".to_string(), format!("project:flow-{i}")).unwrap()
        );
    }

    approval_flow_durations.sort();
    let approval_median = approval_flow_durations[approval_iterations / 2];
    let approval_p90 = approval_flow_durations[(approval_iterations * 9) / 10];
    let approval_mean =
        approval_flow_durations.iter().sum::<Duration>() / approval_iterations as u32;

    println!(
        "\n[6. Approval Workflow Lifecycle] ({} samples):\n  median: {:?}\n  p90:    {:?}\n  mean:   {:?}",
        approval_iterations, approval_median, approval_p90, approval_mean
    );

    // 7. Ownership & Contention Scenarios (100 cycles)
    let contention_iterations = 100;
    let mut contention_durations: Vec<Duration> = Vec::with_capacity(contention_iterations);
    let root = unique_benchmark_root("contention");
    let mut owner_storage = FileStateStorage::new(&root);
    owner_storage.acquire_runtime_ownership().unwrap();

    for _ in 0..contention_iterations {
        let mut competitor = FileStateStorage::new(&root);
        let start = Instant::now();
        let acquire_res = competitor.acquire_runtime_ownership();
        contention_durations.push(start.elapsed());
        assert!(
            acquire_res.is_err(),
            "competing ownership acquisition must be rejected"
        );
    }

    drop(owner_storage);
    let _ = fs::remove_dir_all(&root);

    contention_durations.sort();
    let contention_median = contention_durations[contention_iterations / 2];
    let contention_p90 = contention_durations[(contention_iterations * 9) / 10];
    let contention_mean =
        contention_durations.iter().sum::<Duration>() / contention_iterations as u32;

    println!(
        "\n[7. Exclusive Ownership Contention Rejection] ({} samples):\n  median: {:?}\n  p90:    {:?}\n  mean:   {:?}",
        contention_iterations, contention_median, contention_p90, contention_mean
    );

    // Assert safety and performance boundaries
    assert!(
        startup_median < Duration::from_millis(1500),
        "Startup median must be under 1500ms"
    );
    assert!(
        save_median < Duration::from_millis(5),
        "State save median must be under 5ms"
    );
    assert!(
        load_median < Duration::from_millis(2),
        "State load median must be under 2ms"
    );
    let max_auth_duration = if cfg!(debug_assertions) {
        Duration::from_millis(50)
    } else {
        Duration::from_millis(1)
    };
    let max_denial_duration = if cfg!(debug_assertions) {
        Duration::from_millis(50)
    } else {
        Duration::from_millis(1)
    };

    assert!(
        auth_median < max_auth_duration,
        "Full cryptographic authorization check median must be under {:?}",
        max_auth_duration
    );
    assert!(
        denial_median < max_denial_duration,
        "Fail-closed denial median must be under {:?}",
        max_denial_duration
    );
}
