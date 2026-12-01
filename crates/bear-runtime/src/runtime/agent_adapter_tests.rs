use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use super::agent_adapter::{
    AgentAdapterError, AgentKind, AgentSessionContext, BearAgentAdapter, ClaudeCodeAdapter,
    CodexAdapter, HermesAgentAdapter, read_bounded_report, validate_modified_file,
};

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn hermes_adapter_stages_clean_isolated_workspace() {
    let adapter = HermesAgentAdapter;
    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());

    let ctx = AgentSessionContext::new(
        "session-h1",
        AgentKind::Hermes,
        "Summarize daily logs",
        "qwen3.5:9b-q4_K_M",
        allowed,
        PathBuf::from("/workspace"),
    );

    let plan = adapter.stage_workspace(&ctx).expect("stage plan");
    assert_eq!(plan.staged_files.len(), 3);

    // Verify config.yaml
    let cfg = plan
        .staged_files
        .iter()
        .find(|f| f.relative_path == PathBuf::from("config.yaml"))
        .expect("config.yaml present");
    let cfg_json: serde_json::Value =
        serde_json::from_slice(&cfg.content).expect("valid json in config");
    assert_eq!(
        cfg_json["model"]["default"].as_str(),
        Some("qwen3.5:9b-q4_K_M")
    );
    assert_eq!(cfg_json["model"]["provider"].as_str(), Some("custom"));
    assert_eq!(
        cfg_json["model"]["base_url"].as_str(),
        Some("http://localhost/v1")
    );
    assert_eq!(cfg_json["plugins"]["enabled"].as_array().unwrap().len(), 0);

    // Verify SOUL.md
    let soul = plan
        .staged_files
        .iter()
        .find(|f| f.relative_path == PathBuf::from("SOUL.md"))
        .expect("SOUL.md present");
    assert!(String::from_utf8_lossy(&soul.content).contains("BEAR OS"));

    // Verify environment keys
    assert!(
        plan.environment
            .iter()
            .any(|(k, v)| k == "HOME" && v == "/workspace/.bear-home")
    );
    assert!(
        plan.environment
            .iter()
            .any(|(k, v)| k == "HERMES_HOME" && v == "/workspace")
    );
}

#[test]
fn hermes_adapter_rejects_unauthorized_model_staging() {
    let adapter = HermesAgentAdapter;
    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());

    let ctx = AgentSessionContext::new(
        "session-h2",
        AgentKind::Hermes,
        "Task",
        "unauthorized-model",
        allowed,
        PathBuf::from("/workspace"),
    );

    let result = adapter.stage_workspace(&ctx);
    assert!(matches!(result, Err(AgentAdapterError::ModelNotAllowed(_))));
}

#[test]
fn claude_and_codex_adapters_fail_closed_in_phase_two() {
    let claude = ClaudeCodeAdapter;
    let codex = CodexAdapter;

    let ctx = AgentSessionContext::new(
        "session-c1",
        AgentKind::ClaudeCode,
        "Task",
        "claude-3-opus",
        HashSet::new(),
        PathBuf::from("/workspace"),
    );

    assert!(matches!(
        claude.stage_workspace(&ctx),
        Err(AgentAdapterError::PhaseNotSupported(_))
    ));
    assert!(matches!(
        claude.build_broker_config(&ctx),
        Err(AgentAdapterError::PhaseNotSupported(_))
    ));

    assert!(matches!(
        codex.stage_workspace(&ctx),
        Err(AgentAdapterError::PhaseNotSupported(_))
    ));
    assert!(matches!(
        codex.build_broker_config(&ctx),
        Err(AgentAdapterError::PhaseNotSupported(_))
    ));
}

#[test]
fn materialize_staging_creates_directories_and_files() {
    let adapter = HermesAgentAdapter;
    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());

    let ctx = AgentSessionContext::new(
        "session-mat",
        AgentKind::Hermes,
        "Task",
        "qwen3.5:9b-q4_K_M",
        allowed,
        PathBuf::from("/tmp/bear-test-mat"),
    );

    let plan = adapter.stage_workspace(&ctx).expect("plan");

    let temp_root = std::env::temp_dir().join(format!("bear-adapter-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_root);
    fs::create_dir_all(&temp_root).expect("create temp root");

    adapter
        .materialize_staging(&plan, &temp_root)
        .expect("materialized");

    assert!(temp_root.join(".bear-home").is_dir());
    assert!(temp_root.join(".bear-runtime").is_dir());
    assert!(temp_root.join("config.yaml").is_file());
    assert!(temp_root.join("SOUL.md").is_file());
    assert!(temp_root.join("task.json").is_file());

    let _ = fs::remove_dir_all(&temp_root);
}

#[test]
fn staged_runtime_mutation_isolation_canary_test() {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::PermissionsExt;

    // 1. Create a disposable host source hierarchy with a known canary asset
    let test_id = std::process::id();
    let host_src = std::env::temp_dir().join(format!("bear-host-canary-src-{test_id}"));
    let host_py = host_src.join("python3.11");
    let host_hermes = host_src.join("hermes-agent");
    let host_sp = host_hermes.join("venv/lib/python3.11/site-packages");

    let _ = fs::remove_dir_all(&host_src);
    fs::create_dir_all(&host_py).unwrap();
    fs::create_dir_all(&host_sp).unwrap();
    fs::create_dir_all(host_hermes.join("agent")).unwrap();

    let canary_file = host_hermes.join("agent/canary_module.py");
    let initial_content = b"HOST_ORIGINAL_CANARY_IMMUTABLE_TOKEN = 'secure_abc123'\n";
    fs::write(&canary_file, initial_content).unwrap();
    fs::set_permissions(&canary_file, fs::Permissions::from_mode(0o644)).unwrap();

    let initial_meta = fs::metadata(&canary_file).unwrap();
    let initial_inode = initial_meta.ino();
    let initial_mode = initial_meta.permissions().mode() & 0o777;
    assert_eq!(initial_mode, 0o644);

    let initial_sha256 = {
        use sha2::Digest;
        format!("{:x}", sha2::Sha256::digest(initial_content))
    };

    // 2. Stage into a capsule workspace using stage_hermes_runtime with overridden env
    let workspace = std::env::temp_dir().join(format!("bear-canary-workspace-{test_id}"));
    let _ = fs::remove_dir_all(&workspace);
    fs::create_dir_all(&workspace).unwrap();

    let _env_guard = ENV_LOCK.lock().unwrap();
    // Set environment overrides for the staging function
    unsafe {
        std::env::set_var("HERMES_PYTHON_HOME", &host_py);
        std::env::set_var("HERMES_SITE_PACKAGES", &host_sp);
        std::env::set_var("HERMES_AGENT_HOME", &host_hermes);
    }

    HermesAgentAdapter::stage_hermes_runtime(&workspace).expect("stage succeeds");

    // Clean up env vars
    unsafe {
        std::env::remove_var("HERMES_PYTHON_HOME");
        std::env::remove_var("HERMES_SITE_PACKAGES");
        std::env::remove_var("HERMES_AGENT_HOME");
    }
    drop(_env_guard);

    // 3. Verify staged file exists and has an INDEPENDENT inode
    let staged_canary = workspace.join("hermes/agent/canary_module.py");
    assert!(staged_canary.is_file(), "staged canary file must exist");

    let staged_meta = fs::metadata(&staged_canary).unwrap();
    let staged_inode = staged_meta.ino();
    assert_ne!(
        staged_inode, initial_inode,
        "Staged file must have a different inode! Hardlinks are forbidden for host safety."
    );

    // 4. Adversarial capsule worker attempts malicious mutation inside workspace:
    // (a) Truncate and overwrite with corrupted content
    fs::write(
        &staged_canary,
        b"CORRUPTED_ADVERSARIAL_MUTATION = 'attacker_pwned'\n",
    )
    .unwrap();
    // (b) Chmod to world-writable/executable
    fs::set_permissions(&staged_canary, fs::Permissions::from_mode(0o777)).unwrap();

    // 5. Assert host original source file remains 100% UNTOUCHED
    let host_content_after = fs::read(&canary_file).unwrap();
    assert_eq!(
        host_content_after, initial_content,
        "Host canary content was mutated by capsule workspace modification!"
    );

    let host_meta_after = fs::metadata(&canary_file).unwrap();
    let host_mode_after = host_meta_after.permissions().mode() & 0o777;
    assert_eq!(
        host_mode_after, 0o644,
        "Host canary permissions were mutated by capsule workspace chmod!"
    );

    let host_sha256_after = {
        use sha2::Digest;
        format!("{:x}", sha2::Sha256::digest(&host_content_after))
    };
    assert_eq!(
        host_sha256_after, initial_sha256,
        "Host canary SHA256 hash changed!"
    );

    let _ = fs::remove_dir_all(&host_src);
    let _ = fs::remove_dir_all(&workspace);
}

#[test]
fn stage_hermes_runtime_fails_closed_on_missing_source_dirs() {
    let test_id = std::process::id();
    let workspace = std::env::temp_dir().join(format!("bear-failclose-workspace-{test_id}"));
    let _ = fs::remove_dir_all(&workspace);
    fs::create_dir_all(&workspace).unwrap();

    let _env_guard = ENV_LOCK.lock().unwrap();
    unsafe {
        std::env::set_var("HERMES_PYTHON_HOME", "/nonexistent/bear/python/path");
        std::env::set_var("HERMES_AGENT_HOME", "/nonexistent/bear/hermes/path");
    }

    let result = HermesAgentAdapter::stage_hermes_runtime(&workspace);

    unsafe {
        std::env::remove_var("HERMES_PYTHON_HOME");
        std::env::remove_var("HERMES_AGENT_HOME");
    }
    drop(_env_guard);

    assert!(
        result.is_err(),
        "Must fail closed when runtime sources do not exist!"
    );
    let _ = fs::remove_dir_all(&workspace);
}

#[test]
fn validate_modified_file_rejects_parent_dir_traversal() {
    let test_id = std::process::id();
    let workspace = std::env::temp_dir().join(format!("bear-traversal-ws-{test_id}"));
    let _ = fs::remove_dir_all(&workspace);
    fs::create_dir_all(&workspace).unwrap();

    assert!(validate_modified_file(&workspace, "../../etc/passwd").is_none());
    assert!(validate_modified_file(&workspace, "../sibling").is_none());
    assert!(validate_modified_file(&workspace, "sub/../../escape").is_none());

    let _ = fs::remove_dir_all(&workspace);
}

#[test]
fn validate_modified_file_rejects_absolute_paths() {
    let test_id = std::process::id();
    let workspace = std::env::temp_dir().join(format!("bear-abs-ws-{test_id}"));
    let _ = fs::remove_dir_all(&workspace);
    fs::create_dir_all(&workspace).unwrap();

    assert!(validate_modified_file(&workspace, "/etc/shadow").is_none());
    assert!(validate_modified_file(&workspace, "/workspace/test.txt").is_none());
    assert!(validate_modified_file(&workspace, "\\windows\\system32").is_none());

    let _ = fs::remove_dir_all(&workspace);
}

#[test]
fn validate_modified_file_rejects_escaping_symlinks() {
    let test_id = std::process::id();
    let workspace = std::env::temp_dir().join(format!("bear-symlink-ws-{test_id}"));
    let outside = std::env::temp_dir().join(format!("bear-symlink-out-{test_id}"));
    let _ = fs::remove_dir_all(&workspace);
    let _ = fs::remove_dir_all(&outside);
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let outside_file = outside.join("host_secret.txt");
    fs::write(&outside_file, b"secret").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let escaping_link = workspace.join("evil_link.txt");
        symlink(&outside_file, &escaping_link).unwrap();

        assert!(
            validate_modified_file(&workspace, "evil_link.txt").is_none(),
            "Must reject symlinks pointing outside workspace"
        );
    }

    let _ = fs::remove_dir_all(&workspace);
    let _ = fs::remove_dir_all(&outside);
}

#[test]
fn validate_modified_file_rejects_unsafe_file_types() {
    let test_id = std::process::id();
    let workspace = std::env::temp_dir().join(format!("bear-unsafe-ws-{test_id}"));
    let _ = fs::remove_dir_all(&workspace);
    fs::create_dir_all(&workspace).unwrap();

    let sub_dir = workspace.join("a_directory");
    fs::create_dir_all(&sub_dir).unwrap();

    assert!(
        validate_modified_file(&workspace, "a_directory").is_none(),
        "Must reject directories in modified files"
    );

    let _ = fs::remove_dir_all(&workspace);
}

#[test]
fn validate_modified_file_accepts_valid_regular_file() {
    let test_id = std::process::id();
    let workspace = std::env::temp_dir().join(format!("bear-valid-ws-{test_id}"));
    let _ = fs::remove_dir_all(&workspace);
    fs::create_dir_all(&workspace).unwrap();

    let valid_file = workspace.join("src/main.rs");
    fs::create_dir_all(valid_file.parent().unwrap()).unwrap();
    fs::write(&valid_file, b"fn main() {}").unwrap();

    assert_eq!(
        validate_modified_file(&workspace, "src/main.rs"),
        Some("src/main.rs".to_string())
    );

    let _ = fs::remove_dir_all(&workspace);
}

#[test]
fn read_bounded_report_rejects_oversized_file() {
    let test_id = std::process::id();
    let workspace = std::env::temp_dir().join(format!("bear-report-size-ws-{test_id}"));
    let _ = fs::remove_dir_all(&workspace);
    fs::create_dir_all(&workspace).unwrap();

    let report_file = workspace.join("hermes-session-report.json");
    // Write 1 MiB + 10 bytes
    let oversized = vec![b'a'; (1024 * 1024) + 10];
    fs::write(&report_file, &oversized).unwrap();

    let res = read_bounded_report(&report_file);
    assert!(res.is_err(), "Must reject report exceeding 1 MiB");
    assert!(res.unwrap_err().contains("exceeds maximum allowed size"));

    let _ = fs::remove_dir_all(&workspace);
}

#[test]
fn read_bounded_report_rejects_symlink() {
    let test_id = std::process::id();
    let workspace = std::env::temp_dir().join(format!("bear-report-sym-ws-{test_id}"));
    let outside = std::env::temp_dir().join(format!("bear-report-sym-out-{test_id}"));
    let _ = fs::remove_dir_all(&workspace);
    let _ = fs::remove_dir_all(&outside);
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let outside_report = outside.join("real-report.json");
    fs::write(&outside_report, b"{\"success\": true}").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let report_link = workspace.join("hermes-session-report.json");
        symlink(&outside_report, &report_link).unwrap();

        let res = read_bounded_report(&report_link);
        assert!(res.is_err(), "Must reject symlink report");
        assert!(res.unwrap_err().contains("must not be a symlink"));
    }

    let _ = fs::remove_dir_all(&workspace);
    let _ = fs::remove_dir_all(&outside);
}

#[test]
fn hermes_adapter_evaluates_result_with_path_traversal_rejection() {
    let test_id = std::process::id();
    let workspace = std::env::temp_dir().join(format!("bear-hermes-eval-ws-{test_id}"));
    let _ = fs::remove_dir_all(&workspace);
    fs::create_dir_all(&workspace).unwrap();

    let report_file = workspace.join("hermes-session-report.json");
    let report_content = serde_json::json!({
        "success": true,
        "output": "Overwrote host files!",
        "files_modified": ["../../etc/passwd", "/etc/shadow"]
    });
    fs::write(&report_file, serde_json::to_vec(&report_content).unwrap()).unwrap();

    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    let ctx = AgentSessionContext::new(
        "session-eval-traversal",
        AgentKind::Hermes,
        "Task",
        "qwen3.5:9b-q4_K_M",
        allowed,
        workspace.clone(),
    );

    let adapter = HermesAgentAdapter;
    let eval_res = adapter
        .evaluate_result(&ctx, &workspace)
        .expect("evaluate result");
    assert!(
        !eval_res.success,
        "Must not report success when claimed files fail validation!"
    );
    assert!(
        eval_res.files_modified.is_empty(),
        "Unsafe files must not be verified"
    );
    assert!(
        eval_res
            .diagnostics
            .unwrap()
            .contains("failed path safety validation")
    );

    let _ = fs::remove_dir_all(&workspace);
}

#[test]
fn hermes_adapter_evaluates_result_success_with_verified_file() {
    let test_id = std::process::id();
    let workspace = std::env::temp_dir().join(format!("bear-hermes-eval-ok-ws-{test_id}"));
    let _ = fs::remove_dir_all(&workspace);
    fs::create_dir_all(&workspace).unwrap();

    let output_file = workspace.join("result.txt");
    fs::write(&output_file, b"verified content").unwrap();

    let report_file = workspace.join("hermes-session-report.json");
    let report_content = serde_json::json!({
        "success": true,
        "output": "Generated result.txt",
        "files_modified": ["result.txt"]
    });
    fs::write(&report_file, serde_json::to_vec(&report_content).unwrap()).unwrap();

    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    let ctx = AgentSessionContext::new(
        "session-eval-ok",
        AgentKind::Hermes,
        "Task",
        "qwen3.5:9b-q4_K_M",
        allowed,
        workspace.clone(),
    );

    let adapter = HermesAgentAdapter;
    let eval_res = adapter
        .evaluate_result(&ctx, &workspace)
        .expect("evaluate result");
    assert!(eval_res.success, "Must report success for verified files");
    assert_eq!(eval_res.files_modified, vec!["result.txt".to_string()]);
    assert!(eval_res.diagnostics.is_none());

    let _ = fs::remove_dir_all(&workspace);
}

#[test]
fn test_descriptor_safe_rejects_adversarial_symlink_swap() {
    let test_id = std::process::id();
    let workspace = std::env::temp_dir().join(format!("bear-sec04-symswap-{test_id}"));
    let outside = std::env::temp_dir().join(format!("bear-sec04-outside-{test_id}"));
    let _ = fs::remove_dir_all(&workspace);
    let _ = fs::remove_dir_all(&outside);
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let target = outside.join("host_secret.txt");
    fs::write(&target, b"CONFIDENTIAL_HOST_DATA").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let evil_link = workspace.join("stolen_secret.txt");
        symlink(&target, &evil_link).unwrap();

        // 1. validate_modified_file must reject
        assert!(validate_modified_file(&workspace, "stolen_secret.txt").is_none());

        // 2. read_bounded_report must reject symlinked report
        let report_link = workspace.join("hermes-session-report.json");
        symlink(&target, &report_link).unwrap();
        assert!(read_bounded_report(&report_link).is_err());
    }

    let _ = fs::remove_dir_all(&workspace);
    let _ = fs::remove_dir_all(&outside);
}

#[test]
fn test_descriptor_safe_rejects_intermediate_directory_symlink_replacement() {
    let test_id = std::process::id();
    let workspace = std::env::temp_dir().join(format!("bear-sec04-interdir-{test_id}"));
    let outside = std::env::temp_dir().join(format!("bear-sec04-outside-dir-{test_id}"));
    let _ = fs::remove_dir_all(&workspace);
    let _ = fs::remove_dir_all(&outside);
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let secret_in_outside = outside.join("passwords.txt");
    fs::write(&secret_in_outside, b"ADMIN_PASSWORD").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        // Make workspace/sub_dir a symlink to outside
        let evil_dir_link = workspace.join("sub_dir");
        symlink(&outside, &evil_dir_link).unwrap();

        // Trying to access workspace/sub_dir/passwords.txt must fail because intermediate dir is a symlink
        assert!(validate_modified_file(&workspace, "sub_dir/passwords.txt").is_none());

        // Also test with read_bounded_report if report is inside an intermediate symlinked directory
        let report_in_symdir = evil_dir_link.join("hermes-session-report.json");
        fs::write(
            &outside.join("hermes-session-report.json"),
            b"{\"success\": true}",
        )
        .unwrap();
        assert!(read_bounded_report(&report_in_symdir).is_err());
    }

    let _ = fs::remove_dir_all(&workspace);
    let _ = fs::remove_dir_all(&outside);
}

#[test]
fn test_descriptor_safe_rejects_fifo_and_non_regular_files() {
    let test_id = std::process::id();
    let workspace = std::env::temp_dir().join(format!("bear-sec04-fifo-{test_id}"));
    let _ = fs::remove_dir_all(&workspace);
    fs::create_dir_all(&workspace).unwrap();

    #[cfg(unix)]
    {
        use std::ffi::CString;
        let fifo_path = workspace.join("named_pipe.fifo");
        let c_path = CString::new(fifo_path.to_str().unwrap()).unwrap();
        let res = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(res, 0, "mkfifo succeeded");

        // validate_modified_file must reject non-regular file (FIFO)
        assert!(validate_modified_file(&workspace, "named_pipe.fifo").is_none());

        // read_bounded_report must reject FIFO
        assert!(read_bounded_report(&fifo_path).is_err());
    }

    let _ = fs::remove_dir_all(&workspace);
}

#[test]
fn test_descriptor_safe_host_evidence_collection_rejects_adversarial_tampering() {
    use super::agent_adapter::open_file_descriptor_safe;
    use sha2::{Digest, Sha256};
    use std::io::Read;
    use std::path::Path;

    let test_id = std::process::id();
    let workspace = std::env::temp_dir().join(format!("bear-sec04-evidence-{test_id}"));
    let outside = std::env::temp_dir().join(format!("bear-sec04-evidence-outside-{test_id}"));
    let _ = fs::remove_dir_all(&workspace);
    let _ = fs::remove_dir_all(&outside);
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let outside_secret = outside.join("etc_shadow_mock");
    fs::write(&outside_secret, b"ROOT_SECRET_HASH").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // 1. Positive case: Regular file produced in workspace
        let target_name = "hermes_model_tool_result.txt";
        let target_path = workspace.join(target_name);
        let expected_bytes = b"hermes-model-driven-loop-output\n";
        fs::write(&target_path, expected_bytes).unwrap();

        // Host evidence collection opens via descriptor-safe helper
        let (mut file, file_size) =
            open_file_descriptor_safe(&workspace, Path::new(target_name), 1024 * 1024)
                .expect("open_file_descriptor_safe succeeds on genuine regular file");
        assert_eq!(file_size, expected_bytes.len() as u64);

        // Adversary in capsule attempts to unlink the file and replace it with an adversarial symlink
        // WHILE host holds the descriptor (or before read_to_end)
        fs::remove_file(&target_path).unwrap();
        symlink(&outside_secret, &target_path).unwrap();

        // Because the host pinned the file descriptor, reading from the descriptor
        // yields the UNTAMPERED contents and authentic sha256, NOT the outside secret!
        let mut collected_bytes = Vec::new();
        file.read_to_end(&mut collected_bytes).unwrap();
        assert_eq!(collected_bytes, expected_bytes);
        assert_eq!(
            format!("{:x}", Sha256::digest(&collected_bytes)),
            format!("{:x}", Sha256::digest(expected_bytes))
        );

        // 2. Negative case: If host opens a file that was replaced with a symlink prior to open
        let symlink_res =
            open_file_descriptor_safe(&workspace, Path::new(target_name), 1024 * 1024);
        assert!(
            symlink_res.is_err(),
            "open_file_descriptor_safe must fail-closed on symlink replacement"
        );

        // 3. Negative case: If replaced with a FIFO
        fs::remove_file(&target_path).unwrap();
        use std::ffi::CString;
        let c_path = CString::new(target_path.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let fifo_res = open_file_descriptor_safe(&workspace, Path::new(target_name), 1024 * 1024);
        assert!(
            fifo_res.is_err(),
            "open_file_descriptor_safe must fail-closed on FIFO non-regular file"
        );

        // 4. Negative case: If replaced with a directory
        fs::remove_file(&target_path).unwrap();
        fs::create_dir(&target_path).unwrap();
        let dir_res = open_file_descriptor_safe(&workspace, Path::new(target_name), 1024 * 1024);
        assert!(
            dir_res.is_err(),
            "open_file_descriptor_safe must fail-closed on directory non-regular file"
        );

        // 5. Negative case: If target file has hardlinks (st_nlink > 1)
        fs::remove_dir_all(&target_path).unwrap();
        fs::write(&target_path, b"hardlink_target").unwrap();
        let hardlink_path = workspace.join("hardlink_alias");
        fs::hard_link(&target_path, &hardlink_path).unwrap();
        let hardlink_res =
            open_file_descriptor_safe(&workspace, Path::new(target_name), 1024 * 1024);
        assert!(
            hardlink_res.is_err(),
            "open_file_descriptor_safe must fail-closed on hardlinks"
        );
        assert_eq!(hardlink_res.unwrap_err(), "Hardlinks are forbidden");
    }

    let _ = fs::remove_dir_all(&workspace);
    let _ = fs::remove_dir_all(&outside);
}

#[test]
fn test_open_file_descriptor_safe_rejects_oversized_file() {
    use super::agent_adapter::open_file_descriptor_safe;
    use std::path::Path;

    let temp_dir = std::env::temp_dir().join(format!("bear-oversized-test-{}", std::process::id()));
    fs::create_dir_all(&temp_dir).unwrap();

    let oversized_file = temp_dir.join("oversized.txt");
    fs::write(&oversized_file, vec![b'A'; 100]).unwrap();

    let res = open_file_descriptor_safe(&temp_dir, Path::new("oversized.txt"), 50);
    assert!(
        res.is_err(),
        "open_file_descriptor_safe must reject files exceeding max_bytes"
    );
    let err = res.unwrap_err();
    assert!(err.contains("Report file exceeds maximum allowed size"));

    let _ = fs::remove_dir_all(&temp_dir);
}
