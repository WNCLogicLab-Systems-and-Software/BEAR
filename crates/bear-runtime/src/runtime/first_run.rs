use reqwest::blocking::Client;
use std::fs;
use std::path::Path;

use crate::ai::provider::AIProviderConfig;
use crate::runtime::local_intelligence::{
    EndpointStatus, InventoryState, LocalIntelligenceReport, OllamaTagsResponse, PROBE_TIMEOUT,
    fetch_bounded_json, inspect_local_intelligence, sanitize_endpoint_display,
    validate_endpoint_url,
};
use crate::runtime::manager::RuntimeManager;
use crate::runtime::storage_root::default_state_storage_root;
use crate::service::build_identity::{PACKAGE_VERSION, SOURCE_REVISION};

pub struct FirstRunAdvisor;

impl FirstRunAdvisor {
    /// Detects if this is a first run for the given state root (no `runtime_state.json`).
    pub fn is_first_run_at(root: &Path) -> bool {
        !root.join("runtime_state.json").exists()
    }

    /// Detects if this is a first run (no `runtime_state.json` in state storage root).
    pub fn is_first_run() -> bool {
        let root = default_state_storage_root();
        Self::is_first_run_at(&root)
    }

    /// Renders welcome guide for first-time developer preview users using runtime evidence.
    pub fn render_welcome_with_runtime(runtime: &RuntimeManager) -> String {
        let report = inspect_local_intelligence(runtime);
        let provider_summary = format_local_intelligence_summary(&report);
        Self::render_welcome_body(&provider_summary)
    }

    /// Renders welcome guide for first-time developer preview users.
    #[allow(dead_code)]
    pub fn render_welcome() -> String {
        let provider_summary = Self::probe_ollama();
        Self::render_welcome_body(&provider_summary)
    }

    fn render_welcome_body(provider_summary: &str) -> String {
        let storage_root = default_state_storage_root();
        let os = std::env::consts::OS;
        let arch = std::env::consts::ARCH;

        let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string());

        let mut out = String::new();
        out.push_str("========================================================================\n");
        out.push_str(" Welcome to B.E.A.R. — Bounded Execution & Authorization Runtime\n");
        out.push_str(&format!(
            " Standalone Developer Preview ({PACKAGE_VERSION}, source_revision={SOURCE_REVISION})\n"
        ));
        out.push_str(
            "========================================================================\n\n",
        );

        out.push_str(&format!(
            " Host System:     {} {} (Kernel: {})\n",
            os, arch, kernel_release
        ));
        out.push_str(&format!(" State Root:      {}\n", storage_root.display()));
        out.push_str(
            " Security Mode:   Strict Offline Containment (AppArmor + Landlock + Cgroups v2; worker execution gated)\n\n",
        );

        out.push_str("Local Intelligence Provider Discovery:\n");
        out.push_str("---------------------------------------\n");
        out.push_str(provider_summary);
        out.push_str("\n\n");

        out.push_str("Recommended Next Steps:\n");
        out.push_str(
            "  1. Run `host.check` (or `bear doctor`) to evaluate host security prerequisites.\n",
        );
        out.push_str(
            "  2. Run `capsule.demo` to verify harmless containment in disposable storage.\n",
        );
        out.push_str("  3. Run `help` to inspect registered operations and disabled DP1 gates.\n");
        out.push_str("  4. Consult docs/release/QUICKSTART.md for setup & limitations.\n");
        out.push_str("========================================================================\n");

        out
    }

    /// Bounded read-only probe used by standalone informational checks and tests.
    pub fn probe_ollama() -> String {
        let config = match AIProviderConfig::from_env() {
            Ok(cfg) => cfg,
            Err(err) => return format!("  Configuration conflict/error: {err}"),
        };
        let provider_kind = config.provider.trim().to_ascii_lowercase();
        if provider_kind == "none" || provider_kind == "disabled" {
            return "  Status: DISABLED (BEAR_AI_PROVIDER=none)\n  Deterministic offline BEAR operations remain fully available.".to_string();
        }
        if provider_kind == "mock" {
            return "  Status: SYNTHETIC TEST FIXTURE (BEAR_AI_PROVIDER=mock)\n  In-process mock driver active; not a live local inference daemon.".to_string();
        }
        let valid_endpoint = match validate_endpoint_url(&config.base_url) {
            Ok(url) => url,
            Err(err) => {
                return format!(
                    "  Status: REJECTED CONFIGURATION ({err})\n  No network probe was sent."
                );
            }
        };

        let client = match Client::builder()
            .timeout(PROBE_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
        {
            Ok(c) => c,
            Err(_) => return "  Ollama HTTP client initialization failed.".to_string(),
        };

        let tags_url = format!("{}/api/tags", valid_endpoint.trim_end_matches('/'));
        let (res, status) = fetch_bounded_json::<OllamaTagsResponse>(&client, &tags_url);
        match res {
            Ok(tags) => {
                let mut names = Vec::new();
                for m in tags.models {
                    let candidate = m
                        .name
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .or_else(|| m.model.as_deref().map(str::trim).filter(|s| !s.is_empty()));
                    let Some(name) = candidate else {
                        return "  Status: ONLINE (Malformed model record in /api/tags response)"
                            .to_string();
                    };
                    names.push(name.to_string());
                }
                let has_configured = names.iter().any(|n| n == &config.model);
                let mut msg = format!(
                    "  Status: ONLINE at {} ({} model(s) installed)\n",
                    sanitize_endpoint_display(&valid_endpoint),
                    names.len()
                );
                if !names.is_empty() {
                    msg.push_str(&format!("  Available: {}\n", names.join(", ")));
                }
                if has_configured {
                    msg.push_str(&format!(
                        "  Configured model '{}' is installed (inference unverified).",
                        config.model
                    ));
                } else {
                    msg.push_str(&format!(
                        "  Note: Configured model '{}' is not installed.\n        Run `ollama pull {}` to install it.",
                        config.model, config.model
                    ));
                }
                msg
            }
            Err(_) => {
                let mut msg = String::new();
                msg.push_str(&format!(
                    "  Status: OFFLINE / UNREACHABLE ({}) at {}\n",
                    status,
                    sanitize_endpoint_display(&valid_endpoint)
                ));
                msg.push_str("  Deterministic offline BEAR operations remain available.\n");
                msg.push_str("  To enable local AI models: start `ollama serve`, or set `BEAR_AI_PROVIDER=none`.");
                msg
            }
        }
    }
}

fn format_local_intelligence_summary(report: &LocalIntelligenceReport) -> String {
    match &report.endpoint_status {
        EndpointStatus::Unregistered => {
            "  Status: DISABLED / UNREGISTERED\n  Deterministic offline BEAR operations remain available without an AI provider.".to_string()
        }
        EndpointStatus::SyntheticFixture => {
            "  Status: SYNTHETIC TEST FIXTURE (BEAR_AI_PROVIDER=mock)\n  In-process mock driver active; not a live local inference daemon.".to_string()
        }
        EndpointStatus::RejectedConfiguration(reason) => {
            format!("  Status: REJECTED CONFIGURATION ({reason})\n  No network probe was sent.")
        }
        EndpointStatus::MissingEndpoint | EndpointStatus::ClientError(_) => {
            format!("  Status: UNAVAILABLE ({})", report.reachability_detail)
        }
        EndpointStatus::UnreachableTransport(reason) => {
            format!(
                "  Status: OFFLINE / UNREACHABLE ({reason})\n  Deterministic offline BEAR operations remain available without Ollama."
            )
        }
        EndpointStatus::Reachable | EndpointStatus::ReachableWithErrors(_) => {
            let count = match &report.installed_models {
                InventoryState::Present(models) => format!("{} model(s) installed", models.len()),
                InventoryState::Absent => "0 models installed".to_string(),
                InventoryState::Unknown(err) => format!("inventory unknown ({err})"),
            };
            format!(
                "  Status: ONLINE at {} ({count})\n  Configured model: {} (installed={}, resident={}; inference unverified)",
                report
                    .endpoint
                    .as_deref()
                    .map(sanitize_endpoint_display)
                    .unwrap_or_else(|| "localhost".to_string()),
                report.configured_model,
                report.configured_model_installed,
                report.configured_model_resident
            )
        }
    }
}
