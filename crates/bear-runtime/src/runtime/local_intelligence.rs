use crate::runtime::manager::RuntimeManager;
use serde::Deserialize;
use std::io::Read;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::time::Duration;

pub const MAX_RESPONSE_BYTES: u64 = 65536; // 64KB bound
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InventoryState<T> {
    Present(Vec<T>),
    Absent,
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndpointStatus {
    Unregistered,
    SyntheticFixture,
    MissingEndpoint,
    RejectedConfiguration(String),
    ClientError(String),
    UnreachableTransport(String),
    Reachable,
    ReachableWithErrors(String),
}

#[derive(Debug, Clone)]
pub struct LocalIntelligenceReport {
    pub provider_configured: bool,
    pub provider_kind: String,
    pub endpoint: Option<String>,
    pub endpoint_status: EndpointStatus,
    pub configured_model: String,
    pub provider_reachable: bool,
    pub reachability_detail: String,
    pub tags_status: String,
    pub ps_status: String,
    pub installed_models: InventoryState<InstalledModelInfo>,
    pub resident_models: InventoryState<ResidentModelInfo>,
    pub configured_model_installed: bool,
    pub configured_model_resident: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledModelInfo {
    pub name: String,
    pub size_bytes: u64,
    pub modified_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResidentModelInfo {
    pub name: String,
    pub size_bytes: u64,
    pub size_vram_bytes: u64,
}

#[derive(Debug, Deserialize)]
pub struct OllamaTagsResponse {
    pub models: Vec<OllamaTagModel>,
}

#[derive(Debug, Deserialize)]
pub struct OllamaTagModel {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    pub size: u64,
    #[serde(default)]
    pub modified_at: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct OllamaPsResponse {
    pub models: Vec<OllamaPsModel>,
}

#[derive(Debug, Deserialize)]
pub struct OllamaPsModel {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    pub size: u64,
    #[serde(default)]
    pub size_vram: u64,
}

pub fn sanitize_endpoint_display(raw: &str) -> String {
    if let Ok(mut parsed) = reqwest::Url::parse(raw) {
        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);
        parsed.set_query(None);
        parsed.set_fragment(None);
        let host = parsed.host_str().unwrap_or("[unknown-host]");
        let port_part = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
        let path = parsed.path().trim_end_matches('/');
        format!("{}://{}{}{}", parsed.scheme(), host, port_part, path)
    } else {
        "[redacted-endpoint]".to_string()
    }
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ipv4) = host.parse::<Ipv4Addr>() {
        return ipv4.is_loopback();
    }
    let stripped = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ipv6) = stripped.parse::<Ipv6Addr>() {
        return ipv6.is_loopback();
    }
    false
}

pub fn validate_endpoint_url(endpoint: &str) -> Result<String, String> {
    let parsed = reqwest::Url::parse(endpoint)
        .map_err(|_| "Invalid endpoint URL (details redacted)".to_string())?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(format!(
            "Unsupported scheme '{}'; only http/https allowed",
            parsed.scheme()
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Credential embedding in endpoint URL is prohibited".to_string());
    }
    if parsed.query().is_some() {
        return Err("Query parameters are prohibited in local endpoint URL".to_string());
    }
    if parsed.fragment().is_some() {
        return Err("URL fragments are prohibited in local endpoint URL".to_string());
    }
    let host = parsed.host_str().unwrap_or("");
    if !is_loopback_host(host) {
        return Err(format!(
            "Endpoint host '{host}' is unauthorized; local intelligence inspection is restricted to loopback destinations (localhost, 127.0.0.1, [::1])"
        ));
    }
    let port_part = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
    let path = parsed.path().trim_end_matches('/');
    Ok(format!(
        "{}://{}{}{}",
        parsed.scheme(),
        host,
        port_part,
        path
    ))
}

fn resolve_loopback_addrs(
    validated_endpoint: &str,
) -> Result<Option<(String, Vec<SocketAddr>)>, String> {
    let parsed = reqwest::Url::parse(validated_endpoint)
        .map_err(|_| "Invalid endpoint URL after validation".to_string())?;
    let host = parsed.host_str().unwrap_or("");
    if !host.eq_ignore_ascii_case("localhost") {
        return Ok(None);
    }

    let port = parsed.port_or_known_default().unwrap_or(80);
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|err| format!("Failed to resolve loopback hostname '{host}': {err}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!(
            "Loopback hostname '{host}' resolved to zero addresses"
        ));
    }
    if let Some(non_loopback) = addrs.iter().find(|addr| !addr.ip().is_loopback()) {
        return Err(format!(
            "Resolved address '{}' for '{host}' is non-loopback; rejected by loopback confinement policy",
            non_loopback.ip()
        ));
    }
    Ok(Some((host.to_string(), addrs)))
}

pub fn exact_model_match(installed_name: &str, configured_model: &str) -> bool {
    if installed_name == configured_model {
        return true;
    }
    if let Some(stripped) = installed_name.strip_suffix(":latest") {
        if stripped == configured_model {
            return true;
        }
    }
    if let Some(stripped) = configured_model.strip_suffix(":latest") {
        if stripped == installed_name {
            return true;
        }
    }
    false
}

fn extract_valid_model_name(
    name: Option<&str>,
    model: Option<&str>,
) -> Result<String, &'static str> {
    let candidate = name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| model.map(str::trim).filter(|s| !s.is_empty()))
        .ok_or("malformed: model record missing required name/model identifier")?;

    if candidate.chars().any(char::is_control) {
        return Err("malformed: model identifier contains control characters");
    }

    Ok(candidate.to_string())
}

pub fn fetch_bounded_json<T: for<'de> Deserialize<'de>>(
    client: &reqwest::blocking::Client,
    url: &str,
) -> (Result<T, String>, String) {
    let (res, stat, _) = fetch_bounded_json_detailed::<T>(client, url);
    (res, stat)
}

pub fn fetch_bounded_json_detailed<T: for<'de> Deserialize<'de>>(
    client: &reqwest::blocking::Client,
    url: &str,
) -> (Result<T, String>, String, bool) {
    let res = match client.get(url).send() {
        Ok(r) => r,
        Err(e) => {
            let is_offline = e.is_connect() || e.is_timeout();
            let detail = if is_offline {
                "unreachable: daemon offline or not responding".to_string()
            } else {
                format!(
                    "unreachable: transport error ({})",
                    summarize_reqwest_err(&e)
                )
            };
            return (Err(detail.clone()), detail, false);
        }
    };
    let status = res.status();
    if status.is_redirection() {
        let detail = format!("HTTP error {status} (redirect prohibited)");
        return (Err(detail.clone()), detail, true);
    }
    if !status.is_success() {
        let detail = format!("HTTP error {status}");
        return (Err(detail.clone()), detail, true);
    }
    let mut reader = res.take(MAX_RESPONSE_BYTES + 1);
    let mut buf = Vec::new();
    if let Err(e) = reader.read_to_end(&mut buf) {
        let detail = format!("read error: {e}");
        return (Err(detail.clone()), detail, true);
    }
    if buf.len() > MAX_RESPONSE_BYTES as usize {
        let detail = "oversized: response exceeded 64KB safety bound".to_string();
        return (Err(detail.clone()), detail, true);
    }
    match serde_json::from_slice::<T>(&buf) {
        Ok(val) => (Ok(val), "ok".to_string(), true),
        Err(e) => {
            let detail = format!("malformed: invalid schema or missing required fields ({e})");
            (Err(detail.clone()), detail, true)
        }
    }
}

fn summarize_reqwest_err(err: &reqwest::Error) -> &'static str {
    if err.is_timeout() {
        "timeout"
    } else if err.is_connect() {
        "connection refused or failed"
    } else if err.is_redirect() {
        "redirect rejected"
    } else if err.is_builder() {
        "client configuration error"
    } else {
        "request failed"
    }
}

pub fn inspect_local_intelligence(runtime: &RuntimeManager) -> LocalIntelligenceReport {
    let ai_provider = runtime.ai_provider();
    let Some(provider) = ai_provider else {
        return LocalIntelligenceReport {
            provider_configured: false,
            provider_kind: "none".to_string(),
            endpoint: None,
            endpoint_status: EndpointStatus::Unregistered,
            configured_model: "none".to_string(),
            provider_reachable: false,
            reachability_detail: "No AI provider service is registered in runtime".to_string(),
            tags_status: "unavailable: no provider registered".to_string(),
            ps_status: "unavailable: no provider registered".to_string(),
            installed_models: InventoryState::Unknown("no provider registered".to_string()),
            resident_models: InventoryState::Unknown("no provider registered".to_string()),
            configured_model_installed: false,
            configured_model_resident: false,
        };
    };

    let provider_kind = provider.provider_kind().to_string();
    let configured_model = provider.model_name().to_string();
    let endpoint = provider.endpoint().map(|s| s.to_string());

    if provider_kind == "none" {
        return LocalIntelligenceReport {
            provider_configured: false,
            provider_kind: "none".to_string(),
            endpoint: None,
            endpoint_status: EndpointStatus::Unregistered,
            configured_model: "none".to_string(),
            provider_reachable: false,
            reachability_detail: "AI provider explicitly disabled (BEAR_AI_PROVIDER=none)"
                .to_string(),
            tags_status: "disabled: AI provider disabled".to_string(),
            ps_status: "disabled: AI provider disabled".to_string(),
            installed_models: InventoryState::Unknown("AI provider disabled".to_string()),
            resident_models: InventoryState::Unknown("AI provider disabled".to_string()),
            configured_model_installed: false,
            configured_model_resident: false,
        };
    }

    if provider_kind == "mock" {
        return LocalIntelligenceReport {
            provider_configured: true,
            provider_kind: "mock".to_string(),
            endpoint: None,
            endpoint_status: EndpointStatus::SyntheticFixture,
            configured_model: configured_model.clone(),
            provider_reachable: true,
            reachability_detail:
                "In-process deterministic mock AI provider active [SYNTHETIC TEST FIXTURE]"
                    .to_string(),
            tags_status: "ok".to_string(),
            ps_status: "ok".to_string(),
            installed_models: InventoryState::Present(vec![InstalledModelInfo {
                name: configured_model.clone(),
                size_bytes: 0,
                modified_at: None,
            }]),
            resident_models: InventoryState::Present(vec![ResidentModelInfo {
                name: configured_model,
                size_bytes: 0,
                size_vram_bytes: 0,
            }]),
            configured_model_installed: true,
            configured_model_resident: true,
        };
    }

    let Some(ref raw_endpoint) = endpoint else {
        return LocalIntelligenceReport {
            provider_configured: true,
            provider_kind,
            endpoint: None,
            endpoint_status: EndpointStatus::MissingEndpoint,
            configured_model,
            provider_reachable: false,
            reachability_detail: "No endpoint URL configured for provider".to_string(),
            tags_status: "unavailable: no endpoint configured".to_string(),
            ps_status: "unavailable: no endpoint configured".to_string(),
            installed_models: InventoryState::Unknown("no endpoint configured".to_string()),
            resident_models: InventoryState::Unknown("no endpoint configured".to_string()),
            configured_model_installed: false,
            configured_model_resident: false,
        };
    };

    let valid_endpoint = match validate_endpoint_url(raw_endpoint) {
        Ok(url) => url,
        Err(err) => {
            return LocalIntelligenceReport {
                provider_configured: true,
                provider_kind,
                endpoint: None,
                endpoint_status: EndpointStatus::RejectedConfiguration(err.clone()),
                configured_model,
                provider_reachable: false,
                reachability_detail: format!("rejected configuration: {err}"),
                tags_status: format!("rejected: {err}"),
                ps_status: format!("rejected: {err}"),
                installed_models: InventoryState::Unknown(format!("rejected: {err}")),
                resident_models: InventoryState::Unknown(format!("rejected: {err}")),
                configured_model_installed: false,
                configured_model_resident: false,
            };
        }
    };

    let pinned_resolve = match resolve_loopback_addrs(&valid_endpoint) {
        Ok(resolved) => resolved,
        Err(err) => {
            return LocalIntelligenceReport {
                provider_configured: true,
                provider_kind,
                endpoint: None,
                endpoint_status: EndpointStatus::RejectedConfiguration(err.clone()),
                configured_model,
                provider_reachable: false,
                reachability_detail: format!("rejected configuration: {err}"),
                tags_status: format!("rejected: {err}"),
                ps_status: format!("rejected: {err}"),
                installed_models: InventoryState::Unknown(format!("rejected: {err}")),
                resident_models: InventoryState::Unknown(format!("rejected: {err}")),
                configured_model_installed: false,
                configured_model_resident: false,
            };
        }
    };

    let mut builder = reqwest::blocking::Client::builder()
        .timeout(PROBE_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy();
    if let Some((domain, addrs)) = pinned_resolve {
        builder = builder.resolve_to_addrs(&domain, &addrs);
    }

    let client = match builder.build() {
        Ok(c) => c,
        Err(err) => {
            let reason = format!("Failed to build HTTP client: {err}");
            return LocalIntelligenceReport {
                provider_configured: true,
                provider_kind,
                endpoint: Some(valid_endpoint),
                endpoint_status: EndpointStatus::ClientError(reason.clone()),
                configured_model,
                provider_reachable: false,
                reachability_detail: reason,
                tags_status: format!("client_error: {err}"),
                ps_status: format!("client_error: {err}"),
                installed_models: InventoryState::Unknown(format!("client_error: {err}")),
                resident_models: InventoryState::Unknown(format!("client_error: {err}")),
                configured_model_installed: false,
                configured_model_resident: false,
            };
        }
    };

    inspect_validated_endpoint(&client, &valid_endpoint, &provider_kind, &configured_model)
}

pub fn inspect_validated_endpoint(
    client: &reqwest::blocking::Client,
    base_url: &str,
    provider_kind: &str,
    configured_model: &str,
) -> LocalIntelligenceReport {
    let base = base_url.trim_end_matches('/');

    // 1. Probe /api/tags (installed models) independently
    let tags_url = format!("{base}/api/tags");
    let (tags_res, mut tags_status, tags_reachable) =
        fetch_bounded_json_detailed::<OllamaTagsResponse>(client, &tags_url);

    let installed_models = match tags_res {
        Ok(tags) => {
            let mut valid = Vec::with_capacity(tags.models.len());
            let mut schema_err: Option<&'static str> = None;
            for m in tags.models {
                match extract_valid_model_name(m.name.as_deref(), m.model.as_deref()) {
                    Ok(name) => valid.push(InstalledModelInfo {
                        name,
                        size_bytes: m.size,
                        modified_at: m.modified_at,
                    }),
                    Err(err) => {
                        schema_err = Some(err);
                        break;
                    }
                }
            }
            if let Some(err) = schema_err {
                tags_status = err.to_string();
                InventoryState::Unknown(err.to_string())
            } else if valid.is_empty() {
                InventoryState::Absent
            } else {
                InventoryState::Present(valid)
            }
        }
        Err(err) => InventoryState::Unknown(err),
    };

    // 2. Probe /api/ps (resident models in memory/VRAM) independently
    let ps_url = format!("{base}/api/ps");
    let (ps_res, mut ps_status, ps_reachable) =
        fetch_bounded_json_detailed::<OllamaPsResponse>(client, &ps_url);

    let resident_models = match ps_res {
        Ok(ps) => {
            let mut valid = Vec::with_capacity(ps.models.len());
            let mut schema_err: Option<&'static str> = None;
            for m in ps.models {
                match extract_valid_model_name(m.name.as_deref(), m.model.as_deref()) {
                    Ok(name) => valid.push(ResidentModelInfo {
                        name,
                        size_bytes: m.size,
                        size_vram_bytes: m.size_vram,
                    }),
                    Err(err) => {
                        schema_err = Some(err);
                        break;
                    }
                }
            }
            if let Some(err) = schema_err {
                ps_status = err.to_string();
                InventoryState::Unknown(err.to_string())
            } else if valid.is_empty() {
                InventoryState::Absent
            } else {
                InventoryState::Present(valid)
            }
        }
        Err(err) => InventoryState::Unknown(err),
    };

    let provider_reachable = tags_reachable || ps_reachable;
    let (endpoint_status, reachability_detail) = if !provider_reachable {
        let reason = if tags_status == ps_status {
            tags_status.clone()
        } else {
            format!("/api/tags: {tags_status}; /api/ps: {ps_status}")
        };
        (EndpointStatus::UnreachableTransport(reason.clone()), reason)
    } else if tags_status == "ok" && ps_status == "ok" {
        (
            EndpointStatus::Reachable,
            format!("Reachable at {}", sanitize_endpoint_display(base_url)),
        )
    } else {
        let summary = format!("/api/tags: {tags_status}; /api/ps: {ps_status}");
        (
            EndpointStatus::ReachableWithErrors(summary.clone()),
            format!(
                "Reachable at {} ({summary})",
                sanitize_endpoint_display(base_url)
            ),
        )
    };

    let configured_model_installed = match &installed_models {
        InventoryState::Present(models) => models
            .iter()
            .any(|m| exact_model_match(&m.name, configured_model)),
        _ => false,
    };

    let configured_model_resident = match &resident_models {
        InventoryState::Present(models) => models
            .iter()
            .any(|m| exact_model_match(&m.name, configured_model)),
        _ => false,
    };

    LocalIntelligenceReport {
        provider_configured: true,
        provider_kind: provider_kind.to_string(),
        endpoint: Some(base_url.to_string()),
        endpoint_status,
        configured_model: configured_model.to_string(),
        provider_reachable,
        reachability_detail,
        tags_status,
        ps_status,
        installed_models,
        resident_models,
        configured_model_installed,
        configured_model_resident,
    }
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes == 0 {
        return "0 B".to_string();
    }
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;

    if bytes >= GIB {
        format!("{:.2} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

impl LocalIntelligenceReport {
    pub fn render(&self) -> String {
        let mut out =
            String::from("LOCAL INTELLIGENCE STATUS\n=========================================\n");
        if self.provider_kind == "mock" {
            out.push_str(
                "Configured Provider: mock [SYNTHETIC TEST FIXTURE - NOT LIVE INFERENCE]\n",
            );
        } else {
            out.push_str(&format!("Configured Provider: {}\n", self.provider_kind));
        }

        let endpoint_line = match &self.endpoint_status {
            EndpointStatus::SyntheticFixture => "none (in-process synthetic fixture)".to_string(),
            EndpointStatus::RejectedConfiguration(_) => "[rejected / redacted]".to_string(),
            EndpointStatus::Unregistered | EndpointStatus::MissingEndpoint => "none".to_string(),
            _ => self
                .endpoint
                .as_deref()
                .map(sanitize_endpoint_display)
                .unwrap_or_else(|| "none".to_string()),
        };
        out.push_str(&format!("Endpoint:            {endpoint_line}\n"));
        out.push_str(&format!("Configured Model:    {}\n", self.configured_model));
        out.push_str(&format!(
            "Provider Reachable:  {} ({})\n\n",
            if self.provider_reachable { "yes" } else { "no" },
            self.reachability_detail
        ));

        out.push_str(
            "INSTALLED LOCAL MODELS (/api/tags):\n-----------------------------------------\n",
        );
        match &self.installed_models {
            InventoryState::Present(models) => {
                for m in models {
                    let status_tag = if exact_model_match(&m.name, &self.configured_model) {
                        " [CONFIGURED]"
                    } else {
                        ""
                    };
                    out.push_str(&format!(
                        "  - {:<28} size: {:>10}{}\n",
                        m.name,
                        format_bytes(m.size_bytes),
                        status_tag
                    ));
                }
            }
            InventoryState::Absent => {
                out.push_str("  (0 models installed in local provider storage [verified empty])\n");
            }
            InventoryState::Unknown(err) => {
                out.push_str(&format!("  (unknown / unavailable: {err})\n"));
            }
        }

        out.push_str(
            "\nLOADED / RESIDENT MODELS (/api/ps):\n-----------------------------------------\n",
        );
        match &self.resident_models {
            InventoryState::Present(models) => {
                for m in models {
                    let vram_str = if m.size_vram_bytes > 0 {
                        format!(" (VRAM: {})", format_bytes(m.size_vram_bytes))
                    } else {
                        " (RAM only)".to_string()
                    };
                    let status_tag = if exact_model_match(&m.name, &self.configured_model) {
                        " [CONFIGURED]"
                    } else {
                        ""
                    };
                    out.push_str(&format!(
                        "  - {:<28} resident: {}{}{}\n",
                        m.name,
                        format_bytes(m.size_bytes),
                        vram_str,
                        status_tag
                    ));
                }
            }
            InventoryState::Absent => {
                out.push_str("  (0 models currently resident in VRAM/memory [verified empty])\n");
            }
            InventoryState::Unknown(err) => {
                out.push_str(&format!("  (unknown / unavailable: {err})\n"));
            }
        }

        out.push_str("\nINFERENCE READINESS & SAFETY DISPOSITION:\n-----------------------------------------\n");
        match &self.endpoint_status {
            EndpointStatus::RejectedConfiguration(reason) => {
                out.push_str(&format!(
                    "  Status: REJECTED CONFIGURATION - Endpoint rejected by local loopback security policy ({reason}). No network probe was sent.\n"
                ));
            }
            EndpointStatus::Unregistered => {
                out.push_str(
                    "  Status: NO PROVIDER CONFIGURED - No AI provider service is registered in runtime.\n",
                );
            }
            EndpointStatus::MissingEndpoint => {
                out.push_str(
                    "  Status: MISCONFIGURED - No endpoint URL configured for provider.\n",
                );
            }
            EndpointStatus::ClientError(reason) => {
                out.push_str(&format!(
                    "  Status: CLIENT ERROR - Failed to construct local HTTP probe client ({reason}).\n"
                ));
            }
            EndpointStatus::UnreachableTransport(reason) => {
                out.push_str(&format!(
                    "  Status: UNREACHABLE TRANSPORT - Local AI provider daemon could not be reached ({reason}).\n"
                ));
                out.push_str(
                    "  Action: Start Ollama service (`systemctl start ollama` or `ollama serve`) to enable local neural inference.\n",
                );
            }
            EndpointStatus::SyntheticFixture => {
                out.push_str("  Status: SYNTHETIC TEST FIXTURE ACTIVE - In-process mock AI provider is active for deterministic testing. Not a live local inference daemon.\n");
                out.push_str("  Notice: Synthetic fixture does not perform neural inference.\n");
            }
            EndpointStatus::Reachable | EndpointStatus::ReachableWithErrors(_) => {
                match (&self.installed_models, &self.resident_models) {
                    (InventoryState::Present(installed), InventoryState::Present(resident)) => {
                        let is_resident = resident
                            .iter()
                            .any(|m| exact_model_match(&m.name, &self.configured_model));
                        let is_installed = installed
                            .iter()
                            .any(|m| exact_model_match(&m.name, &self.configured_model));
                        if is_resident {
                            out.push_str(&format!(
                                "  Status: RESIDENT IN MEMORY - Configured model '{}' is resident in memory/VRAM (inference unverified - requires explicit generation probe under runtime execution constraints).\n",
                                self.configured_model
                            ));
                        } else if is_installed {
                            out.push_str(&format!(
                                "  Status: INSTALLED (COLD) - Configured model '{}' is present on disk but not resident in memory/VRAM.\n",
                                self.configured_model
                            ));
                        } else {
                            out.push_str(&format!(
                                "  Status: NOT INSTALLED - Configured model '{}' is not present in local provider storage.\n",
                                self.configured_model
                            ));
                            out.push_str(&format!(
                                "  Action: Run `ollama pull {}` to download the configured model.\n",
                                self.configured_model
                            ));
                        }
                    }
                    (InventoryState::Present(installed), InventoryState::Absent) => {
                        let is_installed = installed
                            .iter()
                            .any(|m| exact_model_match(&m.name, &self.configured_model));
                        if is_installed {
                            out.push_str(&format!(
                                "  Status: INSTALLED (COLD) - Configured model '{}' is present on disk but not resident in memory/VRAM (0 models resident).\n",
                                self.configured_model
                            ));
                        } else {
                            out.push_str(&format!(
                                "  Status: NOT INSTALLED - Configured model '{}' is not present in local provider storage.\n",
                                self.configured_model
                            ));
                            out.push_str(&format!(
                                "  Action: Run `ollama pull {}` to download the configured model.\n",
                                self.configured_model
                            ));
                        }
                    }
                    (InventoryState::Present(installed), InventoryState::Unknown(ps_reason)) => {
                        let is_installed = installed
                            .iter()
                            .any(|m| exact_model_match(&m.name, &self.configured_model));
                        if is_installed {
                            out.push_str(&format!(
                                "  Status: INSTALLED (RESIDENCY UNKNOWN) - Configured model '{}' is present on disk, but residency state in memory/VRAM could not be verified ({ps_reason}).\n",
                                self.configured_model
                            ));
                        } else {
                            out.push_str(&format!(
                                "  Status: NOT INSTALLED (RESIDENCY UNKNOWN) - Configured model '{}' is not present in local provider storage; /api/ps could not be verified ({ps_reason}).\n",
                                self.configured_model
                            ));
                        }
                    }
                    (InventoryState::Absent, InventoryState::Present(resident)) => {
                        let is_resident = resident
                            .iter()
                            .any(|m| exact_model_match(&m.name, &self.configured_model));
                        if is_resident {
                            out.push_str(&format!(
                                "  Status: RESIDENT IN MEMORY (ABSENT FROM /api/tags) - Configured model '{}' is resident in memory/VRAM but absent from /api/tags (inference unverified).\n",
                                self.configured_model
                            ));
                        } else {
                            out.push_str(&format!(
                                "  Status: NOT INSTALLED - 0 models installed in /api/tags (configured model '{}' absent).\n",
                                self.configured_model
                            ));
                            out.push_str(&format!(
                                "  Action: Run `ollama pull {}` to download the configured model.\n",
                                self.configured_model
                            ));
                        }
                    }
                    (InventoryState::Absent, InventoryState::Absent) => {
                        out.push_str(&format!(
                            "  Status: NOT INSTALLED - 0 models installed in local provider storage and 0 models resident (configured model '{}' absent).\n",
                            self.configured_model
                        ));
                        out.push_str(&format!(
                            "  Action: Run `ollama pull {}` to download the configured model.\n",
                            self.configured_model
                        ));
                    }
                    (InventoryState::Absent, InventoryState::Unknown(ps_reason)) => {
                        out.push_str(&format!(
                            "  Status: NOT INSTALLED (RESIDENCY UNKNOWN) - 0 models installed in /api/tags (configured model '{}' absent); /api/ps could not be verified ({ps_reason}).\n",
                            self.configured_model
                        ));
                    }
                    (InventoryState::Unknown(tags_reason), InventoryState::Present(resident)) => {
                        let is_resident = resident
                            .iter()
                            .any(|m| exact_model_match(&m.name, &self.configured_model));
                        if is_resident {
                            out.push_str(&format!(
                                "  Status: RESIDENT IN MEMORY (INSTALLATION INVENTORY UNKNOWN) - Configured model '{}' is resident in memory/VRAM (inference unverified), while /api/tags could not be verified ({tags_reason}).\n",
                                self.configured_model
                            ));
                        } else {
                            out.push_str(&format!(
                                "  Status: INSTALLATION UNKNOWN - Could not verify installed models ({tags_reason}); configured model '{}' is not among resident models.\n",
                                self.configured_model
                            ));
                        }
                    }
                    (InventoryState::Unknown(tags_reason), InventoryState::Absent) => {
                        out.push_str(&format!(
                            "  Status: INSTALLATION UNKNOWN - Could not verify installed models ({tags_reason}); 0 models currently resident in /api/ps.\n"
                        ));
                    }
                    (InventoryState::Unknown(tags_reason), InventoryState::Unknown(ps_reason)) => {
                        out.push_str(&format!(
                            "  Status: INVENTORY UNKNOWN - Could not verify installed or resident models (/api/tags: {tags_reason}; /api/ps: {ps_reason}).\n"
                        ));
                    }
                }
            }
        }

        out.push_str("  Principle: Installed model != inference-ready. Resident model != verified inference. Model auto-download, load, and generation during informational inspection are strictly prohibited.\n\n");

        out.push_str(
            "DETERMINISTIC OFFLINE CAPABILITIES:\n-----------------------------------------\n",
        );
        out.push_str("  Deterministic offline operations (rule-based intent routing, registered read operations,\n");
        out.push_str("  hardware profile inspection, project memory, StateMemory diagnostics, containment checks)\n");
        out.push_str(
            "  function independently of local AI model reachability or installation status.\n",
        );
        out.push_str("=========================================\n");

        out
    }
}
