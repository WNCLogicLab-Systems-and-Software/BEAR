use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::Stdio;
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::json;

use super::user_action::{
    ApplicationLaunchAdapter, AuthorizedApplicationLaunch, AuthorizedWindowFocus,
    ResolvedApplication, ResolvedWindow, UserActionAdapterError, WindowFocusEffect,
    WindowFocusResolver,
};

const ADAPTER_RELATIVE_PATH: &str = ".local/libexec/bjarki/bjarki-kde-launch-adapter";
const ADAPTER_REQUEST_SCHEMA: &str = "bjarki.kde.launch_adapter.request.v1";
const ADAPTER_RESPONSE_SCHEMA: &str = "bjarki.kde.launch_adapter.response.v1";
const MAX_ADAPTER_FRAME_BYTES: usize = 4 * 1024;
const ADAPTER_TIMEOUT: Duration = Duration::from_secs(2);

pub struct BjarkiKdeApplicationLaunchAdapter;

impl BjarkiKdeApplicationLaunchAdapter {
    pub const fn new() -> Self {
        Self
    }

    fn helper_path(&self) -> Result<PathBuf, UserActionAdapterError> {
        let home: OsString = std::env::var_os("HOME").ok_or(UserActionAdapterError::Unavailable)?;
        Ok(helper_path_from_home(home))
    }

    fn exchange(
        &self,
        request: serde_json::Value,
    ) -> Result<AdapterResponse, UserActionAdapterError> {
        let mut encoded =
            serde_json::to_vec(&request).map_err(|_| UserActionAdapterError::Malformed)?;
        encoded.push(b'\n');
        if encoded.len() > MAX_ADAPTER_FRAME_BYTES {
            return Err(UserActionAdapterError::Malformed);
        }

        let helper_path = self.helper_path()?;
        let mut child = std::process::Command::new(helper_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| UserActionAdapterError::Unavailable)?;

        let Some(mut stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(UserActionAdapterError::Failed);
        };
        if stdin.write_all(&encoded).is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(UserActionAdapterError::Failed);
        }
        drop(stdin);

        let deadline = Instant::now() + ADAPTER_TIMEOUT;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(UserActionAdapterError::Unavailable);
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(UserActionAdapterError::Failed);
                }
            }
        };

        if !status.success() {
            return Err(UserActionAdapterError::Failed);
        }

        let Some(stdout) = child.stdout.take() else {
            return Err(UserActionAdapterError::Failed);
        };
        let mut response_bytes = Vec::new();
        stdout
            .take((MAX_ADAPTER_FRAME_BYTES + 1) as u64)
            .read_to_end(&mut response_bytes)
            .map_err(|_| UserActionAdapterError::Failed)?;

        if response_bytes.is_empty() || response_bytes.len() > MAX_ADAPTER_FRAME_BYTES {
            return Err(UserActionAdapterError::Malformed);
        }

        let response: AdapterResponse = serde_json::from_slice(&response_bytes)
            .map_err(|_| UserActionAdapterError::Malformed)?;
        if response.schema != ADAPTER_RESPONSE_SCHEMA {
            return Err(UserActionAdapterError::Malformed);
        }
        Ok(response)
    }
}

impl Default for BjarkiKdeApplicationLaunchAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl ApplicationLaunchAdapter for BjarkiKdeApplicationLaunchAdapter {
    fn resolve_current(
        &self,
        human_target: &str,
    ) -> Result<ResolvedApplication, UserActionAdapterError> {
        let response = self.exchange(json!({
            "schema": ADAPTER_REQUEST_SCHEMA,
            "operation": "resolve",
            "human_target": human_target,
        }))?;

        if response.operation != "resolve" {
            return Err(UserActionAdapterError::Malformed);
        }

        match response.status.as_str() {
            "resolved" => {
                if response.error.is_some() {
                    return Err(UserActionAdapterError::Malformed);
                }
                let application_id = response
                    .application_id
                    .filter(|value| !value.is_empty())
                    .ok_or(UserActionAdapterError::Malformed)?;
                Ok(ResolvedApplication {
                    application_id,
                    eligible: response.eligible,
                })
            }
            "ambiguous" | "not_found" => Err(UserActionAdapterError::Failed),
            _ => Err(UserActionAdapterError::Malformed),
        }
    }

    fn launch(&self, action: &AuthorizedApplicationLaunch) -> Result<(), UserActionAdapterError> {
        let response = self.exchange(json!({
            "schema": ADAPTER_REQUEST_SCHEMA,
            "operation": "launch",
            "application_id": action.application_id,
        }))?;

        if response.operation != "launch" {
            return Err(UserActionAdapterError::Malformed);
        }

        if response.status != "ok" {
            return Err(UserActionAdapterError::Failed);
        }
        if response.error.is_some()
            || !response.eligible
            || response.application_id.as_deref() != Some(action.application_id.as_str())
        {
            return Err(UserActionAdapterError::Malformed);
        }

        Ok(())
    }
}

fn helper_path_from_home(home: OsString) -> PathBuf {
    PathBuf::from(home).join(ADAPTER_RELATIVE_PATH)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdapterResponse {
    schema: String,
    operation: String,
    status: String,
    eligible: bool,
    #[serde(default)]
    application_id: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

const WINDOW_ADAPTER_RELATIVE_PATH: &str = ".local/libexec/bjarki/bjarki-kde-window-adapter";
const WINDOW_ADAPTER_REQUEST_SCHEMA: &str = "bjarki.kde.window_adapter.request.v1";
const WINDOW_ADAPTER_RESPONSE_SCHEMA: &str = "bjarki.kde.window_adapter.response.v1";

pub struct BjarkiKdeWindowFocusAdapter;

impl BjarkiKdeWindowFocusAdapter {
    pub const fn new() -> Self {
        Self
    }

    fn helper_path(&self) -> Result<PathBuf, UserActionAdapterError> {
        let home: OsString = std::env::var_os("HOME").ok_or(UserActionAdapterError::Unavailable)?;
        Ok(window_helper_path_from_home(home))
    }

    fn exchange(
        &self,
        request: serde_json::Value,
    ) -> Result<WindowAdapterResponse, UserActionAdapterError> {
        let mut encoded =
            serde_json::to_vec(&request).map_err(|_| UserActionAdapterError::Malformed)?;
        encoded.push(b'\n');
        if encoded.len() > MAX_ADAPTER_FRAME_BYTES {
            return Err(UserActionAdapterError::Malformed);
        }

        let helper_path = self.helper_path()?;
        let mut child = std::process::Command::new(helper_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| UserActionAdapterError::Unavailable)?;

        let Some(mut stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(UserActionAdapterError::Failed);
        };
        if stdin.write_all(&encoded).is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(UserActionAdapterError::Failed);
        }
        drop(stdin);

        let deadline = Instant::now() + ADAPTER_TIMEOUT;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(UserActionAdapterError::Unavailable);
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(UserActionAdapterError::Failed);
                }
            }
        };

        if !status.success() {
            return Err(UserActionAdapterError::Failed);
        }

        let Some(stdout) = child.stdout.take() else {
            return Err(UserActionAdapterError::Failed);
        };
        let mut response_bytes = Vec::new();
        stdout
            .take((MAX_ADAPTER_FRAME_BYTES + 1) as u64)
            .read_to_end(&mut response_bytes)
            .map_err(|_| UserActionAdapterError::Failed)?;

        if response_bytes.is_empty() || response_bytes.len() > MAX_ADAPTER_FRAME_BYTES {
            return Err(UserActionAdapterError::Malformed);
        }

        let response: WindowAdapterResponse = serde_json::from_slice(&response_bytes)
            .map_err(|_| UserActionAdapterError::Malformed)?;
        if response.schema != WINDOW_ADAPTER_RESPONSE_SCHEMA {
            return Err(UserActionAdapterError::Malformed);
        }
        Ok(response)
    }

    fn resolved_window(
        response: WindowAdapterResponse,
        expected_operation: &str,
    ) -> Result<ResolvedWindow, UserActionAdapterError> {
        if response.operation != expected_operation {
            return Err(UserActionAdapterError::Malformed);
        }

        let expected_status = if expected_operation == "focus" {
            "ok"
        } else {
            "resolved"
        };
        if response.status != expected_status {
            return Err(match response.status.as_str() {
                "not_found" => UserActionAdapterError::NotFound,
                "identity_mismatch" => UserActionAdapterError::IdentityMismatch,
                "ineligible" => UserActionAdapterError::Ineligible,
                "context_change_required" => UserActionAdapterError::ContextChangeRequired,
                "context_changed_unexpectedly" => {
                    UserActionAdapterError::ContextChangedUnexpectedly
                }
                "unavailable" => UserActionAdapterError::Unavailable,
                "malformed" | "invalid_application_id" | "invalid_window_id" => {
                    UserActionAdapterError::Malformed
                }
                _ => UserActionAdapterError::Failed,
            });
        }
        if response.error.is_some() || !response.eligible {
            return Err(UserActionAdapterError::Malformed);
        }

        let application_id = response
            .application_id
            .filter(|value| !value.is_empty())
            .ok_or(UserActionAdapterError::Malformed)?;
        let window_id = response
            .window_id
            .filter(|value| !value.is_empty())
            .ok_or(UserActionAdapterError::Malformed)?;
        let current_activity = response
            .current_activity
            .filter(|value| !value.is_empty())
            .ok_or(UserActionAdapterError::Malformed)?;
        let current_desktop = response
            .current_desktop
            .filter(|value| !value.is_empty())
            .ok_or(UserActionAdapterError::Malformed)?;

        Ok(ResolvedWindow {
            application_id,
            window_id,
            activities: response.activities,
            desktops: response.desktops,
            current_activity,
            current_desktop,
            eligible: response.eligible,
            minimized: response.minimized,
        })
    }
}

impl Default for BjarkiKdeWindowFocusAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowFocusResolver for BjarkiKdeWindowFocusAdapter {
    fn resolve_current(&self, window_id: &str) -> Result<ResolvedWindow, UserActionAdapterError> {
        let response = self.exchange(json!({
            "schema": WINDOW_ADAPTER_REQUEST_SCHEMA,
            "operation": "resolve",
            "window_id": window_id,
        }))?;
        Self::resolved_window(response, "resolve")
    }
}

impl WindowFocusEffect for BjarkiKdeWindowFocusAdapter {
    fn focus(
        &self,
        action: &AuthorizedWindowFocus,
    ) -> Result<ResolvedWindow, UserActionAdapterError> {
        let response = self.exchange(json!({
            "schema": WINDOW_ADAPTER_REQUEST_SCHEMA,
            "operation": "focus",
            "application_id": action.application_id,
            "window_id": action.window_id,
        }))?;
        let resolved = Self::resolved_window(response, "focus")?;
        if resolved.application_id != action.application_id
            || resolved.window_id != action.window_id
        {
            return Err(UserActionAdapterError::Malformed);
        }
        Ok(resolved)
    }
}

fn window_helper_path_from_home(home: OsString) -> PathBuf {
    PathBuf::from(home).join(WINDOW_ADAPTER_RELATIVE_PATH)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WindowAdapterResponse {
    schema: String,
    operation: String,
    status: String,
    eligible: bool,
    #[serde(default)]
    application_id: Option<String>,
    #[serde(default)]
    window_id: Option<String>,
    #[serde(default)]
    activities: Vec<String>,
    #[serde(default)]
    desktops: Vec<String>,
    #[serde(default)]
    current_activity: Option<String>,
    #[serde(default)]
    current_desktop: Option<String>,
    #[serde(default)]
    minimized: bool,
    #[serde(default)]
    error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_helper_path_is_user_local_and_not_request_controlled() {
        assert_eq!(
            helper_path_from_home(OsString::from("/tmp/task3b-home")),
            PathBuf::from("/tmp/task3b-home/.local/libexec/bjarki/bjarki-kde-launch-adapter")
        );
    }

    #[test]
    fn window_adapter_path_is_fixed_user_local_and_not_request_controlled() {
        assert_eq!(
            window_helper_path_from_home(OsString::from("/tmp/task4-home")),
            PathBuf::from("/tmp/task4-home/.local/libexec/bjarki/bjarki-kde-window-adapter")
        );
    }

    #[test]
    fn window_adapter_response_rejects_unknown_fields() {
        let raw = br#"{
            "schema":"bjarki.kde.window_adapter.response.v1",
            "operation":"resolve",
            "status":"resolved",
            "eligible":true,
            "application_id":"org.kde.konsole",
            "window_id":"cf28613a-cb0d-4d68-80bb-03111dfc1437",
            "activities":["a"],
            "desktops":["d"],
            "current_activity":"a",
            "current_desktop":"d",
            "minimized":false,
            "extra":"rejected"
        }"#;
        assert!(serde_json::from_slice::<WindowAdapterResponse>(raw).is_err());
    }

    #[test]
    fn adapter_response_rejects_unknown_fields() {
        let raw = br#"{
            "schema":"bjarki.kde.launch_adapter.response.v1",
            "operation":"resolve",
            "status":"resolved",
            "eligible":true,
            "application_id":"org.kde.dolphin",
            "extra":"rejected"
        }"#;
        assert!(serde_json::from_slice::<AdapterResponse>(raw).is_err());
    }
}
