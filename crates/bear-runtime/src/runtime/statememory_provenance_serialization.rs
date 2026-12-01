use serde_json::{Map, Value, json};

use super::super::RuntimeError;
use super::super::statememory_protocol::{
    BearProvenanceDetails, BearProvenanceEvent, MAX_BEAR_PROVENANCE_BYTES, MAX_REASON_CODE_BYTES,
    MAX_SUBJECT_BYTES, MAX_TEXT_BYTES,
};

pub fn serialize_bear_provenance(event: &BearProvenanceEvent) -> Result<Vec<u8>, RuntimeError> {
    validate_common(event)?;
    let (expected_category, expected_type, details) = serialize_details(&event.details)?;
    if let BearProvenanceDetails::UserActionRejected { action, .. } = &event.details {
        if event.subject != *action {
            return Err(invalid("invalid_detail_value"));
        }
    }

    if event.category != expected_category {
        return Err(invalid("invalid_bear_category"));
    }
    if event.event_type != expected_type {
        return Err(invalid("unsupported_bear_event_type"));
    }

    let value = json!({
        "protocol": event.protocol,
        "schema_version": event.schema_version,
        "event_id": event.event_id,
        "origin": event.origin,
        "occurred_at": event.occurred_at,
        "category": event.category,
        "event_type": event.event_type,
        "subject": event.subject,
        "details": details,
    });
    let bytes = serde_json::to_vec(&value).map_err(|_| invalid("serialization_failed"))?;
    if bytes.len() > MAX_BEAR_PROVENANCE_BYTES {
        return Err(invalid("bear_provenance_too_large"));
    }
    if bytes.contains(&b'\n') {
        return Err(invalid("invalid_ndjson_frame"));
    }
    Ok(bytes)
}

fn validate_common(event: &BearProvenanceEvent) -> Result<(), RuntimeError> {
    if event.protocol != "bear-provenance" {
        return Err(invalid("invalid_protocol"));
    }
    if event.schema_version != 1 {
        return Err(invalid("incompatible_schema"));
    }
    if event.origin != "bear" {
        return Err(invalid("invalid_origin"));
    }
    bounded(&event.event_id, MAX_TEXT_BYTES, "event_id_too_long")?;
    bounded(&event.category, MAX_TEXT_BYTES, "category_too_long")?;
    bounded(&event.event_type, MAX_TEXT_BYTES, "event_type_too_long")?;
    bounded(&event.subject, MAX_SUBJECT_BYTES, "subject_too_long")?;
    rfc3339(&event.occurred_at)?;
    Ok(())
}

fn serialize_details(
    details: &BearProvenanceDetails,
) -> Result<(&'static str, &'static str, Value), RuntimeError> {
    match details {
        BearProvenanceDetails::UserActionRejected {
            action,
            outcome,
            reason_code,
        } => {
            if crate::runtime::events::canonical_user_action(action) != action
                || crate::runtime::events::user_action_rejection_reason(reason_code).is_none()
                || outcome != "rejected"
            {
                return Err(invalid("invalid_detail_value"));
            }
            Ok((
                "user-action",
                "user_action.rejected",
                json!({
                    "action": action,
                    "outcome": outcome,
                    "reason_code": reason_code,
                }),
            ))
        }
        BearProvenanceDetails::ServiceHealthChanged {
            service,
            previous_status,
            status,
        } => {
            text(service)?;
            text(previous_status)?;
            text(status)?;
            Ok((
                "service-health",
                "service.health_changed",
                json!({
                    "service": service,
                    "previous_status": previous_status,
                    "status": status,
                }),
            ))
        }
        BearProvenanceDetails::ProfileActivated {
            previous_profile,
            profile,
            activation,
            reason_codes,
        } => {
            text(previous_profile)?;
            text(profile)?;
            text(activation)?;
            if reason_codes.len() > 16 {
                return Err(invalid("invalid_detail_value"));
            }
            for reason in reason_codes {
                reason_code(reason)?;
            }
            let mut map = Map::new();
            map.insert("previous_profile".to_string(), json!(previous_profile));
            map.insert("profile".to_string(), json!(profile));
            map.insert("activation".to_string(), json!(activation));
            if !reason_codes.is_empty() {
                map.insert("reason_codes".to_string(), json!(reason_codes));
            }
            Ok(("operating-profile", "profile.activated", Value::Object(map)))
        }
        BearProvenanceDetails::ProfileAutonomyChanged { mode } => {
            text(mode)?;
            Ok((
                "operating-profile",
                "profile.autonomy_changed",
                json!({"mode": mode}),
            ))
        }
        BearProvenanceDetails::ProfileLockChanged {
            locked,
            profile,
            expires_at_unix_seconds,
        } => {
            let mut map = Map::new();
            map.insert("locked".to_string(), json!(locked));
            if let Some(profile) = profile {
                text(profile)?;
                map.insert("profile".to_string(), json!(profile));
            }
            if let Some(expires_at) = expires_at_unix_seconds {
                map.insert("expires_at_unix_seconds".to_string(), json!(expires_at));
            }
            Ok((
                "operating-profile",
                "profile.lock_changed",
                Value::Object(map),
            ))
        }
        BearProvenanceDetails::ResourceBudgetProposed { hardware_changed } => Ok((
            "resource-authority",
            "resource.budget_proposed",
            json!({"hardware_changed": hardware_changed}),
        )),
        BearProvenanceDetails::ResourceBudgetApproved {
            overridden_resources,
        } => Ok((
            "resource-authority",
            "resource.budget_approved",
            json!({"overridden_resources": overridden_resources}),
        )),
        BearProvenanceDetails::ResourceBudgetRejected {
            reason_code: reason,
        } => {
            reason_code(reason)?;
            Ok((
                "resource-authority",
                "resource.budget_rejected",
                json!({"reason_code": reason}),
            ))
        }
        BearProvenanceDetails::ResourceAuthorityChanged {
            resource,
            change,
            value,
        } => {
            text(resource)?;
            text(change)?;
            let mut map = Map::new();
            map.insert("resource".to_string(), json!(resource));
            map.insert("change".to_string(), json!(change));
            if let Some(value) = value {
                map.insert("value".to_string(), json!(value));
            }
            Ok((
                "resource-authority",
                "resource.authority_changed",
                Value::Object(map),
            ))
        }
        BearProvenanceDetails::CapabilityAvailable {
            capability_id,
            name,
            owner,
        } => {
            text(capability_id)?;
            text(name)?;
            text(owner)?;
            Ok((
                "capability",
                "capability.available",
                json!({
                    "capability_id": capability_id,
                    "name": name,
                    "owner": owner,
                }),
            ))
        }
        BearProvenanceDetails::CapabilityApproved {
            requester,
            capability_id,
            grant_id,
        } => {
            text(requester)?;
            text(capability_id)?;
            text(grant_id)?;
            Ok((
                "capability",
                "capability.approved",
                json!({
                    "requester": requester,
                    "capability_id": capability_id,
                    "grant_id": grant_id,
                }),
            ))
        }
        BearProvenanceDetails::CapabilityRevoked {
            requester,
            capability_id,
            grant_id,
        } => {
            text(requester)?;
            text(capability_id)?;
            text(grant_id)?;
            Ok((
                "capability",
                "capability.revoked",
                json!({
                    "requester": requester,
                    "capability_id": capability_id,
                    "grant_id": grant_id,
                }),
            ))
        }
        BearProvenanceDetails::ProjectIdentityApproved { project_id } => {
            text(project_id)?;
            Ok((
                "project",
                "project.identity_approved",
                json!({"project_id": project_id}),
            ))
        }
        BearProvenanceDetails::ProjectMemoryApproved {
            project_id,
            memory_id,
            kind,
        } => {
            text(project_id)?;
            text(memory_id)?;
            text(kind)?;
            Ok((
                "project-memory",
                "project_memory.approved",
                json!({
                    "project_id": project_id,
                    "memory_id": memory_id,
                    "kind": kind,
                }),
            ))
        }
        BearProvenanceDetails::ProjectMemoryRejected { project_id, kind } => {
            text(project_id)?;
            text(kind)?;
            Ok((
                "project-memory",
                "project_memory.rejected",
                json!({"project_id": project_id, "kind": kind}),
            ))
        }
        BearProvenanceDetails::ProjectMemorySuperseded {
            project_id,
            previous_memory_id,
            memory_id,
        } => {
            text(project_id)?;
            text(previous_memory_id)?;
            text(memory_id)?;
            Ok((
                "project-memory",
                "project_memory.superseded",
                json!({
                    "project_id": project_id,
                    "previous_memory_id": previous_memory_id,
                    "memory_id": memory_id,
                }),
            ))
        }
        BearProvenanceDetails::ProjectMemoryForgotten {
            project_id,
            memory_id,
        } => {
            text(project_id)?;
            text(memory_id)?;
            Ok((
                "project-memory",
                "project_memory.forgotten",
                json!({"project_id": project_id, "memory_id": memory_id}),
            ))
        }
        BearProvenanceDetails::ApplicationLaunched {
            application,
            outcome,
            authority,
        } => {
            text(application)?;
            text(outcome)?;
            text(authority)?;
            if !canonical_application_identity(application)
                || outcome != "succeeded"
                || authority != "explicit-user-request"
            {
                return Err(invalid("invalid_detail_value"));
            }
            Ok((
                "user-action",
                "application.launch",
                json!({
                    "application": application,
                    "outcome": outcome,
                    "authority": authority,
                }),
            ))
        }
        BearProvenanceDetails::WindowFocused {
            application,
            window_id,
            outcome,
            authority,
        } => {
            text(application)?;
            text(window_id)?;
            text(outcome)?;
            text(authority)?;
            if !canonical_application_identity(application)
                || !canonical_kwin_window_id(window_id)
                || outcome != "succeeded"
                || authority != "explicit-user-request"
            {
                return Err(invalid("invalid_detail_value"));
            }
            Ok((
                "user-action",
                "window.focus",
                json!({
                    "application": application,
                    "window_id": window_id,
                    "outcome": outcome,
                    "authority": authority,
                }),
            ))
        }
        BearProvenanceDetails::GameLaunched {
            game,
            source,
            app_id,
            outcome,
            authority,
        } => {
            text(game)?;
            text(source)?;
            text(outcome)?;
            text(authority)?;
            if source != "steam"
                || *app_id == 0
                || outcome != "succeeded"
                || authority != "explicit-user-request"
            {
                return Err(invalid("invalid_detail_value"));
            }
            Ok((
                "user-action",
                "game.launch",
                json!({
                    "game": game,
                    "source": source,
                    "app_id": app_id,
                    "outcome": outcome,
                    "authority": authority,
                }),
            ))
        }
    }
}

fn canonical_application_identity(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && trimmed == value
        && trimmed.chars().count() <= 256
        && !trimmed.chars().any(char::is_control)
        && !trimmed.contains('/')
        && !trimmed.contains('\\')
        && !trimmed.contains("://")
        && !trimmed.chars().any(|ch| {
            matches!(ch, ';' | '|' | '&' | '<' | '>') || matches!(u32::from(ch), 0x24 | 0x60)
        })
}

fn canonical_kwin_window_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }

    bytes.iter().enumerate().all(|(index, byte)| match index {
        8 | 13 | 18 | 23 => *byte == b'-',
        _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(byte),
    })
}

fn text(value: &str) -> Result<(), RuntimeError> {
    bounded(value, MAX_TEXT_BYTES, "detail_text_too_long")
}

fn reason_code(value: &str) -> Result<(), RuntimeError> {
    bounded(value, MAX_REASON_CODE_BYTES, "detail_reason_too_long")
}

fn bounded(value: &str, max_bytes: usize, code: &str) -> Result<(), RuntimeError> {
    if value.is_empty() {
        return Err(invalid("empty_required_text"));
    }
    if value.len() > max_bytes {
        return Err(invalid(code));
    }
    Ok(())
}

fn rfc3339(value: &str) -> Result<(), RuntimeError> {
    if !value.is_ascii() || value.len() < 20 {
        return Err(invalid("invalid_occurred_at"));
    }
    let (date, rest) = value
        .split_once('T')
        .ok_or_else(|| invalid("invalid_occurred_at"))?;
    let date_bytes = date.as_bytes();
    if date_bytes.len() != 10
        || date_bytes[4] != b'-'
        || date_bytes[7] != b'-'
        || !date_bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit())
    {
        return Err(invalid("invalid_occurred_at"));
    }
    let has_utc = rest.ends_with('Z');
    let has_offset = rest.len() >= 6
        && matches!(rest.as_bytes()[rest.len() - 6], b'+' | b'-')
        && rest.as_bytes()[rest.len() - 3] == b':';
    if !has_utc && !has_offset {
        return Err(invalid("invalid_occurred_at"));
    }
    let clock = if has_utc {
        &rest[..rest.len() - 1]
    } else {
        &rest[..rest.len() - 6]
    };
    let clock = clock
        .split('.')
        .next()
        .ok_or_else(|| invalid("invalid_occurred_at"))?;
    let parts: Vec<&str> = clock.split(':').collect();
    if parts.len() != 3
        || parts
            .iter()
            .any(|part| part.len() != 2 || !part.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return Err(invalid("invalid_occurred_at"));
    }
    Ok(())
}

fn invalid(code: &str) -> RuntimeError {
    RuntimeError::InvalidConfiguration(format!("statememory_provenance:{code}"))
}
