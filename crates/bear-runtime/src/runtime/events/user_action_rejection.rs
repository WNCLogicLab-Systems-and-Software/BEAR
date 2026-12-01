/// Never preserve arbitrary request text as a provenance action.
pub(crate) fn canonical_user_action(action: &str) -> &'static str {
    match action {
        "application.launch" => "application.launch",
        "window.focus" => "window.focus",
        _ => "unsupported",
    }
}

/// Finite stable pre-effect boundary codes, shared by the journal, mapper,
/// and wire codec. Launch failures occur after an effect attempt and are excluded.
/// Unknown strings are omitted rather than copied into provenance.
pub(crate) fn user_action_rejection_reason(reason: &str) -> Option<&'static str> {
    [
        "boottime_unavailable",
        "stale_request",
        "future_request",
        "request_predates_process",
        "replayed_request",
        "invalid_user_intent",
        "requester_identity_unavailable",
        "requester_policy_unconfigured",
        "requester_not_trusted",
        "application_adapter_unavailable",
        "application_adapter_malformed",
        "application_adapter_failed",
        "application_id_mismatch",
        "application_ineligible",
        "stale_target",
        "window_id_mismatch",
        "window_ineligible",
        "context_change_required",
        "context_changed_unexpectedly",
        "window_adapter_unavailable",
        "window_adapter_malformed",
        "window_adapter_failed",
        "operation_invariant_failed",
    ]
    .into_iter()
    .find(|code| *code == reason)
}
