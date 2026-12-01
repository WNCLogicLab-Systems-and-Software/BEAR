pub mod build_identity;
pub mod framing;
pub mod protocol;
pub mod request_handler;
pub mod runtime_host;
pub mod server;
pub mod systemd_activation;
pub mod unix_server;
pub mod user_action;
pub mod user_action_adapter;
pub mod user_action_protocol;

#[cfg(test)]
mod framing_tests;

#[cfg(test)]
mod protocol_tests;

#[cfg(test)]
mod systemd_activation_tests;

#[cfg(test)]
mod systemd_unit_tests;

#[cfg(test)]
mod unix_server_tests;

#[cfg(test)]
mod request_handler_tests;

#[cfg(test)]
mod runtime_host_tests;

#[cfg(test)]
mod server_tests;

#[cfg(test)]
mod build_identity_tests;

#[cfg(test)]
mod user_action_protocol_tests;

#[cfg(test)]
mod user_action_boundary_tests;

#[cfg(test)]
mod user_action_server_tests;

#[cfg(test)]
mod task3b_disposable_integration_tests;

#[cfg(test)]
mod window_focus_protocol_tests;

#[cfg(test)]
mod window_focus_boundary_tests;

#[cfg(test)]
mod window_focus_provenance_tests;

#[cfg(test)]
mod window_focus_server_tests;

#[cfg(test)]
mod performance_qualification_tests;
