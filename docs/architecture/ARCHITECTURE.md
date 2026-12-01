# Architecture

The existing Rust package builds `bear` and `bear-capsule-init`. The runtime's
CLI/service layer admits requests, captures authenticated peers and dispatches
through deterministic runtime services. Capability authority, provenance, state,
resource observations and effect adapters remain separate responsibilities.

Surface uses newline-delimited `bear.surface.request.v1` and
`bear.surface.response.v1` over a private Unix socket. A message or model proposal
does not create effect authority. Direct commands are rejected at Surface ingress.
The trusted authority/policy paths and disabled worker boundary remain unchanged.

Persistent state defaults to `$XDG_STATE_HOME/bear` and runtime sockets to
`$XDG_RUNTIME_DIR/bear`. Legacy `WORKBENCH_*`, protocol/security names and explicit
BJARKI integration units are compatibility contracts, not accidental branding.
Optional StateMemory observations and loopback provider discovery do not make
those components authoritative over BEAR effects.

The repository is one workspace/member because runtime and capsule helper share
this qualified implementation. Moving directories does not justify splitting
security boundaries into new crates. See the trust-boundary document for the
supported direct-socket namespace and check/unlink race limitation.
