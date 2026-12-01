# Runtime qualification utilities

The canonical gate runs only the named offline preflight/model-validation test
groups listed in tools/verify_repository.sh. Other phase/session programs here
are historical research/acceptance utilities retained for source and regression
traceability, not ordinary preview installation instructions.

They may require live AI assets, systemd units, AppArmor, ignored tests or explicit
host authorization. Do not run bootstrap_phase24c_apparmor.sh, phase24c_host_acceptance.sh,
phase24d_host_acceptance.sh, secure-session/four-agent live harnesses, or the legacy
reproduction program as routine preview verification. Their availability does not
qualify worker execution, and no such execution is authorized by this export.
