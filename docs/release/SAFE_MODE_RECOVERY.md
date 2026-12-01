# Forced SafeMode recovery for a local source build

Three consecutive unclean boots can force SAFE_MODE and refuse normal startup.
The crash count is finalized on the next boot, not at termination; the first
recovering boot after reset may report one crash. Diagnose the cause first.
This utility is not containment, state repair or worker enablement. Interactive
Ctrl-C is unclean; use exit/EOF. Direct service SIGTERM/SIGINT is orderly when
requests drain.

1. Stop all instances using the exact affected state directory. Confirm the
   recorded executable/PID is gone and no client can activate it. Do not run as
   root, operate on unrelated live state, or ignore conflicting legacy/current
   environment variables. Trust the user and parent directory namespace; these
   checks are not protection against arbitrary concurrent same-UID mutation.
2. From your source checkout, inspect the exact affected disposable state:

   ```sh
   # Directory: your B.E.A.R. source checkout
   cd /path/to/bear-source
   state="/absolute/path/to/affected-disposable-state"
   BEAR_STATE_DIR="$state" BEAR_AI_PROVIDER=none ./target/release/bear --recovery-status
   python3 tools/recover_safe_mode.py --state-root "$state"
   ```

   The utility requires persisted unclean SAFE_MODE at the three-crash threshold.
   It refuses configured SafeMode, invalid records, symlinks, untrusted paths
   and a held ownership lock. A missing configuration means the runtime default,
   not configured SafeMode. Inspection does not change the boot record.
3. After reviewing diagnostics and preserving evidence, explicitly choose a retry:

   ```sh
   # Directory: the same source checkout and terminal, with the inspected state variable
   cd /path/to/bear-source
   python3 tools/recover_safe_mode.py --state-root "$state" --confirm-reset
   ```

   A private byte-identical `runtime_state.before-recovery.<id>.json` backup is
   durably stored before atomic replacement. Only `consecutive_crashes` changes
   to zero; `clean_shutdown=false` and `recovery_mode=SAFE_MODE` remain historical
   evidence until boot. Retain backup/hashes. On write/sync error, inspect both
   files before retrying because replacement may have committed.
4. With the same isolated environment, boot with AI disabled, inspect recovery
   status, and exit cleanly. Expect RECOVERING at first and then NORMAL, zero
   crashes and clean shutdown after orderly exit. On failure, investigate rather
   than repeatedly clearing the counter. Never edit/delete other state to pass.

No service installation is part of this source-only guide. For separately
approved installed-service tests, stop the verified socket/service and preserve
existing systemd rate-limit policy. Rapid repeated crashes may exhaust its
interval/burst. Preserve that failed request and journal, wait beyond the native
window, then retry without `reset-failed`, overrides or weaker SAFE_MODE criteria.
The preceding bounded engineering test used a 10-second/burst-5 policy and an
11-second wait; inspect the actual unit rather than assuming those values.

This utility does not remove stale sockets, restart services, change configuration,
capability grants, project memory or worker gates. Stale socket cleanup requires
independent identity inspection as described in the quickstart.
