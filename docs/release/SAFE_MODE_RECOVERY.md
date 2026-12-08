# Forced SafeMode recovery for a local source build

Three consecutive unclean boots can force SAFE_MODE and refuse normal startup.
The crash count is finalized on the next boot, not at termination; the first
recovering boot after reset may report one crash. Diagnose the cause first.
This utility is not containment, state repair or worker enablement. Interactive
Ctrl-C is unclean; use exit/EOF. Direct service mode installs an
orderly-shutdown handler for SIGTERM/SIGINT; completion depends on requests
draining.

Validation status: the recovery tool's behaviour was validated in isolation with
synthetic state (7/7 checks; record at
`rev2/validation-safemode-2026-12-02.md`). End-to-end recovery with real systemd
units (steps 1 through 5 on a live host, real boots, `--recovery-status`) is NOT
verified. Confirm each step's actual output as you go, and stop on anything
unexpected.

1. Stop all instances using the exact affected state directory. Confirm the
   recorded executable/PID is gone and no client can activate it. If a systemd
   user socket unit is installed for this runtime (`bear.socket`), record the
   enablement and active state of both the socket and the service, and the
   service restart and rate-limit settings, before stopping anything:

   ```sh
   systemctl --user is-enabled bear.socket bear.service
   systemctl --user is-active bear.socket bear.service
   systemctl --user show bear.service -p Restart,RestartSec,StartLimitIntervalSec,StartLimitBurst
   ```

   These queries only report state: read the printed state for each unit, not
   just the exit code. `systemctl is-enabled` exits 0 when a unit is enabled and
   1 when it is disabled; `systemctl is-active` exits 0 when a unit is active
   and 3 when it is inactive. Any other exit code, a 'not found' or 'could not
   be found' result, a failure to connect to the user bus, or any error text
   means STOP AND INVESTIGATE: do not proceed, and do not assume the unit is
   disabled or inactive. A `systemctl show` failure is likewise an error, not a
   state. Record the values; do not change them. If the socket unit exists, stop
   both units and temporarily disable the socket, so socket activation cannot
   restart the runtime mid-recovery:

   ```sh
   systemctl --user stop bear.service bear.socket
   systemctl --user disable bear.socket
   ```

   If no `bear.socket` unit exists, record that and proceed; the check itself is
   the safeguard. Restore the recorded enablement and active state only after
   recovery is complete and the runtime has booted cleanly (step 5). Do not run
   as root, operate on unrelated live state, or ignore conflicting
   legacy/current environment variables. Trust the user and parent directory
   namespace; these checks are not protection against arbitrary concurrent
   same-UID mutation.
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
   status, and exit cleanly:

   ```sh
   # Directory: the same source checkout and terminal, with the inspected state variable
   cd /path/to/bear-source
   BEAR_STATE_DIR="$state" BEAR_AI_PROVIDER=none ./target/release/bear
   ```

   Type `exit` or EOF to stop cleanly, then inspect recovery status again:

   ```sh
   BEAR_STATE_DIR="$state" BEAR_AI_PROVIDER=none ./target/release/bear --recovery-status
   ```

   Use the same isolated runtime directory as the original session; do not point
   the runtime at a live service directory. Expect RECOVERING at first and then
   NORMAL, zero crashes and clean shutdown after orderly exit. On failure,
   investigate rather than repeatedly clearing the counter. Never edit/delete
   other state to pass.

5. Restore the socket and service state recorded in step 1, only after the
   runtime has booted cleanly in step 4, in this order: first the socket
   enablement, then the active state of each unit. If the socket was enabled
   before recovery, re-enable it; if it was disabled (or not installed), leave
   it disabled (or absent). Then start a unit only if it was active before
   recovery; leave it stopped if it was inactive:

   ```sh
   systemctl --user enable bear.socket   # only if it was enabled before recovery
   systemctl --user start bear.socket    # only if it was active before recovery
   systemctl --user start bear.service   # only if it was active before recovery
   ```

   The units are linked: `bear.service` has `Requires=bear.socket`, so starting
   the service also starts the socket. That is why the socket is restored first
   and the service last. Do not start the service before the socket state is
   settled. If the socket was both enabled and active before recovery, `enable
   --now bear.socket` restores both at once. Verify the restored state matches
   the step 1 record:

   ```sh
   systemctl --user is-enabled bear.socket bear.service
   systemctl --user is-active bear.socket bear.service
   ```

   Read the printed state for each unit, not just the exit code: `is-enabled`
   exits 0 when enabled and 1 when disabled; `is-active` exits 0 when active and
   3 when inactive. Any other exit code, a 'not found' result, a failure to
   connect to the user bus, or any error text means STOP AND INVESTIGATE. After
   these queries, any restored state that does not match the step 1 record means
   STOP AND INVESTIGATE: do not retry automatically and do not accept the
   mismatch silently. The one exception is the dependency itself: if the service
   was active but the socket was inactive before recovery, starting the service
   will activate the socket through `Requires=`; note that specific interaction,
   confirm from the journal that the service start caused the socket activation,
   and only then accept it. Every other mismatch is a stop-and-investigate.

   Do not re-enable or start either unit before the clean boot, or activation
   can restart the runtime mid-recovery. Do not change the service restart or
   rate-limit settings.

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
