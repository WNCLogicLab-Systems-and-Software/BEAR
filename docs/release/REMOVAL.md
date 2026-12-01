# Stop a source-only preview and preserve state

This preview installs no executable in PATH, no service and no security policy.
Stop the interactive local build using `exit` or EOF. For a directly launched
service, verify its recorded PID and executable identity, then use SIGTERM and
confirm exit before touching that instance's files. Do not stop/remove any
unrelated `bear` utility, BJARKI integration, user unit or shared profile.

Preserve the exact state directory selected for the experiment, including recovery
backups, until you choose otherwise. Removing a source/build directory does not
require deleting state. State deletion is a separate destructive owner decision:
identify the exact disposable directory, stop its instance and back it up as needed.
Never assume legacy/default/live state is the disposable experiment.

No `systemctl`, global binary removal or AppArmor unload is required by these
source-only instructions. For an earlier installed distribution, use that exact
verified distribution's identity-checked removal procedure rather than this guide.
