# Source-only developer quickstart

Build the runtime first, using [the guide](../development/BUILD.md). No official
binary download or PATH/service installation is part of this source-only
preview. The unrelated Linux compilation-database tool also uses `bear`. Always
invoke this build by its exact path, without aliases, symlinks into PATH or
changes to existing units.

From your source checkout, build before running anything:

```sh
# Directory: your B.E.A.R. source checkout
cd /path/to/bear-source
cargo fetch --locked
bash tools/verify_repository.sh --offline --clippy
cargo build --locked --offline --release --bin bear --bin bear-capsule-init
```

From your source root, create private disposable state and runtime directories:

```sh
# Directory: your B.E.A.R. source checkout
cd /path/to/bear-source
umask 077
preview_root="$(mktemp -d /tmp/bear-source-preview.XXXXXX)"
mkdir -m 700 "$preview_root/state" "$preview_root/runtime"
export BEAR_STATE_DIR="$preview_root/state"
export XDG_RUNTIME_DIR="$preview_root/runtime"
export BEAR_AI_PROVIDER=none
./target/release/bear --version
./target/release/bear doctor --json
./target/release/bear
```

Retain `preview_root` in that terminal to locate your state. Use an ordinary user
on trusted filesystem ancestry; do not change host security to satisfy checks.
Try `help`, `hardware.show`, `resources.status`, `project.set preview-demo`, and
`project.show`. Type `exit` or EOF to stop cleanly. Interactive Ctrl-C is an
unclean shutdown in this preview. Optional integrations may be unavailable.
Doctor exit 0 means its prerequisite checks passed; exit 1 indicates failures,
and exit 2 unverified checks. None certifies worker containment.

For direct Surface experiments, stop the interactive process first and run the
same exact executable with `--service` and the same isolated environment. See
[the synthetic client example](../../examples/README.md). Record its PID; SIGTERM
or SIGINT is orderly for direct service mode. Same-UID namespace mutation is not
excluded by mode 0700. Workers remain disabled and permission checks fail closed.

SIGKILL can leave a stale socket and unclean state; verify the old process and
socket identity before an explicit manual retry. Three unclean boots can force
SAFE_MODE. See [SafeMode recovery](SAFE_MODE_RECOVERY.md); do not discard state or
weaken checks to manufacture a passing result. Existing systemd unit templates
are for separately reviewed integration work only, not installation in this guide.
See [removal scope](REMOVAL.md) and [limitations](../../docs/KNOWN_LIMITATIONS.md).
