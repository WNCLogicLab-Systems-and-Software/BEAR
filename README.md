# B.E.A.R. — Bounded Execution & Authorization Runtime

*Intelligence with boundaries.*

B.E.A.R. is an authorization-before-execution runtime from WNC LogicLab: an
experimental, source-available developer preview (v0.2.0-dp1-alpha.1) for
Linux. Autonomous worker execution is disabled by a compile-time gate — no
worker is ever launched, and no live process is ever placed inside a capsule.
Production security and live model inference are not certified. This preview
is for developers studying explicit authority boundaries; no production
deployment is offered.

**Source-available developer preview — v0.2.0-dp1-alpha.1.** This distribution
contains source, synthetic fixtures and documentation, with no official
executables, logo images, font files or private development history. It is an
experimental Linux runtime for developers studying explicit authority boundaries.
Autonomous worker execution is disabled by a compile-time gate: worker task
proposal and execution return a permission denial unconditionally, and the
preserved worker implementations exist only as test-only code. The containment
subsystem (Landlock ABI 8, AppArmor enforce-mode attestation, namespaces,
seccomp, cgroup v2, pidfd) is implemented but unreachable from any production
path in this preview — no worker is ever launched, so no live process is ever
placed inside a capsule. Production security and live model inference are not
certified.

*Intelligence proposes. Authority decides. The runtime enforces.* This is an
engineering principle, not a guarantee of containment or autonomous safety.

## Quickstart in 60 seconds

Build first — see the [source-only quickstart](docs/release/QUICKSTART.md) —
then run by exact path:

```sh
./target/release/bear --version
./target/release/bear doctor --json
./target/release/bear
```

Doctor checks prerequisites; it does not verify execution containment. Use
disposable state with `BEAR_AI_PROVIDER=none`; the quickstart has the exact
setup.

## Limitations

Workers are disabled and permission checks fail closed; the containment
subsystem is implemented but unreachable from any production path in this
preview. Doctor checks prerequisites only and does not verify execution
containment. See [preview limitations](docs/KNOWN_LIMITATIONS.md),
[trust boundaries](docs/architecture/BEAR_TRUST_BOUNDARY.md), and
[qualification scope](docs/release/QUALIFICATION.md).

Latest dependency audit: Nov 28, 2026 (cargo-audit 0.23.0). Fresh audit for
this tree outstanding (S2-04).

## Build and explore

Use the [build guide](docs/development/BUILD.md) and
[source-only quickstart](docs/release/QUICKSTART.md). Verification uses Rust/Cargo
1.93.1 with matching rustfmt/Clippy, Python 3 and Git. Local builds need the
locked dependencies; they are not vendored in this source distribution.

Run the local executable by its exact source-relative path,
`./target/release/bear`. Do not install a bare `bear` command, create PATH aliases,
or install user services for this preview. The unrelated
[Bear compilation-database tool](https://github.com/rizsotto/Bear) already uses
`bear`; local exact-path invocation avoids shadowing it. Standalone unit and
packaging templates are development inputs, not public installation instructions.
No system policy, AppArmor profile or optional integration is installed by building.

You can explore deterministic machine/resource commands, persistent local project
context, structured Unix-socket requests and disabled worker boundaries without
an AI account. Optional Ollama discovery and StateMemory integration are not
required for standalone use. Note the runtime's actual default: unless
`BEAR_AI_PROVIDER` is set, the code default provider is Ollama at
`http://localhost:11434` (model `qwen3.5:9b-q4_K_M`, 120 s timeout), so a bare
build attempts loopback Ollama on first use; the documented deployments (the
quickstart and the systemd unit) set `BEAR_AI_PROVIDER=none`, so no provider
connection is attempted there. Use fresh private state; do not attach to live
BJARKI, StateMemory or existing runtime state during experiments.

## Scope and limits

See [preview limitations](docs/KNOWN_LIMITATIONS.md),
[trust boundaries](docs/architecture/BEAR_TRUST_BOUNDARY.md),
[architecture](docs/architecture/ARCHITECTURE.md), and
[qualification scope](docs/release/QUALIFICATION.md).
Doctor checks prerequisites; it does not verify execution containment.
Same-UID interference and trusted filesystem ancestry remain limitations.
Eighteen privileged/live-host tests are ignored and do not count as passing.
No official executable release, production deployment or support SLA is offered.

## License and contact

Project-owned material is source-available under
[PolyForm Noncommercial 1.0.0](LICENSE), not OSI-approved open source.
The license text controls permitted purposes. GitHub's licence detection does
not classify PolyForm Noncommercial 1.0.0, so the repository header shows no
licence; the licence is stated here and in
[licensing scope](LICENSE_STATUS.md). Separate commercial licensing is
available only by a separately agreed grant; see
[commercial licensing](docs/legal/COMMERCIAL_LICENSING.md).
Third-party expression and notices retain their own terms; see [NOTICE](NOTICE),
[third-party notices](THIRD_PARTY_NOTICES.md) and
[dependency records](docs/legal/dependencies/README.md). No upstream endorsement
or blanket relicensing is implied. Logos and font-derived artwork are withheld.
No trademark license is implied by the project copyright license.

External code contribution intake is closed; see [CONTRIBUTING.md](CONTRIBUTING.md).
Support/licensing contact: wnclogiclab@gmail.com.
Report security issues privately using [SECURITY.md](SECURITY.md).
