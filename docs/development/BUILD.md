# Build and verify the source preview

The qualification toolchain is Rust/Cargo **1.93.1**, edition 2024, with matching
rustfmt and Clippy, plus Python 3 and Git on Linux x86-64. Newer toolchains may
work but are not substitutes for these qualification results. Review dependency
terms before redistributing builds; no dependency sources or compiler runtime
are shipped here. No paid tools, company formation or commercial service is a
prerequisite for reading, building or using the source as permitted by LICENSE.

From your independently obtained source directory, populate the locked dependency
cache once if needed, then run the canonical checks and local build:

```sh
# Directory: your B.E.A.R. source checkout
cd /path/to/bear-source
cargo fetch --locked
bash tools/verify_repository.sh --offline --clippy
cargo build --locked --offline --release --bin bear --bin bear-capsule-init
./target/release/bear --version
```

The runner requires a clean Git checkout. A source tarball has no `.git`; create
a fresh local repository from its approved files for verification, using your own
local Git identity. Never copy private development history into a public export.
The verifier includes formatting, all-target checks, Rust tests, Clippy and five
Python groups. Existing warnings stay visible. The 18 privileged/live-host tests
remain ignored; do not add `--ignored` without separate authorized host setup.

This guide does not run packaging or install executables, services or policies.
Invoke `./target/release/bear` explicitly and preserve `bear-capsule-init` beside
it. Never add the build directory to PATH or install it as a global `bear`.
The [quickstart](../release/QUICKSTART.md) uses isolated state and no AI provider.

The compile-time production input
`tests/operator/prompts/bjarki.operator.v1.system.txt` is required despite its
tests/ path. Keep all source fixtures/security policy inputs and upstream notices.
Local build success is not privileged containment, VM acceptance of new bytes,
live inference or production qualification. Future executable redistribution
requires its own exact-artifact rights and qualification review.
