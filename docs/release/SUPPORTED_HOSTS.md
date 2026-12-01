# Source-preview host scope

The reviewed development target is Linux x86-64 with Rust/Cargo 1.93.1 and matching
formatter/Clippy. Previous private executable testing used Ubuntu/Kubuntu-class
hosts with Linux >= 6.8 and glibc >= 2.39; that is bounded engineering evidence,
not a universal platform or new-build certification. No official executable
package is supplied by this source-only preview. New local builds may need their
own compatibility checks. Python 3 and Git support source verification.

Use an ordinary user, trusted parent directories and isolated state/runtime paths.
No privileged worker policy, lingering, system service or optional integration is
required for standalone exploration. Worker execution remains disabled. Doctor
prerequisites do not prove containment execution. The 18 privileged/live-host
tests are not run by the ordinary canonical gate.

The `bear` compilation-database utility may already be installed. Use this
project's exact `./target/release/bear` path; do not shadow it via PATH or install
these service templates. See [quickstart](QUICKSTART.md) and
[limitations](../../docs/KNOWN_LIMITATIONS.md).
