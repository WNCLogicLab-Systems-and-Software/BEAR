# Developer-preview limitations

- Source only: no official executable release, installation service or production
  support promise is part of this preview. Run a local build by exact path.
- Autonomous workers are disabled by a compile-time gate: worker task proposal
  and execution return a permission denial unconditionally, and the preserved
  worker implementations exist only as test-only code. The containment subsystem
  (Landlock ABI 8, AppArmor enforce-mode attestation, namespaces, seccomp,
  cgroup v2, pidfd) is implemented but unreachable from any production path — no
  capsule is ever launched. Eighteen privileged/live-host tests remain ignored
  and NOT_RUN; source tests are not containment-execution certification.
- Doctor reports prerequisites, including UNVERIFIED where host checks cannot be
  read. Doctor does not verify execution containment. Do not install policy or
  change security just to obtain a green result.
- Direct service orderly shutdown differs from interactive Ctrl-C and SIGKILL.
  Three unclean boots can force SAFE_MODE. Preserve state/backups and use the
  explicit [recovery procedure](release/SAFE_MODE_RECOVERY.md).
- Trusted filesystem ancestry and exclusive user-group assumptions apply. Mode
  0700 does not exclude same-UID mutation. Socket identity cleanup is not a
  universal race-free boundary against arbitrary same-user writers.
- Workspace probes use bounded trusted-path checks; packed refs and external Git
  worktrees are unsupported in the scoped path. This is not universal containment.
- Optional local model discovery and synthetic fixtures do not certify live
  inference, audio, desktop effects or external integration commissioning.
- Previous package/guest results apply only to those exact private artifacts and
  environments. They do not qualify binaries compiled from this source export.
- Existing compiler/Clippy warnings remain. Dependency advisory/yanked freshness
  is unverified; the last offline snapshot reported three unmaintained packages.
- Project-owned source is PolyForm Noncommercial 1.0.0; third-party terms remain.
  No artwork/font outlines are included. Ownership, intentional disclosure and
  exact publication approval remain owner responsibilities; tests are not clearance.
- Native systemd rate limits can reject immediate requests after repeated crashes.
  If separately testing units, preserve native policy, logs and SAFE_MODE and wait
  for its rate window; do not override limits to make a recovery test pass.

See [security](../SECURITY.md), [trust boundaries](architecture/BEAR_TRUST_BOUNDARY.md)
and [qualification scope](release/QUALIFICATION.md).
