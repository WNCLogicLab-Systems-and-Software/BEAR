# Instructions for automated contributors

- Human authorization governs effects. Local source access is not permission to
  install services, change host policy, execute workers, publish or merge.
- Preserve capability/approval gates, Ed25519 checks, strict Landlock/AppArmor
  requirements, peer authentication and disabled DP1 worker execution.
- Use disposable state/socket directories. Never modify live user state or services.
- Run `bash tools/verify_repository.sh --offline --clippy` before handoff from a
  clean checkout. Keep warnings and ignored tests visible in the report.
- The 18 ignored privileged/live-host tests require separate explicit authorization.
- Packaging is local/non-publishing. Do not install optional systemd/AppArmor inputs.
- Preserve all regression assertions unless an approved compatibility change
  documents replacement evidence. No test weakening or artificial passing results.
- Use synthetic fixtures; keep personal paths, credentials and private evidence out.
- Report source/tests, actual process checks, clean-host checks and production
  acceptance separately. Do not select a license or invent contributor rights.
- Read LICENSE_STATUS.md, SECURITY.md and the relevant architecture before edits.
