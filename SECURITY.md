# Security policy

B.E.A.R. is an experimental source-available developer preview. Autonomous worker
execution is disabled. No production suitability, privileged execution containment,
live-inference certification or response-time SLA is promised.

Do not post exploitable vulnerabilities, credentials or private user data in public
issues. Contact the owner-designated address wnclogiclab@gmail.com privately with
a brief request for secure reporting instructions. Do not send secrets, exploit
payloads or sensitive records through ordinary email. If a future repository has
verified private vulnerability reporting, that channel may also be used. No such
host setting is claimed active by this source document. The owner is the initial
maintainer; contact availability must be confirmed before launch.

Include the affected source revision, boundary violated, prerequisites, minimal
synthetic reproduction and impact. Never include live unrelated workstation data.
Review [trust boundaries](docs/architecture/BEAR_TRUST_BOUNDARY.md) and the
[threat model](docs/security/THREAT_MODEL.md). Denies, revocation, capability checks,
peer authentication and disabled worker gates must remain fail closed.

Tests, prerequisites and dependency scans have bounded evidence. Eighteen ignored
privileged/live-host tests are NOT_RUN. No scan proves universal absence of
vulnerabilities. The last private offline advisory snapshot found three dependency
maintenance warnings for zbus_names 4.3.4, zvariant 5.15.0 and zvariant_derive 5.15.0;
current advisory/yanked status was not checked. Do not present this as a fresh
security audit. Review applicable dependency risks before building or redistribution.
