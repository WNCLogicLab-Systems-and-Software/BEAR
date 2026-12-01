# Threat model

Assets include approval/capability integrity, authenticated peer identity,
revocation state, persistent provenance, private user observations and contained
worker effect boundaries. Adversaries may supply malformed Surface requests,
model proposals, forged integration events, stale identities or hostile paths.

| Entry/boundary | Required control | Limit |
| --- | --- | --- |
| Surface Unix requests | bounded parsing, same-UID peer/process authentication, direct-command rejection | Same UID alone is not human approval |
| Model/provider output | proposal-only interpretation and deterministic authorization | No model output grants capability |
| Filesystem context | descriptor-relative validated reads and explicit trust assumptions | Not universal filesystem containment |
| Direct socket cleanup | retained filesystem object, parent-relative no-follow identity check | Check/unlink is not atomic against same-UID mutation |
| Worker operations | DP1 PermissionDenied gates; strict prerequisites retained | Execution remains disabled/unqualified in this preview |
| State/recovery | locks, persistent crash accounting, clean stop | Recovery-forced SAFE_MODE is distinct from configured mode |
| Integration provenance | typed evidence distinct from authority | An event cannot manufacture approval |

Trusted components include the kernel/service manager, authorized human policy,
and the reviewed authority runtime. Root compromise, arbitrary concurrent owner
namespace mutation and unqualified third-party effects are outside this preview's
strong guarantees. Do not infer stronger protection from offline passing tests.

Review method: trace input to enforcement/effect, check malformed/stale/revoked
cases, preserve fixed regression tests, then separately qualify actual system
boundaries. The publication audit checks disclosure/dependencies; it is not an
exhaustive vulnerability certification of every runtime path.
