# BEAR Trust Boundary & Architecture v1

**Component:** BEAR (Bounded Execution & Authorization Runtime)
**Status:** Historical accepted authority/containment foundation through Phase 2.4D; current preview scope is recorded separately.  
**Current release gate:** [BEAR v0.2.0-dp1](../release/BEAR_DP1_BASELINE.md)

## 1. Core invariant

> **When BEAR denies an operation, an untrusted worker must not be able to perform it merely by ignoring instructions.**

Enforcement must come from deterministic BEAR policy plus Linux primitives, not prompt compliance.

## 2. Accepted trusted authority core

```text
+-----------------------------------------------------------------------+
|                           BEAR TRUSTED CORE                           |
|                                                                       |
| Phase 2.4A                                                           |
|  Requester identity -> policy -> exact scope -> approval -> grant     |
|  per-use validation -> revocation/quarantine/lockdown                 |
|                                                                       |
| Phase 2.4B                                                           |
|  BEAR trust root -> requester/session credential -> signed proof      |
|  rotation/revocation -> cryptographic verification                    |
|                                                                       |
| Phase 2.4C                                                           |
|  containment compiler -> private workspace -> typed systemd unit      |
|  -> cgroup v2 -> Landlock -> AppArmor -> seccomp -> no_new_privs      |
|  -> pidfd/ucred/cgroup ProcessBinding -> lifecycle teardown           |
+-----------------------------------------------------------------------+
```

The diagram describes the foundational Phase 2.4A–C chain. Phase 2.4D was subsequently accepted and merged; see [the scoped qualification methodology](../release/QUALIFICATION.md). A later phase may extend the trusted core, but future components must not be described as already accepted.

## 3. What each accepted phase proves

### Phase 2.4A — authority

Answers:

> **Is this exact effect allowed now?**

Authority is runtime-owned and bound to requester identity, instance, capability, operation, resource scope, policy version, risk, limits, approval, expiry, use count, and emergency state.

### Phase 2.4B — provenance

Answers:

> **Did BEAR issue these identity/delegation objects, and are they still cryptographically valid?**

A valid signature proves provenance/integrity only. It never overrides Phase 2.4A policy.

### Phase 2.4C — physical worker boundary

Answers:

> **Is this live Linux process physically inside the required capsule?**

The worker does not provide authoritative PID, cgroup, unit, sandbox profile, or process-binding state. BEAR derives process evidence from the host.

## 4. Accepted Linux containment

The strict profile is:

`bear.worker.strict-offline.v1`

The historically accepted strict containment boundary uses:

- typed systemd D-Bus transient service configuration;
- cgroup v2 for the full descendant tree and resource controls;
- Landlock ABI 8 narrowing before untrusted worker execution;
- static installed AppArmor policy;
- seccomp syscall restrictions;
- empty effective and ambient capability sets;
- `no_new_privs`;
- reviewed namespace restrictions;
- pidfd/ucred/cgroup process evidence;
- capsule-owned private workspace materialization;
- a BEAR control channel whose unexpected loss fails closed.

The strict worker receives no host user D-Bus, Wayland/X11 authority, SSH/GPG agent, host TTY, container-engine socket, host network, or writable live host worktree.

Normal stop, quarantine, lockdown, control-channel loss, shutdown, and restart reconciliation terminate the managed capsule domain.

**Bubblewrap is not an accepted Phase 2.4C security dependency.**

## 5. Components outside BEAR authority

The following may request, interpret, display, or supply bounded context but may not grant themselves machine authority:

- local/remote LLMs;
- coding agents and subagents;
- skills and plugins;
- MCP servers;
- BJARKI/TARS/user interfaces;
- StateMemory;
- Allied Memory;
- model routers and provider integrations.

StateMemory is provenance/history. Allied Memory is reusable knowledge. Neither is an execution authority.

## 6. Current allowed interaction pattern

```text
Human / AI-facing client
        │
        ▼
typed BEAR request
        │
        ▼
2.4A authority decision
        │
        ▼
2.4B identity/provenance validation
        │
        ▼
2.4C live process/capsule validation
        │
        ▼
bounded operation inside the accepted boundary
```

No natural-language field, model confidence value, memory entry, or worker self-assertion can skip these checks.

## 7. Phase 2.4D boundary — historically accepted

Phase 2.4D is specifically about **transitive authority through communication and shared resources**.

The first concrete workflow is:

> **“Work on this project for me.”**

Relevant edges include:

- worker ↔ capsule-local BEAR IPC;
- worker → child/helper process;
- worker → read-only context derived from StateMemory;
- worker ↔ explicitly shared build/compiler resources;
- worker A ↔ shared resource ↔ worker B;
- worker → future cross-boundary proposal/export request.

Phase 2.4D was accepted in its bounded communication/shared-resource scope, not as a universal information-flow framework. The current inference preview adds a mediated filesystem spool path subject to explicit limitations; no private socket production acceptance or unrestricted export authority is implied.

## 8. Explicitly deferred

These are **not current accepted TCB components**:

- generic cross-boundary file/export broker;
- broad arbitrary shell executor;
- broad filesystem/package/browser/network effectors;
- Phase 2.4E forensic/incident-control system;
- Phase 2.4F tamper-evident signed ledger / OCSF export;
- broad Phase 3 autonomous execution.

A future design may add narrowly bounded versions only after separate review and acceptance.

## 9. Design rule

Prefer Linux/KDE/upstream capabilities over replacements. Add a custom authority or IPC mechanism only when the existing platform or current BEAR interfaces cannot satisfy a documented requirement.

The trusted computing base should grow only because a concrete workflow requires it and the added boundary can be tested.

## Direct socket ownership and trusted directory boundary

On Linux, a directly bound Surface socket retains two descriptors: an open parent
directory and an `openat(parent_fd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC)`
descriptor to the socket filesystem node. `fstat` validates that the pinned object
is a socket and supplies its device/inode identity. The Unix listener descriptor
refers to a different kernel socket object and cannot substitute for this pin.
The filesystem descriptor stays owned until cleanup returns, even after the
listener closes and the name is removed; the original inode cannot be recycled
for a replacement while pinned. Cleanup uses `fstatat(..., AT_SYMLINK_NOFOLLOW)`
and `unlinkat` relative to the retained parent. An absent name is harmless;
a regular file, symlink, or different socket is preserved. Renaming/replacing
the parent pathname does not redirect cleanup into the replacement directory.
Inherited systemd sockets remain externally owned and are never unlinked by BEAR.

Supported direct binding requires a trusted runtime-directory namespace: the
service's parent directory is mode `0700`, and its ancestors must prevent
untrusted replacement or redirection during binding and object acquisition.
The owner and privileged administrators must not concurrently mutate the socket
entry during acquisition or between the cleanup identity check and unlink.
Mode `0700` excludes other ordinary UIDs; it does not exclude another process
running as the owner. Custom socket paths must meet this same caller-supplied
trust requirement. Directory modes alone do not establish ancestor trust, and
this binding function does not attest that whole namespace.

The pathname identity check and unlink are separate syscalls. Descriptor pinning
fixes inode reuse; it does not provide atomic conditional unlink or race-free
cleanup against arbitrary same-UID or privileged interference. Replacement
tests establish protection for replacements present before cleanup's check,
not for an adversary swapping the entry after that check. Acquisition similarly
cannot authenticate the original bind against a writer replacing the name
before it is opened. No stronger concurrent-interference guarantee is claimed.

Platform reference: [Linux open(2), O_PATH and O_NOFOLLOW](https://man7.org/linux/man-pages/man2/open.2.html).
