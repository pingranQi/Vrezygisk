# VexZygisk PR #56 selective port plan

Source: [LxyaoX/VexZygisk#56](https://github.com/LxyaoX/VexZygisk/pull/56)
Target baseline: Vrezygisk `8def65f91a3f4ca1e093aa93335e6294ce585667`

This branch deliberately ports a small, reviewable subset. PR #56 changes 204 files and is not suitable for a wholesale cherry-pick: it includes a broad product rewrite, root-manager behavior changes, runtime lifecycle changes, UI changes, and concealment-oriented implementation.

## Selected and implemented

### Larger reliability item: bounded daemon IPC strings

- Reject length-prefixed strings larger than 1 MiB on both read and write.
- Prevent a malformed or desynchronized peer from triggering an unbounded allocation.
- Keep the existing wire format unchanged, so daemon/loader compatibility is preserved.
- File: `loader/src/common/socket_utils.c`.

The existing wire format is intentionally retained; VexZygisk's uint32 length-prefix change is not wire-compatible with Vrezygisk's current size_t framing.

### Small descriptor-transfer hardening

- Receive SCM_RIGHTS descriptors with MSG_CMSG_CLOEXEC, avoiding a fork/exec race that could leak a received descriptor.
- Require exactly one complete descriptor and reject MSG_CTRUNC or incomplete payloads.
- Close surplus or rejected descriptors instead of leaking them.
- Add a host regression test that checks the transferred descriptor is FD_CLOEXEC and remains usable.
- Files: `loader/src/common/socket_utils.c`, `tests/host/test_socket_utils.c`.

The broader timeout/retry and daemon state-machine changes remain deferred: the current EAGAIN retry loops need coordinated redesign and bounded-I/O tests before socket timeouts can be relied on.

### Companion worker descriptor ownership

- Close the client descriptor if the worker's initial `fstat()` fails.
- After the module callback returns, close the descriptor only when device, inode and file type still match the original object.
- This avoids leaking an owned descriptor on early failure and reduces accidental closure of a descriptor that the module has already closed and reused.
- File: `zygiskd/src/companion.c`.

The callback/descriptor lifecycle still needs on-device stress testing with real companion modules; host CI only verifies compilation.

### Daemon response allocation bound

- Cap daemon-reported module counts at 4096 before allocating pointer arrays in both GetInfo and ReadModules responses.
- Initialize ReadModules output to an empty state before connecting, and treat a zero-module response as a successful empty result.
- Use zero-initialized allocation so partial cleanup remains safe.
- File: `loader/src/common/daemon.c`.

This applies the bounded-allocation principle to a second peer-controlled length field; it does not change module ordering or root-manager decisions.

### Small CI guard: protocol definition consistency

- Compare daemon and loader action enum ordering.
- Compare daemon and loader process-flag bit assignments.
- Fail CI if either side changes without the other.
- File: `tools/check_protocol.py`, invoked from `.github/workflows/ci.yml`.

## Reviewed but deferred

- **APatch package-config parser rewrite:** valuable CSV and exact-UID handling, but it changes root-grant/denylist decisions. Port only with fixtures covering every supported APatch schema/version and explicit behavior comparison.
- **Monitor/zygote lifecycle refactor:** potentially valuable fixes for descriptor inheritance and event-loop resilience, but it is a broad state-machine change. Requires process-lifecycle tests and device validation.
- **ELF/hash/GOT test expansion:** Vrezygisk already contains host tests for bounded GNU/SysV hash lookup and ELF64 PLT/GOT parsing; these are retained and run in the host suite. Additional malformed dynamic-table fixtures can be added separately.
- **Build and release pipeline changes:** current Vrezygisk CI already builds KernelSU and APatch as separate matrix flavors, validates archive layouts, and runs host tests. VexZygisk's flavor workflow is therefore not copied as-is.

## Explicitly excluded

No port of process/mapping concealment, ptrace cleanup, anonymous remapping, property or procfs spoofing, or other anti-detection behavior. No VexZygisk runtime rewrite is imported.

## Validation target

- Run `python3 tools/check_protocol.py`.
- Run `sh tests/host/run.sh`.
- Run both KernelSU and APatch NDK build/archive jobs.
- Device-level lifecycle and root-manager compatibility remain unverified until tested on devices.

## Additional bounded-path validation

- Ported the upstream path-truncation checks for module metadata lookup and mount-namespace fd path construction.
- `snprintf()` failures and outputs that do not fit the destination buffer now fail closed; module metadata lookup releases the received module-name allocation before taking the existing cleanup path.
- This is a local path-construction hardening change. It does not alter daemon wire framing, module ordering, mount-namespace behavior, or authorization decisions.
- Validation: covered by the KernelSU/APatch CI build and host test workflow; runtime mount-namespace behavior still requires device validation.
- The daemon's fixed Unix-socket path now has a compile-time `sun_path` capacity assertion plus a checked `snprintf()` construction, preventing future path changes from silently truncating the address.
