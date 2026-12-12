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

## Monitor lifecycle and event-loop hardening

- Extracted the four-state monitor transition policy into `loader/src/ptracer/monitor_state.h`; START/STOP/STOPPED/EXIT transitions are pure and host-tested.
- Extracted epoll ownership into `monitor_event_loop.c/.h`.
- Use `epoll_create1(EPOLL_CLOEXEC)` and `eventfd(EFD_CLOEXEC | EFD_NONBLOCK)`; the eventfd wakes a blocked epoll loop when stop is requested from another thread.
- Retry `epoll_wait` on EINTR, dispatch by registered fd rather than type-punning a function pointer through `epoll_event.data.ptr`, reject duplicate/invalid registrations, and fail the loop on EPOLLERR/EPOLLHUP rather than repeatedly dispatching a permanently ready bad fd.
- Bound registered sources to 16; no heap allocation is needed for event registrations.
- Monitor initialization now checks event-loop and registration failures, and the listener closes its socket if bind fails.
- Host tests cover state transitions, event dispatch, external stop wakeup, CLOEXEC, duplicate registration, and HUP handling.
- Device-side ptrace lifecycle and soft-reboot stress tests remain pending.

## ELF/GOT malformed-input coverage

- Require the PT_DYNAMIC byte range to fit in the file and contain whole Elf64_Dyn entries.
- Require a DT_NULL terminator before parsing the dynamic tags.
- Reject DT_PLTRELSZ values that are not an exact multiple of the selected REL/RELA entry size.
- Require the requested symbol name's terminating NUL to have been read from the file; a zero-filled local buffer tail can no longer make an unterminated on-disk name look valid.
- Added malformed fixtures for an out-of-range program-header table, invalid program-header entry size, missing DT_NULL, partial dynamic entry, partial RELA entry, and a dynstr name that ends exactly at EOF.
- Run the ELF/GOT host suite under ASan/UBSan when the host compiler supports it.

## Build artifact size budget

Baseline observed in the passing CI build on 2026-12-12:
- KernelSU and APatch release ZIPs: approximately 98 KiB each.
- KernelSU and APatch debug ZIPs: approximately 223-224 KiB each.

Enforced compressed-size ceilings:
- Release: 128 KiB.
- Debug: 320 KiB.

The headroom is intentional to absorb small metadata/toolchain changes while catching accidental inclusion of large debug objects or duplicated assets. The budget check runs for both root-manager build flavors before artifact upload.

## InsertNameZygisk reference review

Reference: [ThePedroo/InsertNameZygisk](https://github.com/ThePedroo/InsertNameZygisk), inspected at initial commit `8ece987d60e8627668fbf68eb075e729f76b060d5cca464eabeac87580865d70`.

- The repository is a single-commit AGPL-3.0 snapshot and its README explicitly advertises a stealth-oriented rewrite and removal of Magisk/KernelSU/APatch integration. Those product and concealment claims are not treated as engineering evidence.
- Its monitor uses `epoll_create1(EPOLL_CLOEXEC)` and retries `epoll_wait` on EINTR, which are sound descriptor/lifecycle practices. However, it has no wake fd for a stop request while epoll is blocked, and its HUP/ERR handling can leave a permanently ready descriptor registered. The new Vrezygisk event-loop wrapper addresses both by using eventfd and terminating cleanly on a broken source.
- Its byte-buffer growth checks and small module-name cache are potentially useful patterns, but importing its daemon codec would be a wire-protocol rewrite. No such rewrite or source-code copy is included in this batch.
- No process/mapping concealment, anti-detection behavior, ptrace cleanup, or root-manager removal was ported.
