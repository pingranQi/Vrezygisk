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

This is intentionally narrower than the source PR's full socket transport rewrite. Timeouts, message framing changes, and daemon retry policy require paired daemon/loader changes and dedicated integration tests; they are not copied piecemeal.

### Small CI guard: protocol definition consistency

- Compare daemon and loader action enum ordering.
- Compare daemon and loader process-flag bit assignments.
- Fail CI if either side changes without the other.
- File: `tools/check_protocol.py`, invoked from `.github/workflows/ci.yml`.

## Reviewed but deferred

- **APatch package-config parser rewrite:** valuable CSV and exact-UID handling, but it changes root-grant/denylist decisions. Port only with fixtures covering every supported APatch schema/version and explicit behavior comparison.
- **Monitor/zygote lifecycle refactor:** potentially valuable fixes for descriptor inheritance and event-loop resilience, but it is a broad state-machine change. Requires process-lifecycle tests and device validation.
- **ELF/hash/GOT test expansion:** promising. The current branch already has ELF file-boundary regression coverage; symbol/hash/GOT fixtures should be ported after checking API and parser compatibility rather than importing VexZygisk's independent implementation.
- **Build and release pipeline changes:** current Vrezygisk CI already builds KernelSU and APatch as separate matrix flavors, validates archive layouts, and runs host tests. VexZygisk's flavor workflow is therefore not copied as-is.

## Explicitly excluded

No port of process/mapping concealment, ptrace cleanup, anonymous remapping, property or procfs spoofing, or other anti-detection behavior. No VexZygisk runtime rewrite is imported.

## Validation target

- Run `python3 tools/check_protocol.py`.
- Run `sh tests/host/run.sh`.
- Run both KernelSU and APatch NDK build/archive jobs.
- Device-level lifecycle and root-manager compatibility remain unverified until tested on devices.
