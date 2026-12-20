# NyaZygisk Portability Audit

Date: 2026-12-20
Target: `pingranQi/Vrezygisk`
Base: `main`
Reference: `mmmpipi/NyaZygisk@master`
Working branch: `audit/nyazygisk-portability`

## Executive decision

Do not transplant NyaZygisk wholesale. Vrezygisk is an ARM64-only C implementation based on ReZygisk, with its own ptrace monitor, custom linker, PLTI integration, mount namespace daemon, JNI/ART hooks, app policy, and trace-cleaning code. Port only isolated behavior after proving a gap in Vrezygisk. Keep C ABI and lifecycle ownership in Vrezygisk; do not import Nya's C++ classes or parallel hook/loader stack.

## Confirmed overlap

| Area | Vrezygisk | NyaZygisk | Decision |
|---|---|---|---|
| Zygisk API module lifecycle | C injector and API table | C++ module wrapper | Keep Vrezygisk implementation; compare API version/argument coverage |
| Ptrace injection | monitor + ptracer | monitor + ptracer | No port |
| Mount namespace/DenyList | zygiskd root backends + setns path | unmount + namespace fallback | Audit edge cases; no duplicate subsystem |
| JNI hooks | generated JNI hooks and ART hook layer | generated JNI hooks | Compare signatures only |
| Trace cleaning | ptrace_clear + hiding + module unload path | seccomp + linker/libc cleanup | Targeted gap analysis |
| Anonymous mapping | hiding.c private /data/adb mapping replacement | clean.cpp map spoofing | Keep current implementation; test compatibility |
| ARM32 | deliberately removed | architecture-specific 32/64 ABI managers | Do not restore |

## Portability candidates

### P0 — Zygote crash-loop guard and recovery semantics

Nya's `ZygoteAbiManager` counts rapid daemon/zygote failures and stops monitoring after a threshold. Vrezygisk already has status reporting and monitor lifecycle control, but the current C monitor needs a focused audit for per-zygote restart backoff, daemon restart policy, stale pid handling, and recovery after a transient ptrace failure.

Implementation direction:
- Keep one state machine in `loader/src/ptracer`.
- Add bounded monotonic-time backoff and explicit states (starting/running/degraded/stopped).
- Do not restart Zygote automatically on ordinary injection failures.
- Ensure a crash-loop stop does not leave init seized or a stale UNIX socket behind.
- Add deterministic unit tests around threshold/window/reset behavior.

### P1 — mountinfo parser and unmount candidate classification

Nya's `unmount.cpp` parses `/proc/self/mountinfo`, identifies root-manager module mounts, and recognizes KernelSU loop-backed module sources. Vrezygisk already owns root-manager-specific namespace construction in `zygiskd/src/root_impl/*` and uses namespace switching from the injector.

Implementation direction:
- Compare candidate classification for APatch, KernelSU (including loop-backed mounts), and Magisk against the daemon's existing mountinfo parser.
- Port only missing parsing/test cases, not Nya's unmount engine.
- Parse mountinfo escapes (octal sequences), optional fields, and the mandatory ` - ` separator correctly.
- Require positive root-implementation identification; unknown implementations must not trigger broad unmount.
- Preserve safety checks for mounts backing critical system/product/vendor resources.
- Prefer cached clean namespace + `setns` fallback over mutating the shared Zygote mount namespace.

### P1 — Trace-cleaning lifecycle comparison

Nya's `clean.cpp` includes libc atexit-array compaction, linker soinfo/path cleanup, and optional map-name replacement. Vrezygisk already has `ptrace_clear.c`, `hiding.c`, module unloading, and custom-linker logic.

Implementation direction:
- Map each cleanup operation to Vrezygisk's module load/unload lifecycle and verify ordering after the last module unload.
- Audit stale fd, linker bookkeeping, and `/proc/self/maps` ownership; do not add a second linker metadata implementation.
- Do not copy atexit-array mutation or soinfo surgery without ABI-specific tests; these are linker-version-sensitive and can destabilize process teardown.
- Treat path spoofing as low-priority compatibility work, not a security boundary.

### P2 — Seccomp ptrace-message clearing

Nya's `seccomp.cpp` and Vrezygisk's `ptrace_clear.c` use the same basic seccomp-event strategy and both skip it when `Seccomp_filters:` is visible in `/proc/self/status`. This is not a new feature to port.

Optimization:
- Consolidate duplicated detection and document the actual kernel capability test rather than relying on a broad kernel-version assumption.
- Preserve fail-safe behavior: if status cannot be read, skip seccomp injection.
- Add tests for missing field, present field, read error, and seccomp installation failure.
- Keep the ptrace syscall fallback as the primary path on kernels exposing filter counts.

### P2 — JNI signature coverage

Nya generates wrappers for multiple Android Zygote JNI signatures. Vrezygisk already has `gen_jni_hooks.py` and generated hook declarations.

Optimization:
- Diff the generated signature tables and add only missing signatures.
- Tie signatures to Android API/runtime behavior, not a guessed SDK-only mapping.
- Unknown signatures must fall through to the original method without altering arguments.
- Add compile-time and runtime tests for app fork, app specialize, and system-server specialize paths.

## Not recommended for port

- Nya's full C++ module loader / API wrapper: duplicates Vrezygisk's C module lifecycle and introduces a second ownership model.
- Nya's `lsplt` hook backend: Vrezygisk already uses PLTI; adding both increases hook ordering and rollback complexity.
- Nya's WebUI and configuration layout: Vrezygisk intentionally removed WebUI and uses root-manager status surfaces.
- Nya's 32-bit ABI path: conflicts with the explicit ARM64-only product decision.
- Direct unmounting in the shared Zygote: high blast radius; keep namespace isolation as the safe default and require proof that a candidate mount can be removed without breaking system services.

## Build and compatibility constraints

- Preserve Android NDK r30 LTS (`30.0.16248370`) unless a dependency requires a documented change.
- Preserve Android API 25+ and ARM64-only packaging.
- Keep PLTI and CSOLoader pinned revisions unchanged during functional ports.
- Do not introduce C++ runtime dependencies into the C injector without a concrete benefit and size/ABI review.
- Any GPL-3.0-derived Nya code must retain attribution and license notices; verify source-file provenance and compatibility with this repository's AGPL-3.0 distribution before copying code. Prefer clean-room behavioral reimplementation where practical.

## Validation plan

1. Build both KernelSU and APatch/Magisk flavors in debug and release.
2. Run existing app-policy tests and add mountinfo/parser and crash-loop unit tests.
3. Test clean and granted-root app paths on KernelSU, APatch, and Magisk separately.
4. Test Android API 25 baseline plus representative modern Android releases; include SELinux enforcing.
5. Verify no Zygote/system_server restart loop, no leaked tracer/daemon process, no stale monitor socket, and no new AVC denial.
6. Compare `/proc/<pid>/mountinfo`, `/proc/<pid>/maps`, `/proc/<pid>/fd`, and logcat in controlled test apps; treat these as regression diagnostics, not proof of universal concealment.

## Source files reviewed

Vrezygisk:
- `loader/src/injector/app_policy.c`
- `loader/src/injector/hiding.c`
- `loader/src/injector/hook.c`
- `loader/src/injector/ptrace_clear.c`
- `loader/src/ptracer/monitor.c`
- `loader/src/ptracer/monitor_event_loop.c`
- `zygiskd/src/zygiskd.c`
- `module/src/customize.sh`

NyaZygisk:
- `loader/src/injector/unmount.cpp`
- `loader/src/injector/clean.cpp`
- `loader/src/injector/seccomp.cpp`
- `loader/src/injector/module.cpp`
- `loader/src/injector/fossil.cpp`
- `loader/src/injector/jni_hooks.hpp`
- `loader/src/ptracer/zygote_abi.cpp`

## Phase 2 implementation

Implemented on `audit/nyazygisk-portability`:

- Extracted the existing per-ABI Zygote restart counter into `loader/src/ptracer/zygote_restart_guard.h`.
- The guard now counts a bounded burst of 5 Zygote starts within 30 seconds, anchored to the first event; repeated events spaced just under 30 seconds no longer accumulate indefinitely.
- Added monotonic-clock failure handling that stops further injection rather than silently disabling the guard.
- Kept independent 32-bit and 64-bit guard state and the existing ptrace monitor ownership.
- Added host regression coverage for threshold, window expiry, slow restart chains, exact nanosecond boundary, clock rollback, saturation, ABI isolation, and invalid input.
- Registered the test in `tests/host/run.sh`.

Validation performed: the restart-guard test logic was compiled with strict warnings and AddressSanitizer/UndefinedBehaviorSanitizer in an isolated host harness and passed. The complete repository host suite and Android NDK builds have not yet been run; device validation remains pending.

The original audit phase was documentation-only. Phase 2 adds the above runtime change; no other runtime subsystem was modified.


## Phase 3 implementation — MountInfo validation

Further inspection confirmed that Vrezygisk already uses `mountinfo_parser.h` from `zygiskd/src/utils.c` for its production namespace cleanup path. Its existing implementation already decodes escaped mount paths, performs exact path-boundary matching, selects relevant mounts, detaches in descending mount-ID order, and runs cleanup in a private recursive-slave namespace.

Changes on this branch:
- Validate the parent mount ID as an unsigned decimal integer.
- Validate the device field as a bounded `major:minor` pair with overflow checks.
- Require the mount-options field before the mandatory separator.
- Reject malformed or truncated records instead of accepting partial structural data.
- Extend host tests for tabs, malformed parent IDs, invalid/overflowing device numbers, missing mount options, and mount-ID overflow.

Nya's KernelSU loop-source matching was reviewed but not copied: Vrezygisk already selects the `/data/adb/modules` mount and descendants by mount target/root. Extending selection to every mount sharing a loop-device source could detach unrelated mounts in the target namespace without demonstrated device evidence. Revisit only if a supported KernelSU layout is shown to leave module mounts behind.

Validation performed: the updated MountInfo parser test compiled with `-Wall -Wextra -Werror` and ASan/UBSan in an isolated host harness and passed. Full host-suite, NDK, and device validation remain pending.
