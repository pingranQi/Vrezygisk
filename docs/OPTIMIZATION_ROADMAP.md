# Vrezygisk optimization program

Base: e545fa0b8e0e5dead77ac5a3d370fbc0baee4836
Reference projects:
- https://github.com/HSSkyBoy/NyaZygisk
- https://github.com/Rouyashiki/YukiZygisk

Working branch: optimization/nyazygisk-yukizygisk-audit

## Goals

Improve Vrezygisk without replacing its architecture wholesale. Keep the current C implementation, ARM64 package contract, KernelSU and APatch/Magisk flavors, existing lifecycle protocols, and compatibility fallbacks unless a measured test demonstrates a safe migration.

The reference projects are architectural references, not code to copy blindly. Any reused code must retain its upstream license and notices; no source is transplanted without a license review.

## Reference-derived engineering themes

| Area | NyaZygisk reference | YukiZygisk reference | Vrezygisk optimization direction |
|---|---|---|---|
| Runtime lifecycle | explicit monitor/bridge/daemon states, recovery and late-load handling | explicit staged late-load activation and health checks | define observable lifecycle states, timeout budgets, idempotent startup and rollback |
| Module API | Magisk Zygisk + ZN API support | Zygisk + ZN module model | document current API support precisely; add compatibility tests before expanding API surface |
| Native loader | ELF parser, symbol/version metadata, linker compatibility tests | kernel-mediated injection architecture | prioritize parser correctness, relocation bounds, ABI/page-size handling and failure cleanup |
| Hooking | selectable PLT backends and chained-hook ownership | kernel event/injection control plane | isolate hook backends behind narrow interfaces; test ownership, restoration and concurrency |
| Daemon IPC | companion broker, request isolation and diagnostics | kernel control endpoints and lifecycle checks | validate peer credentials, message framing, fd ownership, timeouts and resource ceilings |
| Root backends | APatch, KernelSU and Magisk adapters | KernelSU-family kernel integration | preserve backend-specific probing; make UNKNOWN distinct from NO and test each backend |
| Observability | WebUI, health states and diagnostic summary | WebUI, action output and staged status | improve structured status, actionable error codes and support bundle; do not expose secrets |
| Build/release | Gradle + NDK + Rust multi-target pipeline | Kbuild/DDK plus module packaging | pin toolchains/dependencies, verify provenance, archive contents and reproducibility |
| Validation | host tests, linker tests, runtime integration coverage | kernel policy and runtime outcome tests | add host fuzz/sanitizer coverage and device test matrix; distinguish CI build from device validation |

## Priority plan

### P0 — correctness and failure containment
- Audit all IPC reads/writes for short I/O, EOF, EINTR, malformed lengths and ancillary-fd validation.
- Audit every received fd for CLOEXEC, ownership transfer, close-on-error and double-close hazards.
- Audit mountinfo parsing and mount namespace transitions for bounded input, path-boundary correctness and deterministic cleanup.
- Audit ELF file/dynamic metadata, arithmetic overflow, relocation target ranges, symbol/version table relationships and final page permissions.
- Add malformed-input fixtures and sanitizer-enabled host tests. Fuzz pure parsers without device privileges.

### P1 — lifecycle and compatibility
- Specify monitor/daemon/companion states and legal transitions.
- Add bounded waits, cancellation paths, child reaping and restart backoff.
- Test KSU ioctl/prctl fallback, APatch and Magisk detection independently.
- Document Android API, kernel, root-manager and ABI support from actual build/test evidence.
- Test 4 KB and 16 KB page assumptions and Android linker namespace behavior.

### P2 — performance and maintainability
- Measure startup latency, fork/exec overhead, IPC round trips, parser allocations and hot-path syscall counts before optimizing.
- Reduce repeated parsing and redundant syscalls where profiling supports it.
- Keep hot paths allocation-free where practical; avoid introducing global locks into process-specialization callbacks.
- Separate platform adapters from common logic and document ownership contracts.
- Pin submodules and external toolchain versions; add dependency/license inventory checks.

### P3 — diagnostics and release quality
- Standardize log tags and error codes across loader and daemon.
- Add a support bundle with versions, ABI, root backend, lifecycle state and bounded recent logs.
- Add archive manifest checks, checksums and reproducible-build metadata.
- Provide a documented recovery path for disabled modules and failed boot activation.

## Explicit non-goals for this program

This optimization program focuses on correctness, reliability, compatibility, performance, maintainability and transparent diagnostics. It does not add mechanisms whose purpose is to conceal process injection, falsify process or memory inspection results, evade anti-cheat/EDR/security monitoring, or spoof device integrity signals.

## Acceptance criteria

A change is complete only when:
1. The affected host tests pass under GCC and Clang where available.
2. ASan/UBSan runs pass, or the workflow clearly records that the sanitizer runtime is unavailable.
3. Both supported package flavors build and archive-layout checks pass.
4. Failure paths have explicit resource ownership and cleanup.
5. Android/device-only behavior is marked unverified until tested on hardware.
6. The PR describes behavior changes, compatibility boundaries, test evidence and known limitations.

## Current baseline

- Main commit: e545fa0b8e0e5dead77ac5a3d370fbc0baee4836.
- Package matrix: KernelSU and shared APatch/Magisk flavor.
- Current CI checks host regression tests, NDK builds and archive layout.
- Current published README describes ARM64-only runtime packaging.
- This document is a plan, not a claim that the listed work is already implemented.

## Implemented on the optimization branch

The following P0 changes are implemented on `optimization/nyazygisk-yukizygisk-audit`:

- Stream primitives and string frames use exact-length I/O with EINTR retry and explicit EOF/error handling.
- String reads reject null/zero-capacity destinations and oversized frames before copying.
- SCM_RIGHTS transfer validates the marker byte, ancillary-data shape, descriptor count and truncation; received descriptors are close-on-exec, and error paths close descriptors already installed by the kernel.
- Host tests cover fragmented stream writes, peer EOF and successful close-on-exec descriptor transfer.
- CI run 48761022802 passed both APatch and KernelSU package jobs, including host regression tests and archive checks.

Android runtime/device validation remains outstanding. The CI result does not establish behavior across all Android API levels, kernels or root-manager versions.
