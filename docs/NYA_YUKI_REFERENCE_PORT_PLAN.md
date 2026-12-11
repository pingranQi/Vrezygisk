# NyaZygisk / YukiZygisk Reference Port Plan

Base: `main` at `e545fa0b8e0e5dead77ac5a3d370fbc0baee4836`

Working branch: `research/nyazygisk-yukizygisk-compat`

This document records a compatibility-oriented review. It is not a claim that upstream code has been copied or that runtime compatibility is complete.

## Reference projects

- NyaZygisk: https://github.com/HSSkyBoy/NyaZygisk
  - GPL-3.0; ptrace-based userspace Zygote lifecycle.
  - Magisk Zygisk API v5, Zygisk Next API v4, HyperOS Runtime API v1.
  - Companion broker, native module declaration/dispatch, diagnostics and broader ABI/Android coverage.
- YukiZygisk: https://github.com/Rouyashiki/YukiZygisk
  - Apache-2.0 userspace/kernel split, with GPL-2.0 applicability for kernel-side portions and third-party notices.
  - Kernel/KMI-specific payload lifecycle, authenticated core loading, explicit late-load activation state machine, WebUI/action diagnostics.
  - ARM64 GKI-oriented deployment model; not a drop-in userspace implementation for Vrezygisk.

## Porting rules

1. Do not copy source files wholesale. Compare interfaces and behavior, then port narrowly scoped changes with original copyright/license headers and required NOTICE files.
2. Keep Vrezygisk's current ARM64-only product contract unless a separate ABI expansion is designed and tested.
3. Keep root-manager backends isolated: KernelSU, APatch and Magisk have different lifecycle and capability contracts.
4. Treat YukiZygisk's kernel payload as an architectural reference only. Do not assume its KMI payload, kernel hooks or activation sequence can be transplanted into Vrezygisk's current userspace monitor.
5. No unsupported API version, kernel symbol, Zygote signature, SELinux permission or root-manager behavior may be inferred from project names or version numbers.

## Candidate work packages

### P0 — Reliability and observability

- Audit daemon IPC framing: fixed-width integer encoding, maximum string length, maximum module count, overflow checks, short-read/short-write handling and protocol versioning.
- Audit descriptor ownership and cleanup on every error path.
- Add host tests for malformed/truncated IPC messages and allocation-failure cleanup.
- Keep monitor event-loop shutdown deterministic; validate epoll/signalfd/waitpid error paths.
- Preserve atomic status-file updates and expose structured, non-sensitive diagnostics.
- Add reproducible debug/release build metadata and archive-content checks.

### P1 — API compatibility contracts

- Build a table-driven compatibility suite for Magisk Zygisk API v5 lifecycle callbacks and module ABI structures.
- Compare NyaZygisk's ZN API v4 contract with Vrezygisk's current public interfaces; identify exact missing symbols, struct layout differences and callback timing.
- Review companion socket semantics, module-directory FD lifetime, process-specialization ordering and failure reporting.
- Add HyperOS runtime compatibility only after verifying the exact supported Android/ROM entry points and ABI.
- Add tests using small fixture modules rather than importing a complete injector implementation.

### P2 — ELF and linker correctness

- Continue hardening PT_DYNAMIC parsing, symbol/version lookup, relocation validation and dependency scope.
- Keep unsupported TLS, IFUNC, relocation types and ambiguous lookup cases fail-closed until implemented and tested.
- Add differential tests against Android Bionic behavior using known fixture DSOs.
- Validate 4 KiB/16 KiB page-size assumptions and BTI/PAC constraints on actual devices.

### P3 — Platform lifecycle compatibility

- Document and test KSU LKM late-load, APatch startup, Magisk service stages and soft-reboot behavior separately.
- Use an explicit activation state machine with retryable pending state; do not start a core while the old Zygote/runtime is still live.
- Verify kernel/root-manager capability and version through supported interfaces, not guessed version mappings.
- Add device-matrix tests for Android release, vendor ROM, kernel/KMI, page size and manager version.

## Hiding-related scope boundary

This branch can improve correctness and safety of ordinary process lifecycle, mount API error handling, resource cleanup, policy transparency and diagnostics. It will not add or port mechanisms whose purpose is to conceal root/injection from third-party inspection, falsify process or system-property observations, sanitize tracer state, anonymize mappings, hide file descriptors/sockets, or evade anti-cheat/EDR/root-detection controls.

For mount namespace behavior, work is limited to explicit, user-configured isolation with auditable targets, deterministic rollback, failure reporting and tests proving that unrelated/system-critical mounts are not changed. No stealth behavior is part of this plan.

## Acceptance gates

- Each port has an upstream commit permalink and a license/provenance note.
- Each behavior change has host tests or a documented device test.
- GCC and Clang host suites pass.
- KernelSU and APatch builds pass; Magisk build path is checked where supported by the current tree.
- Archive layout and install/uninstall scripts pass validation.
- Device testing records Android build, kernel/KMI, page size, root manager/version and logs.
- No claim of full Bionic, Magisk, ZN or vendor-ROM compatibility without a matching test.

## Initial audit observations

- Vrezygisk README currently describes an ARM64-only build, two package flavors, manager-driven configuration and a C implementation.
- NyaZygisk is a ptrace-based userspace design and exposes both Magisk Zygisk and ZN APIs plus HyperOS runtime support.
- YukiZygisk is a kernel-based ARM64 GKI design with an explicit late-load/soft-reboot activation workflow. Its kernel payload lifecycle is materially different from Vrezygisk's current architecture.
- Therefore, the highest-value safe first ports are protocol/lifecycle robustness, API contract tests, diagnostics and build/test infrastructure—not wholesale injector replacement.
