# Upstream Reference Port Plan: NyaZygisk + YukiZygisk

## Scope

This branch is isolated from `main` and starts at the restored mainline commit. The goal is to improve Vrezygisk correctness, compatibility diagnostics, testability, resource lifecycle, and maintainability using upstream projects as references.

This is a reference-driven port, not a wholesale merge. Every candidate change must be mapped to a Vrezygisk subsystem, reviewed for ABI/API compatibility, license obligations, and covered by a regression test before implementation.

## Baseline

- Base branch: `main`
- Base commit: `e545fa0b8e0e5dead77ac5a3d370fbc0baee4836`
- Vrezygisk is a ReZygisk-derived, ARM64-only C implementation with KernelSU and APatch/Magisk build flavors. The current build pins Android NDK `30.0.16248370`.
- Existing external dependencies include PLTI and CSOLoader.

## Upstream references

| Project | Upstream | License reported by GitHub | Architectural model |
|---|---|---|---|
| NyaZygisk | https://github.com/HSSkyBoy/NyaZygisk | GPL-3.0 | C++/Rust userspace daemon and ptrace architecture; Magisk Zygisk + ZN API support |
| YukiZygisk | https://github.com/Rouyashiki/YukiZygisk | Apache-2.0 userspace; GPL-2.0 kernel portion | Kernel-assisted implementation with C/C++ userspace components and UAPI |

Vrezygisk's repository metadata and top-level `LICENSE` identify GPL-3.0, correcting the earlier AGPL-3.0 assumption. NyaZygisk is GPL-3.0; YukiZygisk documents Apache-2.0 for original userspace work and GPL-2.0 for kernel code. License metadata is not a substitute for reviewing each source file, vendored dependency, generated file, and submodule. Preserve copyright/SPDX notices and record source commit IDs before copying code.

## Pinned reference snapshots\n\n- NyaZygisk `main`: `38cb3b7ba25037607d40d08e266a48249b46bc67` (2026-12-11).\n- YukiZygisk `main`: `bcf6fd1081cc5020663e20dc308902c07155de2c` (2026-12-11).\n- Vrezygisk integration branch baseline: `e545fa0b8e0e5dead77ac5a3d370fbc0baee4836`.\n\nThese are research pins, not vendored dependencies. Refresh the pins only after reviewing upstream diffs.\n\n## Port candidates

### NyaZygisk — review as design/test references

- ELF parser and custom-linker test methodology: malformed inputs, APS2/RELR, large page sizes, BTI feature metadata, and cross-ABI fixtures.
- Module lifecycle and companion lifecycle diagnostics.
- Daemon/companion shutdown and descriptor ownership audits.
- Crash evidence collection and bounded tombstone parsing.
- WebUI diagnostic presentation and offline asset packaging, if a UI is later reintroduced.

Do not port process-trace cleanup, memory-map anonymization, property spoofing, tracer sanitization, or other concealment/evasion behavior.

### YukiZygisk — review as design/test references

- Explicit C ABI boundaries and size/versioned configuration structures.
- Connector/runtime lifecycle separation and idempotent initialization.
- Root-policy parser fixtures and malformed-input handling.
- Crash-monitor evidence correlation and bounded file processing.
- Kernel/userspace protocol versioning and compatibility diagnostics, where applicable to supported public root-manager interfaces.

YukiZygisk's kernel-assisted entry redirection and injection backend are a different architecture from Vrezygisk's current userspace design. Do not transplant kernel text patching, process-entry redirection, linker-observer manipulation, or concealment mechanisms as a direct port.

## Implementation gates

1. **Inventory:** map each candidate to exact Vrezygisk files and call sites.
2. **Compatibility:** document Android API, ABI, root-manager, kernel, page-size, BTI, and linker assumptions.
3. **License/provenance:** pin upstream commit SHA, inspect file-level SPDX/license and transitive dependencies, preserve notices.
4. **Small patch:** port one isolated correctness or diagnostics improvement at a time.
5. **Tests:** add host regression tests first; then build KSU and APatch flavors.
6. **Runtime:** validate on representative Android devices before claiming compatibility.
7. **Rollback:** keep each subsystem change in a separate commit so it can be reverted independently.

## Initial work order

- [ ] Produce a file-level Vrezygisk subsystem inventory.
- [ ] Build an upstream-to-local symbol/file mapping for ELF parsing and module lifecycle.
- [ ] Audit FD ownership, close-on-exec, companion shutdown, and daemon restart paths.
- [ ] Add deterministic host fixtures for parser and policy edge cases.
- [ ] Audit Android 16 KB page-size and BTI handling in the existing loader without changing injection or concealment behavior.
- [ ] Add a compatibility matrix and runtime diagnostic checklist.
- [ ] Review each proposed source import for license compatibility and provenance.

## Non-goals

- No blind directory replacement or wholesale merge from either upstream.
- No claims of full NyaZygisk/YukiZygisk API compatibility without conformance tests.
- No transplant of stealth, anti-detection, trace-erasure, property-spoofing, or kernel text-patching features.
- No changes to `main` from this branch; all work remains isolated until reviewed.
