# NyaZygisk / KriZygisk Portability Audit

Target: ReZygisk (ARM64-only, C rewrite)
Working branch: feat/nyazygisk-krizygisk-port
Status: audit and integration plan; no upstream implementation code copied in this commit.

## Baseline

ReZygisk is an ARM64-only C implementation derived from Zygisk Next. It builds separate KernelSU and APatch/Magisk flavors, uses PLTI and CSOLoader, has no bundled WebUI, and exposes runtime state through the module card and `/data/adb/rezygisk/state.json`. Its build baseline is Android API 25+ and Android NDK r30 LTS (30.0.16248370).

NyaZygisk is a ptrace-based C/C++/Rust framework supporting Magisk Zygisk API v5 and Zygisk Next API v4, plus HyperOS Runtime API v1. It supports arm64-v8a, armeabi-v7a, x86_64 and riscv64, has a resident init lifecycle bridge with ptrace fallback, mount namespace exclusion, optional property spoofing, custom linker and anonymous memory, and an offline WebUI.

KriZygisk is a downstream of NyaZygisk. Its documented additions include per-module app targeting, crash protection and boot guard, integrity/trial-run controls, richer status/diagnostics and WebUI, plus KRILIKD-specific exec-gate integration. The KRILIKD exec gate is kernel/vendor-specific and must not be treated as a generic Android feature.

## Portability matrix

| Feature | ReZygisk fit | Decision |
|---|---|---|
| Magisk Zygisk API v5 | Existing Zygisk Next-derived implementation | Preserve current API and add regression tests only |
| ZN API v4 / HyperOS Runtime API v1 | Not documented as present in ReZygisk | High-value candidate; port behind independent build/runtime gates |
| Companion process / ZN broker | Architecture and daemon protocol differ | Port protocol semantics, not NyaZygisk daemon code wholesale |
| PLT hook backends (YukiPLT / ByteHook / LSPlt) | ReZygisk currently uses PLTI | Keep PLTI as default; evaluate adapter/backend interface before adding alternatives |
| Init lifecycle bridge | ReZygisk already has monitor/fork-exec injection and KSU late-load path | Do not transplant NyaZygisk bridge blindly; compare event coverage, PID tracking and failure recovery first |
| DenyList mount namespace handling | Core behavior is security- and boot-critical | Port only after mount topology and critical-overlay safety tests on KSU, APatch and Magisk |
| Property spoofing | Independent feature; timing and vendor properties vary | Optional, disabled by default; preserve user config and never fabricate OEM-only keys |
| WebUI | Deliberately removed from ReZygisk | Optional separate feature; do not make runtime depend on UI assets |
| Per-module app targeting | Useful and relatively separable | Candidate after stable package/UID identity and config watcher design |
| Crash protection / boot guard | High value but changes boot policy | Candidate with explicit state machine, bounded counters and recovery tests |
| Module integrity / trial run | Useful but adds hashing and policy complexity | Defer until crash attribution is reliable |
| KRILIKD exec gate | Kernel-specific protocol | Exclude from generic ReZygisk; optional adapter only if capability negotiation is public and documented |
| 32-bit / x86_64 / riscv64 | ReZygisk intentionally ARM64-only | Out of scope unless project changes its stated architecture policy |

## Recommended implementation order

1. **ZN API v4 compatibility**: inventory the current loader, module discovery and callback lifecycle; port API declarations and loader behavior with arm64-only scope first. Add ABI/API conformance fixtures before enabling by default.
2. **Per-module app targeting**: add a versioned config schema and immutable per-process decision snapshot. Apply changes to newly forked apps; do not add locks or heap allocation to hot specialization paths.
3. **Crash protection and boot guard**: use a persistent, atomic state machine with bounded boot-failure accounting. Attribute failures to a module only when evidence is unambiguous; never disable unrelated modules based on time proximity alone.
4. **DenyList hardening**: compare namespace creation, slave propagation, cached clean/root namespaces, critical overlay checks and system_server ordering. Gate each strategy by runtime capability and fail closed.
5. **ZN hooks and companions**: port only after API v4 loader parity. Keep PLTI default until YukiPLT/ByteHook/LSPlt compatibility and binary-size costs are measured.
6. **Optional diagnostics UI / property spoofing**: independent toggles; neither may block boot or become a dependency of injection.

## Required validation before merging

- Build both existing flavors with the repository-pinned NDK; preserve release stripping/logging policy.
- Test Android API 25 minimum and current target SDK devices; include 4 KB and 16 KB page-size environments.
- Test arm64 Zygote and app specialization, system_server, secondary Zygote behavior, KSU late-load, Magisk with built-in Zygisk disabled, and APatch.
- Test clean/root mount namespaces with system/product/vendor overlays and verify no propagation back into init/Zygote.
- Inject controlled module load failures and process crashes; verify only attributable modules are quarantined and safe mode recovers.
- Inspect logcat, dmesg and SELinux AVC denials; verify no fd, socket, mount or mapping regressions.
- Run host tests, sanitizers and install/uninstall/upgrade tests before enabling any new boot-critical path by default.

## Licensing and provenance

NyaZygisk is GPL-3.0; ReZygisk declares AGPL-3.0. Before copying source, retain copyright and license notices, verify GPL-3.0/AGPL-3.0 compatibility for the combined distribution, and record exact upstream commit IDs per imported component. KriZygisk also contains third-party components with their own licenses and additional naming restrictions for KriZygisk/KRILIKD/ASB marks. Do not reuse those names, logos or branding. Prefer a clean-room port of behavior where practical and keep a per-file provenance manifest.

## Scope of this branch

This branch starts from `main` and records the audit and staged port plan. It does not claim that any runtime feature has been ported or validated yet. Feature implementation should be delivered as small commits in the order above, with tests and device evidence attached to each commit.
