# Upstream-to-Vrezygisk File Mapping

This document maps candidate references to the current integration branch. Paths and commits are pinned for review; this is not a declaration of API compatibility.

## Local subsystem inventory

| Vrezygisk path | Responsibility | Initial review |
|---|---|---|
| `loader/src/common/elf_util.c` | ELF image metadata and symbol lookup | Harden file-table and section bounds before dereferencing metadata. |
| `loader/src/include/elf_util.h` | ELF image state and public C declarations | Keep ABI stable; avoid structure changes without call-site audit. |
| `loader/src/common/memory_range.h` | Overflow-safe memory range/page arithmetic | Existing host tests cover power-of-two page spans. |
| `loader/src/common/resource_lifecycle.h` | Callback-backed resource ownership and protection restoration | Existing host tests cover duplicate release, rollback, retry, and concurrent release. |
| `loader/src/common/daemon.c`, `loader/src/include/daemon.h` | Daemon-facing native coordination | Audit ownership and error propagation; no protocol rewrite in phase 1. |
| `loader/src/ptracer/monitor.c` | Runtime monitor | Reliability review only; no trace-removal or detection-avoidance changes. |
| `zygiskd/src` | Rust daemon and root-manager integration | Keep root-manager-specific behavior isolated and version-gated. |
| `tests/host/run.sh` | Host regression test entry point | New deterministic tests must run here. |

## NyaZygisk mapping

Reference snapshot: `HSSkyBoy/NyaZygisk@38cb3b7ba25037607d40d08e266a48249b46bc67`.

| NyaZygisk path | Vrezygisk counterpart | Reuse decision |
|---|---|---|
| `loader/src/common/elf_parser.cpp` | `loader/src/common/elf_util.c` | Design reference for subtraction-based range checks, PT_LOAD-backed address translation, and bounded hash-table parsing. Do not transplant the C++ parser wholesale into the C loader. |
| `loader/src/include/elf_parser.hpp` | `loader/src/include/elf_util.h` | API comparison only; preserve the existing C ABI. |
| `zygiskd/src/monitor/status.rs` | `zygiskd/src` status/reporting paths | Diagnostic-state design reference only. |
| `zygiskd/src/monitor/abi.rs` | build/runtime ABI reporting | Compare ABI detection and diagnostics; current Vrezygisk build remains arm64-only. |
| `loader/src/common/daemon.cpp` | `loader/src/common/daemon.c` | Lifecycle/error-handling comparison; no wholesale language migration. |

NyaZygisk's process-trace cleanup, mapping anonymization, property spoofing, tracer sanitization, and similar concealment code are explicitly excluded from this port.

## YukiZygisk mapping

Reference snapshot: `Rouyashiki/YukiZygisk@bcf6fd1081cc5020663e20dc308902c07155de2c`.

| YukiZygisk path | Vrezygisk counterpart | Reuse decision |
|---|---|---|
| `userspace/zygisk/daemon/tests/root_policy_parser_test.cpp` | `zygiskd/src` root-manager parsing and host fixtures | Test-fixture style reference. Do not copy tests that assume Yuki-specific filesystem formats. |
| `userspace/zygisk/daemon/daemon_health.hpp` and `daemon_health_client.hpp` | daemon status and health reporting | Consider versioned health records and explicit error states; design only until local call sites are mapped. |
| `userspace/zygisk/daemon/crash_monitor.cpp` | Vrezygisk monitor diagnostics | Bounded crash-evidence processing reference; no process concealment behavior. |
| `kernel/uapi/yukizygisk.h`, `uapi/yukizygisk.h` | no direct counterpart | Architecture-specific kernel ABI; do not import into the userspace-only Vrezygisk design. |
| `kernel/feature/lifecycle.c` | Vrezygisk daemon/monitor lifecycle | Conceptual lifecycle comparison only; not a compatible implementation. |

YukiZygisk's kernel entry-redirection/injection backend, kernel text modification, and concealment-related features are outside scope. The UAPI is not a drop-in interface for Vrezygisk.

## Phase-1 implementation

- Added `loader/src/common/elf_file_bounds.h`: overflow-safe byte-range and table validation.
- Added `tests/host/test_elf_file_bounds.c`: deterministic tests for valid, truncated, and overflowed ranges.
- Registered the new test in `tests/host/run.sh`.
- Updated `ElfImg_create` to validate ELF identity, section/program-header table extents, section payload extents, section-name termination, symbol entry sizes, and hash-table arithmetic before use.

## Validation boundary

The host fixture is deterministic and does not require Android. A full Android NDK build and on-device runtime validation are separate gates. Do not infer 16 KB page-size, BTI, kernel, APatch, KernelSU, or Magisk compatibility from the ELF bounds tests alone.
