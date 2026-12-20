# NyaZygisk main CI review and Vrezygisk port plan

Review date: 2026-12-20

## Scope and baseline

- Reference: https://github.com/HSSkyBoy/NyaZygisk, `main`.
- Latest inspected workflow run: [#267](https://github.com/HSSkyBoy/NyaZygisk/actions/runs/50628736944), commit `700111a30a478d9315741723d117a51e41eaedf8`; job `build` completed successfully.
- Previous inspected run: [#266](https://github.com/HSSkyBoy/NyaZygisk/actions/runs/50627198290), commit `cfaa6a016d8988fe4c4ec1be1efe0ee418b226a5`; job `build` completed successfully.
- Vrezygisk baseline: `main` at `4b5c2846170911982d2a1965354617ea63413dca`.

The latest two upstream runs are green. They prove that the upstream build/package pipeline completed; they do not prove runtime correctness on device or compatibility with Vrezygisk's C implementation.

## CI log observations

1. The Gradle/native build completed successfully in both inspected runs.
2. The logs contain third-party native warnings from vendored YukiPLT and Dobby (including deprecated `std::aligned_storage`, unused parameters, signedness and initializer warnings). These are dependency warnings, not evidence of a Vrezygisk defect. Keep warning cleanup scoped to pinned dependency updates or narrowly reviewed patches; do not globally suppress compiler diagnostics.
3. The latest run reports Node.js 20 deprecation for `actions/checkout@v4` and `actions/upload-artifact@v4`. This is workflow maintenance, not a runtime blocker. Vrezygisk's CI should keep using maintained action majors and pin immutable SHAs when practical.
4. The Telegram publishing step is optional when its secrets are absent. Artifact creation/upload and Telegram notification should remain separate so missing notification credentials cannot hide a build failure.
5. The upstream build takes several minutes and caches native/Rust artifacts. Vrezygisk already has host regression tests, protocol checks, archive-layout checks and a two-root-manager build matrix; preserve these gates when porting runtime changes.

## Candidate functional improvements

### P0 — Zygote unmount safety

Audit Vrezygisk's unmount path against the upstream child-zygote and mount-propagation fixes:

- Before detaching mounts, identify child/webview zygotes and inspect open file descriptors whose resolved paths are under candidate mounts.
- Parse per-thread mountinfo where the operation depends on the calling thread's mount namespace.
- Treat any mount optional-field token beginning with `shared:` as propagation-sensitive; do not detach shared mounts directly.
- Centralize path-boundary checks (exact match or slash-delimited descendant) to prevent prefix collisions such as `/system_ext` matching `/system`.
- Preserve a per-app namespace fallback when direct zygote unmount is unsafe.

Do not copy the upstream C++ implementation verbatim: Vrezygisk is C and has its own ptrace/mount lifecycle. Add host tests for path boundaries, shared/slave mount options, deleted/truncated FD links, and child-zygote exemptions before changing the live path.

### P1 — Injection resource lifecycle

Review the upstream symmetric CFI cleanup, app_zygote teardown and pre-mapped shared-memory work:

- Make every failure path restore registers, detach/continue traced tasks as appropriate, close remote/local descriptors and release temporary mappings.
- Ensure app_zygote and ordinary zygote paths have symmetric teardown.
- If shared memory is used for injector handoff, map/validate it before the critical stop window and make ownership/cleanup explicit.
- Add failure-injection tests around each acquisition boundary; do not assume a successful happy-path CI build covers ptrace timing.

### P1 — IPC and daemon hardening

The upstream #267 change uses per-boot salted abstract UNIX socket names, domain separation between socket purposes, compatibility handling for an existing bridge, and autobind for replies. Vrezygisk currently uses filesystem socket paths under its runtime directory.

A port requires a protocol/version design first: both daemon and loader must agree on names, boot salt lifetime, permissions, SELinux socket-creation context, stale-socket behavior and hot-install compatibility. Keep the existing filesystem transport as a fallback until device tests cover Magisk, KernelSU and APatch. Do not switch only one endpoint.

### P2 — Release hygiene

- Keep release logging compiled out while preserving debug diagnostics.
- Apply `--as-needed` only after checking each target's dynamic dependencies.
- Treat SONAME changes as ABI/runtime changes and inspect loaded-module behavior before adopting them.
- Reduce SELinux policy only after AVC-based device coverage; never delete an allow rule solely because a clean CI build passes.

## Required validation for each port

1. `sh tests/host/run.sh`
2. `python3 tools/check_protocol.py`
3. `make ROOT_IMPL=ksu all` and `make ROOT_IMPL=apatch all` with the repository-pinned Android NDK.
4. Validate each ZIP with `unzip -t`, archive-layout assertions and the existing size budget.
5. Device matrix: Magisk (built-in Zygisk disabled), KernelSU, APatch; ordinary app, system_server, webview_zygote and app_zygote; cold boot and late-load where supported.
6. Capture `logcat`, `dmesg`/AVC denials, `/proc/<pid>/mountinfo`, FD snapshots and process state around injection/unmount failure cases.

## Implemented in this staging branch

- Added parsing for mountinfo optional propagation fields: `shared:`, `master:`, and `unbindable`.
- The clean-namespace cleanup path now skips a candidate mount if it is unexpectedly still marked `shared:` after the recursive-slave transition. This is a fail-closed guard; the existing `unshare(CLONE_NEWNS)` plus `mount(MS_REC | MS_SLAVE)` sequence remains the primary isolation mechanism.
- Extended host fixtures for shared, slave, unbindable, private and long-path mountinfo records.
- The existing KSU/APatch CI matrix runs on every push to this staging branch.
- Hardened `save_mns_fd()` handoff: the child now requires an explicit parent acknowledgement before exiting successfully; the parent validates the readiness byte, namespace-FD open, acknowledgement write and child exit status. Failure paths close any acquired namespace FD and reap the helper process.
- Hardened `remote_call()` in the ptracer: validate arguments, require complete remote stack writes, check `PTRACE_CONT`, require the expected SIGSEGV stop, and verify the instruction pointer reached the requested return address before accepting the call result.

The parser and cleanup guard are implemented. Device-level namespace propagation behavior remains to be verified on real kernels. Open-FD/child-zygote inspection is not implemented yet; it requires a lifecycle design that accounts for descriptors remaining valid after mount detachment.

## Non-goals for this staging branch

- No blind cherry-pick of NyaZygisk's Rust/C++ implementation into this C codebase.
- No change to supported ABI/root-manager matrix without a separate compatibility decision.
- No default-on experimental anonymous-memory or custom-linker behavior.
- No SELinux policy broadening without a demonstrated denial and a minimal rule.

This document records the audit, staged implementation and remaining validation work.
