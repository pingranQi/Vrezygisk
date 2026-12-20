# Feature implementation status: Companion, per-module app policy, mount namespaces

Branch: `feat/nyazygisk-krizygisk-port`

## Repository facts verified on this branch

### Companion Broker (P0)

This is already implemented; it is not a missing subsystem.

- `zygiskd/src/zygiskd.c::spawn_companion` starts one companion process per module, sends the module name and library fd, and performs the initial entry handshake.
- `zygiskd/src/zygiskd.c::RequestCompanionSocket` validates the module index, checks the broker socket, restarts a dead companion, and passes the requesting client fd with SCM_RIGHTS.
- `zygiskd/src/companion.c` resolves `zygisk_companion_entry`, acknowledges availability, and dispatches each client fd to a detached worker.
- `loader/src/common/daemon.c::rezygiskd_connect_companion` and `loader/src/injector/hook.c::api_connect_companion` expose the existing Zygisk API.

Porting action: retain this protocol rather than importing a second broker. A handoff race was fixed in `zygiskd/src/companion.c`: the worker is now created and detached before the success byte is sent, and module entry execution is gated until after that byte. Thread-creation or handshake failure closes only that request fd; it no longer reports success before a worker exists.

Regression tests are still required for invalid module index, module without companion entry, companion crash/restart, client disconnect during handoff, Zygote restart, fd ownership, SIGPIPE, worker allocation failure, and pthread creation failure. Broker failure must return -1 to that requester and must not terminate zygiskd or block Zygote specialization.

### Per-module App allowlist / blocklist (P1)

No per-module process policy was found in the loaded module structure or callback dispatch path. Current `rz_run_modules_pre/post` dispatches callbacks to every registered module. The daemon's `GetProcessFlags` only returns root-manager process flags; it does not return a per-module selection mask.

Implemented on this branch:

- Added `loader/src/injector/app_policy.h/.c` and wired the parser into `loader/Makefile`.
- Each module can provide `rezygisk_apps.conf` in its module directory, read via the existing `GetModuleDir` dirfd API. No daemon protocol change is required.
- Syntax: `mode=allow` or `mode=deny`, followed by exact package names. Blank lines and `#` comments are ignored.
- Missing file defaults to allow-all for backward compatibility. Invalid, unreadable, embedded-NUL, over-16-KiB, or over-128-entry files reset to allow-all.
- Policy is loaded once while modules are loaded in Zygote. App package identity uses the basename of `app_data_dir`, with `nice_name` minus the `:process` suffix as fallback.
- Excluded apps skip that module's `zygisk_module_entry` and app pre/post callbacks, preventing module entry code from installing process-local hooks in excluded apps. Server-specialize callbacks remain unaffected.
- The specialize decision is an exact string comparison over cached rules; it performs no file I/O, heap allocation, lock, or PackageManager query.
- Added `loader/tests/app_policy_test.c` covering absent config, allow, deny, exact matching, unknown package identity, malformed entries, and empty allowlists. Test procedure: `docs/PER_MODULE_APP_POLICY.md`.

Review caveats:
- Package basename is not validated against PackageManager or UID ownership; the code intentionally avoids framework queries in the Zygote hot path. Shared UID, secondary-user, isolated-process, and child-Zygote behavior still requires device validation.
- Config changes require a Zygote restart.
- The test source has been committed but has not been executed in this environment; NDK build and device validation remain outstanding.

### DenyList Namespace (P1)

The core Clean/Mounted namespace manager is also already present.

- `loader/src/injector/hook.c::update_mnt_ns` asks zygiskd for a cached namespace and switches with `setns(CLONE_NEWNS)`.
- `rz_app_specialize_pre` gets process flags and switches DenyList apps to Clean before module pre-specialize callbacks.
- `zygiskd/src/zygiskd.c::UpdateMountNamespace` creates/caches namespace descriptors through `save_mns_fd`.
- `zygiskd/src/utils.c::save_mns_fd` creates the Clean namespace and detaches selected root mounts.

A concrete isolation defect was fixed in this branch: the Clean namespace creation path previously ignored the return from `unshare(CLONE_NEWNS)` and did not explicitly convert inherited shared mounts to recursive-slave. It now aborts on unshare failure and runs `mount(NULL, "/", NULL, MS_REC | MS_SLAVE, NULL)` before root unmounts. This prevents detach propagation into the source namespace. The Mounted namespace path remains unchanged.

Remaining namespace validation:
- Verify the cached Clean namespace has no root-manager mounts while preserving required system/product/vendor overlays.
- Verify unmount propagation does not alter init, Zygote, or the cached Mounted namespace.
- Verify failure to unshare, make-slave, or detach returns an error without falling through to operate on the source namespace.
- Verify system_server ordering and first-process cache creation.
- Test KSU, APatch and Magisk separately; inspect AVC denials and mountinfo before/after.

## Commit status

- `34771d30`: Clean namespace creation now checks `unshare` and establishes recursive-slave propagation before unmounting.
- Companion Broker: existing implementation retained; request handoff acknowledgment race fixed; regression tests still required.
- Per-module App policy: runtime parser, module-state integration, callback gating, and test source committed; compile and device tests remain outstanding.

## Build / device gate

GitHub Actions run [#796](https://github.com/pingranQi/Vrezygisk/actions/runs/50557409374) completed successfully for both KSU and APatch build flavors using the repository-pinned Android NDK r30 LTS / API 25. This confirms compile and archive-layout checks for the branch snapshot tested by that run. The app-policy parser test binary was not executed by CI, and no device validation has been performed. Before release, run parser tests on-device and validate package identity, companion crash/restart, and Clean/Mounted namespace behavior on real Magisk, KSU, and APatch devices.
