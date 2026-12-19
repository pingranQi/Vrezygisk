# Feature implementation status: Companion, per-module app policy, mount namespaces

Branch: `feat/nyazygisk-krizygisk-port`

## Repository facts verified on this branch

### Companion Broker (P0)

This is already implemented; it is not a missing subsystem.

- `zygiskd/src/zygiskd.c::spawn_companion` starts one companion process per module, sends the module name and library fd, and performs the initial entry handshake.
- `zygiskd/src/zygiskd.c::RequestCompanionSocket` validates the module index, checks the broker socket, restarts a dead companion, and passes the requesting client fd with SCM_RIGHTS.
- `zygiskd/src/companion.c` resolves `zygisk_companion_entry`, acknowledges availability, and dispatches each client fd to a detached worker.
- `loader/src/common/daemon.c::rezygiskd_connect_companion` and `loader/src/injector/hook.c::api_connect_companion` expose the existing Zygisk API.

Porting action: retain this protocol and add regression coverage rather than importing a second broker. Important tests are invalid module index, module without companion entry, companion crash/restart, client disconnect during handoff, Zygote restart, fd ownership and SIGPIPE handling. Broker failure must return -1 to that requester and must not terminate zygiskd or block Zygote specialization.

### Per-module App allowlist / blocklist (P1)

No per-module process policy was found in the loaded module structure or callback dispatch path. Current `rz_run_modules_pre/post` dispatches callbacks to every registered module. The daemon's `GetProcessFlags` only returns root-manager process flags; it does not return a per-module selection mask.

Recommended implementation contract:

- Keep a small text config in each module directory, accessed via the existing `GetModuleDir` / `rezygiskd_get_module_dir(index)` dirfd API. Suggested filename: `rezygisk_apps.conf`.
- Format: `mode=allow` or `mode=deny`, followed by exact package names, one per line; blank lines and lines beginning with `#` are ignored.
- Default when the file is absent: allow all (backward compatible).
- `mode=allow`: only listed packages receive that module's app callbacks.
- `mode=deny`: listed packages are skipped; all others receive callbacks.
- Reject malformed package tokens and overlong files; never treat a parse failure as an empty allowlist. On parse failure, fall back to allow-all and log once.
- Resolve package identity once per specialization from validated `app_data_dir` basename, with UID ownership validation; use `nice_name` only as a fallback for ordinary non-isolated processes. Strip the `:process` suffix only for fallback matching. Shared UID and isolated-process cases need explicit tests.
- Apply filtering to that module's pre/post app callbacks only. Do not suppress module entry/registration in the Zygote, server-specialize callbacks, or companion process unless a separate policy is explicitly added.
- Cache parsed policy at module load. No file I/O, locks, heap allocation or package-manager calls in the hot callback loop.

Implementation touchpoints: `loader/src/injector/module.h` (policy fields), `loader/src/injector/hook.c::load_modules_only` (read config using module dirfd), `rz_run_modules_pre` and `rz_run_modules_post` (per-module decision), plus host tests for parser and matcher. A versioned binary daemon protocol is not needed for the first iteration.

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
- Companion Broker: existing implementation retained; regression tests still required.
- Per-module App policy: design specified here; runtime implementation and tests are not yet committed.

## Build / device gate

The GitHub API edit does not run the Android NDK build or device tests. Before enabling this namespace change in a release, build both supported flavors with the repository-pinned NDK and run on-device namespace/boot tests. Do not claim runtime validation from a successful GitHub commit alone.
