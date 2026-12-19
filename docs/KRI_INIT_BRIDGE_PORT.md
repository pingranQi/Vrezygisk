# KriZygisk lifecycle and Init Bridge port plan

Target branch: `feature/kri-init-bridge`

This document records the port boundary before runtime changes. It is intentionally explicit about the two different mechanisms in KriZygisk.

## Scope

Port these as independent, opt-in features:

1. `detach_init_after_boot`: release PID 1 only after the active Zygote is injected, system_server is running, and a pidfd is successfully registered for that exact Zygote. On Zygote exit, reacquire init tracing before attempting recovery.
2. `init_agent`: optional resident Init Agent. The agent intercepts init's exec-family PLT/GOT slots and reports target execs to the monitor over an abstract UNIX datagram socket. The monitor authenticates sender credentials and adopts the direct init child before exec.

Do not conflate the two. The Init Agent is not the pidfd-based release mechanism. The pidfd watcher is still required for safe post-boot detachment and restart recovery.

## Source facts

- KriZygisk monitor is C++ and uses an event-loop handler model.
- Vrezygisk ptracer/monitor is C18 and uses a fixed callback-based epoll loop.
- Vrezygisk already receives `ZYGOTE64_INJECTED` from its daemon, but currently has no system_server milestone, pidfd watcher, or post-boot detach state.
- Vrezygisk's current `trace_zygote()` path is an injector for the Zygisk payload; it is not an Init Agent loader.
- KriZygisk's `init_bridge/agent.cpp`, `helper.cpp`, `plt_hook.cpp`, and `init_bridge_protocol.hpp` form a separate resident-library and IPC subsystem. They cannot be copied alone and expected to work.

## Port architecture

### Phase A — lifecycle release

- Add a config key `detach_init_after_boot=1` under `/data/adb/rezygisk/config.prop`; default is off.
- Add a one-second timerfd to the Vrezygisk monitor event loop.
- Detect the exact init-owned primary Zygote by executable, PPid, and exact argv[0] name; reject ambiguous/multiple candidates.
- Detect `system_server` independently. Do not infer its startup from a Zygote-injected notification.
- Open pidfd for the exact Zygote and keep init traced unless pidfd creation succeeds.
- Request `PTRACE_INTERRUPT` for PID 1 and detach only after the corresponding `PTRACE_EVENT_STOP`.
- On pidfd readability, clear the injected milestone and re-seize PID 1.

#### Mandatory recovery prerequisite (not implemented yet)

The current Vrezygisk injector is synchronized to the Zygote's `__libc_init` GOT call. It is launched after the monitor observes a fork/exec transition from init. It does not currently expose a verified live-attach/rearm operation for a Zygote that has already passed `__libc_init`.

Consequently, re-seizing PID 1 after a pidfd event is not, by itself, sufficient: the replacement Zygote may have been forked and passed the injection point during the interval in which PID 1 was detached. The port MUST NOT enable automatic detach until one of the following is implemented and tested:

1. A live-Zygote rearm path that can safely inject an already-running Zygote without assuming `__libc_init` will run again; or
2. An explicit, bounded recovery policy that identifies and restarts only the exact init-owned primary Zygote after PID 1 has been successfully re-seized, then verifies that the newly forked instance is injected.

Do not silently substitute `kill(pid, 0)`, blind PID reuse, or a best-effort `PTRACE_SEIZE` for this prerequisite. If recovery cannot be guaranteed, leave PID 1 traced and do not advertise `detach_init_after_boot` as supported.

- If pidfd is unavailable or denied, retain the existing init tracing path. Never substitute `kill(pid, 0)` polling for pidfd identity.
- Manual STOP/START/EXIT must distinguish user-requested stop from intentional post-boot detachment. A START must cancel the watcher and restore the expected tracing state.



#### Current Vrezygisk protocol blocker (confirmed from source)

The current success notification cannot safely seed a pidfd watcher:

- `loader/src/injector/entry.c` calls `rezygiskd_zygote_injected()` with no PID argument.
- `loader/src/common/daemon.c` sends only the `ZygoteInjected` action byte to the daemon.
- `loader/src/ptracer/monitor.c` receives `ZYGOTE64_INJECTED` / `ZYGOTE32_INJECTED` as a command with no payload and stores only a boolean `zygote_injected`.
- The ptracer already knows the target PID at the `trace_zygote(pid)` command boundary, but that PID is in a short-lived tracer process; it is not persisted in the monitor's status protocol.

Before a pidfd can be considered the identity of the successfully injected Zygote, the protocol must be extended end-to-end. Minimum design:

1. Add a versioned daemon action carrying the target PID and ABI; do not reinterpret the existing one-byte action.
2. Have the injector report the PID only after the Zygisk entry point completed successfully and the target is returned to its expected execution state.
3. Have the monitor validate that PID against `/proc/<pid>/stat` (PPid=1), `/proc/<pid>/exe`, and the exact primary-Zygote argv identity; then open pidfd and retain it.
4. Revalidate identity after opening pidfd, and store the PID only as diagnostic metadata. All lifecycle decisions must use the pidfd, not a later lookup by PID.
5. On Zygote exit, do not set the ABI's injected status back to true until a new process has independently completed injection and reported its own identity.

This also means the existing `zygote_injected` boolean is insufficient for restart-safe detach. It must become a per-ABI state tied to a specific live process identity (pidfd + verified metadata), while preserving the existing status JSON contract or versioning it explicitly.

### Phase B — Init Agent

- Build the resident Agent as a separate shared object for each supported ABI; do not link it into the ptracer executable.
- Reuse the KriZygisk protocol only after reviewing and preserving its license/provenance notices.
- Inject the Agent into PID 1 through a dedicated path. Do not route PID 1 through the existing `trace_zygote()` implementation.
- Use a versioned fixed-size datagram, `SO_PASSCRED`, and verify SCM credentials plus PPid=1 before adopting a child.
- The monitor must ACK every well-formed or malformed event so an init child cannot block indefinitely.
- Hook exec-family PLT/GOT relocations only; do not patch libc text pages.
- If Agent injection or socket setup fails, fall back to the existing init-ptrace mode without leaving PID 1 stopped.

### Phase C — integration and validation

- Add explicit monitor modes: `ptrace_init`, `ptrace_init_detached`, and `init_agent`.
- Ensure manual STOP/START/EXIT and module refresh cannot leave a stale pidfd, stale socket, or an init child ptraced indefinitely.
- Add host tests for exact Zygote names, state transitions, pidfd-unavailable fallback, malformed bridge frames, and duplicate monitor startup.
- Build and test arm64-v8a first; only add armeabi-v7a Agent after its ELF relocation and ABI-specific injection path are verified.

## Safety invariants

- Default configuration must preserve today's behavior.
- Never detach PID 1 unless a live pidfd is held for the unique injected Zygote AND a tested Zygote-restart recovery path is available.
- Never detach PID 1 while a configured native-service target still requires exec interception.
- Never use a PID number as a durable process identity after its pidfd has signaled.
- A failed re-seize or failed Agent startup must be visible in logs and status; it must not silently report the monitor as healthy.
- No boot-time shell loop, sleep loop, or blocking wait is added to post-fs-data/service scripts.

## Build boundary

Vrezygisk currently builds the ptracer as C18. Phase A should remain C18 and reuse the existing Makefile. Phase B requires an explicit C++20 compile/link path for the Agent and PLT relocation code, with the Android NDK's libc++ selected deliberately. Do not change the whole ptracer to C++ merely to accommodate the Agent.

## Provenance

KriZygisk is GPL-3.0-derived code. Preserve original copyright and license headers on any ported source. Keep Vrezygisk's own project identity; do not reuse KriZygisk/KRILIKD names, logos, or branding. Record source paths and upstream commit IDs in the eventual implementation commit.


## Runtime progress: Zygote identity notification (protocol step)

The first runtime slice now forwards process identity through the existing channels:

- libzygisk.so sends the current process PID and ABI after its injection entry completes.
- zygiskd reads the fixed-width payload from the existing cp64.sock stream request and forwards it in the existing init_monitor datagram envelope.
- monitor.c rejects malformed payloads, non-positive PIDs, ABI/command mismatches, non-init children, and executable paths that do not match the declared ABI (/system/bin/app_process64 or /system/bin/app_process32).
- The old boolean-only notification has therefore become a PID-bearing event. The protocol is intentionally internal to the same module release; old injector binaries that send only the action byte will not produce a valid event.

This is **not** init detach support. The monitor currently validates the PID at event receipt but does not yet retain a pidfd, validate the primary-Zygote argv contract, observe Zygote exit/restart, or implement rearm/recovery. detach_init_after_boot remains unimplemented and must remain disabled. No automatic detach is permitted until those lifecycle and recovery steps are implemented and tested.

Build configuration observed in this repository: NDK r30 LTS (30.0.16248370), Android API level 25 by default, arm64-v8a only in common.mk; loader C sources use C18 and zygiskd uses C99 with -Werror. This protocol slice has not yet been built with the NDK or exercised on a device.
