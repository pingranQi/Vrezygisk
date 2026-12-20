# NyaZygisk -> Vrezygisk optimization audit

Date: 2026-12-20
Target branch: `feature/nyazygisk-optimization-audit`
Base: `main`

## Scope and confidence

This is a first-pass architecture and build-system audit based on the two repositories' current README/build metadata and the inspected build files. It is not yet a line-by-line implementation review. Every proposed port must be checked against Vrezygisk's C monitor, C loader, PLTI and CSOLoader before implementation.

## Existing Vrezygisk constraints

- ARM64-only (`arm64-v8a`); `app_process64` is the only monitored Zygote entry.
- C implementation, with PLTI and CSOLoader dependencies.
- Separate KernelSU and APatch/Magisk flavors.
- WebUI intentionally removed; root-manager module card and `/data/adb/rezygisk/state.json` are the status surfaces.
- KernelSU LKM late-load path restarts the oldest eligible ARM64 app_process service so a fresh Zygote can be observed.
- NDK r30 LTS is the documented build baseline.

## NyaZygisk features worth evaluating

| Feature | Value to Vrezygisk | Porting cost / risk | Recommendation |
|---|---|---|---|
| 16 KiB ELF segment alignment | High for Android 15+ devices using 16 KiB pages; Nya applies `-Wl,-z,max-page-size=16384` to 64-bit injected artifacts | Low; verify every shipped ELF and toolchain behavior | **P0: audit and adopt where compatible** |
| Hardened ELF parsing / bounds validation | Improves robustness against malformed or unusual ELF images and linker edge cases | Medium; must preserve C ABI and CSOLoader assumptions | **P1: selectively port tests and validation patterns** |
| Android APS2 packed relocation support | Useful if Vrezygisk's PLT/GOT handling or custom linker encounters packed relocations | Medium-high; depends on actual PLTI/CSOLoader coverage | **P1: first add fixtures/tests, then implement only missing coverage** |
| Init lifecycle bridge (resident init PLT/GOT hooks + pidfd Zygote exit tracking) | Could reduce dependence on tracing PID 1 and improve Zygote lifecycle event detection | Very high; invasive PID 1 hook, SELinux/socket lifecycle and fallback complexity | **P2: prototype behind default-off flag; never replace existing monitor path initially** |
| Bounded Zygote recovery state machine | Potentially improves recovery from missed fork/exec events and late starts | Medium; must reconcile with Vrezygisk's existing late-load restart behavior | **P1: compare state transitions and port only missing safeguards** |
| Runtime diagnostic/config channel | More actionable runtime state and feature toggles without reflashing | Medium; Vrezygisk deliberately removed WebUI, so use existing state.json/module-card surfaces first | **P1: extend structured diagnostics, not WebUI** |
| ZN API v4 + HyperOS Runtime API | Enables modules targeting the Zygisk Next API and HyperOS spawner callbacks | Very high; new API surface, C++ runtime assumptions, module ABI and hook backends | **P2: separate optional compatibility project after API demand is confirmed** |
| Dobby + YukiPLT/ByteHook/LSPlt multi-backend hook engine | More hook compatibility for ZN modules | High; Vrezygisk currently uses PLTI; adding multiple engines increases binary size and maintenance | **P3: avoid unless ZN API support is in scope** |
| Custom ELF module loader / anonymous memory / CFI shadow handling | May reduce linker-visible module mappings and support advanced concealment cases | Very high; loader/relocation/TLS/CFI correctness and device-specific crash risk | **P3: do not transplant wholesale** |
| Multi-ABI support | Expands device coverage | Conflicts with the explicit ARM64-only product goal and increases test matrix | **Out of scope unless project direction changes** |
| WebUI dashboard | Better runtime visibility and app exclusion management | Medium-high; conflicts with deliberate WebUI removal | **Do not reintroduce by default; improve root-manager diagnostics** |

## Important architectural mismatches

1. **Injection mechanism:** Vrezygisk is built around an init monitor and fork/exec injection path; NyaZygisk is ptrace-based. Nya's ptracer, trace-cleaning and init-agent code are not drop-in replacements.
2. **Language/runtime:** Vrezygisk is C and NDK r30 LTS; Nya's loader is C++23 and documents NDK r27.2. Do not copy C++ components or downgrade/upgrade NDK without an isolated compatibility build.
3. **Hook stack:** Vrezygisk pins PLTI; Nya carries several independent PLT/inline hook backends. Keep the current minimal dependency graph unless a concrete compatibility gap is demonstrated.
4. **Product scope:** Vrezygisk explicitly removes WebUI and non-ARM64 paths. Those Nya features are not optimizations under the current product requirements.
5. **Root-manager backends:** preserve Vrezygisk's distinct KernelSU and APatch/Magisk packaging and late-load behavior. Any new daemon or bridge must be tested separately on all three manager families.

## Proposed implementation sequence

### P0 — low-risk build/runtime hardening
- Audit all 64-bit ELF outputs for 16 KiB page compatibility (ELF LOAD alignment, segment congruence, and runtime mapping).
- Add CI inspection using `readelf -lW` and fail builds when an artifact violates the supported page-size policy.
- Verify BTI/PAC properties and Android linker behavior before adding branch-protection flags globally.

### P1 — correctness and observability
- Build malformed-ELF and packed-relocation test fixtures.
- Compare CSOLoader and PLTI behavior against Nya's bounds-validation and APS2 handling; port only missing cases.
- Extend `state.json` with stable, versioned health/error fields (monitor, tracer/injector, Zygote PID/generation, last event, recovery reason) without exposing sensitive paths or process data.
- Review late-load/recovery transitions for bounded retries, timeouts and explicit failure states.

### P2 — isolated research prototypes
- Prototype an optional init lifecycle bridge on a dedicated experimental branch/feature flag.
- Keep the current monitor path as fallback and make disabling the bridge a guaranteed recovery path.
- Evaluate ZN API compatibility only as a separate milestone with a compatibility test suite.

### P3 — explicitly deferred
- No wholesale ptrace injector replacement.
- No custom linker or anonymous-memory port without a measured detection/compatibility requirement.
- No WebUI or extra ABI expansion under the current ARM64-only scope.

## Required validation before merging implementation

- Build both `ROOT_IMPL=ksu` and `ROOT_IMPL=apatch` debug/release flavors with the documented NDK.
- Validate each ELF with `readelf -h -l -d`; check 4 KiB and 16 KiB page-size devices.
- Boot-test Android API 25 minimum and current Android releases; include AOSP/Pixel and at least one vendor ROM.
- Test KernelSU normal boot and LKM late-load; APatch; Magisk with built-in Zygisk disabled.
- Verify Zygote/system_server stability, app launch, module load/unload, recovery after monitor failure, and uninstall/disable rollback.
- Capture `logcat`, kernel AVC denials and module `state.json` for every failure.
- Do not enable PID 1 hooks or direct Zygote mount changes by default without multi-device soak testing.

## References

- Vrezygisk: https://github.com/pingranQi/Vrezygisk
- NyaZygisk: https://github.com/HSSkyBoy/NyaZygisk
- NyaZygisk loader build: `loader/src/CMakeLists.txt`
- NyaZygisk Gradle configuration: `build.gradle.kts`
