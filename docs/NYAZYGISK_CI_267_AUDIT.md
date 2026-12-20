# NyaZygisk main CI #267 audit for Vrezygisk

Date: 2026-12-20
Reference: `HSSkyBoy/NyaZygisk@main`
Target: `pingranQi/Vrezygisk`
Branch: `feature/nyazygisk-ci267-hardening-audit`
Base: `main`

## CI result

- Workflow run: [#267](https://github.com/HSSkyBoy/NyaZygisk/actions/runs/50628736944)
- Head commit: `700111a30a478d9315741723d117a51e41eaedf8`
- Trigger: push to `main`
- Conclusion: success
- Job: `build`, Ubuntu latest
- Job interval: 2026-12-20 13:03:46–13:11:12 UTC (7m26s)
- All reported steps completed successfully: checkout, Java 21, Android SDK, SDK 37 / NDK 27.2.12479018, Rust nightly targets, cargo-ndk, Ccache, Rust cache, Gradle `zipRelease zipDebug`, release/debug artifact extraction and upload, symbol uploads, Telegram publication.

The GitHub Actions Jobs API exposes step names, timestamps and conclusions. The raw job-log archive endpoint was not readable through the available GitHub connector, so this audit does not claim line-by-line stdout/stderr review. The successful run and commit diff are the verified evidence.

## Changes in the CI-tested commit

The commit message and patch show four relevant groups:

1. **Per-boot salted abstract IPC names**
   - A boot-specific 32-character lowercase hex salt is read from `.salt`.
   - Socket names are derived from domain-separated FNV-1a inputs: domain, work directory and salt.
   - Daemon, monitor, injected loader and init bridge use matching derivation.
   - Legacy init bridge hot-install compatibility is retained through a marker.
   - This reduces stable, guessable socket identifiers, but it is a coordinated protocol migration, not a one-file change.

2. **Release injector log reduction**
   - Adds `ZYGISK_INJECTOR_NO_LOG` compile-time no-op logging for Release injector objects.
   - Splits the common static library so ptrace-side diagnostics can remain available.
   - Guards `__cxa_atexit` / `dladdr` diagnostic work in Release.
   - Adds `--as-needed` and a neutral SONAME while retaining the output filename.
   - Vrezygisk already compiles its native logs out under `NDEBUG`; avoid duplicating this blindly. The useful follow-up is to verify the produced ELF dynamic section and ensure log-only dependencies/format strings are absent where intended.

3. **SELinux policy reduction**
   - Removes stale rules and narrows selected permissions.
   - NyaZygisk uses abstract sockets labeled in the zygote/init domains; Vrezygisk currently uses filesystem-backed sockets and a custom `zygisk_file` type. Its policy cannot be replaced with Nya's rules without first migrating every producer/consumer and validating KSU, APatch and Magisk behavior.

4. **Thread-name and identifier cleanup**
   - Removes named daemon worker/broker/watcher threads.
   - This is coupled to NyaZygisk's trace-hiding model. It should not be transplanted as a standalone cosmetic patch; assess Vrezygisk's own diagnostics and supportability first.

## Vrezygisk compatibility assessment

Vrezygisk is a C / ARM64 implementation with filesystem-backed control sockets under `/data/adb/rezygisk`, an init monitor, and existing KSU plus APatch/Magisk packaging. NyaZygisk's current branch is a Rust/C++ ptrace implementation. The following items are therefore not drop-in ports.

| Candidate | Benefit | Compatibility / risk | Decision |
|---|---|---|---|
| Per-boot salted abstract IPC names | Avoid stable socket paths/names and reduce filesystem IPC surface | High: change daemon listener, injector connector, monitor datagrams, SELinux socket context, boot salt lifecycle and upgrade compatibility together | P1 prototype only; preserve old socket fallback during rollout |
| 16 KiB ELF alignment audit | Android 15+ compatibility on 16 KiB page devices | Low-medium; validate all shipped ELF files and linker flags, not just one .so | P0; add CI gate if absent |
| Release ELF hardening audit | Reduce unused DT_NEEDED entries and verify intended SONAME / log policy | Low; inspect actual output before changing link flags | P0 |
| SELinux rule minimization | Smaller permission surface | Medium-high; current file socket label and root-manager-specific policy differ | P1 after socket design decision |
| Worker thread naming changes | Reduce stable thread-name strings | Low code cost, but support/diagnostic tradeoff and limited value in isolation | Defer |
| C++/Rust ptrace and init bridge features | Broader lifecycle/API capabilities | Very high architectural and language mismatch | Do not transplant wholesale |

## Proposed implementation gates

### Gate A — build-only checks (safe first patch)
- Enumerate every shipped ELF in both KSU and APatch packages.
- Check ELF class, machine, LOAD segment alignment and congruence with `readelf -lW`.
- Check dynamic tags (`DT_SONAME`, `DT_NEEDED`) and build IDs with `readelf -dW -n`.
- Run checks on both Release and Debug archives.
- Keep the repository's pinned NDK r30 LTS unless a measured toolchain defect requires a change.

### Gate B — IPC design prototype
- Specify a versioned socket-name derivation contract shared by C daemon, C loader and monitor.
- Generate a per-boot salt atomically with restrictive owner/mode; reject symlinks and malformed/truncated content.
- Ensure all endpoints derive identical names and salt-unavailable behavior is deterministic.
- Keep the existing filesystem socket as a temporary compatibility fallback; do not remove it until cold boot, late load, upgrade and rollback tests pass.
- Re-evaluate `sepolicy.rule` only after the socket transport and SELinux SID are confirmed on each root manager.

### Gate C — device validation
- KSU normal boot and LKM late-load.
- APatch boot and module restart.
- Magisk with built-in Zygisk disabled.
- Verify daemon startup, Zygote injection, system_server path, companion handoff, monitor restart, app launch and module uninstall/disable rollback.
- Capture logcat, `dmesg | grep -i avc`, mountinfo and state JSON on failures.

## Non-goals

- No wholesale import of NyaZygisk's ptrace injector or Rust daemon.
- No unreviewed SELinux rule replacement.
- No change to Vrezygisk's ARM64-only product scope.
- No change to NDK baseline or module protocol in this audit-only commit.

## Evidence links

- [NyaZygisk CI #267](https://github.com/HSSkyBoy/NyaZygisk/actions/runs/50628736944)
- [NyaZygisk CI workflow](https://github.com/HSSkyBoy/NyaZygisk/blob/main/.github/workflows/ci.yml)
- [NyaZygisk tested commit](https://github.com/HSSkyBoy/NyaZygisk/commit/700111a30a478d9315741723d117a51e41eaedf8)
- [Vrezygisk main](https://github.com/pingranQi/Vrezygisk/tree/main)
