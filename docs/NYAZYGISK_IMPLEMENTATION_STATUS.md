# NyaZygisk feature implementation status

Branch: `feature/nyazygisk-optimization-audit`

## Implemented in this branch

### 1. ELF Bounds Validation — partial hardening

File: `loader/src/common/elf_util.c`

- Validate every file-backed `PT_LOAD` segment against the mapped ELF file size.
- Reject `p_filesz > p_memsz`.
- Validate `p_align` as 0/1 or a power of two and enforce ELF virtual-address/file-offset congruence.
- Existing section-table, symbol-table, string-table, SysV hash and GNU hash bounds checks remain in place.

Not yet covered: extended program-header numbering (`PN_XNUM` is deliberately rejected), dynamic-table pointer ranges in every downstream consumer, and malformed ELF corpus/fuzz testing.

### 2. APS2 Packed Relocations — capability already exists; hardening outstanding

The pinned PLTI submodule commit `ba339e98ec5d9aeb5276200828ba69679a4d9fe0` already parses `DT_ANDROID_REL` and `DT_ANDROID_RELA`, validates the `APS2` magic, and unpacks Android packed REL/RELA relocations for PLT/GOT lookup. Therefore adding a second APS2 decoder to Vrezygisk would duplicate functionality and risk inconsistent relocation semantics.

The pinned PLTI decoder currently has hardening gaps that require a PLTI source patch (the code lives inside a Git submodule, not the parent repository):
- SLEB128 decode call sites do not consistently check decoder error/end-of-buffer state.
- Relocation count is used for allocation without an explicit project-level upper bound.
- Group size and accumulated relocation offsets/addends need overflow and remaining-input checks.
- The unpack loop must reject zero-sized groups, groups larger than remaining relocation count, and trailing/truncated input.

No local PLTI parser patch is claimed in this commit. The next safe step is to fork/vendor the pinned PLTI source or submit an upstream patch, then add malformed APS2 fixtures before changing the submodule pointer.

### 3. Zygote / daemon recovery — bounded daemon restart

File: `loader/src/ptracer/monitor.c`

- When a managed `zygiskd` child exits, clear its stale PID and retain the exit reason.
- Permit up to three daemon restart attempts per monitor lifetime.
- Restart is lazy: the next eligible primary Zygote exec event calls `ensure_daemon_created()`.
- After the restart budget is exhausted, injection stops through the existing fail-closed monitor path.
- Existing Zygote crash circuit breaker remains unchanged.

This does not restart PID 1, forcibly restart Zygote, or restart the monitor process. Those behaviors need separate lifecycle design and device testing.

### 4. Init Lifecycle Bridge — deferred, not enabled

No PID 1 PLT/GOT agent was added. NyaZygisk's resident init bridge has a different IPC and lifecycle contract from Vrezygisk's monitor. A safe port needs:
- a bounded, versioned event protocol;
- pidfd capability detection and a tested ptrace fallback;
- duplicate-event and PID-reuse protection;
- SELinux/socket permission validation on KSU, APatch and Magisk;
- an explicit feature flag defaulting off;
- proof that disabling the bridge leaves the existing monitor path operational.

Implementing PID 1 hooks without these tests would be an unsafe transplant rather than a verified optimization.

### 5. Runtime Diagnostics — schema v1

File: `loader/src/ptracer/monitor.c`

`/data/adb/rezygisk/state.json` now:
- is emitted at monitor startup, before the daemon handshake;
- uses `schema_version: 1`;
- records monotonic uptime, monitor PID, readable state and numeric state code;
- records daemon PIDs, running state, error reason and loaded module IDs;
- records per-ABI Zygote injection status;
- JSON-escapes quotes, backslashes and control characters in all dynamic strings;
- emits JSON `null` for root implementation before it is known.

The file is still written atomically through a sibling temporary file and rename.

## Validation status

**Not yet built or device-tested in this environment.** The repository's documented build requires Android NDK r30 LTS and submodules. Before merge:

1. Build KSU and APatch/Magisk debug + release flavors.
2. Run malformed ELF tests for truncated headers, invalid PT_LOAD ranges, bad alignment and integer-overflow boundaries.
3. Add APS2 REL and RELA fixtures, including truncated SLEB128, invalid group sizes, offset overflow and trailing bytes.
4. Simulate daemon normal exit, signal termination, rapid repeated crashes, and restart-budget exhaustion.
5. Parse `state.json` with a strict JSON parser while injecting module IDs/reasons containing quotes, backslashes, tabs and control characters.
6. Test normal boot and KernelSU LKM late-load; verify APatch and Magisk paths separately.

Do not merge the Init Lifecycle Bridge until its independent prototype passes the above lifecycle and SELinux checks.
