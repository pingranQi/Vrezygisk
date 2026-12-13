# Treat Wheel feature port

Upstream: https://github.com/PerformanC/Treat-Wheel-Zygisk  
Imported revisions: `34267f63ed5b141e363f0c71b862a428494d5b01`, `3088ae139c3bc72d364f6af86d66646bdcf7e20c`, `f45e7dfbff1264fd41426641cf616fe9c10e5ac3`, and `2db040a5d0983789bb1a2adbb641f57472e1c106`  
License: AGPL-3.0. The upstream LICENSE and NOTICE are retained in this directory.

## Integration

Treat Wheel is compiled into the ReZygisk loader (`libzygisk.so`) under
`loader/src/injector/treat_wheel/`. It no longer ships as a separately
registered Zygisk module and no longer opens a Treat Wheel companion channel.
The loader invokes the embedded runtime after third-party pre-specialize
callbacks and after third-party post-specialize callbacks, preserving the
former "last module" ordering.

The persistent settings file remains at `/data/adb/treat_wheel/state` and is
copied into the ReZygisk module package. The loader reads it directly in each
specialized app process. The independent `treat-wheel/` tree is retained as
the upstream import/reference snapshot and license record; it is not part of
the normal package build.

## Ported runtime features

- GSI environment marker cleanup.
- Zygote mount-entry buffer cleanup performed locally in each specialized process; the cross-process companion pointer cache is no longer required.
- ReVanced/Morphe mount cleanup based on active modules' `tw_config`, with mount targets read from PID 1 and detached in the target process namespace.
- Custom font warm-up through Android Typeface JNI, scanning active module font directories in-process.
- Denylist logic inversion through ReZygisk mount-namespace snapshots.
- libc atexit registration cleanup before module unload.
- Linker/Frida trace cleanup using the upstream ELF symbol resolver, including Android 18 linker-name discovery through `dl_iterate_phdr` and the inlined `ProtectedDataGuard::protect_data` path.

## Excluded or not implemented

- Maps parsing and maps hiding are not included.
- `disable_prop_spoofing` is retained as a compatibility setting only; this
  upstream revision has no property-spoofing execution path.
- The upstream settings WebUI is not imported. Settings are edited in the
  persistent state file.
- Companion-side crash checkpointing and status-file transitions were removed;
  the embedded runtime is part of the resident loader and is not dlclosed per app.
- `disable_prop_spoofing` remains a compatibility key; this upstream import has
  no property-spoofing execution path.

## Configuration

Persistent settings are stored at `/data/adb/treat_wheel/state`. The default
file is created on first boot and preserved across module updates. Set a
`disable_...` value to `true` to disable that feature; set `ignoring=true`
to make the plugin skip processing.

The companion scans active module directories for ReVanced/Morphe `tw_config` files
with:

```properties
module_type=revanced (or morphe)
allow_umount=true
```

After editing the state file, restart affected app processes (or reboot for a
clean full-process test).

## Compatibility and verification notes

- Built for `arm64-v8a`, Android API 25, using Android NDK
  30.0.16248370 and the ReZygisk API v5 layout.
- The atexit and linker routines depend on private Bionic/linker symbols.
  Android 18 no longer exports `soinfo::get_realpath()` and inlines Page Data
  Guard; the imported implementation resolves the linker name from
  `dl_iterate_phdr`/`link_map` and falls back to `ProtectedDataGuard::protect_data`.
  Unsupported Android builds may still report feature-specific failures;
  validate these routines on each Android release/device family.
- ReVanced/Morphe cleanup uses PID 1's mountinfo as the mount-target reference.
  ROMs that isolate PID 1 or hide its mountinfo may cause this optional cleanup
  to skip or report errors; verify on each root implementation and ROM.
- Custom font loading depends on the platform's private
  `Typeface.nativeWarmUpCache(String)` method.
- CI compilation/package success is not proof of runtime compatibility on
  every ROM or device.


## Build and smoke-test checklist

Build both supported root-manager flavors with the repository toolchain:

```sh
make ROOT_IMPL=ksu all
make ROOT_IMPL=apatch all
```

Verify each ZIP contains `zygisk/arm64-v8a.so` and `treat_wheel/state`. On-device smoke testing should cover one app on and one app off the denylist, ReVanced with a valid `tw_config`, a module supplying custom fonts, and system_server startup. Inspect `logcat -s TreatWheel` for feature-specific failures and `dmesg | grep -i avc` for SELinux denials.
