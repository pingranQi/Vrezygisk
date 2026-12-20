# Per-module app allow/deny policy

Each installed module may place `rezygisk_apps.conf` in its module root (next to `module.prop`).

## Syntax

Allow only the listed packages:

```ini
mode=allow
com.example.alpha
com.example.beta
```

Exclude the listed packages and allow all others:

```ini
mode=deny
com.example.bank
com.example.wallet
```

Blank lines and lines whose first non-space character is `#` are ignored. Package matching is exact; process suffixes such as `:remote` are not matched as package names.

## Runtime behavior

- Missing file: legacy behavior, all apps are eligible.
- Valid `allow`: only listed packages execute that module's entry point and receive its app pre/post callbacks.
- Valid `deny`: listed packages skip that module's entry point and app pre/post callbacks.
- Server-specialize callbacks and daemon-owned companion lifecycle remain unchanged; the excluded app does not execute module entry code or request a companion connection.
- The file is read once while modules are loaded in Zygote; changes require a Zygote restart. The specialize hot path does no file I/O, allocation, locking, or PackageManager query.
- Package identity is taken from the basename of `app_data_dir`; when unavailable, `nice_name` is used with the `:process` suffix removed.
- Invalid syntax, embedded NUL, unreadable files, over-16-KiB files, or more than 128 entries fall back to allow-all to avoid accidentally disabling a module. In allow mode, an unresolved package identity does not match and is skipped.

## Bounds and security

The parser uses `openat(module_dir_fd, ..., O_NOFOLLOW)`, caps the input at 16 KiB and 128 package entries, and validates package-name characters. The module directory FD is supplied by the existing ReZygisk daemon API; no daemon protocol change is required.

## Test

Build the parser test with the same NDK toolchain used by the project:

```sh
NDK="$HOME/Android/Sdk/ndk/30.0.16248370"
CC="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android25-clang"
"$CC" -DANDROID -Iloader/src/include -Iloader/src/injector \
  loader/tests/app_policy_test.c loader/src/injector/app_policy.c \
  -llog -o /data/local/tmp/app_policy_test
adb push /data/local/tmp/app_policy_test /data/local/tmp/app_policy_test
adb shell chmod 755 /data/local/tmp/app_policy_test
adb shell /data/local/tmp/app_policy_test
```

Expected output: `app policy tests passed`.

The integration build is the normal project build (`make`, with NDK r30 LTS and API level 25). Device validation is still required for package identity across secondary users, shared UIDs, isolated processes, and child Zygotes.
