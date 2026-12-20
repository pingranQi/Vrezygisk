# Per-module App allow/deny policy

Each ReZygisk module may place `rezygisk_apps.conf` in its own module directory
(for example, `/data/adb/modules/<module-id>/rezygisk_apps.conf`).

## Format

The file is UTF-8/ASCII text, at most 16 KiB, with at most 128 package names.
Blank lines and lines beginning with `#` are ignored. Package names are exact,
case-sensitive Android package identifiers.

Allow only the listed packages:

```ini
mode=allow
com.example.target
com.example.companion
```

Run for every package except the listed packages:

```ini
mode=deny
com.example.bank
com.example.game
```

## Compatibility and failure behavior

- Missing file: allow all, preserving existing module behavior.
- Invalid mode, package name, duplicate mode, symlink, non-regular file, read
  error, or size/count limit violation: reject the policy and fall back to
  allow all. A malformed file is never interpreted as an empty allow-list.
- `mode=allow` with no entries intentionally matches no applications.
- `mode=deny` with no entries intentionally matches all applications.
- Matching is performed against the app package resolved during specialize;
  process suffixes such as `:remote` are removed only for the nice-name
  fallback. Matching is exact and does not support wildcards or regexes.
- The policy is read once while modules are loaded in Zygote. Editing the file
  requires a Zygote restart/reboot to take effect.
- The policy gates module entry and app pre/post-specialize callbacks for the
  target app. It does not gate server-specialize callbacks or companion
  startup.

## Validation

Run host parser regression tests with:

```sh
sh tests/host/run.sh
```

The host tests cover allow/deny matching, missing and empty files, malformed
entries, embedded NUL, size limits, symlink rejection, and FIFO rejection.
Device validation is still required for package resolution across secondary
users, shared UIDs, isolated services, and vendor-specific framework changes.
