# WebDAV support (standalone, in-process)

This fork adds a self-contained WebDAV server that runs **inside the Filza
process** and serves the filesystem using the access the tweak already
establishes via its sandbox escape. It does **not** use Filza's own WebDAV and
does **not** depend on the root helper that FilzaJailed27 disables, so it is not
affected by the *"Filza can't read its secure settings"* error.

Files added:

| File | Purpose |
|------|---------|
| `FJWebDAV.h` / `FJWebDAV.m` | The WebDAV server (BSD sockets + POSIX I/O). |
| `Tweak.m` (edits) | Autostart after the sandbox opens; Darwin-notification start/stop toggle. |
| `Makefile` (edit) | Compiles `FJWebDAV.m` (ARC). |
| `scripts/inject-tweak.sh`, `.github/workflows/build-jailed-ipa.yml` | CI to inject the tweak into a stock Filza IPA and publish a jailed IPA. |

## Status

- Implemented and wired into the build, **but not yet compiled or tested** — I
  had no iOS toolchain or device available. Build with your own Theos setup and
  verify on-device before relying on it.
- Driven by the tweak itself (standalone start/stop), **not** wired into Filza's
  native WebDAV button. Hooking that button would need Filza 5.0.1's private
  WebDAV selector names, which can only be recovered by class-dumping on-device.

## Configuration

Read once at start, in this order of precedence:

1. A plist at `<Filza app Documents>/webdav.plist` (easiest — create it with
   Filza itself).
2. The standard `NSUserDefaults` (keys prefixed `FJWebDAV`, e.g. `FJWebDAVPort`).
3. Built-in defaults.

| plist key | NSUserDefaults key | Type | Default | Meaning |
|-----------|--------------------|------|---------|---------|
| `Enabled` | `FJWebDAVEnabled` | bool | `NO` | Autostart the server on launch. |
| `Username` | `FJWebDAVUsername` | string | — | **Required**, non-empty. |
| `Password` | `FJWebDAVPassword` | string | — | **Required**, non-empty. |
| `Port` | `FJWebDAVPort` | int | `8080` | Clamped to 1024–65535. |
| `Root` | `FJWebDAVRoot` | string | `/` | Exposed filesystem root. |
| `LoopbackOnly` | `FJWebDAVLoopbackOnly` | bool | `NO` | Bind `127.0.0.1`/`::1` only. |

Example `webdav.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Enabled</key><true/>
  <key>Username</key><string>filza</string>
  <key>Password</key><string>change-me</string>
  <key>Port</key><integer>8080</integer>
  <key>Root</key><string>/</string>
</dict>
</plist>
```

Then connect from a PC WebDAV client to `http://<device-ip>:8080/` with those
credentials.

## Runtime start/stop

Without restarting Filza, post a Darwin notification (e.g. from a terminal app
on the device, `notifyutil -p com.filza.fjwebdav.start` / `...stop`).

## Security

- **Authentication is mandatory.** If `Username` or `Password` is empty the
  server refuses to start — there is no "empty username = open" path. This is a
  deliberate hardening of the reference implementation.
- Credentials are compared in constant time.
- Only WebDAV methods are served — there are **no** shell/exec endpoints.
- Path handling drops `.`, pops `..` without escaping the root, and (for a
  non-`/` root) canonicalizes with `realpath` to block symlink traversal out of
  the root.
- Binds all interfaces by default so a LAN client can reach it; set
  `LoopbackOnly` to restrict to the device. The server is off unless you set
  credentials and `Enabled`, so it is never exposed without explicit setup.

## Supported methods

`OPTIONS, PROPFIND (Depth 0/1), GET (+ Range), HEAD, PUT, DELETE, MKCOL, MOVE,
COPY, LOCK, UNLOCK, PROPPATCH`.

Known limitations:
- `LOCK`/`UNLOCK` issue and track real tokens but are **advisory** (writes are
  not blocked against held locks).
- `PROPPATCH` returns success but does not persist custom properties.
- `PROPFIND` `Depth: infinity` is treated as `Depth: 1` (no deep recursion).
