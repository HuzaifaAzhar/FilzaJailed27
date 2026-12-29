# WebDAV support (standalone, in-process)

This fork adds a self-contained WebDAV server that runs **inside the Filza
process** and serves the filesystem using the access the tweak already
establishes via its sandbox escape. It does **not** use Filza's own WebDAV and
does **not** depend on the root helper that FilzaJailed27 disables, so it is not
affected by the *"Filza can't read its secure settings"* error.

Files added:

| File | Purpose |
|------|---------|
| `FJWebDAV.h` / `FJWebDAV.m` | The WebDAV server (BSD sockets + POSIX I/O), first-run defaults, and the "enabled" popup. |
| `Tweak.m` (edits) | Autostart after the sandbox opens; Darwin-notification start/stop toggle. |
| `Makefile` (edit) | Compiles `FJWebDAV.m` (ARC). |
| `scripts/inject-tweak.sh`, `scripts/machosurgery.py`, `.github/workflows/build-jailed-ipa.yml` | CI that strips the old tweak from a release IPA and injects this one, then publishes the rebuilt jailed IPA. |

## Status

- Implemented and wired into the build, **but not yet compiled or tested** — I
  had no iOS toolchain or device available. Build with your own Theos setup and
  verify on-device before relying on it.
- Driven by the tweak itself (standalone start/stop), **not** wired into Filza's
  native WebDAV button. Hooking that button would need Filza 5.0.1's private
  WebDAV selector names, which can only be recovered by class-dumping on-device.

## Defaults and the "enabled" popup

On first launch, if nothing is configured yet, the tweak writes a default
`webdav.plist` (see below) with `Enabled = YES`, user `filza`, a **randomly
generated per-device password**, port `8080`, root `/`. So after installing the
jailed IPA the server comes up on its own — no manual setup.

Once the listener is actually up, Filza shows a popup titled **"WebDAV enabled"**
with the connection details:

```
Connect from your computer:

URL:  http://<device-ip>:8080/
User:  filza
Password:  <generated>
```

The popup has a **Copy** button (copies the details to the clipboard) and **OK**.
The generated password is saved in `webdav.plist`, so it stays the same across
launches; edit that file to change any setting (or set `Enabled` to `NO` to turn
the server off).

## Configuration

Read once at start, in this order of precedence:

1. A plist at `<Filza app Documents>/webdav.plist` (auto-created on first run;
   you can also edit it with Filza itself).
2. The standard `NSUserDefaults` (keys prefixed `FJWebDAV`, e.g. `FJWebDAVPort`).
3. Built-in defaults.

| plist key | NSUserDefaults key | Type | Default | Meaning |
|-----------|--------------------|------|---------|---------|
| `Enabled` | `FJWebDAVEnabled` | bool | `YES`¹ | Autostart the server on launch. |
| `Username` | `FJWebDAVUsername` | string | `filza`¹ | **Required**, non-empty. |
| `Password` | `FJWebDAVPassword` | string | random¹ | **Required**, non-empty. |
| `Port` | `FJWebDAVPort` | int | `8080` | Clamped to 1024–65535. |
| `Root` | `FJWebDAVRoot` | string | `/` | Exposed filesystem root. |
| `LoopbackOnly` | `FJWebDAVLoopbackOnly` | bool | `NO` | Bind `127.0.0.1`/`::1` only. |

¹ Written to `webdav.plist` on first run; thereafter the file's values win.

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
  `LoopbackOnly` to restrict to the device.
- The first-run defaults enable the server automatically, but with a **random
  per-device password** (not a shared hard-coded one), and the password is only
  ever shown in the on-device popup. To ship it disabled instead, change the
  `fj_provisionDefaults` default `Enabled` to `NO`, or set `Enabled` to `NO` in
  `webdav.plist`.

## Rebuilding the IPA (GitHub Actions)

`.github/workflows/build-jailed-ipa.yml` rebuilds a jailed IPA:

1. Builds the tweak `.dylib` with Theos.
2. Takes a Filza IPA from a release (an already-jailed one is expected).
3. `scripts/inject-tweak.sh` + `scripts/machosurgery.py` (LIEF) **strip the
   previously-injected tweak** (its load command and the dylib file in the app
   root), preserve the executable's entitlements, inject the fresh dylib, and
   fake-sign with `ldid`.
4. Publishes the rebuilt IPA to an output release (default tag `jailed-latest`).

Run it from the Actions tab (give the release tag holding the IPA, or a direct
URL), or by publishing a release with the IPA attached. Final sideload signing
is still done by your sideload tool (Sideloadly/AltStore).

## Supported methods

`OPTIONS, PROPFIND (Depth 0/1), GET (+ Range), HEAD, PUT, DELETE, MKCOL, MOVE,
COPY, LOCK, UNLOCK, PROPPATCH`.

Known limitations:
- `LOCK`/`UNLOCK` issue and track real tokens but are **advisory** (writes are
  not blocked against held locks).
- `PROPPATCH` returns success but does not persist custom properties.
- `PROPFIND` `Depth: infinity` is treated as `Depth: 1` (no deep recursion).
