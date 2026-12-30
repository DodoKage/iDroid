<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Native Apple Account (Apple ID) sign-in support

iDroid ships an opt-in, jailbreak-free Apple Account compatibility stack spanning four layers:

1. **Host/Android native daemon (`tools/appleauth/` -> `lib/arm64-v8a/libidroidappleauth.so`)**:
   - Pure cross-platform C++20 daemon using Mbed TLS 3.6.2 (with TLS hostname/CA verification,
     HTTP `CONNECT` proxy support, and verified Apple Inc. Root CA loading), MIT `apple-auth`
     for real 3-step GSA ADI provisioning and OTP generation, and MIT `WindySha/iOSStore` +
     GPL-2.0 `Unicorn 2.1.1` (AArch64) for standalone on-device Absinthe / NAC qualification.
   - Binds IPv4 loopback (`127.0.0.1`) only:
     - `--port <N>` (default `6969`): Anisette / GSA ADI service (`GET /health`, `GET /`,
       `POST /reprovision`, `GET /v1/store/headers`, `POST /v1/store/kbsync`).
     - `--nac-port <N>` (default `19836`, `0` disables): On-device Absinthe / NAC service
       (`GET /health`, `POST /absinthe-sign`).
   - Persists schema-v2 `identity.json`, `gsa_profile.bin`, and on-demand extracted &
     SHA-256-verified `AppleAccount_26A434` (`4,771,992` bytes,
     `3ce4f8abcfadbd1728983b7f55b23098ef2ac14a3ea6f821d43e47dd79bbd145`) inside `--state-dir`
     with mode `0600`. Zero Apple binaries, keys, or firmware assets are stored in the repository.
   - Logs rotate at 512 KiB and never record emails, passwords, cookies, OTPs, or tokens.

2. **`ikernel` native injection & AppleKeyStore (`kernel/`)**:
   - CLI options: `--apple-auth`, `--apple-auth-port <N>`, `--apple-auth-nac-port <N>`.
   - Read-only sysctls: `kern.idroid.apple_auth`, `kern.idroid.apple_auth_port`,
     `kern.idroid.apple_auth_nac_port`.
   - Injects `/usr/libexec/idroid-apple-auth.dylib`, `IDROID_APPLE_AUTH_PORT`, and
     `IDROID_APPLE_NAC_PORT` via `DYLD_INSERT_LIBRARIES` exclusively into allowlisted Apple
     Account / iCloud / Store guest processes, merging cleanly with `SystemHook-idroid.dylib`
     while leaving developer overrides untouched and explicitly excluding sensitive daemons
     such as `GSSCred`, `usermanagerd`, `logd`, `notifyd`, `launchd`, `idroid-daemon`, and
     `idroid-installd`.
   - Handles macOS 27 `AppleKeyStore` selectors `142` (`kSelInternalState`, unlocked no-passcode
     DER state `sls=3`) and `150` (`kSelSystemCapability`, zero-argument capability probe).

3. **Jailbreak-free guest compatibility dylib (`guest/appleauth/` -> `/usr/libexec/idroid-apple-auth.dylib`)**:
   - Platform-independent C11 loopback protocol core (`auth_protocol.c`/`auth_protocol.h`)
     compiled and unit-tested directly on Linux and ARM64.
   - Native `DYLD_INTERPOSE` hooks (`interpose_hooks.mm`): remaps `SecItemAdd`/`SecItemUpdate`
     passcode/SEP-gated attributes (`kSecAttrAccessControl` / `akpu`) to `cku`, and
     short-circuits disabled `com.apple.fairplayd*` / `com.apple.fpsd*` Mach/XPC lookups.
   - Exact iOS 27.2.1 Objective-C runtime hooks (`apple_auth_compat.mm`): dynamic `AKAnisetteData`
     construction backed by `127.0.0.1:<port>`, Apple-host gated header alignment, BAA exemption,
     on-device `AAAbsintheSigner`/`AAURLSessionContext`/`AKAbsintheSigner` NAC signing backed by
     `127.0.0.1:<nac-port>`, CDP non-SEP loop prevention, MobileActivation compatibility,
     Keychain ObjC fallback, `ShouldForce` renewal throttling, fast IDS sign-in timeout, and
     clean Settings sign-out.

4. **`tools/fwprep/`, Android app (`app/`), and CI (`.github/workflows/apk.yml`)**:
   - `tools/fwprep/macos.go` retains `com.apple.appleaccountd` on demand for macOS guests while
     iOS/iPadOS retain all required Apple Account, iCloud, and 2FA (`imagent`) on-demand jobs.
   - `app/src/dev/idroid/panel/AppleAuth.java`, `Kernel.java`, `GuestFiles.java`,
     `SettingsActivity.java`, and `LogShare.java` provide an opt-in **Settings -> Device ->
     Apple Account sign-in** toggle, **Reset Apple Account identity** action, daemon lifecycle
     management, guest dylib staging, and zero-PII diagnostic log inclusion.

## Build & test commands

```sh
# Host daemon + CTest (including cross-layer guest protocol parser check)
scripts/build-appleauth.sh host

# Android arm64-v8a daemon (requires ANDROID_NDK / ANDROID_HOME)
scripts/build-appleauth.sh android

# Guest dylibs (requires macOS + Xcode SDK; built automatically in .github/workflows/apk.yml)
scripts/build-appleauth-guest.sh

# Full Android APK
scripts/build.sh && scripts/build-fwprep.sh android && scripts/build-apk.sh
```
