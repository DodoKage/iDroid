<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Native Apple Account authentication

The optional `idroid-appleauth` daemon provides Anisette provisioning and a loopback
HTTP interface for iDroid. The host and Android builds use the same C++20 code.
The daemon has no production NAC provider. Account flows that need device
qualification may fail. The guest continues to use the system's own activation,
device attestation, keychain, cloud protection, and account removal checks.

The daemon binds IPv4 loopback. Any process with access to that loopback
interface can make requests, including requests to reset local state. Enable
this experimental feature only in a trusted environment.

The first `GET /` provisions an ADI profile through the `apple-auth` core library
and Mbed TLS. HTTPS certificate and hostname checks apply to direct connections
and HTTP CONNECT tunnels. With the default trust store, the daemon also fetches
the [Apple Inc. Root](https://www.apple.com/certificateauthority/) over verified
HTTPS, checks its SHA-256 fingerprint, and uses it in memory for `gsa.apple.com`
only. With `--ca-bundle`, the operator supplies all trust roots.

## Golden Contract

The app starts `libidroidappleauth.so` with `--state-dir`, `--port`, `--nac-port`,
`--log-file`, and optionally `--serial`. When both listeners are healthy, it adds
`--apple-auth --apple-auth-port 6969 --apple-auth-nac-port 19836` to the ikernel
command line. The kernel options take ports from 1 to 65535. The guest reads
`IDROID_APPLE_AUTH_PORT` and `IDROID_APPLE_NAC_PORT` from its environment.

The daemon accepts these options.

- `--state-dir DIR` selects the private state directory.
- `--port N` selects the Anisette listener and defaults to `6969`.
- `--nac-port N` selects the NAC listener and defaults to `19836`. A value of `0` disables it.
- `--serial SERIAL` aligns the persisted serial number with the host device.
- `--log-file PATH` changes the log path. The default is `apple-auth.log` below the state
  directory. The file rotates to `.1` at 512 KiB.
- `--ca-bundle PATH` selects a CA file or directory. The default checks Android's
  `/system/etc/security/cacerts` and Linux's `/etc/ssl/certs/ca-certificates.crt`.
- `--reset-identity` removes known state files and exits successfully.
- `--backoff-ms A,B,C,D,E` is intended for tests. It overrides the five reprovision delays.

All HTTP responses are JSON and use `Content-Type: application/json`.

### Anisette and GSA listener

The listener is `127.0.0.1:<port>`.

- `GET /health` returns `ok`, daemon `version`, `provisioned`, `gsa_hits`, `nac_ready`,
  `device_id`, `routing_info`, and `serial_number`.
- `GET /` returns the Anisette fields as both response headers and JSON fields. It sets `ok`
  and `provisioned` to true on success, or returns HTTP 503 on provisioning failure.
  The fields are
  `X-Apple-I-MD`, `X-Apple-I-MD-M`, `X-Apple-I-MD-RINFO`, `X-Apple-I-MD-LU`,
  `X-Mme-Device-Id`, `X-MMe-Client-Info`, `X-Apple-I-SRL-NO`, `X-Apple-I-TimeZone`,
  `X-Apple-Locale`, and `X-Apple-I-Client-Time`.
- `POST /reprovision` permits six calls in a rolling 60 second window. The first call creates
  a new identity and starts fresh GSA provisioning. Calls two through six retry if needed and reuse
  that identity after delays of 1, 2,
  4, 8, and 16 seconds. The seventh call returns status 429. Tests can inject zero delays with
  `--backoff-ms 0,0,0,0,0`.
- `GET /v1/store/headers` returns 503 because Store provisioning is unavailable.
- `POST /v1/store/kbsync` accepts an optional decimal `dsid` string and returns
  a base64 kbSync packet. It returns 503 if generation fails.

### NAC listener

The listener is `127.0.0.1:<nac-port>`.

- `GET /health` returns `ok`, `ready`, `binary_cached`, and `session_ready`.
- `POST /absinthe-sign` accepts raw bytes. It also accepts
  `{"data":"<base64>"}` with an `application/json` content type. The production listener
  returns 503. The unit test injects a signer and checks the success contract of
  `ok: true`, a base64 `signature` and base64 `session_info`. A cached binary alone
  does not make the signer ready.

Unknown paths return 404. Unsupported methods return 405. Malformed bodies return 400. Oversized bodies return 413. The
listener never binds `0.0.0.0` or an IPv6 wildcard address.

## State files

State files are mode `0600` and are replaced atomically.

| File | Purpose |
| --- | --- |
| `identity.json` | Schema-v2 device identity and serial alignment |
| `gsa_profile.bin` | Opaque GrandSlam/ADI profile |
| `AppleAccount_26A434` | Existing payload, checked for size and SHA-256 by health reporting |
| `apple-auth.log` and `.1` | Redacted rotating request log |

Reset removes these records, `store_profile.bin`, and legacy `md_*.bin` records. It leaves unrelated deployment
files in the state directory untouched.

## Build

The build script fetches pinned sources into the ignored `work/src/appleauth-deps` directory,
checks the Mbed TLS release archive against its SHA-256 and builds the core library.

```sh
scripts/build-appleauth.sh host
scripts/build-appleauth.sh android
```

The host command writes `build/host/idroid-appleauth` and runs the C++ unit test target. The
Android command writes `build/android/idroid-appleauth` when an Android NDK is available. It
prints a skip message and exits successfully when no NDK can be found. GitHub downloads use
`~/.local/bin/with-proxy` when that helper exists, followed by the normal proxy environment.

The Android build places `build/android/idroid-appleauth` at
`lib/arm64-v8a/libidroidappleauth.so` in the APK. On a Mac with Xcode,
`scripts/build-appleauth-guest.sh` builds `build/guest-appleauth/idroid-apple-auth.dylib`
for iOS and iPadOS and `idroid-apple-auth-mac.dylib` for macOS. The APK stores them
at `assets/appleauth/idroid-apple-auth.dylib` and
`assets/appleauth-mac/idroid-apple-auth.dylib`. GuestFiles installs the matching
asset at `/usr/libexec/idroid-apple-auth.dylib`. The kernel loads it only in
selected processes with the feature enabled.

See `tools/appleauth/THIRD_PARTY_NOTICES` for dependencies and licenses. No Apple
binaries, keys, certificates, or firmware sources are distributed here.

## Troubleshooting

- A missing NDK means that the Android build was skipped. Set `ANDROID_NDK` or install an NDK
  below `ANDROID_HOME/ndk` and run the command again.
- A Mbed TLS checksum error means that the download was incomplete or changed. Remove the
  archive under `work/src/appleauth-deps` and retry through `with-proxy`.
- `provisioned:false` on `/health` is expected before the first successful `GET /`. A failed
  GSA exchange returns 503 and should be retried after checking proxy and CA settings.
- A 429 from `/reprovision` means that six calls have occurred in the current 60 second
  window. Wait for the window to expire or restart with a fresh state directory.
- The log intentionally records only method, route, and status. It never records emails,
  passwords, cookies, OTPs, tokens, anisette values, DSIDs, or signing material.
