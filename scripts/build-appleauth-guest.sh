#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Build the jailbreak-free Apple Account compatibility dylib for guest iOS and,
# when installed, macOS SDKs.  All products are ad-hoc signed for the guest root.
set -eu
cd "$(dirname "$0")/.."

OUT=build/guest-appleauth
mkdir -p "$OUT"
TMP=$(mktemp -d "$OUT/.build.XXXXXX")
trap 'rm -rf "$TMP"' EXIT

build_dylib() {
  sdk="$1"
  arches="$2"
  min_flag="$3"
  output="$4"
  install_name="$5"
  # shellcheck disable=SC2086
  xcrun --sdk "$sdk" clang $arches "$min_flag" -std=c11 -O2 -Wall -Wextra -fPIC \
    -Iguest/appleauth -fvisibility=hidden -c guest/appleauth/auth_protocol.c -o "$TMP/auth_protocol-$sdk.o"
  # shellcheck disable=SC2086
  xcrun --sdk "$sdk" clang++ $arches "$min_flag" -O2 -Wall -Wextra -std=c++20 -fobjc-arc -fblocks \
    -Iguest/appleauth -fvisibility=hidden -dynamiclib -Wl,-not_for_dyld_shared_cache \
    -install_name "$install_name" \
    guest/appleauth/interpose_hooks.mm guest/appleauth/apple_auth_compat.mm \
    "$TMP/auth_protocol-$sdk.o" -framework Foundation -framework Security \
    -o "$TMP/$(basename "$output")"
  codesign -f -s - "$TMP/$(basename "$output")" 2>/dev/null
  mv -f "$TMP/$(basename "$output")" "$output"
}

build_dylib iphoneos "-arch arm64 -arch arm64e" -miphoneos-version-min=18.0 \
  "$OUT/idroid-apple-auth.dylib" /usr/libexec/idroid-apple-auth.dylib

if xcrun --sdk macosx --show-sdk-path >/dev/null 2>&1; then
  # Build a fat arm64+arm64e dylib when the installed macOS toolchain supports
  # arm64e, matching SystemHook-idroid.dylib; fall back to arm64 otherwise.
  if xcrun --sdk macosx clang -arch arm64e -mmacosx-version-min=14.0 \
      -x c -c /dev/null -o "$TMP/mac-arch.o" >/dev/null 2>&1; then
    MAC_ARCHES="-arch arm64 -arch arm64e"
  else
    MAC_ARCHES="-arch arm64"
  fi
  build_dylib macosx "$MAC_ARCHES" -mmacosx-version-min=14.0 \
    "$OUT/idroid-apple-auth-mac.dylib" /usr/libexec/idroid-apple-auth.dylib
else
  rm -f "$OUT/idroid-apple-auth-mac.dylib"
fi

ls -l "$OUT"/idroid-apple-auth*.dylib
