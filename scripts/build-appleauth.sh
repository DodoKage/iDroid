#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build the native Apple Account authentication daemon.
# Usage: scripts/build-appleauth.sh [host|android]
set -eu

cd "$(dirname "$0")/.."
ROOT=$PWD
DEPS="$ROOT/work/src/appleauth-deps"
PATCH="$ROOT/tools/appleauth/patches/apple-auth-per-dsid.patch"
MBEDTLS_SHA256=8b54fb9bcf4d5a7078028e0520acddefb7900b3e66fec7f7175bb5b7d85ccdca
APPLE_AUTH_COMMIT=98c862f7bebc8283a9b87f1578e703f0765dc81d
usage() {
    echo "usage: $0 [host|android]" >&2
    exit 2
}
[ "$#" -le 1 ] || usage
target=${1:-host}
case "$target" in
host|android) ;;
*) usage ;;
esac

if [ "$target" = android ]; then
    SDK=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/dev/env/android-sdk}}
    if [ -n "${ANDROID_NDK:-}" ]; then
        NDK=$ANDROID_NDK
    elif [ -d "$SDK/ndk" ]; then
        NDK=$(find "$SDK/ndk" -mindepth 1 -maxdepth 1 -type d | sort | tail -1)
    else
        NDK=
    fi
    if [ -z "$NDK" ] || [ ! -f "$NDK/build/cmake/android.toolchain.cmake" ]; then
        echo "build-appleauth.sh: Android NDK not found, skipping android build" >&2
        exit 0
    fi
fi

run_network() {
    if [ -x "$HOME/.local/bin/with-proxy" ]; then
        "$HOME/.local/bin/with-proxy" "$@"
    else
        "$@"
    fi
}

need_command() {
    command -v "$1" >/dev/null 2>&1 || {
        echo "build-appleauth.sh: needs $1" >&2
        exit 1
    }
}

need_command cmake
need_command ninja
need_command git
need_command sha256sum
need_command tar
need_command curl
mkdir -p "$DEPS"

fetch_git() {
    url=$1
    directory=$2
    commit=$3
    if [ ! -d "$directory/.git" ]; then
        run_network git clone "$url" "$directory"
    fi
    if ! git -C "$directory" cat-file -e "$commit^{commit}" 2>/dev/null; then
        run_network git -C "$directory" fetch origin "$commit"
    fi
    git -C "$directory" reset --hard "$commit" >/dev/null
}

fetch_git https://github.com/apple-auth/apple-auth.git "$DEPS/apple-auth" "$APPLE_AUTH_COMMIT"
if git -C "$DEPS/apple-auth" apply --reverse --check "$PATCH" >/dev/null 2>&1; then
    :
else
    git -C "$DEPS/apple-auth" apply "$PATCH"
fi

MBEDTLS_ARCHIVE="$DEPS/mbedtls-3.6.2.tar.bz2"
MBEDTLS_URL=https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.2/mbedtls-3.6.2.tar.bz2
if [ ! -f "$MBEDTLS_ARCHIVE" ]; then
    temporary="$MBEDTLS_ARCHIVE.tmp.$$"
    run_network curl --fail --location --silent --show-error "$MBEDTLS_URL" -o "$temporary"
    if ! printf '%s  %s\n' "$MBEDTLS_SHA256" "$temporary" | sha256sum --check --status; then
        echo "build-appleauth.sh: Mbed TLS archive checksum mismatch" >&2
        exit 1
    fi
    mv "$temporary" "$MBEDTLS_ARCHIVE"
fi
printf '%s  %s\n' "$MBEDTLS_SHA256" "$MBEDTLS_ARCHIVE" | sha256sum --check --status || {
    echo "build-appleauth.sh: Mbed TLS archive checksum mismatch" >&2
    exit 1
}
if [ ! -f "$DEPS/mbedtls/CMakeLists.txt" ]; then
    extract="$DEPS/.mbedtls-extract.$$"
    mkdir -p "$extract"
    tar -xjf "$MBEDTLS_ARCHIVE" -C "$extract"
    mv "$extract/mbedtls-3.6.2" "$DEPS/mbedtls"
    rmdir "$extract"
fi
if [ -d "$DEPS/mbedtls/.git" ]; then
    # The release archive is the integrity source. Fetch the framework submodule required by
    # Mbed TLS 3.6's CMake build when a git checkout is present in an existing work tree.
    if [ ! -f "$DEPS/mbedtls/framework/CMakeLists.txt" ]; then
        run_network git -C "$DEPS/mbedtls" submodule update --init --recursive
    fi
fi
if [ ! -f "$DEPS/mbedtls/framework/CMakeLists.txt" ]; then
    # The official source archive contains the framework as a gitlink. Materialize that pinned
    # submodule beside it when the archive was used instead of a checkout.
    fetch_git https://github.com/Mbed-TLS/mbedtls-framework.git \
        "$DEPS/mbedtls-framework" 94599c0e3b5036e086446a51a3f79640f70f22f6
    mkdir -p "$DEPS/mbedtls/framework"
    cp -R "$DEPS/mbedtls-framework/." "$DEPS/mbedtls/framework/"
fi

build_mbedtls() {
    platform=$1
    prefix="$DEPS/mbedtls-install-$platform"
    build="$DEPS/mbedtls-build-$platform"
    shift
    if [ ! -f "$prefix/lib/cmake/MbedTLS/MbedTLSConfig.cmake" ]; then
        cmake -S "$DEPS/mbedtls" -B "$build" -G Ninja \
            -DENABLE_PROGRAMS=OFF -DENABLE_TESTING=OFF \
            -DUSE_SHARED_MBEDTLS_LIBRARY=OFF -DUSE_STATIC_MBEDTLS_LIBRARY=ON \
            -DCMAKE_INSTALL_PREFIX="$prefix" "$@" >&2
        cmake --build "$build" --target install -j2 >&2
    fi
    printf '%s\n' "$prefix"
}

build_host() {
    mbedtls_prefix=$(build_mbedtls host)
    build="$ROOT/build/.appleauth-host"
    output="$ROOT/build/host"
    mkdir -p "$output"
    cmake -S "$ROOT/tools/appleauth" -B "$build" -G Ninja \
        -DAPPLEAUTH_DEPS="$DEPS" -DCMAKE_PREFIX_PATH="$mbedtls_prefix" \
        -DCMAKE_BUILD_TYPE=Release -DIDROID_APPLEAUTH_BUILD_TESTS=ON
    cmake --build "$build" -j2
    ctest --test-dir "$build" --output-on-failure
    cp "$build/idroid-appleauth" "$output/idroid-appleauth"
    chmod 0755 "$output/idroid-appleauth"
    echo "build-appleauth.sh: wrote $output/idroid-appleauth"
}

build_android() {
    toolchain="$NDK/build/cmake/android.toolchain.cmake"
    mbedtls_prefix=$(build_mbedtls android \
        -DCMAKE_TOOLCHAIN_FILE="$toolchain" -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-29)
    build="$ROOT/build/.appleauth-android"
    output="$ROOT/build/android"
    mkdir -p "$output"
    cmake -S "$ROOT/tools/appleauth" -B "$build" -G Ninja \
        -DAPPLEAUTH_DEPS="$DEPS" -DMbedTLS_DIR="$mbedtls_prefix/lib/cmake/MbedTLS" \
        -DCMAKE_TOOLCHAIN_FILE="$toolchain" -DANDROID_ABI=arm64-v8a \
        -DANDROID_STL=c++_static -DANDROID_PLATFORM=android-29 -DCMAKE_BUILD_TYPE=Release \
        -DIDROID_APPLEAUTH_BUILD_TESTS=OFF
    cmake --build "$build" -j2
    cp "$build/idroid-appleauth" "$output/idroid-appleauth"
    chmod 0755 "$output/idroid-appleauth"
    echo "build-appleauth.sh: wrote $output/idroid-appleauth"
}

if [ "$target" = host ]; then
    build_host
else
    build_android
fi
