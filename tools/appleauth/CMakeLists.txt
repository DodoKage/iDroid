# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.22)
project(idroid_appleauth LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(IDROID_APPLEAUTH_BUILD_TESTS "Build idroid-appleauth unit tests" ON)
set(APPLEAUTH_DEPS "" CACHE PATH "Pinned dependency directory from scripts/build-appleauth.sh")
set(APPLEAUTH_UNICORN_BUILD_DIR "" CACHE PATH "Unicorn AArch64 static build directory")

find_package(Threads REQUIRED)
find_package(MbedTLS REQUIRED)
find_package(ZLIB REQUIRED)

# The daemon supplies its own Mbed TLS transport. Use just the core library.
set(APPLE_AUTH_WITH_CLIENT OFF CACHE BOOL "" FORCE)
set(APPLE_AUTH_WITH_CURL OFF CACHE BOOL "" FORCE)
set(APPLE_AUTH_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
add_subdirectory("${APPLEAUTH_DEPS}/apple-auth" "apple-auth-build" EXCLUDE_FROM_ALL)
target_sources(apple_auth PRIVATE "${APPLEAUTH_DEPS}/apple-auth/src/store/core.cpp")

set(HAS_UNICORN OFF)
if(APPLEAUTH_UNICORN_BUILD_DIR AND
   EXISTS "${APPLEAUTH_UNICORN_BUILD_DIR}/libunicorn-static.a" AND
   EXISTS "${APPLEAUTH_UNICORN_BUILD_DIR}/libaarch64-softmmu.a" AND
   EXISTS "${APPLEAUTH_UNICORN_BUILD_DIR}/libunicorn-common.a")
    set(HAS_UNICORN ON)
endif()

set(IOSSTORE_CPP "${APPLEAUTH_DEPS}/iOSStore/app/src/main/cpp")
set(HAS_IOSSTORE_CORE OFF)
set(HAS_IOSSTORE OFF)
set(HAS_FAIRPLAY OFF)

if(EXISTS "${IOSSTORE_CPP}/core/plist.cpp")
    set(HAS_IOSSTORE_CORE ON)
    add_library(idroid-iosstore-core STATIC
        "${IOSSTORE_CPP}/core/bytes.cpp"
        "${IOSSTORE_CPP}/core/compress.cpp"
        "${IOSSTORE_CPP}/core/crypto.cpp"
        "${IOSSTORE_CPP}/core/crypto_aes.cpp"
        "${IOSSTORE_CPP}/core/crypto_p256.cpp"
        "${IOSSTORE_CPP}/core/crypto_rsa.cpp"
        "${IOSSTORE_CPP}/core/der.cpp"
        "${IOSSTORE_CPP}/core/error.cpp"
        "${IOSSTORE_CPP}/core/fmt.cpp"
        "${IOSSTORE_CPP}/core/fs.cpp"
        "${IOSSTORE_CPP}/core/http.cpp"
        "${IOSSTORE_CPP}/core/io.cpp"
        "${IOSSTORE_CPP}/core/json.cpp"
        "${IOSSTORE_CPP}/core/log.cpp"
        "${IOSSTORE_CPP}/core/operation.cpp"
        "${IOSSTORE_CPP}/core/plist.cpp"
        "${IOSSTORE_CPP}/core/strings.cpp"
        "${IOSSTORE_CPP}/core/timeutil.cpp"
        "${IOSSTORE_CPP}/core/url.cpp"
        "${IOSSTORE_CPP}/core/zip.cpp"
    )
    target_include_directories(idroid-iosstore-core PUBLIC "${IOSSTORE_CPP}")
    target_link_libraries(idroid-iosstore-core PUBLIC MbedTLS::mbedtls ZLIB::ZLIB m)
    target_compile_options(idroid-iosstore-core PRIVATE
        -include memory -Wno-unused-parameter -Wno-missing-field-initializers
    )
endif()

if(HAS_IOSSTORE_CORE AND EXISTS "${IOSSTORE_CPP}/fairplay/fairplay_ipa.cpp")
    set(HAS_FAIRPLAY ON)
    file(GLOB IOSSTORE_FAIRPLAY_SRCS CONFIGURE_DEPENDS
        "${IOSSTORE_CPP}/fairplay/*.cpp"
        "${IOSSTORE_CPP}/fairplay/current/*.cpp"
    )
    add_library(idroid-iosstore-fairplay STATIC ${IOSSTORE_FAIRPLAY_SRCS})
    target_include_directories(idroid-iosstore-fairplay PUBLIC "${IOSSTORE_CPP}")
    target_link_libraries(idroid-iosstore-fairplay PUBLIC idroid-iosstore-core)
    target_compile_options(idroid-iosstore-fairplay PRIVATE
        -include memory -Wno-unused-parameter -Wno-missing-field-initializers
    )
endif()

if(HAS_IOSSTORE_CORE AND HAS_UNICORN AND EXISTS "${IOSSTORE_CPP}/sap/sap_machine.cpp")
    set(HAS_IOSSTORE ON)
    add_library(idroid-iosstore-nac STATIC
        "${IOSSTORE_CPP}/emu/unicorn_engine.cpp"
        "${IOSSTORE_CPP}/assets/apfs.cpp"
        "${IOSSTORE_CPP}/assets/decmpfs.cpp"
        "${IOSSTORE_CPP}/assets/dyld_cache.cpp"
        "${IOSSTORE_CPP}/assets/dyld_export.cpp"
        "${IOSSTORE_CPP}/assets/lzbitmap.cpp"
        "${IOSSTORE_CPP}/assets/lzfse.cpp"
        "${IOSSTORE_CPP}/assets/sap_aea.cpp"
        "${IOSSTORE_CPP}/assets/sap_archive.cpp"
        "${IOSSTORE_CPP}/assets/sap_remote.cpp"
        "${IOSSTORE_CPP}/assets/sap_system_os.cpp"
        "${IOSSTORE_CPP}/sap/arm64_compat.cpp"
        "${IOSSTORE_CPP}/sap/machfixups.cpp"
        "${IOSSTORE_CPP}/sap/machimage.cpp"
        "${IOSSTORE_CPP}/sap/sap_images.cpp"
        "${IOSSTORE_CPP}/sap/sap_machine.cpp"
        "${IOSSTORE_CPP}/sap/sap_prelinked.cpp"
        "${IOSSTORE_CPP}/sap/sap_shims.cpp"
        "${IOSSTORE_CPP}/sap/sap_util.cpp"
    )
    target_include_directories(idroid-iosstore-nac PUBLIC
        "${IOSSTORE_CPP}"
        "${APPLEAUTH_DEPS}/unicorn/include"
    )
    target_link_libraries(idroid-iosstore-nac PUBLIC
        idroid-iosstore-core
        "${APPLEAUTH_UNICORN_BUILD_DIR}/libunicorn-static.a"
        "${APPLEAUTH_UNICORN_BUILD_DIR}/libaarch64-softmmu.a"
        "${APPLEAUTH_UNICORN_BUILD_DIR}/libunicorn-common.a"
    )
    target_compile_options(idroid-iosstore-nac PRIVATE
        -include memory -Wno-unused-parameter -Wno-missing-field-initializers
    )
endif()

add_library(idroid-appleauth-core STATIC
    appleauth.cpp
    iosstore_adapter.cpp
    iosstore_nac.cpp
    store_service.cpp
    fairplay_enroll.cpp
    fairplay_service.cpp
)
target_include_directories(idroid-appleauth-core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(idroid-appleauth-core PUBLIC
    Threads::Threads
    apple_auth::core
    MbedTLS::mbedtls
    ZLIB::ZLIB
)
target_compile_options(idroid-appleauth-core PRIVATE -Wall -Wextra -Wpedantic)

if(HAS_IOSSTORE_CORE)
    target_link_libraries(idroid-appleauth-core PUBLIC idroid-iosstore-core)
endif()
if(HAS_FAIRPLAY)
    target_link_libraries(idroid-appleauth-core PUBLIC idroid-iosstore-fairplay)
    target_compile_definitions(idroid-appleauth-core PUBLIC IDROID_APPLEAUTH_HAS_FAIRPLAY=1)
endif()
if(HAS_UNICORN)
    target_compile_definitions(idroid-appleauth-core PUBLIC IDROID_APPLEAUTH_HAS_UNICORN=1)
endif()
if(HAS_IOSSTORE)
    target_link_libraries(idroid-appleauth-core PUBLIC idroid-iosstore-nac)
    target_compile_definitions(idroid-appleauth-core PUBLIC IDROID_APPLEAUTH_HAS_IOSSTORE=1)
endif()

add_executable(idroid-appleauth main.cpp)
target_link_libraries(idroid-appleauth PRIVATE idroid-appleauth-core)
target_compile_options(idroid-appleauth PRIVATE -Wall -Wextra -Wpedantic)

if(IDROID_APPLEAUTH_BUILD_TESTS)
    enable_testing()
    add_executable(idroid-appleauth-tests tests/appleauth_tests.cpp
                   ../../guest/appleauth/auth_protocol.c)
    target_include_directories(idroid-appleauth-tests PRIVATE ../../guest/appleauth)
    target_link_libraries(idroid-appleauth-tests PRIVATE idroid-appleauth-core)
    target_compile_options(idroid-appleauth-tests PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic)
    add_test(NAME idroid-appleauth-tests COMMAND idroid-appleauth-tests)
endif()
