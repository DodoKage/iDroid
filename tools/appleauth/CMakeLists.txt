# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.22)
project(idroid_appleauth LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(IDROID_APPLEAUTH_BUILD_TESTS "Build idroid-appleauth unit tests" ON)
set(APPLEAUTH_DEPS "" CACHE PATH "Pinned dependency directory from scripts/build-appleauth.sh")
find_package(Threads REQUIRED)
find_package(MbedTLS REQUIRED)

# The daemon supplies its own Mbed TLS transport. Use just the core library.
set(APPLE_AUTH_WITH_CLIENT OFF CACHE BOOL "" FORCE)
set(APPLE_AUTH_WITH_CURL OFF CACHE BOOL "" FORCE)
set(APPLE_AUTH_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
add_subdirectory("${APPLEAUTH_DEPS}/apple-auth" "apple-auth-build" EXCLUDE_FROM_ALL)
target_sources(apple_auth PRIVATE "${APPLEAUTH_DEPS}/apple-auth/src/store/core.cpp")

add_library(idroid-appleauth-core STATIC appleauth.cpp)
target_include_directories(idroid-appleauth-core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(idroid-appleauth-core PUBLIC Threads::Threads apple_auth::core MbedTLS::mbedtls)
target_compile_options(idroid-appleauth-core PRIVATE -Wall -Wextra -Wpedantic)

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
