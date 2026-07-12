cmake_minimum_required(VERSION 3.25)
project(net_lib VERSION 0.1.0 LANGUAGES CXX)

# ── Dependencies ──────────────────────────────────────────────
# dod_core: prefer a target already provided by a parent superbuild, then an
# installed package, then the sibling checkout (day-to-day solution layout —
# never needs an install step).
if(NOT TARGET dod::dod_core)
    find_package(dod_core CONFIG QUIET)
endif()
if(NOT TARGET dod::dod_core)
    set(NET_LIB_DOD_CORE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../dod_core"
        CACHE PATH "Path to a dod_core source checkout")
    if(EXISTS "${NET_LIB_DOD_CORE_DIR}/CMakeLists.txt")
        add_subdirectory("${NET_LIB_DOD_CORE_DIR}"
                         "${CMAKE_CURRENT_BINARY_DIR}/_deps/dod_core-build")
    else()
        message(FATAL_ERROR "dod_core not found: install it or set NET_LIB_DOD_CORE_DIR")
    endif()
endif()

# libsodium: system package via pkg-config. Upstream ships no CMake package
# (autotools), so FetchContent is not viable. Vendoring/prebuilt is revisited
# at the Windows milestone.
find_package(PkgConfig REQUIRED)
pkg_check_modules(sodium REQUIRED IMPORTED_TARGET libsodium)

# ── Library ───────────────────────────────────────────────────
add_library(net_lib STATIC
    src/address_index.cpp
    src/channel.cpp
    src/congestion.cpp
    src/crypto.cpp
    src/endpoint.cpp
    src/fragmentation.cpp
    src/handshake.cpp
    src/network_simulator.cpp
    src/replay.cpp
    src/socket.cpp
    src/systems.cpp
    src/wire.cpp
)
add_library(net::net_lib ALIAS net_lib)

target_compile_features(net_lib PUBLIC cxx_std_23)

target_include_directories(net_lib PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

# dod_core PUBLIC: propagates the solution-wide -fno-exceptions/-fno-rtti
# flags and DOD_ASSERT to consumers, and net_lib public headers use dod types.
# sodium PRIVATE: no public header exposes it (the static-lib link requirement
# still propagates via $<LINK_ONLY:...> in the export).
target_link_libraries(net_lib
    PUBLIC  dod::dod_core
    PRIVATE PkgConfig::sodium
)

target_compile_options(net_lib PRIVATE
    -Wall -Wextra -Wpedantic -Werror
    -Wno-unused-parameter
)

# ── Tests ─────────────────────────────────────────────────────
# Only when net_lib is the top-level project: consumers pulling us in via
# add_subdirectory() must not fetch googletest or build our test binaries.
if(PROJECT_IS_TOP_LEVEL)
    include(CTest)
    if(BUILD_TESTING)
        include(FetchContent)
        add_subdirectory(tests)
    endif()
endif()

# ── Benchmarks ────────────────────────────────────────────────
# Opt-in; measure in a Release build:
#   cmake -B build-bench -G Ninja -DCMAKE_BUILD_TYPE=Release -DNET_LIB_BENCHMARKS=ON
option(NET_LIB_BENCHMARKS "Build net_lib micro-benchmarks" OFF)
if(PROJECT_IS_TOP_LEVEL AND NET_LIB_BENCHMARKS)
    include(FetchContent)
    add_subdirectory(benchmarks)
endif()

# ── Install ───────────────────────────────────────────────────
include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

install(TARGETS net_lib
    EXPORT net_lib-targets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
)

install(DIRECTORY include/net_lib
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

install(EXPORT net_lib-targets
    NAMESPACE net::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/net_lib
)

configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/net_lib-config.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/net_lib-config.cmake"
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/net_lib
)

write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/net_lib-config-version.cmake"
    COMPATIBILITY SameMajorVersion
)

install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/net_lib-config.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/net_lib-config-version.cmake"
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/net_lib
)
