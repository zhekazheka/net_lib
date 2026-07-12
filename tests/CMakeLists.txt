FetchContent_Declare(
    googletest
    GIT_REPOSITORY https://github.com/google/googletest.git
    GIT_TAG        v1.15.2
    GIT_SHALLOW    TRUE
)
set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(googletest)

# ── Test executables ──────────────────────────────────────────
set(NET_LIB_TESTS
    test_scaffold
    test_arena
    test_pool
    test_ring
    test_bit_stream
    test_serialize
    test_endpoint
    test_socket
    test_crypto
    test_replay
    test_sequence_buffer
    test_wire
    test_simulator
    test_handshake
    test_channel
    test_fragmentation
    test_congestion
    test_ecs_scaffold
)

include(GoogleTest)
foreach(test_name IN LISTS NET_LIB_TESTS)
    add_executable(${test_name} ${test_name}.cpp)
    target_link_libraries(${test_name} PRIVATE net_lib GTest::gtest_main)
    # PRE_TEST: enumerate cases when ctest runs, not during the build. The
    # default POST_BUILD mode executes each freshly-linked binary as a build
    # step, which races under parallel Ninja and intermittently fails the build.
    gtest_discover_tests(${test_name} DISCOVERY_MODE PRE_TEST)
endforeach()
