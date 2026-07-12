FetchContent_Declare(
    googletest
    GIT_REPOSITORY https://github.com/google/googletest.git
    GIT_TAG        v1.15.2
    GIT_SHALLOW    TRUE
)
set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(googletest)

# ── Test executables ──────────────────────────────────────────
add_executable(test_scaffold test_scaffold.cpp)
target_link_libraries(test_scaffold PRIVATE net_lib GTest::gtest_main)

# ── Register with CTest ──────────────────────────────────────
include(GoogleTest)
gtest_discover_tests(test_scaffold)
