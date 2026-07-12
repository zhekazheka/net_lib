#pragma once

// net_lib assertion macro. Defaults to dod_core's DOD_ASSERT so the whole
// solution shares one assert backend; users may define NET_ASSERT before
// including any net_lib header to override independently.
//
// Semantics (same as DOD_ASSERT): failures are programming bugs, not
// recoverable runtime conditions. Hostile network input is NEVER asserted on —
// it is a normal data-path branch returning NetError values.

#include <dod_core/assert.hpp>

#ifndef NET_ASSERT
#define NET_ASSERT(cond, msg) DOD_ASSERT(cond, msg)
#endif
