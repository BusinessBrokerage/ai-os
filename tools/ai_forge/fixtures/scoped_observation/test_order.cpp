// Compile-time tests. No process, Windows API, or native test entry point.
#include "observation_order.hpp"
using namespace scope_v2_ordinary_peer;
constexpr bool test_gate(int argc, bool approved, int expected_takes, int expected_calls) {
    int token=1, takes=0, calls=0;
    const auto rc=gated_entry(argc,47,
        [&]() { ++takes; return approved ? &token : nullptr; },
        [&](const int& received) { ++calls; return &received==&token ? 46 : 47; });
    return takes==expected_takes && calls==expected_calls && rc==(expected_calls ? 46 : 47);
}
static_assert(test_gate(0,true,0,0));
static_assert(test_gate(2,true,0,0));
static_assert(test_gate(1,false,1,0));
static_assert(test_gate(1,true,1,1));
static_assert(in_window(1,11,2,10,10));
static_assert(!in_window(1,11,2,11,10)); // expired
static_assert(!in_window(3,11,2,10,10)); // future issue
static_assert(!in_window(1,11,4,3,10));  // clock reversal
static_assert(!in_window(1,12,2,10,10)); // excessive lifetime
static_assert(!in_window(UINT64_MAX-1,1,UINT64_MAX,0,10));
constexpr bool path(int failure, int expected_trace) {
    int trace=0;
    const auto stage=[&](int id){ trace=trace*10+id; return id!=failure; };
    const bool ok=observe_once([&]{return stage(1);},[&]{return stage(2);},
        [&]{return stage(3);},[&]{return stage(4);},[&]{return stage(5);});
    return ok==(failure==0) && trace==expected_trace;
}
static_assert(path(1,1));      // preflight denied
static_assert(path(2,12));     // cancelled or invalid actor
static_assert(path(3,123));    // failed authentication
static_assert(path(4,1234));   // timeout or unexpected exit
static_assert(path(5,12345));  // post-exit conflict
static_assert(path(0,12345));
