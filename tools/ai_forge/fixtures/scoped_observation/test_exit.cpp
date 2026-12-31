// Compile only. Exercise the same wait and identity predicates as both callers.
#include "controller_exit_observer.hpp"
using namespace scope_v2_ordinary_peer;
namespace {
struct Fake {
    exit_detail::Facts first{7,11,22}, last{7,11,22};
    DWORD status=46;
    bool signalled=true, still_signalled=true;
    int waits=0, reads=0;
    constexpr bool wait(DWORD ms) { ++waits; return ms ? signalled : still_signalled; }
    constexpr bool code(DWORD& rc) const { rc=status; return true; }
    constexpr bool read(exit_detail::Facts& facts) { facts=reads++ ? last : first; return true; }
};
constexpr bool test_wait(int fault, int expected) {
    Fake src{};
    switch (fault) {
        case 1: src.first.pid=8; break;
        case 2: src.last.birth=12; break;
        case 3: src.last.exit=23; break;
        case 4: src.first.exit=src.last.exit=10; break;
        case 5: src.signalled=false; break;
        case 6: src.still_signalled=false; break;
        case 7: src.status=STILL_ACTIVE; break;
        case 8: src.status=0; break;
    }
    bool tried=false;
    uint64_t exit_time=0;
    if (exit_detail::wait_once(src,7,11,tried,30000,&exit_time)!=expected ||
        !tried || exit_time!=(expected==46 ? 22u : 0u)) return false;
    const auto count=src.waits;
    return exit_detail::wait_once(src,7,11,tried,30000,nullptr)==48 && src.waits==count;
}
constexpr bool test_census() {
    bool seen=false;
    return !exit_detail::match_once(seen,5,7,0,0) &&
           !exit_detail::match_once(seen,5,7,5,8) &&
           !exit_detail::match_once(seen,5,7,6,7) &&
           exit_detail::match_once(seen,5,7,5,7) &&
           !exit_detail::match_once(seen,5,7,5,7);
}
static_assert(test_census());
static_assert(test_wait(0,46));
static_assert(test_wait(1,49));
static_assert(test_wait(2,49));
static_assert(test_wait(3,49));
static_assert(test_wait(4,49));
static_assert(test_wait(5,48));
static_assert(test_wait(6,49));
static_assert(test_wait(7,50));
static_assert(test_wait(8,50));
static_assert(!std::is_copy_constructible_v<ControllerExitObserver>);
}
// Force MSVC to compile the native observer without invoking it.
std::optional<ControllerExitReceipt> compile_exit_observer(HANDLE original, const ObservationScope& lease) {
    ControllerExitObserver observer(original,lease);
    return observer.observe_once();
}
