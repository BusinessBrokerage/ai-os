#include "trusted_parent.hpp"
namespace scope_v2_ordinary_peer {
Enrollment enrolled_owner() { return {}; }
using P=ObservationPhase;
static_assert(next_phase(0,P::before_elevation,false));
static_assert(next_phase(1,P::before_elevation,false));
static_assert(next_phase(2,P::active_actor,true));
static_assert(next_phase(3,P::active_actor,true));
static_assert(next_phase(4,P::after_exit,false));
static_assert(!next_phase(5,P::after_exit,false));
static_assert(!next_phase(0,P::active_actor,true));
static_assert(!next_phase(2,P::active_actor,false));
static_assert(!next_phase(4,P::after_exit,true));
}
// Force link of the real parent path without creating a launch entry.
auto volatile parent_compile_reference=&scope_v2_ordinary_peer::approve_and_observe;
int wmain() { return 47; }
