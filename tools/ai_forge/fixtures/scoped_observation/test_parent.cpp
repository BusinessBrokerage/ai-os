#include "trusted_parent.hpp"
namespace scope_v2_ordinary_peer {
Enrollment enrolled_owner() { return {}; }
using P=ObservationPhase;
static_assert(expects_controller_live(P::before_elevation));
static_assert(expects_controller_live(P::active_actor));
static_assert(expects_controller_live(P::after_actor_exit));
static_assert(!expects_controller_live(P::after_controller_exit));
static_assert(!expects_actor_live(P::before_elevation));
static_assert(expects_actor_live(P::active_actor));
static_assert(!expects_actor_live(P::after_actor_exit));
static_assert(!expects_actor_live(P::after_controller_exit));
static_assert(next_phase(0,P::before_elevation,false));
static_assert(next_phase(1,P::before_elevation,false));
static_assert(next_phase(2,P::active_actor,true));
static_assert(next_phase(3,P::active_actor,true));
static_assert(next_phase(4,P::after_actor_exit,false));
static_assert(!next_phase(4,P::after_controller_exit,false));
static_assert(!next_phase(5,P::after_actor_exit,false));
static_assert(!next_phase(5,P::after_controller_exit,false));
static_assert(!next_phase(0,P::active_actor,true));
static_assert(!next_phase(2,P::active_actor,false));
static_assert(!next_phase(4,P::after_actor_exit,true));
constexpr bool test_lease_phases() {
    bool live=true;
    if (!lease_phase_valid(0,P::before_elevation,false,false,live) || !live) return false;
    if (lease_phase_valid(0,P::before_elevation,false,true,live)) return false;
    if (!lease_phase_valid(1,P::before_elevation,false,false,live) || !live) return false;
    if (!lease_phase_valid(2,P::active_actor,true,false,live) || !live) return false;
    if (!lease_phase_valid(3,P::active_actor,true,true,live) || !live) return false;
    if (lease_phase_valid(3,P::active_actor,true,false,live)) return false;
    if (!lease_phase_valid(4,P::after_actor_exit,false,true,live) || !live) return false;
    if (lease_phase_valid(4,P::after_actor_exit,false,false,live)) return false;
    if (lease_phase_valid(4,P::after_controller_exit,false,true,live) || live) return false;
    if (lease_phase_valid(5,P::after_controller_exit,false,false,live) || live) return false;
    return true;
}
static_assert(test_lease_phases());
}
// Force link of the real parent path without creating a launch entry.
auto volatile parent_compile_reference=&scope_v2_ordinary_peer::approve_and_observe;
int wmain() { return 47; }
