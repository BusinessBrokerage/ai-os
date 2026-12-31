#pragma once
#include "observation_host.hpp"
namespace scope_v2_ordinary_peer {
constexpr bool expects_controller_live(ObservationPhase phase) noexcept {
    return phase != ObservationPhase::after_controller_exit;
}
constexpr bool expects_actor_live(ObservationPhase phase) noexcept {
    return phase == ObservationPhase::active_actor;
}
constexpr bool next_phase(unsigned index, ObservationPhase phase, bool actor) noexcept {
    using P=ObservationPhase;
    constexpr P sequence[]={P::before_elevation,P::before_elevation,P::active_actor,
                            P::active_actor,P::after_actor_exit};
    return index<5 && sequence[index]==phase &&
           expects_controller_live(phase) && actor==expects_actor_live(phase);
}
// Evaluates the in-controller lease phase transition and sets out_controller_live.
// Note: ObservationPhase::after_controller_exit has expects_controller_live == false
// and is NEVER valid on an in-process controller lease (the running controller itself
// is in the process snapshot); post-controller-exit absence MUST be verified by the
// independent parent's ControllerExitObserver::observe_once().
constexpr bool lease_phase_valid(unsigned index, ObservationPhase phase,
                                 bool has_original_actor, bool had_active_actor,
                                 bool& out_controller_live) noexcept {
    out_controller_live = expects_controller_live(phase);
    if (!next_phase(index, phase, has_original_actor)) return false;
    if (index >= 3 && !had_active_actor) return false;
    if (index <= 2 && had_active_actor) return false;
    return out_controller_live;
}
inline std::wstring approved_text(const ObservationScope& s, unsigned long observer,
                                  std::uint64_t observer_birth, const std::wstring& image) {
    return L"AIOS OBSERVATION V1\nOne UAC actor. Authenticate and exit only. No dispatch.\nrun "+s.run+
        L"\nmanifest "+s.manifest+L"\ncontroller "+s.controller+L"\nchild "+s.child+
        L"\nclosure "+s.closure+L"\nactor "+s.actor+L"\nowner "+s.user+
        L"\nsession "+std::to_wstring(s.session)+L"\ncontroller pid "+std::to_wstring(s.pid)+
        L"\ncontroller birth "+std::to_wstring(s.birth)+L"\nobserver "+image+
        L"\nobserver pid "+std::to_wstring(observer)+L"\nobserver birth "+std::to_wstring(observer_birth)+
        L"\nissued "+std::to_wstring(s.issued)+L"\nexpires "+std::to_wstring(s.expires)+L"\n";
}
}
