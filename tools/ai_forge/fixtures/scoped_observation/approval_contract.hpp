#pragma once
#include "observation_host.hpp"
namespace scope_v2_ordinary_peer {
constexpr bool next_phase(unsigned index, ObservationPhase phase, bool actor) noexcept {
    using P=ObservationPhase;
    constexpr P sequence[]={P::before_elevation,P::before_elevation,P::active_actor,
                            P::active_actor,P::after_exit};
    return index<5 && sequence[index]==phase && actor==(phase==P::active_actor);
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
