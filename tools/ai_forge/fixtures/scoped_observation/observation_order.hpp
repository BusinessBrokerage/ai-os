#pragma once
#include <cstdint>
namespace scope_v2_ordinary_peer {
constexpr bool in_window(std::uint64_t issued, std::uint64_t expires, std::uint64_t start,
                         std::uint64_t now, std::uint64_t limit) noexcept {
    return issued<=start && start<=now && now<expires && expires-issued<=limit;
}

// Only the private controller supplies the issuer and the fixed native path.
template<class Take, class Observe>
constexpr int gated_entry(int argc, int denied, Take take, Observe observe) {
    if(argc!=1) return denied;
    auto event=take();
    if(!event) return denied;
    return observe(*event);
}

// Failure unwinds to the controller's single retained-handle cleanup path.
// A successful wait alone must never mask an earlier failure.
template<class Before, class Launch, class Exchange, class Terminal, class Cleanup>
constexpr bool observe_once(Before before, Launch launch, Exchange exchange,
                            Terminal terminal, Cleanup cleanup) {
    return before() && launch() && exchange() && terminal() && cleanup();
}
}
