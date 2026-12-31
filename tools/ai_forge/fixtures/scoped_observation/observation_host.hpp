#pragma once
#include <cstdint>
#include <memory>
#include <string>
namespace scope_v2_ordinary_peer {
enum class ObservationPhase {
    before_elevation,
    active_actor,
    after_actor_exit,
    after_controller_exit
};

// Only the statically linked host can supply this lease. An approved host must
// atomically consume one fresh owner decision, retain the original ordinary
// process, and check loader closure, resource scope and conflict census on
// every call. No CLI, file import, environment option or runtime registration.
struct ObservationScope {
    std::wstring run, manifest, controller, child, closure, actor, user;
    std::uint32_t pid{}, session{};
    std::uint64_t birth{}, issued{}, expires{};
};
struct ObservationLease : ObservationScope {
    virtual ~ObservationLease()=default;
    virtual bool verify(ObservationPhase phase, void* original_actor,
                        std::uint32_t actor_pid, std::uint64_t actor_birth) const=0;
};
std::unique_ptr<const ObservationLease> consume_owner_observation();
}
